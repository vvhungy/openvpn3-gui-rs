//! The call sequences that change split-tunnel routes, one at a time.
//!
//! zbus runs every D-Bus call in its own task, so calls overlap unless something
//! orders them. Each sequence here takes several steps, and two of them mixed
//! together lose the original `rp_filter` or leave the record out of step with the
//! kernel. [`Routes`] therefore holds one lock from the first step to the last.
//!
//! The firewall has no part in this: it must be removable while a route call hangs.
//!
//! `order_tests` runs the sequences below in every order against a stand-in for
//! [`System`].

use std::collections::HashMap;
use std::pin::pin;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use futures::future::{Either, select};
use tracing::{info, warn};

use crate::bypass::{self, CapturedNet};

/// CIDRs whose rule was installed, and `(cidr, reason)` for the others.
pub type Applied = (Vec<String>, Vec<(String, String)>);

/// The value of `rp_filter` that lets replies in on another interface than the
/// main routing table expects.
const LOOSE: &str = "2";

/// What the sequences do to the system. [`Kernel`] is the real one.
pub trait System {
    async fn teardown_routing(&self) -> Result<()>;
    async fn ensure_rt_tables_entry(&self) -> Result<()>;
    async fn capture_default_gateway(&self) -> Result<CapturedNet>;
    async fn read_rp_filter(&self, iface: &str) -> Result<String>;
    async fn write_rp_filter(&self, iface: &str, value: &str) -> Result<()>;
    async fn install_rules(&self, cidrs: &[String]) -> Applied;
    async fn populate_table(&self, net: &CapturedNet) -> Result<()>;
    async fn flush_conntrack_scoped(&self, cidrs: &[String]);
}

/// The running system, by way of [`crate::bypass`].
pub struct Kernel;

impl System for Kernel {
    async fn teardown_routing(&self) -> Result<()> {
        bypass::teardown_routing().await
    }
    async fn ensure_rt_tables_entry(&self) -> Result<()> {
        bypass::ensure_rt_tables_entry().await
    }
    async fn capture_default_gateway(&self) -> Result<CapturedNet> {
        bypass::capture_default_gateway().await
    }
    async fn read_rp_filter(&self, iface: &str) -> Result<String> {
        bypass::read_rp_filter(iface).await
    }
    async fn write_rp_filter(&self, iface: &str, value: &str) -> Result<()> {
        bypass::write_rp_filter(iface, value).await
    }
    async fn install_rules(&self, cidrs: &[String]) -> Applied {
        bypass::install_rules(cidrs).await
    }
    async fn populate_table(&self, net: &CapturedNet) -> Result<()> {
        bypass::populate_table(net).await
    }
    async fn flush_conntrack_scoped(&self, cidrs: &[String]) {
        bypass::flush_conntrack_scoped(cidrs).await;
    }
}

/// What the helper remembers about the routes.
#[derive(Debug, Default)]
struct Record {
    /// Canonical bypass list, replaced as a whole.
    cidrs: Vec<String>,
    /// Routes may be up: set by an apply, cleared once they are torn down.
    applied: bool,
    /// The `rp_filter` each touched interface had before the first apply. By
    /// interface, as the network may change (Wi-Fi to cable) while the VPN is up.
    /// The first value counts: a later apply reads the one written here.
    rp_filter_original: HashMap<String, String>,
    /// The helper is on its way out: nothing may be installed any more.
    shutting_down: bool,
}

/// The split-tunnel routes and the lock that orders changes to them.
#[derive(Default)]
pub struct Routes {
    /// Held by a sequence from its first step to its last.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Never held across an `.await`.
    record: Arc<Mutex<Record>>,
}

impl Routes {
    fn record(&self) -> std::sync::MutexGuard<'_, Record> {
        self.record.lock().expect("routes record poisoned")
    }

    /// Replace the bypass list. Returns how many entries the old one had.
    pub fn set_cidrs(&self, cidrs: Vec<String>) -> usize {
        std::mem::replace(&mut self.record().cidrs, cidrs).len()
    }

    pub fn cidrs(&self) -> Vec<String> {
        self.record().cidrs.clone()
    }

    /// Whether routes may be up.
    pub fn applied(&self) -> bool {
        self.record().applied
    }

    /// Replace the routes with ones for the current bypass list. With an empty list
    /// nothing changes. `on_applied` runs before the next call gets its turn.
    pub async fn apply(&self, sys: &impl System, on_applied: impl FnOnce()) -> Result<Applied> {
        let _turn = self.turn.lock().await;
        if self.record().shutting_down {
            bail!("the helper is shutting down");
        }
        let cidrs = self.cidrs();
        if cidrs.is_empty() {
            info!("ApplyBypassRoutes: bypass list empty — no routing changes");
            return Ok(Applied::default());
        }

        sys.teardown_routing().await.context("bypass teardown")?;
        sys.ensure_rt_tables_entry()
            .await
            .context("rt_tables register")?;
        // Read now: the network may have changed since the last apply.
        let net = sys
            .capture_default_gateway()
            .await
            .context("gateway capture")?;
        let current = sys
            .read_rp_filter(&net.iface)
            .await
            .context("rp_filter read")?;

        // Recorded before it is overwritten, so that a shutdown can restore it at
        // any point from here on.
        let first_touch = {
            let mut record = self.record();
            let first = !record.rp_filter_original.contains_key(&net.iface);
            if first {
                record
                    .rp_filter_original
                    .insert(net.iface.clone(), current.clone());
            }
            first
        };
        let applied = match install(sys, &net, &current, &cidrs).await {
            Ok(applied) => applied,
            Err(e) => {
                if let Err(te) = sys.teardown_routing().await {
                    warn!(err = ?te, "teardown after apply failure failed");
                }
                if first_touch {
                    restore_rp_filter(sys, &net.iface, &current).await;
                    self.record().rp_filter_original.remove(&net.iface);
                }
                return Err(e);
            }
        };

        self.record().applied = true;
        on_applied();
        info!(
            applied = applied.0.len(),
            failed = applied.1.len(),
            iface = %net.iface,
            "bypass routes applied"
        );
        Ok(applied)
    }

    /// Remove the routes and restore every `rp_filter`. Harmless if there are none.
    /// `go_ahead` is asked when it is this call's turn; if it says no, nothing
    /// changes. On an error the routes stay recorded.
    pub async fn remove(&self, sys: &impl System, go_ahead: impl FnOnce() -> bool) -> Result<()> {
        let _turn = self.turn.lock().await;
        if !go_ahead() {
            return Ok(());
        }
        self.tear_down(sys).await
    }

    /// Remove the routes for good: an apply that hasn't had its turn yet is refused.
    /// If `give_up` finishes while another call still has its turn, goes ahead
    /// regardless; what that call does afterwards is not undone.
    pub async fn shut_down(
        &self,
        sys: &impl System,
        give_up: impl Future<Output = ()>,
    ) -> Result<()> {
        self.record().shutting_down = true;
        let _turn = match select(pin!(self.turn.lock()), pin!(give_up)).await {
            Either::Left((turn, _)) => Some(turn),
            Either::Right(_) => {
                warn!("a route change is still running; cleaning up anyway");
                None
            }
        };
        self.tear_down(sys).await
    }

    /// `rp_filter` first: removing the routes doesn't restore it.
    async fn tear_down(&self, sys: &impl System) -> Result<()> {
        let originals = std::mem::take(&mut self.record().rp_filter_original);
        for (iface, value) in originals {
            restore_rp_filter(sys, &iface, &value).await;
        }
        sys.teardown_routing().await?;
        self.record().applied = false;
        Ok(())
    }
}

/// The steps of an apply that have to be undone if a later one fails.
async fn install(
    sys: &impl System,
    net: &CapturedNet,
    rp_filter: &str,
    cidrs: &[String],
) -> Result<Applied> {
    // Strict mode drops the replies to bypassed traffic.
    if rp_filter != LOOSE {
        sys.write_rp_filter(&net.iface, LOOSE)
            .await
            .context("rp_filter set")?;
        info!(iface = %net.iface, original = %rp_filter, "rp_filter switched to loose (2)");
    }
    let applied = sys.install_rules(cidrs).await;
    sys.populate_table(net).await.context("populate table")?;
    // Only for CIDRs that got a rule. Failures are logged there.
    sys.flush_conntrack_scoped(&applied.0).await;
    Ok(applied)
}

/// Best effort: the interface may be gone, which must not stop the rest.
async fn restore_rp_filter(sys: &impl System, iface: &str, value: &str) {
    match sys.write_rp_filter(iface, value).await {
        Ok(()) => info!(iface, restored = %value, "rp_filter restored"),
        Err(e) => warn!(iface, err = ?e, "rp_filter restore failed (iface gone?)"),
    }
}

#[cfg(test)]
mod order_tests;
