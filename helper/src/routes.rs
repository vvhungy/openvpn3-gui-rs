//! The call sequences that change split-tunnel routes, one at a time.
//!
//! zbus runs every D-Bus call in its own task, so calls overlap unless something
//! orders them. Each sequence here takes several steps, and two of them mixed
//! together lose the original `rp_filter` or leave the record out of step with the
//! kernel. [`Routes`] therefore holds one lock from the first step to the last.
//!
//! The firewall has a lock of its own ([`crate::firewall`]): it must be removable
//! while a route call hangs.
//!
//! `order_tests` runs the sequences below in every order against a stand-in for
//! [`System`].

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use futures::future::{Either, select};
use tracing::{info, warn};

use crate::bypass::{self, CapturedNet};
use crate::system::{Applied, System};

/// The value of `rp_filter` that lets replies in on another interface than the
/// main routing table expects.
const LOOSE: &str = "2";

/// What the helper remembers about the routes.
#[derive(Debug, Default)]
struct Record {
    /// Canonical bypass list, replaced as a whole.
    cidrs: Vec<String>,
    /// The client whose routes may be up. They go when it leaves.
    client: Option<String>,
    /// The `rp_filter` each touched interface had before the first apply. By
    /// interface, as the network may change (Wi-Fi to cable) while the VPN is up.
    /// The first value counts: a later apply reads the one written here.
    rp_filter_original: BTreeMap<String, String>,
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

    /// Replace the routes with ones for the current bypass list, on behalf of
    /// `client`. With an empty list nothing changes.
    pub async fn apply(&self, sys: &impl System, client: &str) -> Result<Applied> {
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
        // Only IPv4 has this setting.
        let current = sys
            .read_rp_filter(&net.v4.iface)
            .await
            .context("rp_filter read")?;

        // Recorded before anything changes, so that a shutdown can undo it at any
        // point from here on.
        let first_touch = {
            let mut record = self.record();
            record.client = Some(client.to_string());
            let first = !record.rp_filter_original.contains_key(&net.v4.iface);
            if first {
                record
                    .rp_filter_original
                    .insert(net.v4.iface.clone(), current.clone());
            }
            first
        };
        let applied = match install(sys, net.clone(), &current, &cidrs).await {
            Ok(applied) => applied,
            Err(e) => {
                let undone = sys.teardown_routing().await;
                if first_touch {
                    let _ = self.restore_rp_filter(sys, &net.v4.iface, &current).await;
                }
                match undone {
                    // Unless there is still an interface to restore: this one, or
                    // another from an earlier apply.
                    Ok(()) if self.record().rp_filter_original.is_empty() => {
                        self.record().client = None;
                    }
                    Ok(()) => {}
                    Err(te) => warn!(err = ?te, "teardown after apply failure failed"),
                }
                return Err(e);
            }
        };

        info!(
            applied = applied.0.len(),
            failed = applied.1.len(),
            iface = %net.v4.iface,
            "bypass routes applied"
        );
        Ok(applied)
    }

    /// Remove the routes, whoever they are for, and restore every `rp_filter`.
    /// Harmless if there are none. On an error the routes stay recorded.
    pub async fn remove(&self, sys: &impl System) -> Result<()> {
        let _turn = self.turn.lock().await;
        self.tear_down(sys).await
    }

    /// Remove the routes if they are still those of `gone`, which has left. Another
    /// client may have replaced them since.
    pub async fn remove_for(&self, sys: &impl System, gone: &str) -> Result<()> {
        let _turn = self.turn.lock().await;
        if self.record().client.as_deref() != Some(gone) {
            return Ok(());
        }
        self.tear_down(sys).await?;
        info!(client = gone, "bypass routes of a client that left removed");
        Ok(())
    }

    /// The helper is about to end: refuse every apply that hasn't had its turn yet.
    pub fn close(&self) {
        self.record().shutting_down = true;
    }

    /// Remove the routes for the last time. If `give_up` finishes while another call
    /// still has its turn, goes ahead regardless; what that call does afterwards is
    /// not undone.
    pub async fn remove_or_give_up(
        &self,
        sys: &impl System,
        give_up: impl Future<Output = ()>,
    ) -> Result<()> {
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
        let originals = self.record().rp_filter_original.clone();
        let mut restored = Ok(());
        for (iface, value) in originals {
            // One that fails must not stop the rest.
            restored = self
                .restore_rp_filter(sys, &iface, &value)
                .await
                .and(restored);
        }
        sys.teardown_routing().await?;
        restored?;
        self.record().client = None;
        Ok(())
    }

    /// Give `iface` its original `rp_filter` back. That is forgotten once it is done,
    /// or if the interface is gone. After another error it stays recorded: the next
    /// apply would otherwise take the loose value for the original.
    async fn restore_rp_filter(&self, sys: &impl System, iface: &str, value: &str) -> Result<()> {
        match sys.write_rp_filter(iface, value).await {
            Ok(()) => info!(iface, restored = %value, "rp_filter restored"),
            Err(e) if is_not_found(&e) => info!(iface, "interface gone, no rp_filter to restore"),
            Err(e) => {
                warn!(iface, err = ?e, "rp_filter restore failed");
                return Err(e.context(format!("restore rp_filter of {iface}")));
            }
        }
        self.record().rp_filter_original.remove(iface);
        Ok(())
    }
}

/// Whether the file, and with it the interface it belongs to, doesn't exist.
pub fn is_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// The steps of an apply that have to be undone if a later one fails.
async fn install(
    sys: &impl System,
    mut net: CapturedNet,
    rp_filter: &str,
    cidrs: &[String],
) -> Result<Applied> {
    // Strict mode drops the replies to bypassed traffic.
    if rp_filter != LOOSE {
        sys.write_rp_filter(&net.v4.iface, LOOSE)
            .await
            .context("rp_filter set")?;
        info!(iface = %net.v4.iface, original = %rp_filter, "rp_filter switched to loose (2)");
    }
    // The routes first: a rule must not lead to an empty table.
    sys.populate_table(&mut net)
        .await
        .context("populate table")?;
    let (cidrs, without_route) = bypass::without_route(cidrs, &net);
    if let Some((_, reason)) = without_route.first() {
        warn!(
            count = without_route.len(),
            reason, "IPv6 networks can't be bypassed"
        );
    }
    let mut applied = sys.install_rules(&cidrs).await;
    applied.1.extend(without_route);
    // Only for CIDRs that got a rule. Failures are logged there.
    sys.flush_conntrack_scoped(&applied.0).await;
    Ok(applied)
}

#[cfg(test)]
impl Routes {
    /// The same routes for a caller that ignores the others' lock.
    pub fn with_own_lock(&self) -> Self {
        Self {
            turn: Arc::default(),
            record: Arc::clone(&self.record),
        }
    }

    pub fn client(&self) -> Option<String> {
        self.record().client.clone()
    }

    pub fn originals(&self) -> BTreeMap<String, String> {
        self.record().rp_filter_original.clone()
    }
}
