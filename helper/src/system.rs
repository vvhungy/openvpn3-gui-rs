//! What the helper does to the system, one step at a time. [`Kernel`] is the real
//! thing; `order_tests` has a stand-in.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::bypass::{self, Routing};
use crate::nft;
use crate::tool::{self, TOOL_TIMEOUT};
use crate::uplink::{self, CapturedNet};

// Absolute path — a root system service must not trust ambient `PATH`.
// `/usr/sbin/nft` is the install location on all target distros (Debian,
// Fedora/RPM, Arch); `/sbin` is a symlink to `/usr/sbin` under usr-merge.
pub const NFT_BIN: &str = "/usr/sbin/nft";

/// CIDRs whose rule was installed, and `(cidr, reason)` for the others.
pub type Applied = (Vec<String>, Vec<(String, String)>);

pub trait System {
    /// Wait before trying again something that has failed this often before.
    async fn wait_after(&self, failures: u32);

    /// Run an nft script, which takes effect as a whole or not at all. After an
    /// error it may still have: nft can be stopped just as it is done.
    async fn run_nft(&self, script: &str) -> Result<()>;

    /// The kill-switch table as the kernel has it, in nft's JSON. `None` if there is
    /// none. The same rules, loaded again, read differently: they get other handles.
    async fn nft_table(&self) -> Result<Option<String>>;

    async fn teardown_routing(&self) -> Result<()>;
    async fn ensure_rt_tables_entry(&self) -> Result<()>;
    async fn capture_default_gateway(&self) -> Result<CapturedNet>;
    async fn read_rp_filter(&self, iface: &str) -> Result<String>;
    async fn write_rp_filter(&self, iface: &str, value: &str) -> Result<()>;
    async fn install_rules(&self, cidrs: &[String]) -> Applied;
    async fn populate_table(&self, net: &mut CapturedNet) -> Result<()>;
    async fn flush_conntrack_scoped(&self, cidrs: &[String]);
    /// What is there of our routes and rules.
    async fn routing(&self) -> Result<Routing>;
}

/// The running system, by way of `nft` and [`crate::bypass`].
pub struct Kernel;

impl System for Kernel {
    async fn wait_after(&self, failures: u32) {
        tokio::time::sleep(retry_delay(failures)).await;
    }
    async fn run_nft(&self, script: &str) -> Result<()> {
        let mut cmd = Command::new(NFT_BIN);
        cmd.args(["-f", "-"]);
        let output = tool::run(cmd, "nft", script, TOOL_TIMEOUT).await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("nft exit {}: {}", output.status, stderr.trim());
        }
        Ok(())
    }
    async fn nft_table(&self) -> Result<Option<String>> {
        // First the names: listing a table that isn't there fails like anything else.
        let tables = nft_list(&["list", "tables", "inet"]).await?;
        if !nft::has_table(&tables)? {
            return Ok(None);
        }
        let table = nft_list(&["list", "table", "inet", nft::TABLE]).await?;
        nft::without_metainfo(&table).map(Some)
    }
    async fn teardown_routing(&self) -> Result<()> {
        bypass::teardown_routing().await
    }
    async fn ensure_rt_tables_entry(&self) -> Result<()> {
        bypass::ensure_rt_tables_entry().await
    }
    async fn capture_default_gateway(&self) -> Result<CapturedNet> {
        uplink::capture().await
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
    async fn populate_table(&self, net: &mut CapturedNet) -> Result<()> {
        bypass::populate_table(net).await
    }
    async fn flush_conntrack_scoped(&self, cidrs: &[String]) {
        bypass::flush_conntrack_scoped(cidrs).await;
    }
    async fn routing(&self) -> Result<Routing> {
        bypass::routing().await
    }
}

async fn nft_list(args: &[&str]) -> Result<String> {
    let mut cmd = Command::new(NFT_BIN);
    cmd.arg("-j").args(args);
    let output = tool::run(cmd, "nft list", "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft list exit {}: {}", output.status, stderr.trim());
    }
    String::from_utf8(output.stdout).context("nft list")
}

/// Soon at first, as the user may be offline until then; at most a minute.
fn retry_delay(failures: u32) -> Duration {
    Duration::from_secs(5 << failures.min(4)).min(Duration::from_secs(60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_slow_down_but_never_stop() {
        let delays = [0, 1, 2, 3, 4, 5, u32::MAX].map(|n| retry_delay(n).as_secs());
        assert_eq!(delays, [5, 10, 20, 40, 60, 60, 60]);
    }
}
