//! Running `ip`, and reading what it prints.

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::tool::{self, TOOL_TIMEOUT};

// Absolute tool paths — a root service must not trust ambient `PATH` (matches
// `NFT_BIN` in system.rs). `/usr/sbin` is the install location on all target
// distros (Debian ≥bookworm, Fedora, Arch): under usr-merge `/sbin` is a
// symlink to `/usr/sbin`, so `/usr/sbin/{ip,conntrack}` resolves everywhere
// supported. Debian bullseye (non-usr-merge) keeps `ip` at `/sbin/ip` and is
// unsupported (EOL June 2026). If a future target is non-usr-merge, these
// constants need a runtime path probe — do not hardcode a second path.
const IP_BIN: &str = "/usr/sbin/ip";

/// Whether the kernel runs with IPv6. Without it there are no routes or rules
/// either, and `ip` can't list any.
pub fn has_ipv6() -> bool {
    std::path::Path::new("/proc/net/if_inet6").exists()
}

pub fn command(v6: bool) -> Command {
    let mut cmd = Command::new(IP_BIN);
    if v6 {
        cmd.arg("-6");
    }
    cmd
}

pub async fn run(cmd: Command, ctx: &str) -> Result<()> {
    let output = tool::run(cmd, ctx, "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{ctx} failed ({}): {}", output.status, stderr.trim());
    }
    Ok(())
}

/// The entries of a list printed by `ip -j`; none if it printed nothing.
pub fn json_list(json: &str) -> Result<Vec<serde_json::Value>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).context("parse the output of ip -j")
}
