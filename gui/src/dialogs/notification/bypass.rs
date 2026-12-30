//! Bypass (split-tunneling) state notifications.
//!
//! Success and failure share a dedup key so they replace each other on retry.

use tracing::warn;

use crate::settings::Settings;

/// Shared dedup key for bypass apply notifications — success and failure share
/// the slot so they replace each other rather than stacking on retry.
const BYPASS_STATE_KEY: &str = "__bypass_state__";

/// The networks for a notification text, cut short to keep it readable; the
/// helper's log has them all. Pure.
fn list_networks(cidrs: &[String]) -> String {
    const MAX_LISTED: usize = 5;
    let listed = cidrs[..cidrs.len().min(MAX_LISTED)].join(", ");
    match cidrs.len().saturating_sub(MAX_LISTED) {
        0 => listed,
        more => format!("{listed} (+{more} more)"),
    }
}

/// Pure.
fn partial_body(applied: usize, failed: &[String]) -> String {
    format!(
        "{applied} bypass network(s) routed; {} failed: {}",
        failed.len(),
        list_networks(failed)
    )
}

/// Names whichever kind of drift there is; `None` without any. Pure.
fn drift_body(missing: &[String], extra: usize) -> Option<String> {
    let networks = list_networks(missing);
    match (missing.len(), extra) {
        (0, 0) => None,
        (0, e) => Some(format!(
            "{e} unexpected CIDR(s) present in the firewall bypass set — the \
             live set no longer matches your split-tunnel list.\nReconnect to \
             restore it."
        )),
        (m, 0) => Some(format!(
            "{m} bypass CIDR(s) missing from the firewall — bypassed hosts \
             may not route correctly: {networks}\nReconnect to re-install them."
        )),
        (m, e) => Some(format!(
            "{m} bypass CIDR(s) missing ({networks}) and {e} unexpected in the \
             firewall — the live set no longer matches your split-tunnel \
             list.\nReconnect to restore it."
        )),
    }
}

async fn send_bypass_state(
    summary: &str,
    body: &str,
    urgency: u8,
    expire_timeout: i32,
) -> anyhow::Result<u32> {
    // Shared state-toast sender: replaces the prior bypass toast via
    // BYPASS_STATE_KEY, and on a stale (reaped) replaces_id retries once as a
    // fresh toast rather than dropping the state change (S47-T3).
    super::core::send_state_notification(
        BYPASS_STATE_KEY,
        "network-vpn",
        summary,
        body,
        urgency,
        expire_timeout,
    )
    .await
}

/// Fired when bypass routes are successfully installed. One-shot
/// (`expire_timeout=-1`) per approved T5a spec: routing is informational,
/// not security-critical (KS handles that).
pub fn show_bypass_active_notification(count: usize) {
    if !Settings::new().show_notifications() {
        return;
    }
    let body = if count == 1 {
        "1 bypass network routed outside the VPN tunnel.".to_string()
    } else {
        format!("{} bypass networks routed outside the VPN tunnel.", count)
    };
    glib::spawn_future_local(async move {
        if let Err(e) = send_bypass_state("Split Tunneling Active", &body, 1, -1).await {
            warn!("Failed to send bypass active notification: {}", e);
        }
    });
}

/// Fired when bypass apply partially succeeded — some CIDRs installed, others
/// failed. Persistent (`urgency=critical`, `expire_timeout=0`) per T5a spec:
/// the user must know which subnets did NOT route outside the VPN, since the
/// "Active N" tray label alone could leave them thinking everything worked.
pub fn show_bypass_partial_notification(applied: usize, failed: Vec<(String, String)>) {
    if !Settings::new().show_notifications() {
        return;
    }
    let failed: Vec<String> = failed.into_iter().map(|(cidr, _)| cidr).collect();
    let body = partial_body(applied, &failed);
    glib::spawn_future_local(async move {
        if let Err(e) = send_bypass_state("Split Tunneling Partially Applied", &body, 2, 0).await {
            warn!("Failed to send bypass partial notification: {}", e);
        }
    });
}

/// Fired when bypass apply fails (helper reject, network capture failed, etc.).
/// Persistent (`urgency=critical`, `expire_timeout=0`) per approved T5a spec:
/// silent failure would leave the user thinking split tunneling worked.
pub fn show_bypass_failed_notification() {
    if !Settings::new().show_notifications() {
        return;
    }
    glib::spawn_future_local(async move {
        if let Err(e) = send_bypass_state(
            "Split Tunneling Apply Failed",
            "Bypass routes could not be installed. The app will try again when possible.",
            2,
            0,
        )
        .await
        {
            warn!("Failed to send bypass failure notification: {}", e);
        }
    });
}

/// Close the split-tunneling toast. For when split tunneling goes off: the
/// failure and drift toasts are persistent and would describe a state that is
/// gone.
pub fn withdraw_bypass_notification() {
    super::core::withdraw(BYPASS_STATE_KEY);
}

/// Fired when drift detection (S38 T2) finds the live nft sets have come back
/// into sync with the desired list — the external actor that removed CIDRs has
/// been undone (reconnect, manual `nft add element`, firewall-manager reload).
/// One-shot (`expire_timeout=-1`, urgency normal): good news is informational.
/// Shares `BYPASS_STATE_KEY` so it replaces the persistent drift toast rather
/// than leaving a stale "missing" warning on screen after recovery.
pub fn show_bypass_recovered_notification() {
    if !Settings::new().show_notifications() {
        // The warning may predate the setting; don't leave it standing.
        withdraw_bypass_notification();
        return;
    }
    glib::spawn_future_local(async move {
        if let Err(e) = send_bypass_state(
            "Split Tunneling Restored",
            "Bypass CIDRs match the firewall again.",
            1,
            -1,
        )
        .await
        {
            warn!("Failed to send bypass recovered notification: {}", e);
        }
    });
}

/// Fired when drift detection (S38 T2) finds the live nft sets diverge from
/// the desired list — an external actor (firewall manager, manual `nft
/// add/del element`, partial teardown) changed them while the kill-switch icon
/// still showed "Active". Bypassed traffic to missing CIDRs hits `policy drop`
/// instead of escaping, so this is persistent (`urgency=critical`,
/// `expire_timeout=0`). Shares the `BYPASS_STATE_KEY` dedup slot with the
/// apply notifications so it replaces rather than stacks.
///
/// `missing` are desired CIDRs absent from the live set (bypassed hosts hit
/// `policy drop`); `extra_count` are CIDRs present in the live set but not
/// desired (an unexpected widening). Either dimension alone is drift, so the
/// body names whichever is non-zero — an extra-only tamper must still notify
/// rather than early-return on an empty `missing` slice.
pub fn show_bypass_drift_notification(missing: &[String], extra_count: usize) {
    if !Settings::new().show_notifications() {
        return;
    }
    let Some(body) = drift_body(missing, extra_count) else {
        return;
    };
    glib::spawn_future_local(async move {
        if let Err(e) = send_bypass_state("Split Tunneling Drifted", &body, 2, 0).await {
            warn!("Failed to send bypass drift notification: {}", e);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn networks(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("10.{i}.0.0/16")).collect()
    }

    #[test]
    fn long_lists_are_cut_and_say_so() {
        assert_eq!(list_networks(&[]), "");
        assert_eq!(list_networks(&networks(2)), "10.0.0.0/16, 10.1.0.0/16");
        assert!(!list_networks(&networks(5)).contains("more"));
        let six = list_networks(&networks(6));
        assert!(six.ends_with("10.4.0.0/16 (+1 more)"), "{six}");
    }

    #[test]
    fn partial_failure_names_the_networks_that_failed() {
        assert_eq!(
            partial_body(3, &networks(1)),
            "3 bypass network(s) routed; 1 failed: 10.0.0.0/16"
        );
    }

    #[test]
    fn drift_names_whichever_kind_there_is() {
        assert_eq!(drift_body(&[], 0), None);
        let extra = drift_body(&[], 2).unwrap();
        assert!(extra.starts_with("2 unexpected") && !extra.contains("missing"));
        let missing = drift_body(&networks(1), 0).unwrap();
        assert!(missing.contains("10.0.0.0/16") && !missing.contains("unexpected"));
        let both = drift_body(&networks(1), 2).unwrap();
        assert!(both.contains("1 bypass CIDR(s) missing") && both.contains("2 unexpected"));
    }
}
