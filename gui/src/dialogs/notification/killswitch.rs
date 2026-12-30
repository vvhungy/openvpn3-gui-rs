//! Kill-switch state notifications (apply/remove) and the helper-missing toast.
//!
//! Apply and remove share a dedup key so they replace each other rather than
//! stacking when the user toggles state quickly.
//!
//! Fixed texts handed to [`super::core`], but for [`restored_body`].

use tracing::warn;

use super::core::send_notification;
use crate::settings::Settings;

/// Show a one-shot info notification when the kill-switch helper package is
/// not installed. Gated by `show-notifications` (same gate as connection events).
pub fn show_helper_missing_notification() {
    if !Settings::new().show_notifications() {
        return;
    }
    send_notification(
        "Kill-Switch Helper Not Installed",
        "Install the openvpn3-killswitch-helper package for firewall enforcement.",
        1,
    );
}

/// Shared dedup key — apply and remove notifications use the same id so they
/// replace each other rather than stacking when the user toggles state quickly.
const KILLSWITCH_STATE_KEY: &str = "__killswitch_state__";

async fn send_killswitch_state(
    summary: &str,
    body: &str,
    urgency: u8,
    expire_timeout: i32,
) -> anyhow::Result<u32> {
    // Shared state-toast sender: replaces the prior active/inactive toast via
    // KILLSWITCH_STATE_KEY, and on a stale (reaped) replaces_id retries once as
    // a fresh toast rather than dropping the state change (S47-T3).
    super::core::send_state_notification(
        KILLSWITCH_STATE_KEY,
        "network-vpn",
        summary,
        body,
        urgency,
        expire_timeout,
    )
    .await
}

pub fn show_killswitch_active_notification() {
    if !Settings::new().show_notifications() {
        // "Failed" is shown all the same, and is now wrong.
        super::core::withdraw(KILLSWITCH_STATE_KEY);
        return;
    }
    glib::spawn_future_local(async move {
        if let Err(e) = send_killswitch_state(
            "Kill-Switch Active",
            "Non-VPN traffic blocked while the tunnel is up.",
            2,
            0,
        )
        .await
        {
            warn!("Failed to send kill-switch active notification: {}", e);
        }
    });
}

/// Close the "Active" toast: Reconnect/Dismiss takes over, and most desktops
/// would keep it waiting behind this one.
pub fn withdraw_killswitch_notification() {
    super::core::withdraw(KILLSWITCH_STATE_KEY);
}

pub fn show_killswitch_inactive_notification() {
    if !Settings::new().show_notifications() {
        // The persistent "Active" toast may predate the setting, and is now wrong.
        super::core::withdraw(KILLSWITCH_STATE_KEY);
        return;
    }
    glib::spawn_future_local(async move {
        if let Err(e) = send_killswitch_state(
            "Kill-Switch Inactive",
            "Firewall rules removed. All traffic flows normally.",
            1,
            -1,
        )
        .await
        {
            warn!("Failed to send kill-switch inactive notification: {}", e);
        }
    });
}

/// How the rules came back.
#[derive(Debug, Clone, Copy)]
pub struct Restored {
    /// Something else had removed or changed them. Otherwise the helper was restarted,
    /// or they couldn't be loaded for a while.
    pub tampered: bool,
    /// For how long they may have been missing.
    pub gap: std::time::Duration,
    /// They hold back everything now.
    pub blocking: bool,
}

/// Pure.
fn restored_body(restored: Restored) -> String {
    let Restored {
        tampered,
        gap,
        blocking,
    } = restored;
    let cause = if tampered {
        "Something other than this app had removed or changed the firewall rules."
    } else {
        "The firewall rules had to be loaded again."
    };
    let gap = match gap.as_secs() {
        seconds @ 0..120 => format!("{} seconds", seconds.max(1)),
        seconds => format!("{} minutes", seconds.div_ceil(60)),
    };
    let way_out = if blocking {
        "\nTo go on without protection, choose Unblock Internet in the tray menu."
    } else {
        ""
    };
    format!("{cause} Traffic may have left outside the VPN for up to {gap}.{way_out}")
}

/// The rules were gone and are back. Persistent: traffic may have leaked meanwhile.
pub fn show_killswitch_restored_notification(restored: Restored) {
    if !Settings::new().show_notifications() {
        // The warning before it may predate the setting, and is now wrong.
        super::core::withdraw(KILLSWITCH_STATE_KEY);
        return;
    }
    let body = restored_body(restored);
    glib::spawn_future_local(async move {
        if let Err(e) = send_killswitch_state("Kill-Switch Restored", &body, 2, 0).await {
            warn!("Failed to send kill-switch restored notification: {}", e);
        }
    });
}

/// The rules could not be loaded. Always shown, like every error. If some should be up
/// they are tried again, so it goes under the state key: what comes of that replaces it.
pub fn show_killswitch_failed_notification(problem: &str) {
    const SUMMARY: &str = "Kill-Switch Failed";
    if crate::dbus::killswitch::rules_to_keep().is_none() {
        return super::core::show_error_notification(SUMMARY, problem);
    }
    let body = problem.to_string();
    glib::spawn_future_local(async move {
        if let Err(e) = send_killswitch_state(SUMMARY, &body, 2, 0).await {
            warn!("Failed to send kill-switch failed notification: {}", e);
        }
    });
}

/// The rules are gone and can't be loaded. Persistent, until they are back or released.
pub fn show_killswitch_broken_notification() {
    if !Settings::new().show_notifications() {
        // "Active" may predate the setting, and is now wrong.
        super::core::withdraw(KILLSWITCH_STATE_KEY);
        return;
    }
    glib::spawn_future_local(async move {
        if let Err(e) = send_killswitch_state(
            "Kill-Switch Not Working",
            "Firewall rules are missing and could not be restored. Your traffic is not \
             protected. The app keeps trying.",
            2,
            0,
        )
        .await
        {
            warn!("Failed to send kill-switch broken notification: {}", e);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocked_user_is_told_the_way_out() {
        // Without a block the menu doesn't offer it.
        for blocking in [true, false] {
            let body = restored_body(Restored {
                tampered: true,
                gap: std::time::Duration::from_secs(10),
                blocking,
            });
            assert_eq!(body.contains("Unblock Internet"), blocking);
        }
    }

    #[test]
    fn the_gap_is_not_understated() {
        let gap = |seconds| {
            restored_body(Restored {
                tampered: false,
                gap: std::time::Duration::from_secs(seconds),
                blocking: false,
            })
        };
        assert!(gap(0).contains("up to 1 seconds"));
        assert!(gap(30).contains("up to 30 seconds"));
        assert!(gap(121).contains("up to 3 minutes"));
        assert!(gap(3600).contains("up to 60 minutes"));
        // Nothing is said about others if it wasn't them.
        assert!(!gap(30).contains("other than"));
    }
}
