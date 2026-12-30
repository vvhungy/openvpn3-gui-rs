//! Kill-switch state notifications.
//!
//! They share a dedup key, so that they replace each other rather than
//! stacking when the state changes quickly. Several places send them, and one event can
//! make more than one of those speak up: [`to_show`] decides whether the later one may take
//! the place of what is shown.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tracing::warn;

use crate::settings::Settings;

/// Shared dedup key of the state notifications.
const KILLSWITCH_STATE_KEY: &str = "__killswitch_state__";

/// What a state notification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillSwitchToast {
    Active,
    Inactive,
    /// The rules were gone and are back.
    Restored,
    /// The rules could not be loaded as they should be. Older ones may be up.
    Failed,
    /// There are none, though there should be.
    NotWorking,
    /// There are none, for lack of the helper.
    HelperMissing,
}

impl KillSwitchToast {
    /// Only confirms that all is as it should be. The others are about missing protection,
    /// so they are shown even if the user has turned notifications off. Pure (I6).
    fn is_confirmation(self) -> bool {
        match self {
            Self::Active | Self::Inactive => true,
            Self::Restored | Self::Failed | Self::NotWorking | Self::HelperMissing => false,
        }
    }
}

/// What comes this soon after "Restored" is about the same event. With the default interval
/// that includes the next regular check, which may finish what the last one began.
const SAME_EVENT: Duration = Duration::from_secs(120);

/// What to show if `new` comes that long after what was `shown`, if anything. Pure (I6).
pub(crate) fn to_show(
    shown: Option<(KillSwitchToast, Duration)>,
    new: KillSwitchToast,
) -> Option<KillSwitchToast> {
    use KillSwitchToast::*;
    match (shown, new) {
        // `Failed` reads as if the old rules were still up, and `HelperMissing` as if there
        // had never been any. The other one again: the user may have closed it, and has
        // tried something since.
        (Some((NotWorking, _)), Failed | HelperMissing) => Some(NotWorking),
        // True as well, but the user would never read that traffic may have left outside
        // the VPN.
        (Some((Restored, ago)), Active) if ago < SAME_EVENT => None,
        _ => Some(new),
    }
}

const NOT_WORKING: &str = "Firewall rules are missing and could not be restored. Your traffic \
                           is not protected. The app keeps trying.";

/// The one shown last. Whether the user has closed it isn't known.
static SHOWN: Mutex<Option<(KillSwitchToast, Instant)>> = Mutex::new(None);

fn shown() -> MutexGuard<'static, Option<(KillSwitchToast, Instant)>> {
    SHOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Send `new`, or what [`to_show`] makes of it. With notifications turned off, a
/// confirmation only closes the one before, which is now wrong.
fn send_state(new: KillSwitchToast, body: String) {
    let before = shown().map(|(toast, at)| (toast, at.elapsed()));
    let Some(toast) = to_show(before, new) else {
        return;
    };
    if toast.is_confirmation() && !Settings::new().show_notifications() {
        return withdraw_killswitch_notification();
    }
    let body = if toast == new {
        body
    } else {
        NOT_WORKING.into()
    };
    let this = Some((toast, Instant::now()));
    *shown() = this;
    let summary = match toast {
        KillSwitchToast::Active => "Kill-Switch Active",
        KillSwitchToast::Inactive => "Kill-Switch Inactive",
        KillSwitchToast::Restored => "Kill-Switch Restored",
        KillSwitchToast::Failed => "Kill-Switch Failed",
        KillSwitchToast::NotWorking => "Kill-Switch Not Working",
        KillSwitchToast::HelperMissing => "Kill-Switch Helper Not Installed",
    };
    // Persistent, but for the one that is no more than a confirmation, and the one that
    // the user can't do anything about in the app. The tray says it, too.
    let (urgency, expire_timeout) = match toast {
        KillSwitchToast::Inactive | KillSwitchToast::HelperMissing => (1, -1),
        _ => (2, 0),
    };
    glib::spawn_future_local(async move {
        // On a stale (reaped) replaces_id this retries once as a fresh toast rather than
        // dropping the state change (S47-T3).
        let sent = super::core::send_state_notification(
            KILLSWITCH_STATE_KEY,
            "network-vpn",
            summary,
            &body,
            urgency,
            expire_timeout,
        );
        if let Err(e) = sent.await {
            warn!("Failed to send '{}': {}", summary, e);
            // Nobody has seen it, so nothing has to step back for it.
            let mut shown = shown();
            if *shown == this {
                *shown = None;
            }
        }
    });
}

/// Whether it would be news that there are no rules: nothing was sent, or something else
/// has taken its place since.
pub fn is_broken_killswitch_unsaid() -> bool {
    shown().is_none_or(|(toast, _)| toast != KillSwitchToast::NotWorking)
}

/// There are no rules for lack of the helper package. Not again with every connect, but
/// after anything else was said: it may have been installed and removed meanwhile.
/// `asked`: the user has just turned the kill-switch on, so they are told in any case.
pub fn show_helper_missing_notification(asked: bool) {
    let said = shown().is_some_and(|(toast, _)| toast == KillSwitchToast::HelperMissing);
    if said && !asked {
        return;
    }
    let body = "Install the openvpn3-killswitch-helper package for firewall enforcement.";
    send_state(KillSwitchToast::HelperMissing, body.into());
}

pub fn show_killswitch_active_notification() {
    let body = "Non-VPN traffic blocked while the tunnel is up.";
    send_state(KillSwitchToast::Active, body.into());
}

/// Close the state notification: it is wrong now, or Reconnect/Dismiss takes over, and most
/// desktops would keep that waiting behind this one.
pub fn withdraw_killswitch_notification() {
    *shown() = None;
    super::core::withdraw(KILLSWITCH_STATE_KEY);
}

pub fn show_killswitch_inactive_notification() {
    let body = "Firewall rules removed. All traffic flows normally.";
    send_state(KillSwitchToast::Inactive, body.into());
}

/// How the rules came back.
#[derive(Debug, Clone, Copy)]
pub struct Restored {
    /// Something else had removed or changed them. Otherwise the helper was restarted,
    /// or they couldn't be loaded for a while.
    pub tampered: bool,
    /// For how long they may have been missing.
    pub gap: Duration,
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
    send_state(KillSwitchToast::Restored, restored_body(restored));
}

/// The rules could not be loaded, or not for every VPN. Always shown, like every error.
/// It is tried again, so this goes under the state key: what comes of that replaces it.
/// While there are no rules at all, that is said again instead.
pub fn show_killswitch_failed_notification(problem: &str) {
    send_state(KillSwitchToast::Failed, problem.to_string());
}

/// The rules are gone and can't be loaded. Persistent, until they are back or released.
pub fn show_killswitch_broken_notification() {
    send_state(KillSwitchToast::NotWorking, NOT_WORKING.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_less_serious_replaces_a_warning_about_missing_protection() {
        use KillSwitchToast::*;
        let now = Duration::ZERO;
        // Said again, however long ago it was: the user has tried something since.
        for ago in [now, SAME_EVENT] {
            let shown = Some((NotWorking, ago));
            assert_eq!(to_show(shown, Failed), Some(NotWorking));
            assert_eq!(to_show(shown, HelperMissing), Some(NotWorking));
        }
        assert_eq!(to_show(Some((Restored, now)), Active), None);
        // A later connect is an event of its own.
        let later = Some((Restored, SAME_EVENT));
        assert_eq!(to_show(later, Active), Some(Active));
        // The end of it, or something worse.
        for new in [Active, Inactive, Restored, NotWorking] {
            assert_eq!(to_show(Some((NotWorking, now)), new), Some(new));
        }
        for new in [Inactive, Restored, Failed, NotWorking] {
            assert_eq!(to_show(Some((Restored, now)), new), Some(new));
        }
        for new in [Active, Inactive, Restored, Failed, NotWorking] {
            assert_eq!(to_show(None, new), Some(new));
            for shown in [Active, Inactive, Failed] {
                assert_eq!(to_show(Some((shown, now)), new), Some(new), "{shown:?}");
            }
        }
    }

    #[test]
    fn turning_notifications_off_hides_nothing_about_missing_protection() {
        use KillSwitchToast::*;
        for toast in [Restored, Failed, NotWorking, HelperMissing] {
            assert!(!toast.is_confirmation(), "{toast:?}");
        }
        for toast in [Active, Inactive] {
            assert!(toast.is_confirmation(), "{toast:?}");
        }
    }

    #[test]
    fn a_blocked_user_is_told_the_way_out() {
        // Without a block the menu doesn't offer it.
        for blocking in [true, false] {
            let body = restored_body(Restored {
                tampered: true,
                gap: Duration::from_secs(10),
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
                gap: Duration::from_secs(seconds),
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
