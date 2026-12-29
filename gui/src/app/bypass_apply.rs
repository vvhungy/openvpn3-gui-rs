//! Shared post-apply tray + notification handling for `apply_bypass_routes`.
//!
//! After that the routes are kept right by [`refresh_bypass`].
//!
//! Three sites call the helper to install bypass routes (cold-start re-apply,
//! mid-session preferences toggle, status-change connect glue). Each must:
//!   1. translate the `Option<BypassApplyOutcome>` to a `BypassState`,
//!   2. update the tray,
//!   3. fire the matching notification (success / partial / system-fail).
//!
//! Centralising the mapping keeps tray label, notification, and log line in
//! sync across call sites.

use tracing::{info, warn};

use crate::dbus::killswitch::{BypassApplyOutcome, BypassRefresh};
use crate::tray::{BypassState, VpnTray};

/// Map a bypass-apply outcome to the tray state.
///
/// Pure mapping extracted so the three-state logic (`None` ⇒ system-wide
/// failure; all-applied ⇒ `Active` with zero failures; partial ⇒ `Active`
/// with the failure count) is unit-testable without a tray/notification
/// harness. The applied/failed counts flow from the same `BypassApplyOutcome`
/// the impure wrapper uses for its notification, so the tray label and the
/// notification can't drift apart.
fn outcome_to_state(outcome: &Option<BypassApplyOutcome>) -> BypassState {
    match outcome {
        None => BypassState::Failed,
        Some(out) if out.failed.is_empty() => BypassState::Active {
            applied: out.applied.len(),
            failed: 0,
        },
        Some(out) => BypassState::Active {
            applied: out.applied.len(),
            failed: out.failed.len(),
        },
    }
}

/// Update tray + send the matching notification for a bypass-apply outcome.
///
/// `context` is a short string logged on failure paths so the journal shows
/// which call site reported (e.g. "startup re-apply", "preferences toggle").
pub(crate) fn apply_bypass_outcome_to_tray(
    tray: &ksni::blocking::Handle<VpnTray>,
    outcome: Option<BypassApplyOutcome>,
    context: &str,
) {
    let state = outcome_to_state(&outcome);
    tray.update(move |t| t.bypass_state = state);
    report_outcome(outcome, context);
}

/// The log line and the notification for a bypass-apply outcome.
fn report_outcome(outcome: Option<BypassApplyOutcome>, context: &str) {
    match outcome {
        Some(out) if out.failed.is_empty() => {
            let applied = out.applied.len();
            info!(applied, context, "bypass routing: all applied");
            crate::dialogs::show_bypass_active_notification(applied);
        }
        Some(out) => {
            let applied = out.applied.len();
            let failed_count = out.failed.len();
            warn!(
                applied,
                failed = failed_count,
                context,
                "bypass routing: partial apply"
            );
            crate::dialogs::show_bypass_partial_notification(applied, out.failed);
        }
        None => {
            warn!(context, "bypass routing: system-wide apply failed");
            crate::dialogs::show_bypass_failed_notification();
        }
    }
}

/// Have the helper renew the bypass routes if the network has changed or they are gone,
/// and show it if that made a difference. Also without a connected VPN: the routes stay
/// while it is paused, or after a drop.
pub(crate) async fn refresh_bypass(tray: &ksni::blocking::Handle<VpnTray>) {
    let in_use = |t: &VpnTray| may_have_routes(&t.bypass_state);
    if !tray.update(|t| in_use(t)).unwrap_or(false) {
        return;
    }
    let outcome = match crate::dbus::killswitch::refresh_bypass_routes().await {
        BypassRefresh::Nothing => return,
        BypassRefresh::Renewed(outcome) => Some(outcome),
        BypassRefresh::Failed => None,
        BypassRefresh::Forgotten => {
            let again = tray.update(|t| {
                let connected = t.sessions.values().any(|s| s.status.is_connected());
                needs_apply_again(&t.bypass_state, connected)
            });
            if again.unwrap_or(false) {
                let settings = crate::settings::Settings::new();
                let cidrs = crate::settings::enabled_cidrs(
                    &settings.bypass_cidrs(),
                    &settings.bypass_cidrs_disabled(),
                );
                apply_bypass(tray, cidrs, "helper restarted").await;
            }
            return;
        }
    };
    let new = outcome_to_state(&outcome);
    let news = tray.update(move |t| {
        // Split tunneling may have been turned off during the call.
        if !in_use(t) {
            return false;
        }
        let (state, news) = after_refresh(&t.bypass_state, new);
        t.bypass_state = state;
        news
    });
    if news.unwrap_or(false) {
        report_outcome(outcome, "network change");
    }
}

/// The tray state after the routes were made again with the result `new`, and whether
/// that is news to the user. Pure (I6).
fn after_refresh(current: &BypassState, new: BypassState) -> (BypassState, bool) {
    match (current, new) {
        // Still true, as it is about the firewall. The rest shows once that is over.
        (BypassState::Drifted { missing, extra, .. }, BypassState::Active { applied, failed }) => {
            let drifted = BypassState::Drifted {
                missing: *missing,
                extra: *extra,
                prev_applied: applied,
                prev_failed: failed,
            };
            (drifted, false)
        }
        (current, new) => {
            let news = *current != new;
            (new, news)
        }
    }
}

/// Whether to apply the routes again that the helper has forgotten. Without a connected
/// VPN they are just being removed, or not needed. After a failure it would fail with
/// every poll, and tell the user each time. Pure (I6).
fn needs_apply_again(state: &BypassState, connected: bool) -> bool {
    connected
        && matches!(
            state,
            BypassState::Active { .. } | BypassState::Drifted { .. }
        )
}

/// Show split tunneling as off: the tray row, and no toast left over from
/// before. Every path that turns it off ends here.
pub(crate) fn set_bypass_off(tray: &ksni::blocking::Handle<VpnTray>) {
    tray.update(|t| t.bypass_state = BypassState::Off);
    crate::dialogs::withdraw_bypass_notification();
}

/// Whether this app may have routes in place for `state`. Removing them flushes
/// routing table 100, which other tools may also use, so don't do it on spec.
/// Pure (I6).
pub(crate) fn may_have_routes(state: &BypassState) -> bool {
    !matches!(state, BypassState::Off)
}

/// Push `cidrs` to the helper and install bypass routing, then reflect the
/// outcome on the tray + fire the matching notification. Consolidates the
/// set→apply→outcome sequence that was copy-pasted across the apply sites
/// (cold-start re-apply, preferences toggle, session-connect glue) — D1.
///
/// `context` labels the failure log/notification so the source call site is
/// identifiable. An empty `cidrs` clears the helper's routes and stored list:
/// the helper outlives the session, and the next `AddRules` would otherwise
/// re-allow networks the user removed while disconnected.
pub(crate) async fn apply_bypass(
    tray: &ksni::blocking::Handle<VpnTray>,
    cidrs: Vec<String>,
    context: &str,
) {
    if cidrs.is_empty() {
        if tray
            .update(|t| may_have_routes(&t.bypass_state))
            .unwrap_or(false)
        {
            crate::dbus::killswitch::remove_bypass_routes().await;
        }
        crate::dbus::killswitch::clear_bypass_cidrs().await;
        set_bypass_off(tray);
        return;
    }
    // Gate ApplyBypassRoutes on SetBypassCidrs success — if validation rejects
    // the list the helper retains its prior state and applying would install
    // routes for the wrong CIDRs.
    let set_ok = crate::dbus::killswitch::set_bypass_cidrs(cidrs).await;
    let outcome = if set_ok {
        crate::dbus::killswitch::apply_bypass_routes().await
    } else {
        None
    };
    apply_bypass_outcome_to_tray(tray, outcome, context);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(applied: &[&str], failed: &[&[&str; 2]]) -> BypassApplyOutcome {
        BypassApplyOutcome {
            applied: applied.iter().map(|s| s.to_string()).collect(),
            failed: failed
                .iter()
                .map(|pair| (pair[0].to_string(), pair[1].to_string()))
                .collect(),
        }
    }

    #[test]
    fn routes_are_only_removed_if_this_app_may_have_installed_them() {
        // Removal flushes table 100, which other tools may use too.
        assert!(!may_have_routes(&BypassState::Off));
        assert!(may_have_routes(&BypassState::Failed));
        assert!(may_have_routes(&BypassState::Active {
            applied: 1,
            failed: 0
        }));
        assert!(may_have_routes(&BypassState::Drifted {
            missing: 1,
            extra: 0,
            prev_applied: 1,
            prev_failed: 0
        }));
    }

    #[test]
    fn only_a_different_result_is_news() {
        let active = |applied, failed| BypassState::Active { applied, failed };
        let same = after_refresh(&active(1, 1), active(1, 1));
        assert_eq!(same, (active(1, 1), false));
        // IPv6 came, went, and the routes failed and came back.
        for (from, to) in [
            (active(1, 1), active(2, 0)),
            (active(2, 0), active(1, 1)),
            (active(2, 0), BypassState::Failed),
            (BypassState::Failed, active(2, 0)),
        ] {
            assert_eq!(after_refresh(&from, to.clone()), (to, true));
        }
        let still_failed = after_refresh(&BypassState::Failed, BypassState::Failed);
        assert_eq!(still_failed, (BypassState::Failed, false));
    }

    #[test]
    fn forgotten_routes_are_applied_again_only_if_they_should_be_up() {
        let active = BypassState::Active {
            applied: 1,
            failed: 0,
        };
        assert!(needs_apply_again(&active, true));
        assert!(!needs_apply_again(&active, false));
        assert!(!needs_apply_again(&BypassState::Off, true));
        assert!(!needs_apply_again(&BypassState::Failed, true));
    }

    #[test]
    fn a_drift_of_the_firewall_outlasts_new_routes() {
        let drifted = |prev_applied, prev_failed| BypassState::Drifted {
            missing: 1,
            extra: 0,
            prev_applied,
            prev_failed,
        };
        let new = BypassState::Active {
            applied: 2,
            failed: 0,
        };
        assert_eq!(after_refresh(&drifted(1, 1), new), (drifted(2, 0), false));
        let failed = after_refresh(&drifted(1, 1), BypassState::Failed);
        assert_eq!(failed, (BypassState::Failed, true));
    }

    #[test]
    fn none_outcome_maps_to_failed_state() {
        assert!(matches!(outcome_to_state(&None), BypassState::Failed));
    }

    #[test]
    fn all_applied_maps_to_active_with_zero_failed() {
        let out = outcome(&["10.0.0.0/8", "192.168.1.0/24"], &[]);
        match outcome_to_state(&Some(out)) {
            BypassState::Active { applied, failed } => {
                assert_eq!(applied, 2);
                assert_eq!(failed, 0);
            }
            other => panic!("expected Active, got {other:?}"),
        }
    }

    #[test]
    fn partial_maps_to_active_with_failure_count() {
        let out = outcome(&["10.0.0.0/8"], &[&["fe80::/64", "rt-table unreachable"]]);
        match outcome_to_state(&Some(out)) {
            BypassState::Active { applied, failed } => {
                assert_eq!(applied, 1);
                assert_eq!(failed, 1);
            }
            other => panic!("expected Active, got {other:?}"),
        }
    }

    #[test]
    fn partial_with_multiple_failures_preserves_exact_count() {
        // Guards against a future coercion (e.g. capping at 1) on the failure
        // count the tray label surfaces.
        let out = outcome(
            &["10.0.0.0/8"],
            &[
                &["fe80::/64", "rt-table unreachable"],
                &["2001:db8::/32", "permission denied"],
            ],
        );
        match outcome_to_state(&Some(out)) {
            BypassState::Active { applied, failed } => {
                assert_eq!(applied, 1);
                assert_eq!(failed, 2);
            }
            other => panic!("expected Active, got {other:?}"),
        }
    }

    #[test]
    fn empty_applied_with_no_failures_still_active_zero() {
        // Edge: helper returned applied=∅, failed=∅ (e.g. nothing to apply).
        let out = outcome(&[], &[]);
        assert!(matches!(
            outcome_to_state(&Some(out)),
            BypassState::Active {
                applied: 0,
                failed: 0
            }
        ));
    }
}
