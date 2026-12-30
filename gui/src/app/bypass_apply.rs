//! The split-tunnel routes: applying them, keeping them right, removing them, and what
//! the tray and the notifications say about it.
//!
//! | State | Regular check ([`refresh_bypass`]) | Left by |
//! |---|---|---|
//! | `Off` | nothing | an apply |
//! | `Active`, `Drifted` | the helper compares and renews; applied again if it has started since | a removal, or a renewal that fails |
//! | `Failed` | the same, but the user hears of it only once it works | the same, or an apply that works |
//! | `StillOn` | removed again | a removal that works, or an apply |
//!
//! Every change waits for its [`TURN`].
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

/// Held from the first call to the helper until the tray shows what came of it. The helper
/// has a queue of its own, but without this one the tray could end up with the older of two
/// changes, e.g. "Off" for a VPN that connected during a removal.
///
/// Whoever holds it may wait for the lock of the kill-switch rules, never the other way
/// round.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// The log line and the notification for a bypass-apply outcome.
///
/// `context` is a short string logged on failure paths so the journal shows
/// which call site reported (e.g. "startup re-apply", "preferences toggle").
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

/// What the regular check has to do.
#[derive(Debug, PartialEq, Eq)]
enum Task {
    Nothing,
    /// Have the helper compare the routes, and renew them if needed.
    Refresh,
    /// Routes that nobody wants any more couldn't be removed.
    Remove,
}

/// Pure (I6).
fn task(state: &BypassState) -> Task {
    match state {
        BypassState::Off => Task::Nothing,
        BypassState::StillOn => Task::Remove,
        BypassState::Active { .. } | BypassState::Drifted { .. } | BypassState::Failed => {
            Task::Refresh
        }
    }
}

fn current(tray: &ksni::blocking::Handle<VpnTray>) -> BypassState {
    let state = tray.update(|t| t.bypass_state.clone());
    state.unwrap_or(BypassState::Off)
}

fn is_vpn_up(tray: &ksni::blocking::Handle<VpnTray>) -> bool {
    tray.update(|t| t.sessions.values().any(|s| s.status.is_connected()))
        .unwrap_or(false)
}

/// Have the helper renew the bypass routes if the network has changed or they are gone,
/// and show it if that made a difference. Also without a connected VPN: the routes stay
/// while it is paused, or after a drop. Routes that couldn't be removed are removed.
pub(crate) async fn refresh_bypass(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    let _turn = TURN.lock().await;
    match task(&current(tray)) {
        Task::Nothing => return,
        Task::Remove => return remove_in_turn(tray).await,
        Task::Refresh => {}
    }
    let outcome = match crate::dbus::killswitch::refresh_bypass_routes().await {
        BypassRefresh::Nothing => return,
        BypassRefresh::Renewed(outcome) => Some(outcome),
        BypassRefresh::Failed => None,
        BypassRefresh::Forgotten => {
            if needs_apply_again(&current(tray), is_vpn_up(tray)) {
                apply_again(dbus, tray).await;
            }
            return;
        }
    };
    let new = outcome_to_state(&outcome);
    let news = tray.update(move |t| {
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

/// Whether to apply the routes that the helper doesn't know of: it has started since, or
/// was gone when they were applied. Without a connected VPN they are not needed. Pure (I6).
fn needs_apply_again(state: &BypassState, connected: bool) -> bool {
    connected && task(state) == Task::Refresh
}

/// Whether the user has to hear that the routes were applied again. Not if it fails as
/// before: that would come with every check. Pure (I6).
fn is_news(before: &BypassState, now: &BypassState) -> bool {
    !(*before == BypassState::Failed && *now == BypassState::Failed)
}

/// Apply the routes that the helper doesn't know of. The caller holds [`TURN`].
async fn apply_again(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    let settings = crate::settings::Settings::new();
    let cidrs =
        crate::settings::enabled_cidrs(&settings.bypass_cidrs(), &settings.bypass_cidrs_disabled());
    if cidrs.is_empty() {
        return turn_off_in_turn(tray).await;
    }
    let before = current(tray);
    let outcome = set_and_apply(cidrs).await;
    let now = outcome_to_state(&outcome);
    if before == BypassState::Failed
        && now != BypassState::Failed
        && crate::dbus::killswitch::rules_active()
        // The rules may have been loaded while the helper didn't have the list, and would
        // block these networks. Before the tray shows the routes, or the drift check would
        // report them. A failure is reported by the regular check of the rules.
        && let Err(e) = super::status_handler::resync_kill_switch(dbus, tray).await
    {
        warn!("kill-switch: reload with the bypass list failed: {}", e);
    }
    let news = is_news(&before, &now);
    tray.update(move |t| t.bypass_state = now);
    if news {
        report_outcome(outcome, "helper is back");
    }
}

/// What the tray shows after a removal; `removed`: no routes are left. Pure (I6).
fn after_removal(removed: bool) -> BypassState {
    if removed {
        BypassState::Off
    } else {
        BypassState::StillOn
    }
}

/// Remove the routes and show what came of it: the tray row, and no toast left over from
/// before. Every path that turns split tunneling off ends here. The caller holds [`TURN`].
async fn remove_in_turn(tray: &ksni::blocking::Handle<VpnTray>) {
    let state = after_removal(crate::dbus::killswitch::remove_bypass_routes().await);
    tray.update(move |t| t.bypass_state = state);
    crate::dialogs::withdraw_bypass_notification();
}

/// The user has emptied the list. The caller holds [`TURN`].
async fn turn_off_in_turn(tray: &ksni::blocking::Handle<VpnTray>) {
    if may_have_routes(&current(tray)) {
        remove_in_turn(tray).await;
    }
    crate::dbus::killswitch::clear_bypass_cidrs().await;
}

/// Remove the bypass routes once no tunnel uses them. They don't depend on the
/// kill-switch (D4). Impure; no test surface.
pub(crate) async fn remove_unused_bypass(tray: &ksni::blocking::Handle<VpnTray>) {
    let _turn = TURN.lock().await;
    // Asked now: another VPN may have connected during the wait.
    if !is_vpn_up(tray) {
        remove_in_turn(tray).await;
    }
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
    let _turn = TURN.lock().await;
    if cidrs.is_empty() {
        return turn_off_in_turn(tray).await;
    }
    let outcome = set_and_apply(cidrs).await;
    let state = outcome_to_state(&outcome);
    tray.update(move |t| t.bypass_state = state);
    report_outcome(outcome, context);
}

/// Gate ApplyBypassRoutes on SetBypassCidrs success — if validation rejects
/// the list the helper retains its prior state and applying would install
/// routes for the wrong CIDRs. The caller holds [`TURN`].
async fn set_and_apply(cidrs: Vec<String>) -> Option<BypassApplyOutcome> {
    if !crate::dbus::killswitch::set_bypass_cidrs(cidrs).await {
        return None;
    }
    crate::dbus::killswitch::apply_bypass_routes().await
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
        assert!(may_have_routes(&BypassState::StillOn));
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

    const ACTIVE: BypassState = BypassState::Active {
        applied: 1,
        failed: 0,
    };
    const DRIFTED: BypassState = BypassState::Drifted {
        missing: 1,
        extra: 0,
        prev_applied: 1,
        prev_failed: 0,
    };

    #[test]
    fn routes_the_helper_does_not_know_are_applied_only_if_they_should_be_up() {
        // Failed: the helper was gone when the VPN connected.
        for wanted in [ACTIVE, DRIFTED, BypassState::Failed] {
            assert!(needs_apply_again(&wanted, true), "{wanted:?}");
            assert!(!needs_apply_again(&wanted, false), "{wanted:?}");
        }
        // Not wanted, whatever is left of them.
        for unwanted in [BypassState::Off, BypassState::StillOn] {
            assert!(!needs_apply_again(&unwanted, true), "{unwanted:?}");
        }
    }

    #[test]
    fn a_failure_that_goes_on_is_told_once_and_its_end_too() {
        let failed = BypassState::Failed;
        assert!(!is_news(&failed, &failed));
        assert!(is_news(&failed, &ACTIVE));
        for before in [ACTIVE, DRIFTED] {
            assert!(is_news(&before, &failed));
            assert!(is_news(&before, &ACTIVE), "the helper has started again");
        }
    }

    /// Every state that isn't as the user wants it is worked on until it is.
    #[test]
    fn the_regular_check_works_on_every_state_but_off() {
        assert_eq!(task(&BypassState::Off), Task::Nothing);
        for state in [ACTIVE, DRIFTED, BypassState::Failed] {
            assert_eq!(task(&state), Task::Refresh, "{state:?}");
        }
        // Until the removal works, and then no more.
        let mut state = after_removal(false);
        for removed in [false, false, true] {
            assert_eq!(task(&state), Task::Remove);
            state = after_removal(removed);
        }
        assert_eq!(state, BypassState::Off);
        assert_eq!(task(&state), Task::Nothing);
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
