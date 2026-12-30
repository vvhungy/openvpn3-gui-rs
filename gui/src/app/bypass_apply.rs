//! The split-tunnel routes: applying them, keeping them right, removing them, and what
//! the tray and the notifications say about it.
//!
//! Whatever happens, [`settle_bypass`] brings the helper, the routes and the kill-switch
//! rules in line with the list in the settings. What there is to do is decided in [`mod@plan`],
//! from what the app knows, so an event that comes at a bad moment, or a call that fails,
//! is made up for by the next one, at the latest by the regular check.
//!
//! One at a time, see [`TURN`]. The sequence works on a [`World`]: the helper and the tray,
//! or the stand-in of `order_tests`, which runs overlapping events in every order.

#[cfg(test)]
mod order_tests;
mod plan;

use tokio::sync::{Mutex, MutexGuard};
use tracing::{info, warn};

use crate::dbus::killswitch::{self, BypassApplyOutcome, BypassRefresh, HelperId};
use crate::tray::{BypassState, VpnTray};

pub(crate) use plan::Why;
use plan::{Known, Now, Routes, Told, plan};

/// Orders the changes: held from the first call to the helper until the tray shows what came
/// of it. The helper has a queue of its own, but without this one the tray could end up with
/// the older of two changes, e.g. "Off" for a VPN that connected during a removal.
///
/// Whoever holds it may wait for the lock of the kill-switch rules, never the other way
/// round.
type Turn = Mutex<Known>;

static TURN: Turn = Mutex::const_new(Known::NOTHING);

/// What the sequence works on.
trait World {
    fn state(&self) -> BypassState;
    fn set_state(&self, state: BypassState);
    fn is_vpn_up(&self) -> bool;
    /// Whether kill-switch rules may be up.
    fn are_rules_up(&self) -> bool;
    /// Whether the last load of them failed. The regular check tries again.
    fn are_rules_failing(&self) -> bool;
    /// The networks to bypass, from the settings.
    fn list(&self) -> Vec<String>;

    /// The calls to the helper: see the functions of `dbus::killswitch`.
    async fn helper(&self) -> anyhow::Result<HelperId>;
    async fn set_list(&self, cidrs: Vec<String>) -> Option<HelperId>;
    async fn apply(&self) -> Option<BypassApplyOutcome>;
    async fn refresh(&self) -> BypassRefresh;
    async fn remove(&self) -> bool;
    /// Load the kill-switch rules again with the list the helper has. Returns whether there
    /// are any then. Also waits for a load that is under way.
    async fn reload_rules(&self) -> anyhow::Result<bool>;

    fn tell(&self, outcome: Option<BypassApplyOutcome>, why: Why);
    fn tell_rules_behind(&self, error: anyhow::Error);
    fn tell_rules_loaded(&self);
    /// Close the notification about the state before.
    fn withdraw(&self);
}

/// The real one.
struct App<'a> {
    dbus: &'a zbus::Connection,
    tray: &'a ksni::blocking::Handle<VpnTray>,
}

impl World for App<'_> {
    fn state(&self) -> BypassState {
        let state = self.tray.update(|t| t.bypass_state.clone());
        state.unwrap_or(BypassState::Off)
    }

    fn set_state(&self, state: BypassState) {
        self.tray.update(move |t| t.bypass_state = state);
    }

    fn is_vpn_up(&self) -> bool {
        self.tray
            .update(|t| t.sessions.values().any(|s| s.status.is_connected()))
            .unwrap_or(false)
    }

    fn are_rules_up(&self) -> bool {
        killswitch::rules_active()
    }

    fn are_rules_failing(&self) -> bool {
        let failing = |t: &mut VpnTray| t.firewall_problem.is_some();
        self.tray.update(failing).unwrap_or(false)
    }

    fn list(&self) -> Vec<String> {
        let settings = crate::settings::Settings::new();
        crate::settings::enabled_cidrs(&settings.bypass_cidrs(), &settings.bypass_cidrs_disabled())
    }

    async fn helper(&self) -> anyhow::Result<HelperId> {
        killswitch::helper_id().await
    }

    async fn set_list(&self, cidrs: Vec<String>) -> Option<HelperId> {
        killswitch::set_bypass_cidrs(cidrs).await
    }

    async fn apply(&self) -> Option<BypassApplyOutcome> {
        killswitch::apply_bypass_routes().await
    }

    async fn refresh(&self) -> BypassRefresh {
        killswitch::refresh_bypass_routes().await
    }

    async fn remove(&self) -> bool {
        killswitch::remove_bypass_routes().await
    }

    async fn reload_rules(&self) -> anyhow::Result<bool> {
        super::status_handler::reload_if_up(self.dbus, self.tray).await
    }

    fn tell(&self, outcome: Option<BypassApplyOutcome>, why: Why) {
        report_outcome(outcome, why);
    }

    fn tell_rules_behind(&self, error: anyhow::Error) {
        warn!("kill-switch: the bypass list isn't in the rules: {}", error);
        crate::dialogs::show_killswitch_failed_notification(&format!(
            "Firewall rules could not be updated: {error}"
        ));
    }

    fn tell_rules_loaded(&self) {
        super::status_handler::tell_applied(self.tray);
    }

    fn withdraw(&self) {
        crate::dialogs::withdraw_bypass_notification();
    }
}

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
        Some(out) => BypassState::Active {
            applied: out.applied.len(),
            failed: out.failed.len(),
        },
    }
}

/// The log line and the notification for a bypass-apply outcome.
fn report_outcome(outcome: Option<BypassApplyOutcome>, why: Why) {
    match outcome {
        Some(out) if out.failed.is_empty() => {
            let applied = out.applied.len();
            info!(applied, ?why, "bypass routing: all applied");
            crate::dialogs::show_bypass_active_notification(applied);
        }
        Some(out) => {
            let applied = out.applied.len();
            let failed_count = out.failed.len();
            warn!(
                applied,
                failed = failed_count,
                ?why,
                "bypass routing: partial apply"
            );
            crate::dialogs::show_bypass_partial_notification(applied, out.failed);
        }
        None => {
            warn!(?why, "bypass routing: system-wide apply failed");
            crate::dialogs::show_bypass_failed_notification();
        }
    }
}

/// Bring split tunneling in line with the settings, and show what came of it. For every
/// event that matters to it, and regularly.
pub(crate) async fn settle_bypass(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    why: Why,
) {
    settle(&App { dbus, tray }, &TURN, why).await;
}

/// Body of [`settle_bypass`].
async fn settle(world: &impl World, turn: &Turn, why: Why) {
    let mut known = turn.lock().await;
    meet_helper(world, &mut known).await;
    // Asked now: much may have happened during the wait.
    let wanted = world.list();
    let state = world.state();
    let now = Now {
        why,
        wanted: &wanted,
        vpn_up: world.is_vpn_up(),
        rules_up: world.are_rules_up(),
        state: &state,
    };
    let plan = plan(&known, now);
    let mut given = true;
    if plan.give {
        given = match world.set_list(wanted.clone()).await {
            Some(helper) => {
                known.gave(helper, wanted.clone());
                true
            }
            None => {
                known.given = None;
                false
            }
        };
    }
    if given && why == Why::Check && world.are_rules_failing() {
        // The regular check of the rules has just tried, and does so again next time. They
        // stay behind until that works.
    } else if given {
        // Before the routes, or the drift check would find them without their rules.
        bring_rules_up_to_date(world, &mut known).await;
    } else if now.rules_up
        && plan.routes != Routes::Make
        && known.helper.is_some()
        && known.told_rules == Told::Nothing
    {
        // Otherwise the routes fail, too, or the rules are gone with the helper. That is
        // told where it is found out.
        known.told_rules = Told::NotSent;
        world.tell_rules_behind(anyhow::anyhow!(
            "the split tunneling networks could not be sent"
        ));
    }
    let make = match plan.routes {
        Routes::Leave => false,
        Routes::Compare => compare(world, &mut known, &wanted, why).await,
        Routes::Make => true,
        Routes::Remove => {
            remove_routes(world, &mut known).await;
            false
        }
    };
    if make {
        let outcome = if given { world.apply().await } else { None };
        show_made(world, &mut known, wanted, outcome, why);
    }
}

/// Forget what was about another helper than there is now. Without an answer it is taken for
/// the same.
async fn meet_helper(world: &impl World, known: &mut Known) {
    if let Ok(helper) = world.helper().await {
        known.meet(helper);
    }
}

/// Load the rules again if they were made with another list than the helper has now.
async fn bring_rules_up_to_date(world: &impl World, known: &mut Known) {
    if !known.rules_behind {
        return;
    }
    let told = std::mem::take(&mut known.told_rules);
    match world.reload_rules().await {
        Ok(are_up) => {
            known.rules_behind = false;
            if told == Told::NotSent && are_up {
                world.tell_rules_loaded();
            }
        }
        Err(e) => {
            known.told_rules = Told::NotLoaded;
            if told == Told::Nothing {
                world.tell_rules_behind(e);
            }
        }
    }
}

/// Have the helper compare the routes, and renew them if the network has changed or they
/// are gone. Returns whether they have to be made: the helper has the list by now, but it
/// is content with routes for the one before.
async fn compare(world: &impl World, known: &mut Known, wanted: &[String], why: Why) -> bool {
    let has_list = known.given.as_deref() == Some(wanted);
    let outcome = match world.refresh().await {
        BypassRefresh::Nothing => return false,
        BypassRefresh::Unchanged => return has_list && known.made_for.as_deref() != Some(wanted),
        // It has just started.
        BypassRefresh::Forgotten => {
            known.made_for = None;
            return false;
        }
        // Made of a list that isn't the user's.
        BypassRefresh::Renewed(_) if !has_list => {
            known.made_for = None;
            return false;
        }
        BypassRefresh::Renewed(outcome) => Some(outcome),
        BypassRefresh::Failed => None,
    };
    known.made_for = outcome.is_some().then(|| wanted.to_vec());
    let (state, news) = after_refresh(&world.state(), outcome_to_state(&outcome));
    world.set_state(state);
    if news {
        world.tell(outcome, why);
    }
    false
}

/// Show what came of making the routes for `wanted`.
fn show_made(
    world: &impl World,
    known: &mut Known,
    wanted: Vec<String>,
    outcome: Option<BypassApplyOutcome>,
    why: Why,
) {
    known.made_for = outcome.is_some().then_some(wanted);
    let (before, now) = (world.state(), outcome_to_state(&outcome));
    let news = why.is_awaited() || is_news(&before, &now);
    world.set_state(now);
    if news {
        world.tell(outcome, why);
    }
}

/// Remove the routes and show what came of it: the tray row, and no toast left over from
/// before.
async fn remove_routes(world: &impl World, known: &mut Known) {
    known.made_for = None;
    let state = after_removal(world.remove().await);
    world.set_state(state);
    world.withdraw();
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

/// Whether the user has to hear that the routes were applied again. Not if it fails as
/// before: that would come with every check. Pure (I6).
fn is_news(before: &BypassState, now: &BypassState) -> bool {
    !(*before == BypassState::Failed && *now == BypassState::Failed)
}

/// What the tray shows after a removal; `removed`: no routes are left. Pure (I6).
fn after_removal(removed: bool) -> BypassState {
    if removed {
        BypassState::Off
    } else {
        BypassState::StillOn
    }
}

/// Send the list to a helper that has just started, before the rules are loaded: it goes
/// into them. The caller holds the lock of the rules, so it can't wait for its turn. If
/// somebody else has it, or this fails, those networks are blocked for now: too much, not
/// too little. Whoever gives this helper its list later loads the rules again.
pub(super) async fn give_list_for_rules(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    give_for_rules(&App { dbus, tray }, &TURN).await;
}

/// Body of [`give_list_for_rules`].
async fn give_for_rules(world: &impl World, turn: &Turn) {
    let wanted = world.list();
    if wanted.is_empty() {
        return;
    }
    if let Ok(mut known) = turn.try_lock()
        && let Some(helper) = world.set_list(wanted.clone()).await
    {
        known.gave(helper, wanted);
    }
}

/// The rules have the list of the settings, and it stays so while this is held.
pub(crate) struct InRules(
    #[expect(dead_code, reason = "held, not read")] MutexGuard<'static, Known>,
);

/// Wait until no change is under way. `None`: the rules are known to have another list than
/// the settings, and the next [`settle_bypass`] sees to it.
pub(crate) async fn list_in_rules(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> Option<InRules> {
    in_rules(&App { dbus, tray }, &TURN).await.map(InRules)
}

/// Body of [`list_in_rules`].
async fn in_rules<'a>(world: &impl World, turn: &'a Turn) -> Option<MutexGuard<'a, Known>> {
    let mut known = turn.lock().await;
    meet_helper(world, &mut known).await;
    let up_to_date = known.given == Some(world.list()) && !known.rules_behind;
    up_to_date.then_some(known)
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
    fn a_failure_that_goes_on_is_told_once_and_its_end_too() {
        let failed = BypassState::Failed;
        assert!(!is_news(&failed, &failed));
        assert!(is_news(&failed, &ACTIVE));
        for before in [ACTIVE, DRIFTED] {
            assert!(is_news(&before, &failed));
            assert!(is_news(&before, &ACTIVE), "the helper has started again");
        }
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
