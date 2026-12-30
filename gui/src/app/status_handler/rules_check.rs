//! Regular check that the kill-switch rules are still up.
//!
//! Anything that runs as root can remove them: `nft flush ruleset`, another firewall
//! that starts, a helper that ends. The kill-switch is for the moments when nobody
//! looks, so they are put back without asking. What ends it is the user's decision,
//! in the app.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tracing::warn;

use super::killswitch_glue::{
    KillSwitchSync, NothingRead, RULES_LOCK, can_load, cover_left_out, left_out, remove_locked,
    sync_locked, sync_or_last_locked, tell_applied,
};
use crate::dbus::killswitch::{self, RulesCheck};
use crate::dialogs::Restored;
use crate::tray::{FirewallProblem, VpnTray};

/// If the rules keep being removed, the user is told again only after they have stayed
/// up for this long.
const QUIET: Duration = Duration::from_secs(600);

#[derive(Default)]
struct History {
    /// When the rules were last put back.
    restored: Option<Instant>,
    /// When they were last known to be up or, if they never were, first needed.
    up: Option<Instant>,
}

static HISTORY: Mutex<History> = Mutex::new(History {
    restored: None,
    up: None,
});

fn history() -> MutexGuard<'static, History> {
    HISTORY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The rules are up at this moment.
pub(super) fn seen_up() {
    history().up = Some(Instant::now());
}

/// Rules couldn't be loaded. If there were none before, traffic isn't protected from now on;
/// otherwise it hasn't been for some time already.
pub(super) fn needed_from_now() {
    history().up.get_or_insert_with(Instant::now);
}

/// Nobody needs the rules any more. The time until somebody does again doesn't count.
pub(super) fn not_needed() {
    history().up = None;
}

/// Tell the user that the rules are back, after a time that the app knew of.
pub(super) fn tell_restored(tray: &ksni::blocking::Handle<VpnTray>) {
    tell(false, tray);
}

fn tell(tampered: bool, tray: &ksni::blocking::Handle<VpnTray>) {
    let up = history().up;
    let Some(gap) = up.map(|up| up.elapsed()) else {
        // Nobody needed any until now, so they are the first ones. What was wrong was that
        // older ones couldn't be removed.
        return crate::dialogs::show_killswitch_active_notification();
    };
    crate::dialogs::show_killswitch_restored_notification(Restored {
        tampered,
        gap,
        blocking: crate::tray::is_blocking(tray),
    });
}

/// What to tell the user.
#[derive(Debug, PartialEq, Eq)]
enum News {
    Restored,
    Broken,
}

/// What is wrong with the rules after this check, and what to tell the user.
/// `found`: what the helper said. `check`: what came of the whole check, with the app's own
/// load. `before`: what was wrong until now. `unsaid`: "there are none" isn't what the user
/// was told last. A question about a lost VPN may have taken its place.
/// `last_restored`: when they were put back before, if they were. Pure (I6).
fn assess(
    found: RulesCheck,
    check: RulesCheck,
    before: Option<FirewallProblem>,
    unsaid: bool,
    last_restored: Option<Instant>,
    now: Instant,
) -> (Option<FirewallProblem>, Option<News>) {
    let again = last_restored.is_some_and(|last| now.duration_since(last) < QUIET);
    let broken = before.is_some();
    match check {
        RulesCheck::Failed | RulesCheck::Forgotten => {
            let problem = match found {
                RulesCheck::Failed | RulesCheck::Forgotten => FirewallProblem::Gone,
                // After a load that failed the helper can't tell any more. What it said
                // before still holds: nothing has been loaded since.
                RulesCheck::Unknown => before.unwrap_or(FirewallProblem::NotLoaded),
                RulesCheck::Fine | RulesCheck::Restored => FirewallProblem::NotLoaded,
            };
            let is_news = !broken || (problem == FirewallProblem::Gone && unsaid);
            (Some(problem), is_news.then_some(News::Broken))
        }
        // The user has read that it is broken, so this is news in any case.
        RulesCheck::Restored => (None, (broken || !again).then_some(News::Restored)),
        RulesCheck::Fine => (None, broken.then_some(News::Restored)),
        RulesCheck::Unknown => (before, None),
    }
}

/// Whether a question about a lost VPN may say that everything is blocked, which has just
/// stopped being true. One that is asked later doesn't say so. `can_unblock`: no VPN is up,
/// so everything should be blocked. Pure (I6).
fn outdates_question(
    before: Option<FirewallProblem>,
    after: Option<FirewallProblem>,
    can_unblock: bool,
) -> bool {
    let gone = Some(FirewallProblem::Gone);
    can_unblock && after == gone && before != gone
}

/// Whether the app has to load the rules itself. The helper only knows those that it has
/// loaded: not the ones from before it started, nor the ones that failed, for which
/// `broken` stands. Pure (I6).
fn must_load(check: RulesCheck, broken: bool) -> bool {
    match check {
        RulesCheck::Forgotten => true,
        // What the helper has may be older than what is wanted now.
        RulesCheck::Unknown | RulesCheck::Fine | RulesCheck::Restored => broken,
        RulesCheck::Failed => false,
    }
}

/// What the regular check has to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Task {
    Nothing,
    /// Rules that nobody wants any more couldn't be removed.
    Remove,
    /// The tray's "broken" is out of date: it was about the first rules for a VPN, which
    /// never came up, and that VPN is gone or the kill-switch is off.
    ClearWarning,
    Check,
    /// A VPN is up, and nobody has loaded any rules for it so far, e.g. because the helper
    /// was only installed since.
    LoadFirst,
}

/// `to_keep`: rules have to be up. `maybe_up`: some may be. `wanted`: a VPN is there that
/// some should be up for, and `connected`: it is up right now. Pure (I6).
pub(crate) fn task(
    to_keep: bool,
    maybe_up: bool,
    broken: bool,
    wanted: bool,
    connected: bool,
    helper_missing: bool,
) -> Task {
    match (to_keep, maybe_up, broken) {
        (true, ..) => Task::Check,
        // Loading the right ones replaces the old ones. Not for a VPN that is only
        // reconnecting: the user may just have unblocked the Internet.
        (false, true, true) if wanted && connected => Task::Check,
        (false, true, _) => Task::Remove,
        (false, false, true) if wanted => Task::Check,
        (false, false, true) => Task::ClearWarning,
        (false, false, false) if wanted && connected && !helper_missing => Task::LoadFirst,
        (false, false, false) => Task::Nothing,
    }
}

fn current_task(tray: &ksni::blocking::Handle<VpnTray>) -> Task {
    let settings = crate::settings::Settings::new();
    let block_during_pause = settings.kill_switch_block_during_pause();
    let (broken, live, connected, helper_missing) = tray
        .update(|t| {
            let connected = t.sessions.values().any(|s| s.status.is_connected());
            let live = t.has_live_vpn(block_during_pause);
            let broken = t.firewall_problem.is_some();
            (broken, live, connected, t.helper_missing)
        })
        .unwrap_or_default();
    let to_keep = killswitch::rules_to_keep().is_some();
    let wanted = live && settings.enable_kill_switch();
    let maybe_up = killswitch::rules_active();
    task(to_keep, maybe_up, broken, wanted, connected, helper_missing)
}

/// Check the rules, if there should be any, and have them put back.
/// Impure (D-Bus, tray, notification).
pub(crate) async fn check_rules(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    if current_task(tray) == Task::Nothing {
        return;
    }
    let _guard = RULES_LOCK.lock().await;
    // The user may have released them meanwhile.
    match current_task(tray) {
        Task::Nothing => return,
        Task::Remove => {
            not_needed();
            remove_locked(tray, true).await;
            return;
        }
        Task::ClearWarning => {
            not_needed();
            tray.update(VpnTray::end_protection);
            crate::dialogs::withdraw_killswitch_notification();
            return;
        }
        Task::LoadFirst => return load_first(dbus, tray).await,
        Task::Check => {}
    }
    let before = tray.update(|t| t.firewall_problem).flatten();
    let broken = before.is_some();
    let mut found = killswitch::refresh_rules().await;
    let mut check = found;
    // What the helper does about a load that failed is no news about others.
    let tampered = check == RulesCheck::Restored && !broken;
    let mut completed = false;
    if must_load(check, broken) {
        (found, check) = load_again(dbus, tray, found, broken).await;
    } else if check != RulesCheck::Failed && left_out(tray) {
        match cover_left_out(dbus, tray).await {
            Ok(covered) => completed = covered,
            Err(e) => {
                warn!(
                    "kill-switch: a VPN that was left out can't be covered: {}",
                    e
                );
                check = RulesCheck::Failed;
            }
        }
    }
    let now = Instant::now();
    let unsaid = crate::dialogs::is_broken_killswitch_unsaid();
    let (problem, news) = assess(found, check, before, unsaid, history().restored, now);
    tray.update(|t| t.firewall_problem = problem);
    if outdates_question(before, problem, crate::tray::can_unblock(tray)) {
        crate::dialogs::close_all_drop_prompts();
    }
    match news {
        Some(News::Restored) => tell(tampered, tray),
        Some(News::Broken) => crate::dialogs::show_killswitch_broken_notification(),
        // Replaces the warning about the VPN that was left out.
        None if completed => crate::dialogs::show_killswitch_active_notification(),
        None => {}
    }
    if check == RulesCheck::Restored {
        warn!(tampered, "kill-switch: rules restored");
        history().restored = Some(now);
    }
    if matches!(check, RulesCheck::Restored | RulesCheck::Fine) {
        seen_up();
    }
}

/// Load the rules for a VPN that is up without any. Nothing was there before, so there is
/// nothing to restore. The caller holds [`RULES_LOCK`].
async fn load_first(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    // It may just have ended, which the tray learns a moment later.
    if !can_load(dbus, tray).await {
        return;
    }
    crate::app::bypass_apply::give_list_for_rules(dbus, tray).await;
    match sync_locked(dbus, tray).await {
        Ok(KillSwitchSync::Applied(_)) => {
            seen_up();
            tell_applied(tray);
        }
        // The next check sees to it, if there is still a VPN.
        Ok(_) => {}
        Err(e) if e.is::<NothingRead>() => {}
        Err(e) => {
            warn!("kill-switch: the first rules can't be loaded: {}", e);
            tray.update(|t| t.firewall_problem = Some(FirewallProblem::Gone));
            needed_from_now();
            crate::dialogs::show_killswitch_broken_notification();
        }
    }
}

/// Load the rules for the VPNs that are up; without any, the last ones, so that
/// everything stays blocked. Returns `found`, or what the helper would say now if that has
/// changed, and what came of it. The caller holds [`RULES_LOCK`].
async fn load_again(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    found: RulesCheck,
    broken: bool,
) -> (RulesCheck, RulesCheck) {
    if !can_load(dbus, tray).await {
        return (found, RulesCheck::Failed);
    }
    if found == RulesCheck::Forgotten {
        crate::app::bypass_apply::give_list_for_rules(dbus, tray).await;
    }
    let loaded = match sync_or_last_locked(dbus, tray).await {
        Ok(KillSwitchSync::Applied(_)) => Ok(true),
        Ok(KillSwitchSync::HelperMissing) => Ok(false),
        Ok(KillSwitchSync::TurnedOff | KillSwitchSync::NoTunnel) => {
            return (found, RulesCheck::Unknown);
        }
        // A VPN that is up can't be read. If the helper has nothing to go by, load the last
        // rules: they were for that VPN and block everything else. After a load that failed
        // they would be the same that have just failed.
        Err(e) => match killswitch::rules_to_keep() {
            Some((interfaces, servers, lan))
                if e.is::<NothingRead>()
                    && matches!(found, RulesCheck::Forgotten | RulesCheck::Unknown) =>
            {
                match killswitch::add_rules(interfaces, servers, lan).await {
                    // A load for newer ones had failed before, and is still to be done. But
                    // there are some.
                    Ok(true) if broken => return (RulesCheck::Fine, RulesCheck::Failed),
                    loaded => loaded,
                }
            }
            _ => Err(e),
        },
    };
    let check = match loaded {
        Ok(true) => RulesCheck::Restored,
        Ok(false) => RulesCheck::Failed,
        Err(e) => {
            // Once, not with every check.
            if !broken {
                warn!("kill-switch: rules can't be loaded: {}", e);
            }
            RulesCheck::Failed
        }
    };
    (found, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTORED: Option<News> = Some(News::Restored);
    const BROKEN: Option<News> = Some(News::Broken);
    const GONE: Option<FirewallProblem> = Some(FirewallProblem::Gone);
    const NOT_LOADED: Option<FirewallProblem> = Some(FirewallProblem::NotLoaded);

    /// A check that the app itself adds nothing to, and the last thing said still stands.
    fn check_once(
        check: RulesCheck,
        before: Option<FirewallProblem>,
        last_restored: Option<Instant>,
        now: Instant,
    ) -> (Option<FirewallProblem>, Option<News>) {
        assess(check, check, before, false, last_restored, now)
    }

    #[test]
    fn the_user_is_told_once_while_the_rules_keep_being_removed() {
        let start = Instant::now();
        let mut last = None;
        let mut told = vec![];
        // Every 10 seconds for an hour.
        for n in 0..360 {
            let now = start + Duration::from_secs(n * 10);
            let (problem, news) = check_once(RulesCheck::Restored, None, last, now);
            assert_eq!(problem, None);
            last = Some(now);
            told.extend(news.map(|_| n));
        }
        assert_eq!(told, [0]);
        // It stayed up for a while, so this is something new.
        let later = last.unwrap() + QUIET;
        assert_eq!(
            check_once(RulesCheck::Restored, None, last, later).1,
            RESTORED
        );
    }

    #[test]
    fn rules_that_cannot_be_restored_are_broken_until_they_are_back() {
        let now = Instant::now();
        let just_now = Some(now);
        for failed in [RulesCheck::Failed, RulesCheck::Forgotten] {
            assert_eq!(check_once(failed, None, None, now), (GONE, BROKEN));
            assert_eq!(check_once(failed, GONE, None, now), (GONE, None), "once");
            // Until now it was only that newer rules couldn't be loaded.
            let worse = assess(failed, failed, NOT_LOADED, true, None, now);
            assert_eq!(worse, (GONE, BROKEN));
        }
        // Told even if the one before was just now: the warning has to go.
        for back in [RulesCheck::Restored, RulesCheck::Fine] {
            for problem in [GONE, NOT_LOADED] {
                let news = check_once(back, problem, just_now, now);
                assert_eq!(news, (None, RESTORED));
            }
        }
    }

    /// Whether each of these checks tells the user that there are no rules, if no load works.
    /// `found`: what the helper says. `replaced`: something else took the place of the
    /// warning just before this check, or sending it had failed.
    fn told(before: Option<FirewallProblem>, checks: &[(RulesCheck, bool)]) -> Vec<bool> {
        let (mut problem, mut unsaid) = (before, true);
        let mut told = vec![];
        for (found, replaced) in checks {
            unsaid |= replaced;
            let failed = RulesCheck::Failed;
            let (after, news) = assess(*found, failed, problem, unsaid, None, Instant::now());
            problem = after;
            unsaid &= news != BROKEN;
            told.push(news == BROKEN);
        }
        told
    }

    /// The helper says once that there are none. After the app's load has failed, too, it
    /// can't tell any more (`Firewall::refresh`: "the last change failed").
    #[test]
    fn a_warning_about_missing_rules_that_was_replaced_comes_back_once() {
        use RulesCheck::{Failed, Forgotten, Unknown};
        for gone in [Failed, Forgotten] {
            let checks = [(gone, false), (Unknown, false), (Unknown, true)];
            let checks = [&checks[..], &[(Unknown, false), (Unknown, true)]].concat();
            assert_eq!(told(None, &checks), [true, false, true, false, true]);
        }
        // Older rules may be up, and the user has been told of the load that failed.
        let checks = [(Unknown, false), (Unknown, true)];
        assert_eq!(told(NOT_LOADED, &checks), [false, false]);
    }

    /// The wanted rules can't be made, but the last ones are up again.
    #[test]
    fn rules_that_are_up_are_not_said_to_be_gone() {
        for before in [NOT_LOADED, GONE] {
            let (fine, failed) = (RulesCheck::Fine, RulesCheck::Failed);
            let after = assess(fine, failed, before, true, None, Instant::now());
            assert_eq!(after, (NOT_LOADED, None));
        }
    }

    #[test]
    fn a_question_that_says_all_is_blocked_goes_when_the_rules_do() {
        for before in [None, NOT_LOADED] {
            assert!(outdates_question(before, GONE, true));
            assert!(!outdates_question(before, GONE, false), "a VPN is up");
            assert!(!outdates_question(before, NOT_LOADED, true), "older ones");
            assert!(!outdates_question(before, None, true));
        }
        // Asked since, so it doesn't say that.
        assert!(!outdates_question(GONE, GONE, true));
        assert!(!outdates_question(GONE, None, true));
    }

    #[test]
    fn rules_that_the_helper_does_not_know_are_loaded_by_the_app() {
        assert!(must_load(RulesCheck::Forgotten, false));
        // The last load failed. Whatever the helper found or did is about older rules.
        for check in [RulesCheck::Unknown, RulesCheck::Fine, RulesCheck::Restored] {
            assert!(must_load(check, true));
            assert!(!must_load(check, false));
        }
        // It has just failed, and is tried again next time.
        assert!(!must_load(RulesCheck::Failed, true));
    }

    #[test]
    fn rules_are_checked_removed_or_forgotten_as_the_user_wants() {
        for (maybe_up, broken, vpn) in [(true, false, false), (true, true, true)] {
            let task = task(true, maybe_up, broken, vpn, vpn, false);
            assert_eq!(task, Task::Check, "with or without a VPN");
        }
        for broken in [true, false] {
            let off = task(false, true, broken, false, true, false);
            assert_eq!(off, Task::Remove, "off");
            let reconnecting = task(false, true, broken, true, false, false);
            assert_eq!(reconnecting, Task::Remove, "unblocked");
            for connected in [true, false] {
                let first = task(false, false, broken, true, connected, false);
                assert_eq!(first == Task::Check, broken);
            }
        }
        // Old ones couldn't be removed, nor new ones loaded for a VPN that is up.
        assert_eq!(task(false, true, true, true, true, false), Task::Check);
        let over = task(false, false, true, false, false, false);
        assert_eq!(over, Task::ClearWarning);
        let idle = task(false, false, false, false, false, false);
        assert_eq!(idle, Task::Nothing);
        // The helper has nothing to go by after a first load that failed.
        assert!(must_load(RulesCheck::Unknown, true));
    }

    /// Whatever else holds: only for a VPN that is up right now, while the kill-switch is on
    /// and somebody can load them, and never over rules that are there or were tried.
    #[test]
    fn the_first_rules_are_loaded_once_a_vpn_and_the_helper_are_there() {
        for case in 0..64 {
            let is = |bit: u32| case >> bit & 1 == 1;
            let (to_keep, maybe_up, broken) = (is(0), is(1), is(2));
            let (wanted, connected, helper_missing) = (is(3), is(4), is(5));
            let task = task(to_keep, maybe_up, broken, wanted, connected, helper_missing);
            let none_tried = !to_keep && !maybe_up && !broken;
            let first = none_tried && wanted && connected && !helper_missing;
            assert_eq!(task == Task::LoadFirst, first, "{case:06b}");
        }
    }

    #[test]
    fn no_answer_changes_nothing() {
        let now = Instant::now();
        assert_eq!(check_once(RulesCheck::Fine, None, None, now), (None, None));
        for before in [None, NOT_LOADED, GONE] {
            let same = check_once(RulesCheck::Unknown, before, None, now);
            assert_eq!(same, (before, None));
        }
    }
}
