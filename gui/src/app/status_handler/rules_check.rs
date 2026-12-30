//! Regular check that the kill-switch rules are still up.
//!
//! Anything that runs as root can remove them: `nft flush ruleset`, another firewall
//! that starts, a helper that ends. The kill-switch is for the moments when nobody
//! looks, so they are put back without asking. What ends it is the user's decision,
//! in the app.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tracing::warn;

use super::killswitch_glue::{KillSwitchSync, RULES_LOCK, sync_locked};
use crate::dbus::killswitch::{self, RulesCheck};
use crate::dialogs::Restored;
use crate::tray::VpnTray;

/// If the rules keep being removed, the user is told again only after they have stayed
/// up for this long.
const QUIET: Duration = Duration::from_secs(600);

/// When the rules were last put back, and when they were last known to be up.
#[derive(Default)]
struct History {
    restored: Option<Instant>,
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

/// Tell the user that the rules are back, after a time that the app knew of.
pub(super) fn tell_restored(tray: &ksni::blocking::Handle<VpnTray>) {
    tell(false, tray);
}

fn tell(tampered: bool, tray: &ksni::blocking::Handle<VpnTray>) {
    let gap = history().up.map(|up| up.elapsed()).unwrap_or_default();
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

/// Whether the firewall counts as broken after this check, and what to tell the user.
/// `last_restored`: when it was put back before, if it was. Pure (I6).
fn assess(
    check: RulesCheck,
    broken: bool,
    last_restored: Option<Instant>,
    now: Instant,
) -> (bool, Option<News>) {
    let again = last_restored.is_some_and(|last| now.duration_since(last) < QUIET);
    match check {
        RulesCheck::Failed | RulesCheck::Forgotten => (true, (!broken).then_some(News::Broken)),
        // The user has read that it is broken, so this is news in any case.
        RulesCheck::Restored => (false, (broken || !again).then_some(News::Restored)),
        RulesCheck::Fine => (false, broken.then_some(News::Restored)),
        RulesCheck::Unknown => (broken, None),
    }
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

/// Check the rules, if there should be any, and have them put back.
/// Impure (D-Bus, tray, notification).
pub(crate) async fn check_rules(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    if killswitch::rules_to_keep().is_none() {
        return;
    }
    let _guard = RULES_LOCK.lock().await;
    // The user may have released them meanwhile.
    if killswitch::rules_to_keep().is_none() {
        return;
    }
    let broken = tray.update(|t| t.firewall_broken).unwrap_or(false);
    let mut check = killswitch::refresh_rules().await;
    let tampered = check == RulesCheck::Restored;
    if must_load(check, broken) {
        check = load_again(dbus, tray, check, broken).await;
    }
    let now = Instant::now();
    let (broken, news) = assess(check, broken, history().restored, now);
    tray.update(|t| t.firewall_broken = broken);
    match news {
        Some(News::Restored) => tell(tampered, tray),
        Some(News::Broken) => crate::dialogs::show_killswitch_broken_notification(),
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

/// Load the rules for the VPNs that are up; without any, the last ones, so that
/// everything stays blocked. The caller holds [`RULES_LOCK`].
async fn load_again(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    check: RulesCheck,
    broken: bool,
) -> RulesCheck {
    let settings = crate::settings::Settings::new();
    let bypass =
        crate::settings::enabled_cidrs(&settings.bypass_cidrs(), &settings.bypass_cidrs_disabled());
    if check == RulesCheck::Forgotten && !bypass.is_empty() {
        // A helper that has just started doesn't have the list, and it goes into the
        // rules. If this fails, those networks are blocked: too much, not too little.
        killswitch::set_bypass_cidrs(bypass).await;
    }
    let loaded = match sync_locked(dbus, tray).await {
        Ok(KillSwitchSync::Applied(_)) => Ok(true),
        Ok(KillSwitchSync::HelperMissing) => Ok(false),
        Ok(KillSwitchSync::TurnedOff) => return RulesCheck::Unknown,
        Ok(KillSwitchSync::NoTunnel) => match killswitch::rules_to_keep() {
            Some((interfaces, servers, lan)) => {
                killswitch::add_rules(interfaces, servers, lan).await
            }
            None => return RulesCheck::Unknown,
        },
        // Perhaps a VPN that is up can't be read. If the helper has nothing to go by, load
        // the last rules: they were for that VPN and block everything else.
        Err(e) => match killswitch::rules_to_keep() {
            Some((interfaces, servers, lan))
                if matches!(check, RulesCheck::Forgotten | RulesCheck::Unknown) =>
            {
                let loaded = killswitch::add_rules(interfaces, servers, lan).await;
                // Unless a load for newer ones had failed before: then that is still to
                // be done.
                if broken { Err(e) } else { loaded }
            }
            _ => Err(e),
        },
    };
    match loaded {
        Ok(true) => RulesCheck::Restored,
        Ok(false) => RulesCheck::Failed,
        Err(e) => {
            // Once, not with every check.
            if !broken {
                warn!("kill-switch: rules can't be loaded: {}", e);
            }
            RulesCheck::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTORED: Option<News> = Some(News::Restored);
    const BROKEN: Option<News> = Some(News::Broken);

    #[test]
    fn the_user_is_told_once_while_the_rules_keep_being_removed() {
        let start = Instant::now();
        let mut last = None;
        let mut told = vec![];
        // Every 10 seconds for an hour.
        for n in 0..360 {
            let now = start + Duration::from_secs(n * 10);
            let (broken, news) = assess(RulesCheck::Restored, false, last, now);
            assert!(!broken);
            last = Some(now);
            told.extend(news.map(|_| n));
        }
        assert_eq!(told, [0]);
        // It stayed up for a while, so this is something new.
        let later = last.unwrap() + QUIET;
        assert_eq!(assess(RulesCheck::Restored, false, last, later).1, RESTORED);
    }

    #[test]
    fn rules_that_cannot_be_restored_are_broken_until_they_are_back() {
        let now = Instant::now();
        let just_now = Some(now);
        for failed in [RulesCheck::Failed, RulesCheck::Forgotten] {
            assert_eq!(assess(failed, false, None, now), (true, BROKEN));
            assert_eq!(assess(failed, true, None, now), (true, None), "once");
        }
        // Told even if the one before was just now: the warning has to go.
        for back in [RulesCheck::Restored, RulesCheck::Fine] {
            assert_eq!(assess(back, true, just_now, now), (false, RESTORED));
        }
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
    fn no_answer_changes_nothing() {
        let now = Instant::now();
        assert_eq!(assess(RulesCheck::Fine, false, None, now), (false, None));
        for broken in [false, true] {
            let same = assess(RulesCheck::Unknown, broken, None, now);
            assert_eq!(same, (broken, None));
        }
    }
}
