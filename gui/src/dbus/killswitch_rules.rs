//! Which kill-switch rules should be up, and the check whether they are.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tracing::warn;

use super::killswitch::{build_proxy, is_helper_failure, system_bus};

/// Interfaces, server addresses, and whether the LAN is allowed.
pub type RulesInput = (Vec<String>, Vec<String>, bool);

/// What the app knows of its rules. Whether they may be up and whether they should be
/// differ when loading or removing them has failed.
#[derive(Default)]
pub(super) struct Rules {
    /// The ones that should be up. Only the user's decision ends that.
    wanted: Option<RulesInput>,
    /// Some were loaded and haven't been removed since.
    maybe_up: bool,
}

impl Rules {
    pub(super) fn wanted(&mut self, input: RulesInput) {
        self.wanted = Some(input);
    }

    pub(super) fn loaded(&mut self) {
        self.maybe_up = true;
    }

    pub(super) fn unwanted(&mut self) {
        self.wanted = None;
    }

    pub(super) fn removed(&mut self) {
        self.maybe_up = false;
    }

    /// The rules to keep up. None before the first load has worked: the user has been
    /// told then that there is no protection.
    fn to_keep(&self) -> Option<&RulesInput> {
        self.wanted.as_ref().filter(|_| self.maybe_up)
    }
}

static RULES: Mutex<Rules> = Mutex::new(Rules {
    wanted: None,
    maybe_up: false,
});

pub(super) fn rules() -> MutexGuard<'static, Rules> {
    // Each change is a single assignment, so a panic elsewhere leaves nothing half done.
    RULES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True while rules this GUI installed may be standing. Per-session flags can't
/// answer that after an unexpected drop: the rules stay up, but the session
/// that carried the flag is gone.
pub fn rules_active() -> bool {
    rules().maybe_up
}

/// The rules that have to stay up, in the form `add_rules` takes.
pub fn rules_to_keep() -> Option<RulesInput> {
    rules().to_keep().cloned()
}

/// What came of [`refresh_rules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesCheck {
    /// They are as they were loaded.
    Fine,
    /// It can't be told, or the helper is too old to say.
    Unknown,
    /// They had been removed or changed, and are back.
    Restored,
    /// They had been removed or changed, and can't be loaded.
    Failed,
    /// The helper knows of no rules: it has started since they were loaded.
    Forgotten,
}

/// Whether the last `RefreshRules` gave no useful answer, which has been logged then.
static UNCLEAR: AtomicBool = AtomicBool::new(false);

/// Ask the helper whether the rules are still up, and to load them again if not.
pub async fn refresh_rules() -> RulesCheck {
    let Some(conn) = system_bus().await else {
        return RulesCheck::Unknown;
    };
    let reply = match build_proxy(conn).await {
        Ok(proxy) => proxy.RefreshRules().await,
        Err(e) => Err(e),
    };
    let check = rules_check(&reply);
    // Asked with every poll: say it once, until it works again.
    let unclear = matches!(check, RulesCheck::Unknown | RulesCheck::Failed);
    if unclear && !UNCLEAR.swap(unclear, Ordering::Relaxed) {
        warn!("kill-switch: RefreshRules: {:?}", reply);
    }
    UNCLEAR.store(unclear, Ordering::Relaxed);
    check
}

/// Pure (I6).
fn rules_check(reply: &zbus::Result<String>) -> RulesCheck {
    match reply.as_ref().map(String::as_str) {
        Ok("unchanged") => RulesCheck::Fine,
        Ok("restored") => RulesCheck::Restored,
        Ok("none") => RulesCheck::Forgotten,
        // `unknown`, or a word this app doesn't know.
        Ok(_) => RulesCheck::Unknown,
        // Any other error, e.g. from a helper that is too old or gone, says nothing
        // about the rules.
        Err(e) if is_helper_failure(e) => RulesCheck::Failed,
        Err(_) => RulesCheck::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::fdo;

    fn input(interface: &str) -> RulesInput {
        (vec![interface.into()], vec!["203.0.113.1".into()], true)
    }

    #[test]
    fn rules_are_kept_from_the_first_load_until_the_user_ends_it() {
        let mut rules = Rules::default();
        assert_eq!(rules.to_keep(), None);
        rules.wanted(input("tun0"));
        assert_eq!(rules.to_keep(), None, "the load failed");
        rules.loaded();
        assert_eq!(rules.to_keep(), Some(&input("tun0")));
        rules.unwanted();
        rules.removed();
        assert_eq!(rules.to_keep(), None);
        assert!(!rules.maybe_up);
    }

    /// The user has unblocked the Internet. They may still be up, and stay so.
    #[test]
    fn rules_that_could_not_be_removed_are_not_kept() {
        let mut rules = Rules::default();
        rules.wanted(input("tun0"));
        rules.loaded();
        rules.unwanted();
        assert_eq!(rules.to_keep(), None);
        assert!(rules.maybe_up);
    }

    /// Not the ones of the VPN before, which would cut off the new one.
    #[test]
    fn after_a_load_that_failed_the_new_rules_are_the_ones_to_keep() {
        let mut rules = Rules::default();
        rules.wanted(input("tun0"));
        rules.loaded();
        rules.wanted(input("tun1"));
        assert_eq!(rules.to_keep(), Some(&input("tun1")));
    }

    /// Stands in for the helper.
    struct RulesHelper(fdo::Result<String>);

    #[zbus::interface(name = "net.openvpn.v3.killswitch")]
    impl RulesHelper {
        #[zbus(name = "RefreshRules")]
        fn refresh(&self) -> fdo::Result<String> {
            self.0.clone()
        }
    }

    fn rules_checked_by(helper: impl zbus::object_server::Interface) -> RulesCheck {
        crate::dbus::stand_in::with_service(
            |bus| bus.serve_at(super::super::killswitch::OBJECT_PATH, helper),
            |conn| async move {
                let proxy = build_proxy(&conn).await.unwrap();
                rules_check(&proxy.RefreshRules().await)
            },
        )
    }

    #[test]
    fn the_rules_only_count_as_lost_if_the_helper_says_so() {
        for (word, check) in [
            ("unchanged", RulesCheck::Fine),
            ("restored", RulesCheck::Restored),
            ("none", RulesCheck::Forgotten),
            ("unknown", RulesCheck::Unknown),
            ("something new", RulesCheck::Unknown),
        ] {
            assert_eq!(rules_checked_by(RulesHelper(Ok(word.into()))), check);
        }
        let failed = RulesHelper(Err(fdo::Error::Failed("nft add".into())));
        assert_eq!(rules_checked_by(failed), RulesCheck::Failed);
        assert_eq!(rules_checked_by(OldHelper), RulesCheck::Unknown);
        let denied = RulesHelper(Err(fdo::Error::AccessDenied("no".into())));
        assert_eq!(rules_checked_by(denied), RulesCheck::Unknown);
    }

    struct OldHelper;

    #[zbus::interface(name = "net.openvpn.v3.killswitch")]
    impl OldHelper {
        #[zbus(name = "RemoveRules")]
        fn remove(&self) {}
    }
}
