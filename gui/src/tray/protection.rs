//! Which VPNs the kill-switch rules are for.
//!
//! Protection belongs to a profile, not to a session: a lost VPN comes back as a new
//! session, and its server has to stay in the rules until then, or it never does.
//!
//! What becomes of a VPN that the rules cover ([`SessionInfo::kill_switch_active`]):
//!
//! | Event | Afterwards |
//! |---|---|
//! | reconnecting, sign-in, paused with blocking on | still covered |
//! | paused without blocking | not covered, but its server stays allowed for Resume |
//! | session leaves the tray before its end was reported | lost, and `undecided` |
//! | its end is reported, and nobody asked for it | lost |
//! | ended by the user, or Dismiss | forgotten |
//! | connected again, as any session, and read | covered |
//! | rules released: turned off, or nobody needs them | all forgotten, but for the servers of sessions that are there |
//!
//! Everything here is pure, but for the count of attempts ([`Returning`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{SessionInfo, VpnTray};

/// Tunnel interface and server address.
pub(crate) type Endpoint = (String, String);

#[derive(Default)]
pub(crate) struct Protection {
    /// The last known tunnel of each session, by session path.
    endpoints: HashMap<String, Endpoint>,
    /// Covered VPNs whose session has ended, by [`key`].
    lost: HashMap<String, Lost>,
    /// Connected sessions whose tunnel couldn't be read at the last load. What is
    /// missing in the rules is blocked.
    unread: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct Lost {
    endpoint: Option<Endpoint>,
    /// It isn't known yet why the session ended.
    undecided: bool,
}

impl Protection {
    fn lose(&mut self, session_path: &str, vpn: String, covered: bool, undecided: bool) {
        let endpoint = self.endpoints.remove(session_path);
        self.unread.remove(session_path);
        if covered {
            let lost = Lost {
                endpoint,
                undecided,
            };
            self.lost.insert(vpn, lost);
        }
    }
}

/// The profile or, if it isn't known (yet), the session.
fn key(session: &SessionInfo) -> &str {
    if session.config_path.is_empty() {
        &session.session_path
    } else {
        &session.config_path
    }
}

/// A session that rules are loaded for the first time for, and its [`key`].
type NewlyCovered = (String, String);

/// Who keeps the rules up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Survivors {
    /// A VPN has ended or paused: every other one that is up, that is protected and
    /// hasn't ended, or that is lost and on its way back. Nobody has given those up. One
    /// that only waits for an answer to Reconnect/Dismiss isn't coming back by itself:
    /// who disconnects the last VPN then wants to go on without.
    All,
    /// The user goes on without the lost ones: only a VPN that is up.
    Connected,
}

/// What the rules have to be made of.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Sessions that are up, by path, and what was known of each. They have to be
    /// asked: the tunnel may be a new one.
    pub(crate) ask: Vec<(String, Option<Endpoint>)>,
    /// Of protected VPNs that are not up.
    pub(crate) known: Vec<Endpoint>,
    /// Servers of paused VPNs: allowed so that they can resume.
    pub(crate) servers: Vec<String>,
}

impl VpnTray {
    /// Whether the rules have to stay up. The caller has checked that the kill-switch
    /// is on. A VPN that is up counts even if the rules don't cover it (yet).
    pub(crate) fn needs_rules(
        &self,
        survivors: Survivors,
        returning: impl Fn(&str) -> bool,
    ) -> bool {
        let connected = self.sessions.values().any(|s| s.status.is_connected());
        connected
            || survivors == Survivors::All
                && (self.sessions.values().any(|s| s.kill_switch_active)
                    || self.protection.lost.iter().any(|(vpn, lost)| {
                        lost.undecided || returning(vpn) || self.has_open_session(vpn)
                    }))
    }

    /// Whether a VPN is up that the rules cover.
    pub(crate) fn has_protected_tunnel(&self) -> bool {
        self.sessions
            .values()
            .any(|s| s.kill_switch_active && s.status.is_connected())
    }

    /// Whether a VPN has been up and may be again without a new session, so that rules
    /// which never came up are still wanted.
    pub(crate) fn has_live_vpn(&self, block_during_pause: bool) -> bool {
        self.sessions.values().any(|s| {
            s.status.is_connected()
                || s.connected_at.is_some()
                    && !s.status.is_reconnectable()
                    && (block_during_pause || !s.status.is_paused())
        })
    }

    pub(crate) fn rules_plan(&self) -> Plan {
        let mut plan = Plan::default();
        let mut lost: BTreeMap<_, _> = self.protection.lost.iter().collect();
        for (path, session) in &self.sessions {
            let endpoint = self.protection.endpoints.get(path).cloned();
            if session.status.is_connected() {
                // If it is back as a new session, the old tunnel only counts as long as
                // the new one can't be read.
                let before = lost.remove(&key(session).to_string());
                let endpoint = endpoint.or_else(|| before?.endpoint.clone());
                plan.ask.push((path.clone(), endpoint));
            } else if let Some(endpoint) = endpoint {
                if session.kill_switch_active {
                    plan.known.push(endpoint);
                } else {
                    plan.servers.push(endpoint.1);
                }
            }
        }
        let lost = lost.values();
        plan.known
            .extend(lost.filter_map(|lost| lost.endpoint.clone()));
        plan
    }

    /// Rules made of a [`Plan`] are about to be loaded. `read`: the sessions that were
    /// asked with success. Returns those that weren't protected before, for
    /// [`Self::rules_not_loaded`].
    ///
    /// Before the load, not after it: what happens to a VPN meanwhile, e.g. that the user
    /// disconnects it, must have the last word.
    pub(crate) fn rules_cover(&mut self, read: &HashMap<String, Endpoint>) -> Vec<NewlyCovered> {
        let mut new = Vec::new();
        for (path, endpoint) in read {
            let Some(session) = self.sessions.get_mut(path) else {
                continue;
            };
            // It may have ended or paused while it was asked.
            if !(session.status.is_connected() || session.status.is_connecting()) {
                continue;
            }
            let was_covered = std::mem::replace(&mut session.kill_switch_active, true);
            let was_lost = self.protection.lost.remove(key(session)).is_some();
            if !was_covered && !was_lost {
                new.push((path.clone(), key(session).to_string()));
            }
            let endpoints = &mut self.protection.endpoints;
            endpoints.insert(path.clone(), endpoint.clone());
        }
        let sessions = &self.sessions;
        let known = |path: &String, _: &mut _| sessions.contains_key(path);
        self.protection.endpoints.retain(known);
        new
    }

    /// The load failed: these sessions still have no protection. The others are held
    /// back by older rules.
    pub(crate) fn rules_not_loaded(&mut self, new: &[NewlyCovered]) {
        for (path, vpn) in new {
            // It may have been lost meanwhile.
            self.protection.lost.remove(vpn);
            if let Some(session) = self.sessions.get_mut(path) {
                session.kill_switch_active = false;
            }
        }
    }

    /// Whether a protected VPN was lost, and the user has neither got it back nor given
    /// it up.
    pub(crate) fn has_lost_vpn(&self) -> bool {
        !self.protection.lost.is_empty()
    }

    /// Whether the VPN of this profile is one of those.
    pub(crate) fn is_lost(&self, config_path: &str) -> bool {
        self.protection.lost.contains_key(config_path)
    }

    /// Whether it isn't known yet why the VPN of this profile ended.
    pub(crate) fn end_is_open(&self, config_path: &str) -> bool {
        let lost = self.protection.lost.get(config_path);
        lost.is_some_and(|lost| lost.undecided)
    }

    /// The sessions service is gone, so no end of a session will be reported any more.
    pub(crate) fn no_end_is_open(&mut self) {
        for lost in self.protection.lost.values_mut() {
            lost.undecided = false;
        }
    }

    /// See [`Protection::unread`].
    pub(crate) fn set_unread(&mut self, unread: BTreeSet<String>) {
        self.protection.unread = unread;
    }

    pub(crate) fn unread(&self) -> &BTreeSet<String> {
        &self.protection.unread
    }

    /// The session is paused without blocking: the rules needn't cover it any more, but
    /// it has to reach its server to resume.
    pub(crate) fn uncover(&mut self, session_path: &str) {
        let Some(session) = self.sessions.get_mut(session_path) else {
            return;
        };
        session.kill_switch_active = false;
        // It had come back, but the rules didn't cover the new session yet.
        if let Some(Lost {
            endpoint: Some(endpoint),
            ..
        }) = self.protection.lost.remove(key(session))
        {
            let endpoints = &mut self.protection.endpoints;
            endpoints.entry(session_path.into()).or_insert(endpoint);
        }
    }

    /// The session has ended, or is about to be taken out of the tray. `undecided`:
    /// nothing has said yet why.
    pub(crate) fn lose(&mut self, session_path: &str, undecided: bool) {
        if let Some(session) = self.sessions.get_mut(session_path) {
            let covered = std::mem::take(&mut session.kill_switch_active);
            let vpn = key(session).to_string();
            self.protection.lose(session_path, vpn, covered, undecided);
        }
    }

    /// The same for a session that has just been taken out, before its end was reported.
    pub(crate) fn lose_removed(&mut self, session: SessionInfo) {
        let (vpn, covered) = (key(&session).to_string(), session.kill_switch_active);
        self.protection
            .lose(&session.session_path, vpn, covered, true);
    }

    /// The end of a session has been reported, and nobody asked for it. It may have left
    /// the tray already.
    pub(crate) fn end_is_known(&mut self, session_path: &str, config_path: &str) {
        self.lose(session_path, false);
        for vpn in [session_path, config_path] {
            if let Some(lost) = self.protection.lost.get_mut(vpn) {
                lost.undecided = false;
            }
        }
    }

    /// The user has ended the VPN, or goes on without it.
    pub(crate) fn forget_vpn(&mut self, session_path: Option<&str>, config_path: &str) {
        if let Some(path) = session_path {
            self.uncover(path);
            self.protection.endpoints.remove(path);
            self.protection.lost.remove(path);
        }
        self.protection.lost.remove(config_path);
    }

    /// No VPN counts on the rules any more, even if some couldn't be removed. Otherwise
    /// the next disconnect would load them again for another VPN.
    pub(crate) fn end_protection(&mut self) {
        self.firewall_problem = None;
        // What is left are servers of sessions that are paused or reconnecting. Rules that
        // are loaded for another VPN later must not lock them out.
        self.protection.lost.clear();
        self.protection.unread.clear();
        for session in self.sessions.values_mut() {
            session.kill_switch_active = false;
        }
    }
}

#[cfg(test)]
impl VpnTray {
    /// A protected session has left the tray before its end was reported.
    pub(crate) fn lose_for_test(&mut self, session_path: &str, config_path: &str) {
        self.protection
            .lose(session_path, config_path.into(), true, true);
    }
}

/// How many attempts to bring back a profile are waiting or under way.
static RETURNING: Mutex<BTreeMap<String, u32>> = Mutex::new(BTreeMap::new());

fn returning() -> MutexGuard<'static, BTreeMap<String, u32>> {
    RETURNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the app is bringing back the profile.
pub(crate) fn is_returning(config_path: &str) -> bool {
    returning().contains_key(config_path)
}

/// Held for as long as the app tries to bring back a profile, also while it waits.
pub(crate) struct Returning(String);

impl Returning {
    pub(crate) fn expect(config_path: &str) -> Self {
        *returning().entry(config_path.into()).or_default() += 1;
        Self(config_path.into())
    }
}

impl Drop for Returning {
    fn drop(&mut self) {
        let mut returning = returning();
        if let Some(count) = returning.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                returning.remove(&self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::SessionStatus;
    use crate::tray::FirewallProblem;

    const A: &str = "/s/a";
    const B: &str = "/s/b";
    const B2: &str = "/s/b2";
    const VPN_A: &str = "/c/a";
    const VPN_B: &str = "/c/b";

    const CONNECTED: u32 = 7;
    const DISCONNECTED: u32 = 9;
    const FAILED: u32 = 10;
    const PAUSED: u32 = 14;
    /// Input required, connecting, reconnecting, pausing, paused, resuming.
    const ON_ITS_WAY: [u32; 6] = [4, 6, 12, 13, PAUSED, 15];

    fn endpoint(name: &str) -> Endpoint {
        (format!("tun-{name}"), format!("server-{name}"))
    }

    fn set(tray: &mut VpnTray, path: &str, minor: u32) {
        tray.sessions.get_mut(path).unwrap().status = SessionStatus::new(2, minor, String::new());
    }

    fn add(tray: &mut VpnTray, path: &str, config: &str, minor: u32) {
        let up = (minor == CONNECTED).then(std::time::Instant::now);
        let session = SessionInfo {
            session_path: path.into(),
            config_path: config.into(),
            config_name: config.into(),
            status: SessionStatus::new(2, minor, String::new()),
            connected_at: up,
            up_since: up,
            bytes_in: 0,
            bytes_out: 0,
            last_bytes_in: 0,
            last_bytes_out: 0,
            idle_started_at: None,
            idle_since: None,
            kill_switch_active: false,
        };
        tray.sessions.insert(path.into(), session);
    }

    fn cover(tray: &mut VpnTray, path: &str) {
        tray.rules_cover(&[(path.to_string(), endpoint(path))].into());
    }

    /// A and B are up and covered.
    fn both() -> VpnTray {
        let mut tray = VpnTray::new(futures::channel::mpsc::unbounded().0);
        for (path, config) in [(A, VPN_A), (B, VPN_B)] {
            add(&mut tray, path, config, CONNECTED);
            cover(&mut tray, path);
        }
        tray
    }

    /// The user disconnects A.
    fn disconnect_a(tray: &mut VpnTray) {
        set(tray, A, DISCONNECTED);
        tray.forget_vpn(Some(A), VPN_A);
    }

    fn nobody(_: &str) -> bool {
        false
    }

    fn b_returns(config: &str) -> bool {
        config == VPN_B
    }

    fn servers(tray: &VpnTray) -> Vec<String> {
        let plan = tray.rules_plan();
        let known = plan.known.into_iter().map(|(_, server)| server);
        let mut all: Vec<_> = known.chain(plan.servers).collect();
        all.sort();
        all
    }

    #[test]
    fn a_protected_vpn_keeps_the_rules_until_its_end_is_settled() {
        for b in ON_ITS_WAY.into_iter().chain([DISCONNECTED, FAILED]) {
            let mut tray = both();
            set(&mut tray, B, b);
            disconnect_a(&mut tray);
            assert!(tray.needs_rules(Survivors::All, nobody), "{b}");
            assert_eq!(servers(&tray), ["server-/s/b"], "{b}");
            // Unblock Internet is offered then, so it has to work.
            assert!(!tray.needs_rules(Survivors::Connected, nobody), "{b}");
        }
    }

    #[test]
    fn a_vpn_that_is_up_keeps_the_rules_even_if_they_do_not_cover_it() {
        let mut tray = both();
        tray.uncover(B);
        disconnect_a(&mut tray);
        for survivors in [Survivors::All, Survivors::Connected] {
            assert!(tray.needs_rules(survivors, nobody));
        }
        assert_eq!(tray.rules_plan().ask, [(B.into(), Some(endpoint(B)))]);
    }

    /// It comes back as another session, which the rules don't cover yet.
    #[test]
    fn a_lost_vpn_keeps_the_rules_while_it_is_on_its_way_back() {
        let mut tray = both();
        // Its session leaves the tray before anything says why it ended.
        set(&mut tray, B, DISCONNECTED);
        let session = tray.sessions.remove(B).unwrap();
        tray.lose_removed(session);
        disconnect_a(&mut tray);
        assert!(tray.needs_rules(Survivors::All, nobody), "undecided");
        tray.end_is_known(B, VPN_B);
        assert!(tray.needs_rules(Survivors::All, b_returns), "waits");
        for minor in [2, 4, 6] {
            add(&mut tray, B2, VPN_B, minor);
            assert!(tray.needs_rules(Survivors::All, nobody), "new session");
            assert_eq!(servers(&tray), ["server-/s/b"], "or it can't get there");
        }
        set(&mut tray, B2, FAILED);
        tray.end_is_known(B2, VPN_B);
        assert!(!tray.needs_rules(Survivors::All, nobody), "asks the user");
        assert_eq!(servers(&tray), ["server-/s/b"], "for Reconnect");
    }

    #[test]
    fn a_vpn_that_is_back_is_no_longer_lost() {
        let mut tray = both();
        tray.end_is_known(B, VPN_B);
        tray.sessions.remove(B);
        add(&mut tray, B2, VPN_B, CONNECTED);
        cover(&mut tray, B2);
        assert_eq!(servers(&tray), [""; 0], "the old server is out");
        disconnect_a(&mut tray);
        set(&mut tray, B2, DISCONNECTED);
        tray.forget_vpn(Some(B2), VPN_B);
        assert!(!tray.needs_rules(Survivors::All, b_returns));
    }

    #[test]
    fn rules_for_a_vpn_that_is_back_leave_out_its_old_tunnel() {
        let mut tray = both();
        set(&mut tray, B, DISCONNECTED);
        tray.end_is_known(B, VPN_B);
        tray.sessions.remove(B);
        add(&mut tray, B2, VPN_B, CONNECTED);
        let plan = tray.rules_plan();
        assert_eq!(plan.known, []);
        let old = Some(endpoint(B));
        assert!(plan.ask.contains(&(B2.into(), old)), "if it can't be read");
    }

    /// What happens to A while rules that cover it are being loaded.
    fn during_a_load(event: impl FnOnce(&mut VpnTray), loaded: bool) -> VpnTray {
        let mut tray = VpnTray::new(futures::channel::mpsc::unbounded().0);
        add(&mut tray, A, VPN_A, CONNECTED);
        let new = tray.rules_cover(&[(A.to_string(), endpoint(A))].into());
        event(&mut tray);
        if !loaded {
            tray.rules_not_loaded(&new);
        }
        tray
    }

    #[test]
    fn what_happens_during_a_load_has_the_last_word() {
        let disconnected = during_a_load(disconnect_a, true);
        assert!(!disconnected.needs_rules(Survivors::All, nobody));
        assert!(!disconnected.has_lost_vpn());
        let pause = |tray: &mut VpnTray| {
            set(tray, A, PAUSED);
            tray.uncover(A);
        };
        let paused = during_a_load(pause, true);
        assert!(!paused.needs_rules(Survivors::All, nobody));
        let lose = |tray: &mut VpnTray| {
            set(tray, A, DISCONNECTED);
            tray.end_is_known(A, VPN_A);
        };
        let lost = during_a_load(lose, true);
        assert!(lost.is_lost(VPN_A) && !lost.end_is_open(VPN_A));
        let never_protected = during_a_load(lose, false);
        assert!(!never_protected.has_lost_vpn());
    }

    /// The same if it had already happened when the session had been asked.
    #[test]
    fn a_vpn_that_ended_or_paused_while_it_was_asked_is_not_covered() {
        for minor in [DISCONNECTED, FAILED, 13, PAUSED] {
            let mut tray = both();
            set(&mut tray, A, minor);
            tray.uncover(A);
            cover(&mut tray, A);
            assert!(!tray.sessions[A].kill_switch_active, "{minor}");
        }
    }

    #[test]
    fn a_load_that_failed_protects_nobody_new() {
        let first = during_a_load(|_| {}, false);
        assert!(!first.sessions[A].kill_switch_active);
        // One that was protected before still is, by the rules from before.
        let mut tray = both();
        set(&mut tray, B, DISCONNECTED);
        tray.end_is_known(B, VPN_B);
        add(&mut tray, B2, VPN_B, CONNECTED);
        let read = [A, B2].map(|path| (path.to_string(), endpoint(path)));
        let new = tray.rules_cover(&read.into());
        tray.rules_not_loaded(&new);
        assert!(tray.sessions[A].kill_switch_active);
        assert!(tray.sessions[B2].kill_switch_active);
    }

    /// B is back, but its rules aren't loaded yet.
    #[test]
    fn a_vpn_that_is_paused_right_after_it_came_back_blocks_nothing() {
        let mut tray = both();
        disconnect_a(&mut tray);
        set(&mut tray, B, DISCONNECTED);
        tray.end_is_known(B, VPN_B);
        add(&mut tray, B2, VPN_B, PAUSED);
        tray.uncover(B2);
        assert!(!tray.needs_rules(Survivors::All, nobody));
        assert_eq!(tray.rules_plan().servers, ["server-/s/b"]);
    }

    #[test]
    fn no_end_stays_open_without_the_sessions_service() {
        let mut tray = both();
        disconnect_a(&mut tray);
        let session = tray.sessions.remove(B).unwrap();
        tray.lose_removed(session);
        assert!(tray.end_is_open(VPN_B));
        tray.no_end_is_open();
        assert!(!tray.end_is_open(VPN_B) && tray.has_lost_vpn());
        assert!(!tray.needs_rules(Survivors::All, nobody));
    }

    #[test]
    fn a_lost_vpn_is_no_longer_one_that_was_left_out() {
        let mut tray = both();
        tray.set_unread([B.to_string()].into());
        tray.end_is_known(B, VPN_B);
        assert!(tray.unread().is_empty());
    }

    #[test]
    fn a_vpn_that_the_user_gave_up_does_not_keep_the_rules() {
        // Dismiss, then Disconnect: also after its session has left the tray.
        for in_tray in [true, false] {
            for session in [None, Some(B)] {
                let mut tray = both();
                set(&mut tray, B, DISCONNECTED);
                tray.lose(B, true);
                if !in_tray {
                    tray.sessions.remove(B);
                }
                disconnect_a(&mut tray);
                tray.forget_vpn(session, VPN_B);
                assert!(!tray.needs_rules(Survivors::All, b_returns));
                assert_eq!(servers(&tray), [""; 0]);
            }
        }
    }

    #[test]
    fn a_session_without_a_known_profile_is_lost_and_forgotten_as_well() {
        let mut tray = both();
        tray.sessions.get_mut(B).unwrap().config_path.clear();
        set(&mut tray, B, DISCONNECTED);
        let session = tray.sessions.remove(B).unwrap();
        tray.lose_removed(session);
        disconnect_a(&mut tray);
        assert!(tray.needs_rules(Survivors::All, nobody));
        tray.forget_vpn(Some(B), "");
        assert!(!tray.needs_rules(Survivors::All, nobody));
    }

    #[test]
    fn a_paused_vpn_without_blocking_only_keeps_its_server() {
        let mut tray = both();
        set(&mut tray, A, PAUSED);
        tray.uncover(A);
        let plan = tray.rules_plan();
        assert_eq!(plan.ask, [(B.into(), Some(endpoint(B)))]);
        assert_eq!(plan.known, []);
        assert_eq!(plan.servers, ["server-/s/a"]);
        tray.forget_vpn(Some(B), VPN_B);
        set(&mut tray, B, DISCONNECTED);
        assert!(!tray.needs_rules(Survivors::All, nobody));
    }

    #[test]
    fn nothing_is_left_after_the_end_of_protection() {
        let mut tray = both();
        tray.firewall_problem = Some(FirewallProblem::Gone);
        tray.set_unread([A.to_string()].into());
        set(&mut tray, B, DISCONNECTED);
        tray.end_is_known(B, VPN_B);
        tray.end_protection();
        set(&mut tray, A, 12);
        assert!(!tray.needs_rules(Survivors::All, b_returns));
        let plan = tray.rules_plan();
        assert_eq!((plan.ask, plan.known), (vec![], vec![]));
        assert_eq!(plan.servers, ["server-/s/a"], "if another VPN connects");
        assert!(tray.firewall_problem.is_none() && tray.unread().is_empty());
    }

    /// Only the first load failed, so nothing is covered.
    #[test]
    fn rules_that_never_came_up_are_wanted_while_their_vpn_lives() {
        let mut tray = both();
        tray.sessions.remove(B);
        for (minor, blocking, wanted) in [
            (CONNECTED, false, true),
            (12, false, true),
            (PAUSED, true, true),
            (PAUSED, false, false),
            (DISCONNECTED, true, false),
        ] {
            set(&mut tray, A, minor);
            assert_eq!(tray.has_live_vpn(blocking), wanted, "{minor}");
        }
        let mut new = VpnTray::new(futures::channel::mpsc::unbounded().0);
        add(&mut new, A, VPN_A, 6);
        assert!(!new.has_live_vpn(true), "hasn't been up yet");
    }

    #[test]
    fn a_profile_returns_until_its_last_attempt_has_ended() {
        let vpn = "/c/returning";
        assert!(!is_returning(vpn));
        let waiting = Returning::expect(vpn);
        let connecting = Returning::expect(vpn);
        drop(waiting);
        assert!(is_returning(vpn));
        drop(connecting);
        assert!(!is_returning(vpn));
    }
}
