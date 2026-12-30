//! Kill-switch glue invoked from the StatusChange loop.
//!
//! All knowledge about *when* to apply or remove firewall rules in response
//! to per-session connection-state transitions lives here, so the main loop
//! stays focused on connection-lifecycle dispatch + auth fan-out.
//!
//! Which VPNs the rules are for, and when somebody still needs them, is decided in
//! [`crate::tray`] (`protection.rs`), without D-Bus and tested there. Here is what
//! follows from it: async D-Bus glue and side effects (notifications, firewall calls)
//! with no testable pure surface but [`should_teardown_on_pause`].

use std::collections::{BTreeSet, HashMap};
use tracing::warn;

use super::rules_check;
use crate::app::bypass_apply::Why;
use crate::tray::{Endpoint, FirewallProblem, Survivors, VpnTray, is_returning};

/// Result of [`sync_kill_switch`].
pub(crate) enum KillSwitchSync {
    /// Rules are loaded.
    Applied(Change),
    /// The helper package is not installed.
    HelperMissing,
    /// No VPN is connected; nothing was changed.
    NoTunnel,
    /// The user has turned the kill-switch off; nothing was changed.
    TurnedOff,
}

/// What loading the rules has changed.
#[derive(Default)]
pub(crate) struct Change {
    /// The sessions that were read, and are covered as they are now.
    covered: HashMap<String, Endpoint>,
    /// They didn't work before.
    was_broken: bool,
    /// A VPN had been left out, and none is now.
    completed: bool,
}

/// The tunnel of no VPN that is up could be read, so there is nothing to make rules of.
/// Any other error of a load is one of the load itself.
#[derive(Debug)]
pub(super) struct NothingRead(anyhow::Error);

impl std::fmt::Display for NothingRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for NothingRead {}

/// Have the tray show whether the helper is installed, while that matters. If the bus
/// can't say, what it said before still holds.
pub(crate) async fn look_for_helper(tray: &ksni::blocking::Handle<VpnTray>) {
    if !crate::settings::Settings::new().enable_kill_switch() {
        return;
    }
    if let Some(missing) = crate::dbus::killswitch::is_helper_missing().await {
        tray.update(|t| t.helper_missing = missing);
    }
}

/// Serializes loading and releasing rules. Each load replaces the global table
/// with the sessions it read, so an older one finishing last would cut off a
/// VPN that connected in between.
pub(super) static RULES_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Tunnel interface and server address of a connected session.
async fn tunnel_endpoint(conn: &zbus::Connection, session_path: &str) -> anyhow::Result<Endpoint> {
    let proxy = crate::dbus::session::SessionProxy::builder(conn)
        .path(session_path)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let device_name = proxy.device_name().await?;
    if device_name.is_empty() {
        anyhow::bail!("session reports no tunnel interface");
    }
    let (_proto, server_ip, _port) = proxy.connected_to().await?;
    if server_ip.is_empty() {
        anyhow::bail!("session reports no server address");
    }
    Ok((device_name, server_ip))
}

/// Load kill-switch rules covering every connected session, and every protected VPN
/// that isn't up, and flag the connected ones as protected.
///
/// The helper's table is global and blocks everything it doesn't list, so it is
/// always built from all of them, never just the one that changed.
/// A session whose tunnel can't be read is covered as it was last known, or left out
/// (its traffic is blocked, not leaked), and the regular check tries again. `Err` means
/// the rules could not be loaded — the caller must surface it.
pub(crate) async fn sync_kill_switch(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    look_first(conn, tray).await;
    let _guard = RULES_LOCK.lock().await;
    let synced = sync_locked(conn, tray).await;
    follow_up_sync(tray, synced)
}

/// Before every load of rules that should be up already: a helper that has started since has
/// none. Loaded without a look they would be back without a word about the time without
/// them. The caller doesn't hold [`RULES_LOCK`] yet.
async fn look_first(conn: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    if crate::dbus::killswitch::rules_to_keep().is_some() {
        rules_check::check_rules(conn, tray).await;
    }
}

/// The same after a change of the settings. If everything is blocked because no VPN is
/// left, the last rules are loaded again, so that they follow the settings, too.
pub(crate) async fn resync_kill_switch(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    look_first(conn, tray).await;
    let _guard = RULES_LOCK.lock().await;
    let synced = sync_or_last_locked(conn, tray).await;
    follow_up_sync(tray, synced)
}

/// The same for rules that are up: another bypass list goes into them. Waits for a load that
/// is under way. Returns whether they are up with it.
pub(crate) async fn reload_if_up(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<bool> {
    look_first(conn, tray).await;
    let _guard = RULES_LOCK.lock().await;
    if !crate::dbus::killswitch::rules_active() {
        return Ok(false);
    }
    let synced = match sync_or_last_locked(conn, tray).await {
        // They stay as they are, which isn't as they should be.
        Ok(KillSwitchSync::HelperMissing) => Err(anyhow::anyhow!("the helper is not installed")),
        synced => synced,
    };
    let synced = follow_up_sync(tray, synced)?;
    Ok(matches!(synced, KillSwitchSync::Applied(_)))
}

/// What is wrong once rules couldn't be loaded that should be up, so that the regular check
/// tries again. `rules_up`: older ones may be, also from a helper that runs on after its
/// package was removed. Pure (I6).
pub(crate) fn problem_not_loaded(
    before: Option<FirewallProblem>,
    helper_missing: bool,
    rules_up: bool,
) -> Option<FirewallProblem> {
    if helper_missing && !rules_up {
        // The tray says so, and the check loads the first ones as soon as it can.
        return before;
    }
    // `Gone` stays: they aren't back just because another load has failed.
    before.or(Some(FirewallProblem::NotLoaded))
}

/// Keep track of whether the rules work, for the regular check.
fn follow_up_sync(
    tray: &ksni::blocking::Handle<VpnTray>,
    synced: anyhow::Result<KillSwitchSync>,
) -> anyhow::Result<KillSwitchSync> {
    match &synced {
        Ok(KillSwitchSync::Applied(change)) => {
            // Replaces the warning, unless the caller has something else to say.
            if change.was_broken {
                rules_check::tell_restored(tray);
            } else if change.completed {
                crate::dialogs::show_killswitch_active_notification();
            }
            rules_check::seen_up();
        }
        // What is up now, if anything, isn't what should be. The regular check tries
        // again.
        Err(_) | Ok(KillSwitchSync::HelperMissing) => {
            let helper_missing = synced.is_ok();
            let rules_up = crate::dbus::killswitch::rules_active();
            tray.update(|t| {
                t.helper_missing |= helper_missing;
                t.firewall_problem =
                    problem_not_loaded(t.firewall_problem, helper_missing, rules_up);
            });
            rules_check::needed_from_now();
        }
        Ok(KillSwitchSync::NoTunnel | KillSwitchSync::TurnedOff) => {}
    }
    synced
}

/// [`sync_locked`], or if there is no VPN to cover, the last rules, so that everything
/// stays blocked. The caller holds [`RULES_LOCK`].
pub(super) async fn sync_or_last_locked(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    let synced = sync_locked(conn, tray).await?;
    let (KillSwitchSync::NoTunnel, Some((interfaces, servers, _))) =
        (&synced, crate::dbus::killswitch::rules_to_keep())
    else {
        return Ok(synced);
    };
    let allow_lan = crate::settings::Settings::new().kill_switch_allow_lan();
    if !crate::dbus::killswitch::add_rules(interfaces, servers, allow_lan).await? {
        return Ok(KillSwitchSync::HelperMissing);
    }
    let was_broken = tray.update(|t| {
        t.helper_missing = false;
        t.firewall_problem.take().is_some()
    });
    Ok(KillSwitchSync::Applied(Change {
        was_broken: was_broken.unwrap_or(false),
        ..Change::default()
    }))
}

/// Cover the sessions that were left out, as far as they can be read now. Returns
/// whether that made the rules complete; `Err` if they couldn't be loaded. The caller
/// holds [`RULES_LOCK`].
pub(super) async fn cover_left_out(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<bool> {
    let still_up = |t: &mut VpnTray| {
        let up = |path: &String| {
            t.sessions
                .get(path)
                .is_some_and(|s| s.status.is_connected())
        };
        let left: BTreeSet<_> = t.unread().iter().filter(|path| up(path)).cloned().collect();
        t.set_unread(left.clone());
        left
    };
    let left = tray.update(still_up).unwrap_or_default();
    let mut readable = false;
    // First, or the same rules would be loaded with every check.
    for path in &left {
        readable |= tunnel_endpoint(conn, path).await.is_ok();
    }
    if !readable {
        return Ok(false);
    }
    match sync_locked(conn, tray).await? {
        KillSwitchSync::Applied(_) => Ok(!left_out(tray)),
        // They could be read, so nothing else would remember that they aren't covered.
        KillSwitchSync::HelperMissing => anyhow::bail!("the helper is not installed"),
        KillSwitchSync::NoTunnel | KillSwitchSync::TurnedOff => Ok(false),
    }
}

/// Whether a VPN that is up couldn't be read, so that the rules don't cover it as it is.
pub(super) fn left_out(tray: &ksni::blocking::Handle<VpnTray>) -> bool {
    tray.update(|t| !t.unread().is_empty()).unwrap_or(false)
}

/// Whether the rules can be made: a VPN that is up can be read, or some were up before.
pub(super) async fn can_load(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> bool {
    if crate::dbus::killswitch::rules_to_keep().is_some() {
        return true;
    }
    let plan = tray.update(|t| t.rules_plan()).unwrap_or_default();
    for (path, _) in plan.ask {
        if tunnel_endpoint(conn, &path).await.is_ok() {
            return true;
        }
    }
    false
}

/// Body of [`sync_kill_switch`]. The caller holds [`RULES_LOCK`].
pub(super) async fn sync_locked(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    // Asked here: it may have been turned off since the caller looked.
    if !crate::settings::Settings::new().enable_kill_switch() {
        return Ok(KillSwitchSync::TurnedOff);
    }
    let (plan, unread_before) = tray
        .update(|t| (t.rules_plan(), t.unread().clone()))
        .unwrap_or_default();

    let mut read = HashMap::new();
    let mut unread = BTreeSet::new();
    let mut failure = None;
    let mut covered = plan.known;
    for (path, last_known) in plan.ask {
        match tunnel_endpoint(conn, &path).await {
            Ok(endpoint) => {
                covered.push(endpoint.clone());
                read.insert(path, endpoint);
            }
            Err(e) => {
                // Once, not with every check.
                if !unread_before.contains(&path) {
                    warn!("kill-switch: cannot read session {}: {}", path, e);
                }
                covered.extend(last_known);
                unread.insert(path);
                failure = Some(e);
            }
        }
    }
    let complete = unread.is_empty();
    tray.update(|t| t.set_unread(unread));
    if covered.is_empty() {
        return match failure {
            Some(e) => Err(NothingRead(e).into()),
            None => Ok(KillSwitchSync::NoTunnel),
        };
    }

    // Sets: two VPNs may share a server, and nft rejects repeated elements.
    let (interfaces, mut servers): (BTreeSet<_>, BTreeSet<_>) = covered.into_iter().unzip();
    servers.extend(plan.servers);
    let allow_lan = crate::settings::Settings::new().kill_switch_allow_lan();
    let new = tray.update(|t| t.rules_cover(&read)).unwrap_or_default();
    let applied = crate::dbus::killswitch::add_rules(
        interfaces.into_iter().collect(),
        servers.into_iter().collect(),
        allow_lan,
    )
    .await;
    if !matches!(applied, Ok(true)) {
        tray.update(|t| t.rules_not_loaded(&new));
        return applied.map(|_| KillSwitchSync::HelperMissing);
    }
    let was_broken = tray.update(|t| {
        t.firewall_up = true;
        t.helper_missing = false;
        t.firewall_problem.take().is_some()
    });
    Ok(KillSwitchSync::Applied(Change {
        covered: read,
        was_broken: was_broken.unwrap_or(false),
        completed: complete && !unread_before.is_empty(),
    }))
}

/// Release the kill-switch rules, and with them the protection of every VPN. Tells the
/// user if rules were up, or that traffic may stay blocked if they can't be removed.
pub(crate) async fn release_kill_switch(tray: &ksni::blocking::Handle<VpnTray>) {
    let _guard = RULES_LOCK.lock().await;
    release_locked(tray).await;
}

/// Bring the rules in line after a VPN has ended or paused, or the user goes on without
/// a lost one: release them if none of the `survivors` needs them, else load them for
/// what is left. Returns whether they were released.
///
/// `needed_before`: what [`rules_needed`] said when it happened. A VPN that was up then
/// and has been lost since still counts, because its end is another matter. One that has
/// come up since counts as well.
///
/// Rules that can't be loaded, or that no VPN can be read for, are no reason to release
/// the ones that are up. They may name a tunnel that is gone, but block everything else,
/// and the regular check tries again.
pub(crate) async fn settle_rules(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    survivors: Survivors,
    needed_before: bool,
) -> bool {
    let needed = || {
        let enabled = crate::settings::Settings::new().enable_kill_switch();
        enabled && (needed_before || rules_needed(tray, survivors))
    };
    if needed() {
        look_first(conn, tray).await;
    }
    let _guard = RULES_LOCK.lock().await;
    if !needed() {
        release_locked(tray).await;
        return true;
    }
    let synced = sync_locked(conn, tray).await;
    match follow_up_sync(tray, synced) {
        Ok(KillSwitchSync::Applied(_)) => {}
        Ok(KillSwitchSync::HelperMissing) => {
            crate::dialogs::show_helper_missing_notification(false);
        }
        Ok(_) => warn!("kill-switch: rules kept as they are, nothing to load them for"),
        Err(e) => {
            warn!("kill-switch: reload for remaining tunnels failed: {}", e);
            crate::dialogs::show_killswitch_failed_notification(&format!(
                "Firewall rules could not be updated: {e}"
            ));
        }
    }
    false
}

/// Whether the rules have to stay up for one of the `survivors`.
pub(crate) fn rules_needed(tray: &ksni::blocking::Handle<VpnTray>, survivors: Survivors) -> bool {
    crate::settings::Settings::new().enable_kill_switch()
        && tray
            .update(|t| t.needs_rules(survivors, is_returning))
            .unwrap_or(false)
}

/// Body of [`release_kill_switch`]. The caller holds [`RULES_LOCK`].
async fn release_locked(tray: &ksni::blocking::Handle<VpnTray>) {
    let had_rules = crate::dbus::killswitch::rules_active();
    let was_broken = tray.update(|t| {
        let was_broken = t.firewall_problem.is_some();
        t.end_protection();
        was_broken
    });
    if !had_rules && was_broken == Some(true) {
        // They have never been up: nothing is shown below that would replace the warning.
        crate::dialogs::withdraw_killswitch_notification();
    }
    rules_check::not_needed();
    if !remove_locked(tray, had_rules).await && had_rules {
        // "Active" and "Not working" are both wrong now.
        crate::dialogs::withdraw_killswitch_notification();
        crate::dialogs::show_error_notification(
            "Kill-Switch Still Active",
            "Firewall rules could not be removed, so traffic may stay blocked. \
             Quitting the app makes the helper try again.",
        );
    }
}

/// Remove rules that nobody needs any more. Returns whether they are gone. If not, the
/// regular check tries again. The caller holds [`RULES_LOCK`].
pub(super) async fn remove_locked(tray: &ksni::blocking::Handle<VpnTray>, had_rules: bool) -> bool {
    if !crate::dbus::killswitch::remove_rules().await {
        // Without the helper it can't be told whether they are up: it takes them with it,
        // unless it was killed.
        let is_unclear = had_rules && !crate::dbus::killswitch::helper_may_run().await;
        let problem = is_unclear.then_some(FirewallProblem::NotLoaded);
        tray.update(|t| t.firewall_problem = problem);
        return false;
    }
    tray.update(|t| {
        t.firewall_up = false;
        t.firewall_problem = None;
    });
    // Drift is about sets that are part of the rules.
    if crate::app::stats_poller::clear_drift(tray) {
        crate::dialogs::withdraw_bypass_notification();
    }
    if had_rules {
        crate::dialogs::close_all_drop_prompts();
        crate::dialogs::show_killswitch_inactive_notification();
    }
    true
}

const LEFT_OUT: &str = "A VPN's tunnel could not be read, so its traffic may be blocked.";

/// Tell the user that the rules are up, or that they don't cover every VPN.
pub(crate) fn tell_applied(tray: &ksni::blocking::Handle<VpnTray>) {
    if left_out(tray) {
        crate::dialogs::show_killswitch_failed_notification(LEFT_OUT);
    } else {
        crate::dialogs::show_killswitch_active_notification();
    }
}

pub(super) fn on_connected(
    conn: &zbus::Connection,
    session_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    let settings = crate::settings::Settings::new();
    let path = session_path.to_string();
    let conn = conn.clone();
    let tray = tray.clone();

    let ks_enabled = settings.enable_kill_switch();

    glib::spawn_future_local(async move {
        // Independent of the kill-switch (D4). First: the rules contain the bypass list.
        crate::app::bypass_apply::settle_bypass(&conn, &tray, Why::Connected).await;

        // Kill-switch firewall — gated by user preference.
        if !ks_enabled {
            return;
        }
        let problem = match sync_kill_switch(&conn, &tray).await {
            Ok(KillSwitchSync::Applied(change)) if change.covered.contains_key(&path) => {
                tell_applied(&tray);
                return;
            }
            Ok(KillSwitchSync::Applied(_)) => LEFT_OUT.to_string(),
            Ok(KillSwitchSync::HelperMissing) => {
                crate::dialogs::show_helper_missing_notification(false);
                return;
            }
            // Already disconnected, or turned off.
            Ok(KillSwitchSync::NoTunnel | KillSwitchSync::TurnedOff) => return,
            Err(e) => format!("Firewall rules could not be applied: {e}"),
        };
        warn!("kill-switch: {}", problem);
        crate::dialogs::show_killswitch_failed_notification(&problem);
    });
}

/// Pure decision: whether the kill-switch firewall should be torn down when a
/// session pauses. Returns `true` only when the kill-switch is enabled AND the
/// user has not set block-during-pause (which keeps rules up to stay protected
/// while paused). Separated from [`on_paused`] so the gate is unit-testable
/// without a D-Bus connection or live firewall (I6 pure/impure split).
///
/// This gate answers "does pausing release the firewall at all?" — it does not
/// answer "is anyone else still protected?". That second question is
/// [`settle_rules`], shared with the destroy path.
fn should_teardown_on_pause(enable_kill_switch: bool, block_during_pause: bool) -> bool {
    enable_kill_switch && !block_during_pause
}

/// Release the kill-switch on pause, as far as the *other* VPNs allow
/// ([`settle_rules`]).
///
/// Bypass routes are deliberately left alone: they are independent of the
/// kill-switch (D4) and `on_connected` re-applies them on resume.
pub(super) fn on_paused(
    conn: &zbus::Connection,
    paused_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    let settings = crate::settings::Settings::new();
    if !should_teardown_on_pause(
        settings.enable_kill_switch(),
        settings.kill_switch_block_during_pause(),
    ) {
        return;
    }
    tray.update(|t| t.uncover(paused_path));
    let needed = rules_needed(tray, Survivors::All);
    let (tray, conn) = (tray.clone(), conn.clone());
    glib::spawn_future_local(async move {
        settle_rules(&conn, &tray, Survivors::All, needed).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_that_could_not_be_loaded_are_tried_again() {
        use FirewallProblem::{Gone, NotLoaded};
        for (helper_missing, rules_up) in [(false, false), (false, true), (true, true)] {
            let after = |before| problem_not_loaded(before, helper_missing, rules_up);
            assert_eq!(after(None), Some(NotLoaded));
            assert_eq!(after(Some(Gone)), Some(Gone));
        }
        // The first ones, for lack of the helper: see `Task::LoadFirst`.
        assert_eq!(problem_not_loaded(None, true, false), None);
        assert_eq!(problem_not_loaded(Some(Gone), true, false), Some(Gone));
    }

    #[test]
    fn teardown_on_pause_only_when_enabled_and_not_blocking() {
        // Kill-switch disabled → no teardown regardless of the block flag.
        assert!(!should_teardown_on_pause(false, false));
        assert!(!should_teardown_on_pause(false, true));
        // Enabled + block-during-pause → keep rules (stay protected while paused).
        assert!(!should_teardown_on_pause(true, true));
        // Enabled + not blocking → tear the firewall down on pause.
        assert!(should_teardown_on_pause(true, false));
    }
}
