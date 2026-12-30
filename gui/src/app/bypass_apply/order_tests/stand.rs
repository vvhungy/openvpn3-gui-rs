//! What the sequences of `order_tests` work on: a stand-in for the helper and the tray, and
//! what the app does with them when something happens.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Mutex;

use super::super::*;
use crate::dialogs::{KillSwitchToast as Toast, to_show};
use Event::*;

/// Something that happens to the app, and what it does then.
#[derive(Debug, Clone, Copy)]
pub(super) enum Event {
    /// A VPN is up. Its rules are loaded after the routes.
    Connect,
    /// It is gone, and if it was the last one, its rules are released.
    End,
    /// It is lost: routes and rules stay.
    Drop,
    /// The user saves a list.
    Save(&'static [&'static str]),
    /// The regular check, first of the rules.
    Check,
    /// The one that compares the rules with the settings.
    LookForDrift,
    /// The kernel has dropped the routes along with the address they were made for.
    NetworkChanges,
    /// The helper was stopped, which removes all it made, and starts with the next call.
    HelperRestarts,
    /// The check after a change of the network: without a look at the rules.
    CheckRoutes,
    /// The rules are loaded for another reason, e.g. "Allow LAN".
    OthersLoadRules,
    /// The next attempt to make the routes will fail.
    ApplyWillFail,
}

pub(super) const L1: &[&str] = &["10.1.0.0/16"];
pub(super) const L2: &[&str] = &["10.2.0.0/16", "10.3.0.0/16"];

/// See `helper/src/routes.rs`.
#[derive(Debug, Default)]
pub(super) struct Helper {
    /// Its name on the bus, once it runs.
    pub(super) id: HelperId,
    pub(super) list: Vec<String>,
    /// The networks that go around the VPN.
    pub(super) routes: Vec<String>,
    /// Somebody has asked for routes, and still wants them.
    pub(super) wanted: bool,
    /// They are as they were made.
    pub(super) right: bool,
    /// The list that the kill-switch rules were made of, if there are any.
    pub(super) rules: Option<Vec<String>>,
}

impl Helper {
    /// The old ones go first, so that a failure leaves none.
    fn make_routes(&mut self, works: bool) -> Option<BypassApplyOutcome> {
        self.right = works;
        self.routes = if works { self.list.clone() } else { vec![] };
        works.then(|| BypassApplyOutcome {
            applied: self.list.clone(),
            failed: vec![],
        })
    }
}

pub(super) struct Stand {
    pub(super) helper: RefCell<Helper>,
    /// The last load of the rules failed.
    pub(super) broken: Cell<bool>,
    /// What was said about the rules last.
    pub(super) toast: Cell<Option<Toast>>,
    /// They were said to be back just before, so it isn't told again.
    pub(super) quiet: Cell<bool>,
    /// The bus can't start one.
    pub(super) cannot_start: Cell<bool>,
    /// How often one has been started.
    pub(super) starts: Cell<u32>,
    pub(super) vpns: Cell<u32>,
    /// The last VPN was lost, and the user hasn't decided yet.
    pub(super) is_lost: Cell<bool>,
    pub(super) list: RefCell<Vec<String>>,
    pub(super) state: RefCell<BypassState>,
    /// Orders the loads of the rules, like the lock of the app.
    pub(super) rules_lock: Mutex<()>,
    /// What the app thinks: known only after the reply.
    pub(super) rules_up: Cell<bool>,
    /// Loads and checks of the rules overlap with everything else. Without this they are one
    /// step, or there would be too many orders of three events.
    pub(super) slow_rules: Cell<bool>,
    /// How many of these calls fail from now on.
    pub(super) failing_sets: Cell<u32>,
    pub(super) failing_applies: Cell<u32>,
    pub(super) failing_removals: Cell<u32>,
    pub(super) failing_reloads: Cell<u32>,
    pub(super) told: RefCell<Vec<String>>,
    /// The rules were found to have another list than the settings.
    pub(super) drift: Cell<bool>,
    /// Grows whenever a task gets on.
    pub(super) steps: Cell<usize>,
}

pub(super) fn owned(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

pub(super) fn fails(count: &Cell<u32>) -> bool {
    let left = count.get();
    count.set(left.saturating_sub(1));
    left > 0
}

impl Stand {
    pub(super) fn new() -> Self {
        Self {
            helper: RefCell::default(),
            broken: Cell::new(false),
            toast: Cell::new(None),
            quiet: Cell::new(false),
            cannot_start: Cell::new(false),
            starts: Cell::new(0),
            vpns: Cell::new(0),
            is_lost: Cell::new(false),
            list: RefCell::new(owned(L1)),
            state: RefCell::new(BypassState::Off),
            rules_lock: Mutex::default(),
            rules_up: Cell::new(false),
            slow_rules: Cell::new(false),
            failing_sets: Cell::new(0),
            failing_applies: Cell::new(0),
            failing_removals: Cell::new(0),
            failing_reloads: Cell::new(0),
            told: RefCell::default(),
            drift: Cell::new(false),
            steps: Cell::new(0),
        }
    }

    fn step(&self) {
        self.steps.set(self.steps.get() + 1);
    }

    /// Let others go on.
    async fn pause(&self) {
        self.step();
        let mut paused = false;
        std::future::poll_fn(|_| {
            if std::mem::replace(&mut paused, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        self.step();
    }

    async fn call<T>(&self, effect: impl FnOnce(&mut Helper) -> T) -> T {
        self.pause().await;
        let reply = self.at_once(effect);
        self.pause().await;
        reply
    }

    /// Any call starts a helper that isn't running.
    fn at_once<T>(&self, effect: impl FnOnce(&mut Helper) -> T) -> T {
        let mut helper = self.helper.borrow_mut();
        if helper.id.is_none() {
            self.starts.set(self.starts.get() + 1);
            helper.id = Some(format!(":1.{}", self.starts.get()));
        }
        effect(&mut helper)
    }

    /// Joining that queue counts as getting on, and so does one's turn.
    async fn lock_rules(&self) -> MutexGuard<'_, ()> {
        self.step();
        let guard = self.rules_lock.lock().await;
        self.step();
        guard
    }

    /// No time passes here, so what follows is about the same event.
    fn show(&self, toast: Toast) {
        let shown = self.toast.get().map(|shown| (shown, Duration::ZERO));
        if let Some(toast) = to_show(shown, toast) {
            self.toast.set(Some(toast));
            self.told.borrow_mut().push(format!("{toast:?}"));
        }
    }

    /// The caller holds the lock of the rules. A failure leaves the ones before.
    async fn load_rules(&self) -> anyhow::Result<()> {
        let load = |helper: &mut Helper| {
            anyhow::ensure!(!fails(&self.failing_reloads), "nft failed");
            helper.rules = Some(helper.list.clone());
            Ok(())
        };
        self.call_for_rules(load).await?;
        self.rules_up.set(true);
        Ok(())
    }

    /// See `slow_rules`.
    async fn call_for_rules<T>(&self, effect: impl FnOnce(&mut Helper) -> T) -> T {
        if self.slow_rules.get() {
            self.call(effect).await
        } else {
            self.at_once(effect)
        }
    }
}

impl World for Stand {
    fn state(&self) -> BypassState {
        self.state.borrow().clone()
    }

    fn set_state(&self, state: BypassState) {
        *self.state.borrow_mut() = state;
    }

    fn is_vpn_up(&self) -> bool {
        self.vpns.get() > 0
    }

    fn are_rules_up(&self) -> bool {
        self.rules_up.get()
    }

    fn list(&self) -> Vec<String> {
        self.list.borrow().clone()
    }

    async fn helper(&self) -> anyhow::Result<HelperId> {
        let id = self.helper.borrow().id.clone();
        self.pause().await;
        Ok(id)
    }

    async fn set_list(&self, cidrs: Vec<String>) -> Option<HelperId> {
        if self.cannot_start.get() && self.helper.borrow().id.is_none() {
            self.pause().await;
            return None;
        }
        self.call(|helper| {
            let works = !fails(&self.failing_sets);
            works.then(|| {
                helper.list = cidrs;
                helper.id.clone()
            })
        })
        .await
    }

    async fn apply(&self) -> Option<BypassApplyOutcome> {
        self.call(|helper| {
            if helper.list.is_empty() {
                let (applied, failed) = (vec![], vec![]);
                return Some(BypassApplyOutcome { applied, failed });
            }
            helper.wanted = true;
            helper.make_routes(!fails(&self.failing_applies))
        })
        .await
    }

    async fn refresh(&self) -> BypassRefresh {
        self.call(|helper| {
            if !helper.wanted {
                BypassRefresh::Forgotten
            } else if helper.right || helper.list.is_empty() {
                BypassRefresh::Unchanged
            } else {
                match helper.make_routes(!fails(&self.failing_applies)) {
                    Some(outcome) => BypassRefresh::Renewed(outcome),
                    None => BypassRefresh::Failed,
                }
            }
        })
        .await
    }

    async fn remove(&self) -> bool {
        self.call(|helper| {
            helper.wanted = false;
            let works = !fails(&self.failing_removals);
            if works {
                helper.routes.clear();
            }
            works
        })
        .await
    }

    async fn reload_rules(&self) -> anyhow::Result<bool> {
        // Whoever calls this has the turn, so the list can't be sent from here.
        look_and_load(self, None, || self.rules_up.get()).await
    }

    fn tell(&self, outcome: Option<BypassApplyOutcome>, _why: Why) {
        let what = if outcome.is_some() { "works" } else { "failed" };
        self.told.borrow_mut().push(what.into());
    }

    fn tell_rules_behind(&self, _error: anyhow::Error) {
        self.show(Toast::Failed);
    }

    fn tell_rules_loaded(&self) {
        self.show(Toast::Active);
    }

    fn withdraw(&self) {}
}

/// What the app does when `event` happens. Up to the first `await` it is the event itself.
pub(super) async fn handle(world: Rc<Stand>, turn: Rc<Turn>, event: Event) {
    let world = &*world;
    match event {
        Connect => {
            world.vpns.set(world.vpns.get() + 1);
            world.is_lost.set(false);
            settle(world, &turn, Why::Connected).await;
            match look_and_load(world, Some(&turn), || world.is_vpn_up()).await {
                Ok(true) => world.show(Toast::Active),
                Ok(false) => {}
                Err(_) => world.show(Toast::Failed),
            }
        }
        End => {
            world.vpns.set(world.vpns.get().saturating_sub(1));
            world.is_lost.set(false);
            // As `settle_rules`: loaded for the VPNs that are left, if there are any.
            let left = || world.is_vpn_up();
            match look_and_load(world, Some(&turn), left).await {
                Ok(true) => return,
                Ok(false) => {}
                Err(_) => return world.show(Toast::Failed),
            }
            let released = {
                let _guard = world.lock_rules().await;
                let released = !world.is_vpn_up();
                if released {
                    world.helper.borrow_mut().rules = None;
                    world.broken.set(false);
                    if world.rules_up.replace(false) {
                        world.show(Toast::Inactive);
                    }
                }
                released
            };
            if released {
                settle(world, &turn, Why::Ended).await;
            }
        }
        Drop => {
            let left = world.vpns.get().saturating_sub(1);
            if world.vpns.replace(left) == 1 {
                world.is_lost.set(true);
            }
        }
        Save(list) => {
            *world.list.borrow_mut() = owned(list);
            settle(world, &turn, Why::Saved).await;
        }
        Check => {
            check_rules(world, Some(&turn)).await;
            settle(world, &turn, Why::Check).await;
        }
        LookForDrift => {
            if let Some(_guard) = in_rules(world, &turn).await
                && world.are_rules_up()
            {
                let list = Some(world.list());
                let drift = world.call(|helper| helper.rules != list).await;
                // They may have been released during the call.
                world.drift.set(drift && world.are_rules_up());
            }
        }
        NetworkChanges => {
            let mut helper = world.helper.borrow_mut();
            helper.right &= helper.routes.is_empty();
            helper.routes.clear();
        }
        HelperRestarts => *world.helper.borrow_mut() = Helper::default(),
        CheckRoutes => settle(world, &turn, Why::Check).await,
        OthersLoadRules => {
            let loaded = look_and_load(world, Some(&turn), || world.are_rules_up()).await;
            if loaded.is_err() {
                world.show(Toast::Failed);
            }
        }
        ApplyWillFail => world.failing_applies.set(1),
    }
}

/// As every load in `status_handler::killswitch_glue`. Returns whether they were loaded:
/// not if they aren't `needed`.
async fn look_and_load(
    world: &Stand,
    turn: Option<&Turn>,
    needed: impl Fn() -> bool,
) -> anyhow::Result<bool> {
    if needed() && world.are_rules_up() {
        check_rules(world, turn).await;
    }
    let _guard = world.lock_rules().await;
    if !needed() {
        return Ok(false);
    }
    let loaded = world.load_rules().await;
    let was_broken = world.broken.replace(loaded.is_err());
    loaded?;
    if was_broken {
        world.show(Toast::Restored);
    }
    Ok(true)
}

/// As in `status_handler::rules_check`, for a helper that has started since.
pub(super) async fn check_rules(world: &Stand, turn: Option<&Turn>) {
    let _guard = world.lock_rules().await;
    let are_gone = |helper: &mut Helper| helper.rules.is_none();
    if world.are_rules_up() && world.call_for_rules(are_gone).await {
        if let Some(turn) = turn {
            give_for_rules(world, turn).await;
        }
        let failed = world.load_rules().await.is_err();
        if failed {
            if !world.broken.replace(true) {
                world.show(Toast::NotWorking);
            }
        } else if world.broken.replace(false) || !world.quiet.get() {
            world.show(Toast::Restored);
        }
    }
}
