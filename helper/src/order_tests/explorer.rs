//! The stand-in for the system, and the search through all orders.
//!
//! The calls are the real ones; only [`System`] is a stand-in, which pauses before
//! and after each step. [`explore`] picks which call goes on at every pause and
//! starts over until it has tried every choice.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use anyhow::{Result, bail};

use crate::bypass::Routing;
use crate::installed::Installed;
use crate::nft;
use crate::system::{Applied, System};
use crate::uplink::{CapturedNet, Hop, NoHop};

pub const WIFI: &str = "wlan0";
pub const CABLE: &str = "eth0";

/// The bypass list.
pub const LIST: [&str; 2] = ["10.9.0.0/16", "2001:db8:9::/48"];

/// Reaching this many orders is a failure: the rest was never looked at.
const MAX_ORDERS: usize = 200_000;

// ---- the stand-in ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    pub default_iface: &'static str,
    /// The IPv4 router.
    pub router: &'static str,
    /// Asking for the IPv6 default route fails.
    pub v6_unreadable: bool,
    pub rp_filter: BTreeMap<String, String>,
    pub rules: Vec<String>,
    /// The interface the default route in our table uses, for each family.
    pub table: Option<String>,
    pub table_v6: Option<String>,
    /// The router the IPv4 one uses.
    pub table_router: &'static str,
    /// The client that installed the rules and the table.
    routes_of: Option<&'static str>,
    /// The script last loaded, which names the client here.
    pub firewall: Option<String>,
    /// Its client was told that loading it failed, and doesn't count on it.
    unconfirmed: bool,
    /// The kernel shows one rule more than there is.
    pub miscounts: bool,
    /// A route is gone again as soon as it has been added.
    pub loses_route: bool,
    /// Interfaces without an address: no route can use them.
    lost: Vec<&'static str>,
    /// A cleanup removed what another client had installed.
    pub wronged: Option<String>,
}

impl World {
    pub fn new() -> Self {
        let rp_filter = [(WIFI, "1"), (CABLE, "0")];
        Self {
            default_iface: WIFI,
            router: "192.168.1.1",
            v6_unreadable: false,
            rp_filter: rp_filter.map(|(i, v)| (i.into(), v.into())).into(),
            rules: vec![],
            table: None,
            table_v6: None,
            table_router: "",
            routes_of: None,
            firewall: None,
            unconfirmed: false,
            miscounts: false,
            loses_route: false,
            lost: vec![],
            wronged: None,
        }
    }

    pub fn routes_up(&self) -> bool {
        !self.rules.is_empty() || self.table.is_some() || self.table_v6.is_some()
    }

    /// The network by cable has no IPv6.
    pub fn default_iface_v6(&self) -> Option<&'static str> {
        (self.default_iface == WIFI).then_some(WIFI)
    }
}

/// The world as one call sees it.
#[derive(Clone)]
pub struct Sys {
    call: String,
    world: Rc<RefCell<World>>,
    log: Rc<RefCell<Vec<String>>>,
    steps: Cell<usize>,
    /// The steps of this call that fail, counted from 0.
    fails: Range<usize>,
    nft_cut_short: bool,
    /// The client the call comes from, or the cleanup is for.
    client: Option<&'static str>,
    is_cleanup: bool,
}

impl Sys {
    /// A cleanup may only remove what its own client has installed.
    fn check_owner(&self, owner: Option<&str>, world: &mut World) {
        if self.is_cleanup && owner.is_some() && owner != self.client {
            world.wronged = Some(format!("{} removed what is {owner:?}'s", self.call));
        }
    }

    /// One step: `effect` happens at once, but others may run before and after it.
    async fn step<T>(&self, name: &str, effect: impl FnOnce(&mut World) -> T) -> Result<T> {
        pause().await;
        let fails = self
            .fails
            .contains(&self.steps.replace(self.steps.get() + 1));
        let outcome = if fails { "failed" } else { "done" };
        self.log
            .borrow_mut()
            .push(format!("{}: {name} {outcome}", self.call));
        if fails {
            bail!("{name} failed");
        }
        let result = effect(&mut self.world.borrow_mut());
        pause().await;
        Ok(result)
    }
}

impl System for Sys {
    async fn wait_after(&self, _failures: u32) {
        pause().await;
    }
    async fn run_nft(&self, script: &str) -> Result<()> {
        let table = (script != nft::remove_rules_script()).then(|| script.to_string());
        self.step(&format!("firewall {table:?}"), |w| {
            if !w.unconfirmed {
                self.check_owner(w.firewall.clone().as_deref(), w);
            }
            w.firewall = table;
            w.unconfirmed = self.nft_cut_short;
        })
        .await?;
        if self.nft_cut_short {
            bail!("nft did not finish in time");
        }
        Ok(())
    }
    async fn nft_table(&self) -> Result<Option<String>> {
        self.step("read firewall", |w| w.firewall.clone()).await
    }
    async fn teardown_routing(&self) -> Result<()> {
        self.step("teardown", |w| {
            self.check_owner(w.routes_of.take(), w);
            w.rules.clear();
            w.table = None;
            w.table_v6 = None;
        })
        .await
    }
    async fn ensure_rt_tables_entry(&self) -> Result<()> {
        self.step("table name", |_| ()).await
    }
    async fn capture_default_gateway(&self) -> Result<CapturedNet> {
        self.step("gateway", |w| CapturedNet {
            v4: hop(w.router, w.default_iface),
            v6: if w.v6_unreadable {
                Err(NoHop::Unreadable("ip hangs".into()))
            } else {
                Ok(w.default_iface_v6().map(|iface| hop("fe80::1", iface)))
            },
        })
        .await
    }
    async fn read_rp_filter(&self, iface: &str) -> Result<String> {
        self.step("read rp_filter", |w| w.rp_filter[iface].clone())
            .await
    }
    async fn write_rp_filter(&self, iface: &str, value: &str) -> Result<()> {
        self.step(&format!("write rp_filter {iface}={value}"), |w| {
            let Some(current) = w.rp_filter.get_mut(iface) else {
                return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
            };
            *current = value.into();
            Ok(())
        })
        .await?
    }
    async fn install_rules(&self, cidrs: &[String]) -> Applied {
        let added = self.step("rules", |w| {
            // `ip rule add` refuses a rule that is already there.
            let (new, dup): (Vec<_>, Vec<_>) =
                cidrs.iter().cloned().partition(|c| !w.rules.contains(c));
            w.rules.extend(new.clone());
            w.routes_of = self.client;
            let dup = dup.into_iter().map(|c| (c, "File exists".to_string()));
            (new, dup.collect())
        });
        added.await.unwrap_or_else(|e| {
            let failed = cidrs.iter().map(|c| (c.clone(), e.to_string()));
            (vec![], failed.collect())
        })
    }
    async fn populate_table(&self, net: &mut CapturedNet) -> Result<()> {
        self.step("route", |w| {
            // As does `ip route add`.
            if w.table.is_some() || w.table_v6.is_some() {
                bail!("File exists");
            }
            if w.lost.contains(&net.v4.iface.as_str()) {
                bail!("Network is unreachable");
            }
            w.table = (!w.loses_route).then(|| net.v4.iface.clone());
            w.table_router = w.router;
            w.table_v6 = net.v6.clone().ok().flatten().map(|hop| hop.iface);
            w.routes_of = self.client;
            Ok(())
        })
        .await?
    }
    async fn flush_conntrack_scoped(&self, _cidrs: &[String]) {
        let _ = self.step("flush", |_| ()).await;
    }
    async fn routing(&self) -> Result<Routing> {
        self.step("read back", |w| {
            let v6 = w.rules.iter().filter(|c| c.contains("::")).count();
            Routing {
                v4: w.table.as_ref().map(|iface| hop(w.table_router, iface)),
                v6: w.table_v6.as_ref().map(|iface| hop("fe80::1", iface)),
                rules: [w.rules.len() - v6 + usize::from(w.miscounts), v6],
            }
        })
        .await
    }
}

fn hop(gateway: &str, iface: &str) -> Hop {
    Hop {
        gateway: Some(gateway.into()),
        iface: iface.into(),
        onlink: false,
    }
}

/// Let the explorer choose who goes on.
async fn pause() {
    let mut paused = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut paused, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Who has left the bus, and who waits to hear of it.
#[derive(Default)]
struct Bus {
    left: RefCell<HashSet<&'static str>>,
    waiting: RefCell<Vec<Waker>>,
}

impl Bus {
    fn leave(&self, client: &'static str) {
        self.left.borrow_mut().insert(client);
        self.waiting.take().into_iter().for_each(Waker::wake);
    }

    async fn gone(&self, client: &'static str) {
        std::future::poll_fn(|cx| {
            if self.left.borrow().contains(client) {
                return Poll::Ready(());
            }
            self.waiting.borrow_mut().push(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }
}

// ---- the calls ----

#[derive(Debug, Clone, Copy)]
pub enum Call {
    /// `ApplyRules` from this client.
    Load(&'static str),
    /// The same, but nft fails.
    LoadFails(&'static str),
    /// The same, but nft is stopped just after the rules took effect.
    LoadCutShort(&'static str),
    /// The same, but the first cleanup after it fails.
    LoadCleanupFails(&'static str),
    /// The same, but the bus fails the first time the helper asks for the client.
    LoadUnwatched(&'static str),
    /// `RemoveRules`.
    Unload,
    /// Another program empties the firewall.
    Flush,
    /// `RefreshRules` from this client.
    Keep(&'static str),
    /// The same, but this step fails. The second one is nft, which is run again.
    KeepFails(&'static str, usize),
    /// `ApplyBypassRoutes` from this client.
    Apply(&'static str),
    /// The same, but this step fails.
    ApplyFails(&'static str, usize),
    /// The same, but the route can't be added and nothing can be undone. Only on a
    /// clean system, where these are the steps.
    ApplyUndoFails(&'static str),
    /// The same, but this step of the cleanup after it fails.
    ApplyCleanupFails(&'static str, usize),
    /// `RemoveBypassRoutes`.
    Remove,
    /// The same, but this step fails.
    RemoveFails(usize),
    /// The client leaves the bus. The cleanup is up to the helper.
    Leave(&'static str),
    /// SIGTERM.
    ShutDown,
    /// The same, but this step fails. The first one is nft, which is run again.
    ShutDownFailsAt(usize),
    /// The default route moves to the cable. Wi-Fi stays connected.
    NetworkChange,
    /// Another router on the same network.
    NewRouter,
    /// The default route moves, too, but Wi-Fi loses its address, and with it the IPv4 route in our table.
    /// The kernel leaves the IPv6 one, which leads nowhere now.
    WifiLost,
    /// Wi-Fi was away for a moment, which costs the IPv4 route in our table.
    WifiBlinks,
    /// `RefreshBypassRoutes` from this client.
    Refresh(&'static str),
    /// The same, but this step fails.
    RefreshFails(&'static str, usize),
}
use Call::*;

impl Call {
    /// The client whose rules or routes the call installs.
    fn client(self) -> Option<&'static str> {
        match self {
            Load(c) | LoadFails(c) | LoadCutShort(c) | LoadCleanupFails(c) | LoadUnwatched(c) => {
                Some(c)
            }
            Refresh(c) | RefreshFails(c, _) | Keep(c) | KeepFails(c, _) => Some(c),
            Apply(c) | ApplyFails(c, _) | ApplyUndoFails(c) | ApplyCleanupFails(c, _) => Some(c),
            _ => None,
        }
    }
}

pub struct Setup {
    /// Done before the others come in.
    pub before: Vec<Call>,
    pub calls: Vec<Call>,
    /// The calls respect each other's locks, as in the helper.
    pub locked: bool,
}

pub fn case(before: &[Call], calls: &[Call]) -> Setup {
    Setup {
        before: before.to_vec(),
        calls: calls.to_vec(),
        locked: true,
    }
}

/// One run: the world, what the helper knows, and the calls under way.
pub struct Run {
    pub world: Rc<RefCell<World>>,
    pub installed: Arc<Installed>,
    pub log: Rc<RefCell<Vec<String>>>,
    bus: Rc<Bus>,
    /// The calls from before, which may still wait for their client to leave, and
    /// then the ones under test.
    pub tasks: Vec<Task>,
    before: usize,
}

/// Who has what, for the firewall and for the routes. The two have separate locks,
/// so calls may take effect in a different order on each.
pub type FirewallState = (Option<String>, Option<String>);
pub type RouteState = (World, Option<String>, BTreeMap<String, String>);

impl Run {
    pub fn new(setup: &Setup) -> Self {
        let mut run = Self {
            world: Rc::new(RefCell::new(World::new())),
            installed: Arc::default(),
            log: Rc::default(),
            bus: Rc::default(),
            tasks: vec![],
            before: setup.before.len(),
        };
        run.installed
            .routes
            .set_cidrs(LIST.map(Into::into).to_vec());
        for call in &setup.before {
            let mut task = run.start(*call, 0, true);
            task.run_until_blocked();
            run.tasks.push(task);
        }
        for (n, call) in setup.calls.iter().enumerate() {
            let task = run.start(*call, n + 1, setup.locked);
            run.tasks.push(task);
        }
        run
    }

    pub fn sys(&self, call: String, fails: Range<usize>) -> Sys {
        Sys {
            call,
            world: Rc::clone(&self.world),
            log: Rc::clone(&self.log),
            steps: Cell::new(0),
            fails,
            nft_cut_short: false,
            client: None,
            is_cleanup: false,
        }
    }

    pub fn start(&self, call: Call, n: usize, locked: bool) -> Task {
        let installed = if locked {
            Arc::clone(&self.installed)
        } else {
            Arc::new(self.installed.with_own_locks())
        };
        let fails = match call {
            ApplyFails(_, step) => step..step + 1,
            ApplyUndoFails(_) => 5..8,
            // The helper tries it twice.
            LoadFails(_) => 0..2,
            KeepFails(_, 0) => 0..1,
            KeepFails(_, step) => step..step + 2,
            ShutDownFailsAt(step) | RemoveFails(step) | RefreshFails(_, step) => step..step + 1,
            _ => 0..0,
        };
        let cleanup_fails = match call {
            LoadCleanupFails(_) => 0..2,
            ApplyCleanupFails(_, step) => step..step + 1,
            _ => 0..0,
        };
        let mut sys = self.sys(format!("{n} {call:?}"), fails);
        sys.nft_cut_short = matches!(call, LoadCutShort(_));
        sys.client = call.client();
        let mut cleanup_sys = self.sys(format!("{n} cleanup after {call:?}"), cleanup_fails);
        cleanup_sys.client = sys.client;
        cleanup_sys.is_cleanup = true;
        let bus = Rc::clone(&self.bus);
        Task::new(async move {
            // Only an injected failure is one; the state afterwards is what counts.
            let client = match call {
                Load(client)
                | LoadFails(client)
                | LoadCutShort(client)
                | LoadCleanupFails(client)
                | LoadUnwatched(client) => {
                    let _ = installed.firewall.load(&sys, client, client).await;
                    client
                }
                Apply(client)
                | ApplyFails(client, _)
                | ApplyUndoFails(client)
                | ApplyCleanupFails(client, _) => {
                    let _ = installed.routes.apply(&sys, client).await;
                    client
                }
                Refresh(client) | RefreshFails(client, _) => {
                    let _ = installed.routes.refresh(&sys, client).await;
                    client
                }
                Keep(client) | KeepFails(client, _) => {
                    let _ = installed.firewall.refresh(&sys, client).await;
                    // The service doesn't watch the client again.
                    return;
                }
                Flush => {
                    sys.log.borrow_mut().push("firewall is flushed".into());
                    let mut world = sys.world.borrow_mut();
                    world.firewall = None;
                    world.unconfirmed = false;
                    return;
                }
                Unload => return installed.firewall.remove(&sys).await.unwrap(),
                Remove => return installed.routes.remove(&sys).await.unwrap(),
                RemoveFails(_) => return drop(installed.routes.remove(&sys).await),
                ShutDown | ShutDownFailsAt(_) => {
                    return installed.shut_down(&sys, std::future::pending()).await;
                }
                // No pauses of their own: the others' already put them anywhere.
                Leave(client) => {
                    sys.log.borrow_mut().push(format!("{client} leaves"));
                    return bus.leave(client);
                }
                NetworkChange => {
                    sys.log.borrow_mut().push("network changes".into());
                    sys.world.borrow_mut().default_iface = CABLE;
                    return;
                }
                NewRouter => {
                    sys.log.borrow_mut().push("new router".into());
                    sys.world.borrow_mut().router = "192.168.1.2";
                    return;
                }
                WifiLost => {
                    sys.log.borrow_mut().push("wifi is lost".into());
                    let mut world = sys.world.borrow_mut();
                    world.default_iface = CABLE;
                    world.lost.push(WIFI);
                    world.table.take_if(|iface| iface == WIFI);
                    return;
                }
                WifiBlinks => {
                    sys.log.borrow_mut().push("wifi blinks".into());
                    let mut world = sys.world.borrow_mut();
                    world.table.take_if(|iface| iface == WIFI);
                    return;
                }
            };
            // As the service does. It runs the cleanup in a task of its own; here
            // the call is done, so its own can go on with it.
            let unwatched = Cell::new(matches!(call, LoadUnwatched(_)));
            let gone = move || {
                let (bus, unwatched) = (Rc::clone(&bus), unwatched.take());
                async move {
                    if unwatched {
                        bail!("the bus doesn't answer");
                    }
                    bus.gone(client).await;
                    Ok(())
                }
            };
            if let Some(cleanup) = installed.clean_up_after(client, cleanup_sys, gone) {
                cleanup.await;
            }
        })
    }

    pub fn firewall_state(&self) -> FirewallState {
        (
            self.world.borrow().firewall.clone(),
            self.installed.firewall.client(),
        )
    }

    pub fn route_state(&self) -> RouteState {
        let world = World {
            firewall: None,
            unconfirmed: false,
            ..self.world.borrow().clone()
        };
        let routes = &self.installed.routes;
        (world, routes.client(), routes.originals())
    }

    /// Let every task go on until it waits for something else.
    fn settle(&mut self, tasks: &[usize]) {
        while let Some(i) = tasks.iter().find(|i| self.tasks[**i].ready()) {
            self.tasks[*i].run_until_blocked();
        }
    }

    /// What is up although the client it was installed for has left.
    pub fn orphaned(&self) -> Option<String> {
        let (world, left) = (self.world.borrow(), self.bus.left.borrow());
        // Unconfirmed rules go with the client that had some before.
        let firewall = world.firewall.as_deref().filter(|_| !world.unconfirmed);
        let owners = [firewall, world.routes_of];
        let orphaned = owners.into_iter().flatten().find(|c| left.contains(c));
        orphaned.map(|client| format!("{client} has left, but not all is removed: {world:?}"))
    }

    /// All clients leave, and the helper cleans up after them.
    pub fn everyone_leaves(&mut self) {
        self.bus.leave("A");
        self.bus.leave("B");
        self.settle(&(0..self.tasks.len()).collect::<Vec<_>>());
    }
}

pub struct Task {
    pub future: Option<Pin<Box<dyn Future<Output = ()>>>>,
    woken: Arc<Woken>,
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Task {
    pub fn new(future: impl Future<Output = ()> + 'static) -> Self {
        Self {
            future: Some(Box::pin(future)),
            woken: Arc::new(Woken(AtomicBool::new(true))),
        }
    }

    /// Whether it could go on: not finished, and not waiting for a lock or for a
    /// client to leave.
    fn ready(&self) -> bool {
        self.future.is_some() && self.woken.0.load(Ordering::Relaxed)
    }

    /// Go on to the next pause.
    pub fn poll(&mut self) {
        self.woken.0.store(false, Ordering::Relaxed);
        let waker = Waker::from(Arc::clone(&self.woken));
        let mut cx = Context::from_waker(&waker);
        if let Some(future) = &mut self.future
            && future.as_mut().poll(&mut cx).is_ready()
        {
            self.future = None;
        }
    }

    pub fn run_until_blocked(&mut self) {
        while self.ready() {
            self.poll();
        }
    }
}

// ---- the search ----

/// Run the calls in every order and `check` the end of each. Returns the number of
/// orders, or what broke and the steps that led there.
pub fn explore(
    setup: &Setup,
    check: impl Fn(&mut Run) -> Result<(), String>,
) -> Result<usize, String> {
    // At each pause, which of how many calls went on.
    let mut choices: Vec<(usize, usize)> = vec![];
    for order in 1..=MAX_ORDERS {
        let mut run = Run::new(setup);
        for depth in 0.. {
            let ready: Vec<usize> = (0..run.tasks.len())
                .filter(|i| run.tasks[*i].ready())
                .collect();
            if ready.is_empty() {
                break;
            }
            if depth == choices.len() {
                choices.push((0, ready.len()));
            }
            assert_eq!(choices[depth].1, ready.len(), "a run must be repeatable");
            run.tasks[ready[choices[depth].0]].poll();
        }
        let steps = run.log.borrow().join("\n  ");
        check(&mut run)
            .map_err(|broken| format!("{broken}\nafter {order} orders, by:\n  {steps}"))?;
        // On to the last choice that has an alternative left.
        while choices.last().is_some_and(|(taken, of)| taken + 1 == *of) {
            choices.pop();
        }
        match choices.last_mut() {
            Some((taken, _)) => *taken += 1,
            None => return Ok(order),
        }
    }
    Err(format!("gave up after {MAX_ORDERS} orders"))
}

/// The states the calls can end in if each runs alone, whatever comes first. A
/// client that leaves is cleaned up after before the next call.
pub fn one_by_one(setup: &Setup) -> Vec<(FirewallState, RouteState)> {
    fn all_orders(left: &[usize]) -> Vec<Vec<usize>> {
        if left.is_empty() {
            return vec![vec![]];
        }
        let mut orders = vec![];
        for first in left {
            let rest: Vec<_> = left.iter().copied().filter(|i| i != first).collect();
            for mut order in all_orders(&rest) {
                order.insert(0, *first);
                orders.push(order);
            }
        }
        orders
    }
    let calls: Vec<usize> = (0..setup.calls.len()).collect();
    let ends = all_orders(&calls).into_iter().map(|order| {
        let mut run = Run::new(setup);
        let mut started: Vec<usize> = (0..run.before).collect();
        for i in order {
            run.tasks[run.before + i].run_until_blocked();
            started.push(run.before + i);
            run.settle(&started);
        }
        (run.firewall_state(), run.route_state())
    });
    ends.collect()
}
