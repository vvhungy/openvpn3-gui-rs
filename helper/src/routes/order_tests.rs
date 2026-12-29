//! Runs overlapping calls in every order they can take.
//!
//! The calls are the real ones from [`super`]; only [`System`] is a stand-in, which
//! pauses before and after each step. [`explore`] picks which call goes on at every
//! pause and starts over until it has tried every choice.
//!
//! The stand-in knows what we know of the kernel, so this doesn't replace a check on
//! a device.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll, Wake, Waker};

use anyhow::bail;

use super::*;

const WIFI: &str = "wlan0";
const CABLE: &str = "eth0";

/// Reaching this many orders is a failure: the rest was never looked at.
const MAX_ORDERS: usize = 200_000;

/// System calls in an apply that can fail, up to the last one before the flush.
const APPLY_STEPS: usize = 7;

// ---- the stand-in ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct World {
    default_iface: &'static str,
    rp_filter: BTreeMap<String, String>,
    rules: Vec<String>,
    table: Option<String>,
    /// The client whose departure the helper watches for.
    client: char,
}

impl World {
    fn new() -> Self {
        let rp_filter = [(WIFI, "1"), (CABLE, "0")];
        Self {
            default_iface: WIFI,
            rp_filter: rp_filter.map(|(i, v)| (i.into(), v.into())).into(),
            rules: vec![],
            table: None,
            client: 'A',
        }
    }

    fn routes_up(&self) -> bool {
        !self.rules.is_empty() || self.table.is_some()
    }
}

/// The world as one call sees it.
struct Sys {
    call: String,
    world: Rc<RefCell<World>>,
    log: Rc<RefCell<Vec<String>>>,
    steps: Cell<usize>,
    /// The step of this call that fails, counted from 0.
    fails_at: Option<usize>,
}

impl Sys {
    /// One step: `effect` happens at once, but others may run before and after it.
    async fn step<T>(&self, name: &str, effect: impl FnOnce(&mut World) -> T) -> Result<T> {
        pause().await;
        let fails = self.fails_at == Some(self.steps.replace(self.steps.get() + 1));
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
    async fn teardown_routing(&self) -> Result<()> {
        self.step("teardown", |w| {
            w.rules.clear();
            w.table = None;
        })
        .await
    }
    async fn ensure_rt_tables_entry(&self) -> Result<()> {
        self.step("table name", |_| ()).await
    }
    async fn capture_default_gateway(&self) -> Result<CapturedNet> {
        self.step("gateway", |w| CapturedNet {
            gateway_v4: Some("192.168.1.1".into()),
            gateway_v6: None,
            iface: w.default_iface.into(),
        })
        .await
    }
    async fn read_rp_filter(&self, iface: &str) -> Result<String> {
        self.step("read rp_filter", |w| w.rp_filter[iface].clone())
            .await
    }
    async fn write_rp_filter(&self, iface: &str, value: &str) -> Result<()> {
        self.step(&format!("write rp_filter {iface}={value}"), |w| {
            w.rp_filter.insert(iface.into(), value.into());
        })
        .await
    }
    async fn install_rules(&self, cidrs: &[String]) -> Applied {
        let added = self.step("rules", |w| {
            // `ip rule add` refuses a rule that is already there.
            let (new, dup): (Vec<_>, Vec<_>) =
                cidrs.iter().cloned().partition(|c| !w.rules.contains(c));
            w.rules.extend(new.clone());
            let dup = dup.into_iter().map(|c| (c, "File exists".to_string()));
            (new, dup.collect())
        });
        added.await.unwrap_or_else(|e| {
            let failed = cidrs.iter().map(|c| (c.clone(), e.to_string()));
            (vec![], failed.collect())
        })
    }
    async fn populate_table(&self, net: &CapturedNet) -> Result<()> {
        self.step("route", |w| {
            // As does `ip route add`.
            if w.table.is_some() {
                bail!("File exists");
            }
            w.table = Some(net.iface.clone());
            Ok(())
        })
        .await?
    }
    async fn flush_conntrack_scoped(&self, _cidrs: &[String]) {
        let _ = self.step("flush", |_| ()).await;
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

// ---- the calls ----

#[derive(Debug, Clone, Copy)]
enum Call {
    /// `ApplyBypassRoutes` from this client, with the step that fails.
    Apply(char, Option<usize>),
    /// `RemoveBypassRoutes`.
    Remove,
    /// The cleanup after this client left the bus.
    Vanished(char),
    /// SIGTERM. The process ends when it is done.
    ShutDown,
    /// The default route moves to the cable. Not a call, but it overlaps with them.
    NetworkChange,
}
use Call::*;

struct Setup {
    /// Routes are up when the calls come in.
    up: bool,
    /// All calls share one lock, as in the helper.
    shared_lock: bool,
    calls: Vec<Call>,
}

fn case(up: bool, calls: &[Call]) -> Setup {
    Setup {
        up,
        shared_lock: true,
        calls: calls.to_vec(),
    }
}

/// One run: the world, the record and the calls under way.
struct Run {
    world: Rc<RefCell<World>>,
    record: Arc<Mutex<Record>>,
    log: Rc<RefCell<Vec<String>>>,
    tasks: Vec<Task>,
}

impl Run {
    fn new(setup: &Setup) -> Self {
        let mut run = Self {
            world: Rc::new(RefCell::new(World::new())),
            record: Arc::default(),
            log: Rc::default(),
            tasks: vec![],
        };
        run.record.lock().unwrap().cidrs = vec!["10.9.0.0/16".into()];
        if setup.up {
            run.alone(Apply('A', None));
        }
        let turn = Arc::default();
        for (n, call) in setup.calls.iter().enumerate() {
            let turn = if setup.shared_lock {
                Arc::clone(&turn)
            } else {
                Arc::default()
            };
            let task = run.start(*call, n + 1, turn);
            run.tasks.push(task);
        }
        run
    }

    fn start(&self, call: Call, n: usize, turn: Arc<tokio::sync::Mutex<()>>) -> Task {
        let routes = Routes {
            turn,
            record: Arc::clone(&self.record),
        };
        let world = Rc::clone(&self.world);
        let sys = Sys {
            call: format!("{n} {call:?}"),
            world: Rc::clone(&world),
            log: Rc::clone(&self.log),
            steps: Cell::new(0),
            fails_at: match call {
                Apply(_, fails_at) => fails_at,
                _ => None,
            },
        };
        Task::new(async move {
            // Only an injected failure is one; the state afterwards is what counts.
            let _ = match call {
                Apply(client, _) => routes
                    .apply(&sys, || world.borrow_mut().client = client)
                    .await
                    .map(drop),
                Remove => routes.remove(&sys, || true).await,
                Vanished(gone) => {
                    let still_ours = || world.borrow().client == gone;
                    routes.remove(&sys, still_ours).await
                }
                ShutDown => routes.shut_down(&sys, std::future::pending()).await,
                // No pauses of its own: the others' already put it anywhere.
                NetworkChange => {
                    sys.log.borrow_mut().push("network changes".into());
                    world.borrow_mut().default_iface = CABLE;
                    Ok(())
                }
            };
        })
    }

    /// Run `call` to its end with nothing else going on.
    fn alone(&self, call: Call) {
        self.start(call, 0, Arc::default()).run_until_blocked();
    }

    fn state(&self) -> State {
        let record = self.record.lock().unwrap();
        (
            self.world.borrow().clone(),
            record.applied,
            record.rp_filter_original.clone(),
        )
    }
}

struct Task {
    future: Option<Pin<Box<dyn Future<Output = ()>>>>,
    woken: Arc<Woken>,
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Task {
    fn new(future: impl Future<Output = ()> + 'static) -> Self {
        Self {
            future: Some(Box::pin(future)),
            woken: Arc::new(Woken(AtomicBool::new(true))),
        }
    }

    /// Whether it could go on: not finished, and not waiting for the lock.
    fn ready(&self) -> bool {
        self.future.is_some() && self.woken.0.load(Ordering::Relaxed)
    }

    /// Go on to the next pause.
    fn poll(&mut self) {
        self.woken.0.store(false, Ordering::Relaxed);
        let waker = Waker::from(Arc::clone(&self.woken));
        let mut cx = TaskContext::from_waker(&waker);
        if let Some(future) = &mut self.future
            && future.as_mut().poll(&mut cx).is_ready()
        {
            self.future = None;
        }
    }

    fn run_until_blocked(&mut self) {
        while self.ready() {
            self.poll();
        }
    }
}

// ---- the explorer ----

/// Run the calls in every order and `check` the end of each. Returns the number of
/// orders, or what broke and the steps that led there.
fn explore(setup: &Setup, check: impl Fn(&Run) -> Result<(), String>) -> Result<usize, String> {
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
        check(&run).map_err(|broken| {
            let steps = run.log.borrow().join("\n  ");
            format!("{broken}\nafter {order} orders, by:\n  {steps}")
        })?;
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

/// The world, whether routes are recorded as up, and the recorded originals.
type State = (World, bool, HashMap<String, String>);

/// The states the calls can end in if each runs alone, whatever comes first.
fn one_by_one(setup: &Setup) -> Vec<State> {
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
        for i in order {
            run.tasks[i].run_until_blocked();
        }
        run.state()
    });
    ends.collect()
}

/// Once everything is removed, nothing is left and each original is back.
fn all_restored(run: &Run) -> Result<(), String> {
    let left = run.world.borrow();
    if left.rp_filter != World::new().rp_filter {
        return Err(format!("rp_filter original lost: {:?}", left.rp_filter));
    }
    if left.routes_up() {
        return Err(format!("routes left behind: {left:?}"));
    }
    Ok(())
}

/// All rules, once no call can go on.
fn all_rules(run: &Run, shuts_down: bool, one_by_one: &[State]) -> Result<(), String> {
    let end = run.state();
    if run.tasks.iter().any(|t| t.future.is_some()) {
        return Err("a call never got its turn".into());
    }
    if end.0.routes_up() && !end.1 {
        return Err(format!("routes are up but not recorded: {end:?}"));
    }
    if !end.1 {
        all_restored(run).map_err(|e| format!("nothing recorded, but {e}"))?;
    }
    if !one_by_one.contains(&end) {
        return Err(format!("no order of whole calls ends like this: {end:?}"));
    }
    if !shuts_down {
        run.alone(Remove);
    }
    all_restored(run)
}

#[track_caller]
fn holds(setup: Setup) {
    let one_by_one = one_by_one(&setup);
    let shuts_down = setup.calls.iter().any(|c| matches!(c, ShutDown));
    match explore(&setup, |run| all_rules(run, shuts_down, &one_by_one)) {
        // One order means that nothing overlapped, so nothing was tested.
        Ok(orders) => assert!(orders > 1, "{:?}: only one order", setup.calls),
        Err(broken) => panic!("{:?}, routes up: {}\n{broken}", setup.calls, setup.up),
    }
}

// ---- the cases ----

#[test]
fn two_applies() {
    for up in [false, true] {
        holds(case(up, &[Apply('A', None), Apply('A', None)]));
    }
}

#[test]
fn apply_and_remove() {
    for up in [false, true] {
        holds(case(up, &[Apply('A', None), Remove]));
    }
}

#[test]
fn two_applies_and_remove() {
    for up in [false, true] {
        holds(case(up, &[Apply('A', None), Apply('A', None), Remove]));
    }
}

#[test]
fn apply_while_its_own_client_leaves() {
    for up in [false, true] {
        holds(case(up, &[Apply('A', None), Vanished('A')]));
    }
}

#[test]
fn a_new_client_keeps_its_routes_while_the_old_one_is_cleaned_up() {
    let setup = case(true, &[Vanished('A'), Apply('B', None)]);
    for (world, applied, _) in one_by_one(&setup) {
        assert!(world.routes_up() && applied && world.client == 'B');
    }
    holds(setup);
}

#[test]
fn apply_and_shutdown() {
    for up in [false, true] {
        holds(case(up, &[Apply('A', None), ShutDown]));
        holds(case(up, &[Apply('A', None), Remove, ShutDown]));
    }
}

#[test]
fn network_changes_between_applies() {
    for up in [false, true] {
        holds(case(
            up,
            &[Apply('A', None), NetworkChange, Apply('A', None)],
        ));
    }
}

#[test]
fn a_step_of_an_apply_fails() {
    for step in 0..APPLY_STEPS {
        for up in [false, true] {
            let failing = Apply('A', Some(step));
            holds(case(up, &[failing, Apply('A', None)]));
            holds(case(up, &[failing, Remove]));
            holds(case(up, &[failing, ShutDown]));
        }
    }
}

// ---- checks on the explorer itself ----

/// The helper before the lock. If this passes, the tests above prove nothing.
#[test]
fn without_a_shared_lock_the_original_is_lost() {
    let mut setup = case(true, &[Apply('A', None), Remove]);
    setup.shared_lock = false;
    let broken = explore(&setup, |run| {
        run.alone(Remove);
        all_restored(run)
    });
    let broken = broken.unwrap_err();
    assert!(broken.starts_with("rp_filter original lost"), "{broken}");
}

#[test]
fn failing_steps_cover_the_whole_apply() {
    let run = Run::new(&case(false, &[]));
    run.alone(Apply('A', None));
    let log = run.log.borrow();
    assert_eq!(log.len(), APPLY_STEPS + 1, "{log:?}");
    assert!(log[APPLY_STEPS].contains("flush"), "{log:?}");
}

// ---- single calls ----

#[test]
fn shutdown_does_not_wait_for_a_stuck_call() {
    // From the first poll on, it holds the lock.
    for polls in 1.. {
        let run = Run::new(&case(false, &[]));
        let turn = Arc::default();
        let mut stuck = run.start(Apply('A', None), 1, Arc::clone(&turn));
        for _ in 0..polls {
            stuck.poll();
        }
        if stuck.future.is_none() {
            assert!(polls > APPLY_STEPS);
            return;
        }
        let mut waiting = run.start(Apply('A', None), 2, Arc::clone(&turn));
        waiting.poll();
        let routes = Routes {
            turn,
            record: Arc::clone(&run.record),
        };
        let sys = Sys {
            call: "shutdown".into(),
            world: Rc::clone(&run.world),
            log: Rc::clone(&run.log),
            steps: Cell::new(0),
            fails_at: None,
        };
        let mut shutdown = Task::new(async move {
            routes
                .shut_down(&sys, std::future::ready(()))
                .await
                .unwrap();
        });
        shutdown.run_until_blocked();
        assert!(shutdown.future.is_none(), "waited for the stuck call");
        // The next in line gets its turn before the process is gone.
        drop(stuck);
        waiting.run_until_blocked();
        assert!(waiting.future.is_none());
        let left = run.world.borrow();
        assert_eq!(left.rp_filter, World::new().rp_filter, "after {polls}");
        assert!(!left.routes_up(), "after {polls}: {left:?}");
    }
}

#[test]
fn failed_removal_stays_recorded() {
    let run = Run::new(&case(true, &[]));
    let routes = Routes {
        turn: Arc::default(),
        record: Arc::clone(&run.record),
    };
    let sys = Sys {
        call: "remove".into(),
        world: Rc::clone(&run.world),
        log: Rc::clone(&run.log),
        steps: Cell::new(0),
        // After restoring rp_filter.
        fails_at: Some(1),
    };
    let failed = Rc::new(Cell::new(false));
    let seen = Rc::clone(&failed);
    Task::new(async move { seen.set(routes.remove(&sys, || true).await.is_err()) })
        .run_until_blocked();
    assert!(failed.get());
    assert!(run.world.borrow().routes_up());
    assert!(run.record.lock().unwrap().applied);
}
