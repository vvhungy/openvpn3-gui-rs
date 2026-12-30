//! Runs overlapping calls in every order they can take, and checks the rules below
//! after each. [`explorer`] says how.
//!
//! The stand-in knows what we know of the kernel, so this doesn't replace a check on
//! a device.

mod explorer;

use std::rc::Rc;

use explorer::Call::*;
use explorer::*;

/// System calls in an apply that can fail, up to the last one before the flush.
const APPLY_STEPS: usize = 7;

// ---- the rules ----

/// No routes are left and each `rp_filter` is back.
fn routes_undone(run: &Run) -> Result<(), String> {
    let left = run.world.borrow();
    if left.rp_filter != World::new().rp_filter {
        return Err(format!("rp_filter original lost: {:?}", left.rp_filter));
    }
    if left.routes_up() {
        return Err(format!("routes left behind: {left:?}"));
    }
    Ok(())
}

fn nothing_left(run: &Run) -> Result<(), String> {
    routes_undone(run)?;
    match run.firewall_state() {
        (None, None) => Ok(()),
        left => Err(format!("firewall left behind: {left:?}")),
    }
}

/// All rules, once no call can go on.
fn all_rules(
    run: &mut Run,
    setup: &Setup,
    ends: &[(FirewallState, RouteState)],
) -> Result<(), String> {
    let (firewall, routes) = (run.firewall_state(), run.route_state());
    if let Some(wronged) = &routes.0.wronged {
        return Err(wronged.clone());
    }
    if let Some(orphaned) = run.orphaned() {
        return Err(orphaned);
    }
    if firewall.0.is_some() && firewall.1.is_none() {
        return Err(format!("firewall is up but not recorded: {firewall:?}"));
    }
    if routes.0.routes_up() && routes.1.is_none() {
        return Err(format!("routes are up but not recorded: {routes:?}"));
    }
    if routes.1.is_none() {
        routes_undone(run).map_err(|e| format!("nothing recorded, but {e}"))?;
    }
    if !ends.iter().any(|(f, _)| *f == firewall) {
        return Err(format!(
            "no order of whole calls ends like this: {firewall:?}"
        ));
    }
    if !ends.iter().any(|(_, r)| *r == routes) {
        return Err(format!(
            "no order of whole calls ends like this: {routes:?}"
        ));
    }
    if setup
        .calls
        .iter()
        .any(|c| matches!(c, ShutDown | ShutDownFailsAt(_)))
    {
        // The process is gone then, and no cleanup comes after it.
        nothing_left(run)?;
    }
    run.everyone_leaves();
    if let Some(wronged) = &run.world.borrow().wronged {
        return Err(wronged.clone());
    }
    if run.tasks.iter().any(|t| t.future.is_some()) {
        return Err("a call never got its turn".into());
    }
    nothing_left(run)
}

#[track_caller]
fn holds(setup: Setup) {
    let ends = one_by_one(&setup);
    let (before, calls) = (&setup.before, &setup.calls);
    match explore(&setup, |run| all_rules(run, &setup, &ends)) {
        // One order means that nothing overlapped, so nothing was tested.
        Ok(orders) => assert!(orders > 1, "{calls:?}: only one order"),
        Err(broken) => panic!("{calls:?} after {before:?}:\n{broken}"),
    }
}

// ---- routes ----

const ROUTES_UP: &[Call] = &[Apply("A")];

#[test]
fn two_applies() {
    for before in [&[], ROUTES_UP] {
        holds(case(before, &[Apply("A"), Apply("A")]));
    }
}

#[test]
fn apply_and_remove() {
    for before in [&[], ROUTES_UP] {
        holds(case(before, &[Apply("A"), Remove]));
    }
}

#[test]
fn two_applies_and_remove() {
    for before in [&[], ROUTES_UP] {
        holds(case(before, &[Apply("A"), Apply("A"), Remove]));
    }
}

#[test]
fn network_changes_between_applies() {
    for before in [&[], ROUTES_UP] {
        holds(case(before, &[Apply("A"), NetworkChange, Apply("A")]));
    }
}

#[test]
fn a_step_of_an_apply_fails() {
    for step in 0..APPLY_STEPS {
        for before in [&[], ROUTES_UP] {
            let failing = ApplyFails("A", step);
            holds(case(before, &[failing, Apply("A")]));
            holds(case(before, &[failing, Remove]));
            holds(case(before, &[failing, Leave("A")]));
            holds(case(before, &[failing, ShutDown]));
            holds(case(before, &[NetworkChange, failing]));
        }
    }
}

/// A refresh is just one more call: whatever overlaps, it neither brings back what was
/// removed nor takes what is another client's.
#[test]
fn refresh_and_other_calls() {
    let stale = [Apply("A"), NetworkChange];
    for before in [&[], ROUTES_UP, &stale] {
        for other in [Refresh("A"), Remove, Apply("A"), Apply("B")] {
            holds(case(before, &[Refresh("A"), other]));
        }
        for end in [Leave("A"), ShutDown] {
            holds(case(before, &[Refresh("A"), end]));
        }
    }
    holds(case(&stale, &[Refresh("A"), Remove, Leave("A")]));
    holds(case(&stale, &[Refresh("A"), Leave("A"), Apply("B")]));
}

#[test]
fn a_step_of_a_refresh_fails() {
    // One more than an apply: it looks at the network first.
    for step in 0..=APPLY_STEPS {
        let failing = RefreshFails("A", step);
        let stale = [Apply("A"), NetworkChange];
        for other in [Refresh("A"), Remove, Leave("A"), ShutDown] {
            holds(case(&stale, &[failing, other]));
        }
    }
}

/// The routes are for the network there is, with no rule for a family without one.
fn routes_fit(run: &Run) -> Result<(), String> {
    let world = run.world.borrow();
    let v6 = world.default_iface_v6();
    let list = &LIST[..if v6.is_some() { 2 } else { 1 }];
    let fits = world.table.as_deref() == Some(world.default_iface)
        && world.table_router == world.router
        && world.rp_filter[world.default_iface] == "2"
        && world.table_v6.as_deref() == v6
        && world.rules == list;
    fits.then_some(())
        .ok_or_else(|| format!("wrong routes for the network: {world:?}"))
}

/// The point of it all: wherever the change comes, one more refresh puts it right.
#[test]
fn a_refresh_after_the_last_change_is_enough() {
    for change in [NetworkChange, NewRouter, WifiLost, WifiBlinks] {
        for calls in [
            vec![change],
            vec![change, Refresh("A")],
            vec![change, Apply("A")],
            vec![change, Refresh("A"), Refresh("A")],
        ] {
            let setup = case(ROUTES_UP, &calls);
            let orders = explore(&setup, |run| {
                run.start(Refresh("A"), 9, true).run_until_blocked();
                routes_fit(run)?;
                // The next one finds nothing to do.
                let before = run.log.borrow().len();
                run.start(Refresh("A"), 10, true).run_until_blocked();
                match run.log.borrow().len() - before {
                    2 => Ok(()),
                    more => Err(format!("{more} steps although all is well")),
                }
            });
            orders.unwrap_or_else(|e| panic!("{calls:?}: {e}"));
        }
    }
}

/// Also if the first attempt fails, e.g. as the new network isn't quite there.
#[test]
fn a_refresh_makes_up_for_what_failed() {
    for step in 0..APPLY_STEPS {
        for before in [
            vec![ApplyFails("A", step)],
            vec![Apply("A"), WifiLost, RefreshFails("A", step + 1)],
        ] {
            let run = Run::new(&case(&before, &[]));
            run.start(Refresh("A"), 1, true).run_until_blocked();
            routes_fit(&run).unwrap_or_else(|e| panic!("{before:?}: {e}"));
        }
    }
}

/// Or the connections to the bypassed networks would be reset with every refresh.
#[test]
fn routes_that_read_back_oddly_are_not_renewed_for_ever() {
    let run = Run::new(&case(&[], &[]));
    run.world.borrow_mut().miscounts = true;
    run.start(Apply("A"), 0, true).run_until_blocked();
    let steps = |n| {
        let before = run.log.borrow().len();
        run.start(Refresh("A"), n, true).run_until_blocked();
        run.log.borrow().len() - before
    };
    assert!(steps(1) > 2, "tried once more");
    assert_eq!([steps(2), steps(3)], [2, 2]);
    // A change is still seen.
    run.world.borrow_mut().table = None;
    assert!(steps(4) > 2);
    assert!(run.world.borrow().table.is_some());
    assert_eq!(steps(5), 2);
}

/// Whatever is read back: without the IPv4 route nothing is bypassed.
#[test]
fn a_missing_route_never_counts_as_right() {
    let run = Run::new(&case(&[], &[]));
    run.world.borrow_mut().loses_route = true;
    run.start(Apply("A"), 0, true).run_until_blocked();
    for n in 1..4 {
        run.start(Refresh("A"), n, true).run_until_blocked();
    }
    run.world.borrow_mut().loses_route = false;
    run.start(Refresh("A"), 4, true).run_until_blocked();
    routes_fit(&run).unwrap();
}

/// No answer about IPv6 is no news, but it doesn't hold up IPv4.
#[test]
fn an_unreadable_ipv6_route_is_not_a_change() {
    let run = Run::new(&case(ROUTES_UP, &[]));
    run.world.borrow_mut().v6_unreadable = true;
    let before = run.route_state();
    run.start(Refresh("A"), 1, true).run_until_blocked();
    assert_eq!(run.route_state(), before);
    run.world.borrow_mut().table = None;
    run.start(Refresh("A"), 2, true).run_until_blocked();
    assert!(run.world.borrow().table.is_some());
    run.world.borrow_mut().router = "192.168.1.2";
    run.start(Refresh("A"), 3, true).run_until_blocked();
    assert_eq!(run.world.borrow().table_router, "192.168.1.2");
    assert_eq!(run.world.borrow().table_v6, None);
    // And IPv6 comes back once there is an answer.
    run.world.borrow_mut().v6_unreadable = false;
    run.start(Refresh("A"), 4, true).run_until_blocked();
    routes_fit(&run).unwrap();
}

/// The app has to know: it takes its routes for up.
#[test]
fn a_new_helper_says_that_there_are_no_routes() {
    let run = Run::new(&case(&[], &[]));
    let (installed, sys) = (run.installed.clone(), run.sys("refresh".into(), 0..0));
    let mut task = Task::new(async move {
        use crate::routes::Refreshed;
        let routes = &installed.routes;
        assert_eq!(
            routes.refresh(&sys, "A").await.unwrap(),
            Refreshed::NoneWanted
        );
        routes.apply(&sys, "A").await.unwrap();
        assert_eq!(
            routes.refresh(&sys, "A").await.unwrap(),
            Refreshed::Unchanged
        );
        // They are up, but not for this one. Two apps would take them in turns.
        assert_eq!(
            routes.refresh(&sys, "B").await.unwrap(),
            Refreshed::Unchanged
        );
    });
    task.run_until_blocked();
    assert!(task.future.is_none(), "not done");
}

#[test]
fn a_refresh_that_cannot_tell_changes_nothing() {
    // Reading the network, and reading the routes back.
    for step in 0..2 {
        let run = Run::new(&case(ROUTES_UP, &[]));
        let before = run.route_state();
        run.start(RefreshFails("A", step), 1, true)
            .run_until_blocked();
        assert_eq!(run.route_state(), before, "step {step}");
        let log = run.log.borrow();
        assert!(log.last().unwrap().ends_with("failed"), "went on: {log:?}");
    }
}

#[test]
fn a_refresh_is_not_for_those_without_routes() {
    let removed = [Apply("A"), Remove];
    // One that had left by the time its last call got its turn.
    let left = [Apply("A"), Leave("A")];
    for before in [&[][..], &removed, &left, &[Apply("B")]] {
        let mut run = Run::new(&case(before, &[WifiLost]));
        // The change, and the cleanup after a client that has left.
        run.tasks.iter_mut().for_each(Task::run_until_blocked);
        assert_eq!(run.world.borrow().default_iface, CABLE);
        let state = run.route_state();
        let steps = run.log.borrow().len();
        run.start(Refresh("A"), 1, true).run_until_blocked();
        assert_eq!(run.route_state(), state, "{before:?}");
        assert_eq!(run.log.borrow().len(), steps, "{before:?}");
    }
}

/// What the app shows: which networks are bypassed, and why others aren't.
#[test]
fn ipv6_networks_are_reported_as_failed_without_ipv6() {
    let run = Run::new(&case(&[], &[]));
    let reported = Rc::new(std::cell::RefCell::new(vec![]));
    let (installed, sys) = (run.installed.clone(), run.sys("apply".into(), 0..0));
    let (world, out) = (Rc::clone(&run.world), Rc::clone(&reported));
    Task::new(async move {
        let (applied, failed) = installed.routes.apply(&sys, "A").await.unwrap();
        out.borrow_mut().push((applied, failed.len()));
        world.borrow_mut().default_iface = CABLE;
        let refreshed = installed.routes.refresh(&sys, "A").await.unwrap();
        let crate::routes::Refreshed::Renewed((applied, failed)) = refreshed else {
            panic!("{refreshed:?}");
        };
        assert_eq!(failed[0].0, LIST[1]);
        out.borrow_mut().push((applied, failed.len()));
    })
    .run_until_blocked();
    let list = LIST.map(String::from);
    let expected = [(list.to_vec(), 0), (list[..1].to_vec(), 1)];
    assert_eq!(*reported.borrow(), expected);
}

// ---- firewall ----

const FIREWALL_UP: &[Call] = &[Load("A")];

#[test]
fn loads_and_unload() {
    for before in [&[], FIREWALL_UP] {
        holds(case(before, &[Load("A"), Unload]));
        holds(case(before, &[Load("A"), Load("A"), Unload]));
        holds(case(before, &[LoadFails("A"), Unload]));
        holds(case(before, &[LoadFails("A"), Leave("A")]));
        holds(case(before, &[LoadCutShort("A"), Unload]));
        holds(case(before, &[LoadCutShort("A"), Leave("A")]));
    }
}

/// Whatever overlaps, a check neither brings back what was removed nor takes what is
/// another client's.
#[test]
fn keeping_the_firewall_and_other_calls() {
    let flushed = [Load("A"), Flush];
    for before in [&[], FIREWALL_UP, &flushed] {
        for other in [Keep("A"), Unload, Load("A"), Load("B"), Flush] {
            holds(case(before, &[Keep("A"), other]));
        }
        for end in [Leave("A"), ShutDown] {
            holds(case(before, &[Keep("A"), end]));
        }
    }
    holds(case(&flushed, &[Keep("A"), Unload, Leave("A")]));
    holds(case(&flushed, &[Keep("A"), Leave("A"), Load("B")]));
    for step in 0..2 {
        for other in [Keep("A"), Unload, Leave("A"), ShutDown] {
            holds(case(&flushed, &[KeepFails("A", step), other]));
        }
    }
}

/// Wherever the flush comes, one more check puts the rules back, and the next one finds
/// nothing to do.
#[test]
fn a_check_after_the_last_flush_is_enough() {
    for calls in [
        vec![Flush],
        vec![Flush, Keep("A")],
        vec![Flush, Load("A")],
        vec![Flush, Keep("A"), Keep("A")],
        vec![Flush, KeepFails("A", 0)],
        vec![Flush, KeepFails("A", 1)],
        // Cut short, B's rules are up, but A has been told that its own are.
        vec![LoadCutShort("B")],
    ] {
        let orders = explore(&case(FIREWALL_UP, &calls), |run| {
            run.start(Keep("A"), 9, true).run_until_blocked();
            match run.firewall_state().0.as_deref() {
                Some("A") => {}
                other => return Err(format!("not restored: {other:?}")),
            }
            let before = run.log.borrow().len();
            run.start(Keep("A"), 10, true).run_until_blocked();
            match run.log.borrow().len() - before {
                1 => Ok(()),
                more => Err(format!("{more} steps although all is well")),
            }
        });
        orders.unwrap_or_else(|e| panic!("{calls:?}: {e}"));
    }
}

/// A firewall that can't be read isn't one that is gone.
#[test]
fn a_check_that_cannot_tell_changes_nothing() {
    let run = Run::new(&case(FIREWALL_UP, &[]));
    let before = run.log.borrow().len();
    run.start(KeepFails("A", 0), 1, true).run_until_blocked();
    let log = run.log.borrow();
    assert_eq!(log.len() - before, 1, "went on: {log:?}");
    assert!(log.last().unwrap().ends_with("failed"));
}

/// The user has unblocked the Internet, but nft failed. It may still have done it.
#[test]
fn rules_that_are_to_go_are_not_restored() {
    let run = Run::new(&case(FIREWALL_UP, &[]));
    let (installed, sys) = (run.installed.clone(), run.sys("unload".into(), 0..2));
    Task::new(async move {
        installed.firewall.remove(&sys).await.unwrap_err();
    })
    .run_until_blocked();
    assert!(run.firewall_state().0.is_some());
    run.start(Flush, 1, true).run_until_blocked();
    run.start(Keep("A"), 2, true).run_until_blocked();
    assert_eq!(run.firewall_state().0, None);
}

#[test]
fn a_check_says_what_it_found() {
    use crate::firewall::Refreshed;
    let run = Run::new(&case(&[], &[]));
    let world = Rc::clone(&run.world);
    // Its second step, which reads back what was loaded, fails.
    let (installed, sys) = (run.installed.clone(), run.sys("check".into(), 1..2));
    let mut task = Task::new(async move {
        let firewall = &installed.firewall;
        let gone = || world.borrow_mut().firewall = None;
        assert_eq!(
            firewall.refresh(&sys, "A").await.unwrap(),
            Refreshed::NoneWanted
        );
        firewall.load(&sys, "A", "A").await.unwrap();
        // Not known how they looked, so only their absence tells something.
        let unknown = firewall.refresh(&sys, "A").await.unwrap();
        assert!(matches!(unknown, Refreshed::Unknown(_)), "{unknown:?}");
        gone();
        assert_eq!(
            firewall.refresh(&sys, "A").await.unwrap(),
            Refreshed::Restored
        );
        assert_eq!(
            firewall.refresh(&sys, "A").await.unwrap(),
            Refreshed::Unchanged
        );
        world.borrow_mut().firewall = Some("something else".into());
        assert_eq!(
            firewall.refresh(&sys, "A").await.unwrap(),
            Refreshed::Restored
        );
        gone();
        let others = firewall.refresh(&sys, "B").await.unwrap();
        assert!(matches!(others, Refreshed::Unknown(_)), "{others:?}");
        assert_eq!(world.borrow().firewall, None);
    });
    task.run_until_blocked();
    assert!(task.future.is_none(), "not done");
}

// ---- clients ----

#[test]
fn a_client_leaves_during_its_own_calls() {
    for before in [&[], ROUTES_UP, FIREWALL_UP] {
        holds(case(before, &[Apply("A"), Leave("A")]));
        holds(case(before, &[Load("A"), Leave("A")]));
        holds(case(before, &[Load("A"), Unload, Leave("A")]));
    }
}

/// The step that fails is tried again, or the user stays offline. The new client
/// comes in between.
#[test]
fn a_cleanup_that_fails_is_tried_again() {
    let load = LoadCleanupFails("A");
    holds(case(&[load], &[Leave("A"), Load("B")]));
    holds(case(&[load], &[Leave("A"), LoadFails("B")]));
    holds(case(&[load], &[Leave("A"), Unload]));
    holds(case(&[LoadUnwatched("A")], &[Load("A"), Leave("A")]));
    // Restoring rp_filter, and removing the routes.
    for step in 0..2 {
        let apply = ApplyCleanupFails("A", step);
        holds(case(&[apply], &[Leave("A"), Apply("B")]));
        holds(case(&[apply], &[Leave("A"), Remove]));
        // Nothing else comes along that would finish the job.
        holds(case(&[apply], &[Leave("A"), NetworkChange]));
    }
}

/// An original that can't be written back isn't forgotten.
#[test]
fn a_removal_that_fails_loses_nothing() {
    for step in 0..2 {
        holds(case(ROUTES_UP, &[RemoveFails(step), Apply("A")]));
        holds(case(ROUTES_UP, &[RemoveFails(step), Leave("A")]));
        holds(case(
            ROUTES_UP,
            &[NetworkChange, Apply("A"), RemoveFails(step)],
        ));
    }
    holds(case(&[ApplyUndoFails("A")], &[Apply("A"), Leave("A")]));
    holds(case(&[ApplyUndoFails("A")], &[Apply("B"), Leave("A")]));
}

/// The app was restarted: what the new one has loaded stays, whenever the cleanup
/// after the old one comes.
#[test]
fn a_new_client_keeps_what_it_has_installed() {
    let both = [Load("A"), Apply("A")];
    let new_firewall = case(&both, &[Leave("A"), Load("B")]);
    for (firewall, _) in one_by_one(&new_firewall) {
        assert_eq!(firewall, (Some("B".into()), Some("B".into())));
    }
    holds(new_firewall);

    let new_routes = case(&both, &[Leave("A"), Apply("B")]);
    for (firewall, (world, client, _)) in one_by_one(&new_routes) {
        assert!(world.routes_up() && client.as_deref() == Some("B"));
        // It isn't handed the old firewall along with the routes.
        assert_eq!(firewall, (None, None));
    }
    holds(new_routes);
}

/// The new client's first attempt fails: what the old one left must still go.
#[test]
fn a_new_client_that_fails_does_not_keep_the_old_rules_up() {
    let both = [Load("A"), Apply("A")];
    holds(case(FIREWALL_UP, &[LoadFails("B"), Leave("A")]));
    holds(case(FIREWALL_UP, &[LoadCutShort("B"), Leave("A")]));
    holds(case(FIREWALL_UP, &[LoadFails("B"), Load("B"), Leave("A")]));
    for step in 0..APPLY_STEPS {
        holds(case(&both, &[ApplyFails("B", step), Leave("A")]));
    }
}

/// A second program tries, fails and leaves. The first one still counts on its rules.
#[test]
fn a_client_that_fails_and_leaves_takes_nothing_along() {
    // Cut short, B's own rules may be the ones that are up. They stay with A all the
    // same: too much is blocked then, not too little.
    for (failing, up) in [(LoadFails("B"), "A"), (LoadCutShort("B"), "B")] {
        let setup = case(FIREWALL_UP, &[failing, Leave("B")]);
        let orders = explore(&setup, |run| match run.firewall_state().0 {
            Some(rules) if rules == up => Ok(()),
            other => Err(format!("A lost its firewall: {other:?}")),
        });
        assert!(orders.unwrap_or_else(|e| panic!("{failing:?}: {e}")) > 1);
        holds(setup);
    }
    for step in 0..APPLY_STEPS {
        holds(case(
            &[Load("A"), Apply("A")],
            &[ApplyFails("B", step), Leave("B")],
        ));
    }
}

/// The cleanup has to wait in line behind the new client.
#[test]
fn a_new_client_ahead_of_the_cleanup_keeps_what_it_has_installed() {
    holds(case(FIREWALL_UP, &[Load("A"), Load("B"), Leave("A")]));
    holds(case(ROUTES_UP, &[Apply("A"), Apply("B"), Leave("A")]));
}

#[test]
fn both_clients_leave() {
    let both = [Load("A"), Apply("A")];
    holds(case(&both, &[Leave("A"), Load("B"), Leave("B")]));
}

#[test]
fn shutdown_during_calls() {
    for before in [&[], ROUTES_UP] {
        holds(case(before, &[Apply("A"), ShutDown]));
        holds(case(before, &[Remove, ShutDown]));
    }
    for before in [&[], FIREWALL_UP] {
        holds(case(before, &[Load("A"), ShutDown]));
        holds(case(before, &[Load("A"), Unload, ShutDown]));
        holds(case(before, &[Load("A"), ShutDownFailsAt(0)]));
    }
    holds(case(&[Load("A"), Apply("A")], &[Leave("A"), ShutDown]));
}

/// By far the most orders, so in a test of its own.
#[test]
fn shutdown_during_an_apply_and_a_remove() {
    holds(case(&[], &[Apply("A"), Remove, ShutDown]));
}

/// Calls that come while the firewall is being removed find the helper closed.
#[test]
fn shutdown_refuses_routes_before_it_removes_the_firewall() {
    let run = Run::new(&case(FIREWALL_UP, &[]));
    run.start(ShutDown, 1, true).poll();
    assert!(run.firewall_state().0.is_some(), "still under way");
    run.start(Apply("A"), 2, true).run_until_blocked();
    assert!(!run.world.borrow().routes_up());
}

// ---- checks on the explorer itself ----

/// The helper without the locks. If these find nothing, neither do the others.
#[test]
fn without_shared_locks_the_original_is_lost() {
    let mut setup = case(ROUTES_UP, &[Apply("A"), Remove]);
    setup.locked = false;
    let broken = explore(&setup, |run| {
        run.everyone_leaves();
        match &run.world.borrow().rp_filter {
            back if *back == World::new().rp_filter => Ok(()),
            lost => Err(format!("rp_filter original lost: {lost:?}")),
        }
    });
    let broken = broken.unwrap_err();
    assert!(broken.starts_with("rp_filter original lost"), "{broken}");
}

#[test]
fn without_shared_locks_a_new_client_loses_its_firewall() {
    let mut setup = case(FIREWALL_UP, &[Leave("A"), Load("B")]);
    setup.locked = false;
    let broken = explore(&setup, |run| match run.firewall_state().0 {
        Some(_) => Ok(()),
        None => Err("firewall gone".into()),
    });
    let broken = broken.unwrap_err();
    assert!(broken.starts_with("firewall gone"), "{broken}");
}

#[test]
fn failing_steps_cover_the_whole_apply() {
    let run = Run::new(&case(&[Apply("A")], &[]));
    let log = run.log.borrow();
    // And one to read it all back.
    assert_eq!(log.len(), APPLY_STEPS + 2, "{log:?}");
    assert!(log[APPLY_STEPS].contains("flush"), "{log:?}");
}

// ---- single calls ----

#[test]
fn shutdown_does_not_wait_for_a_stuck_route_call() {
    // From the first poll on, it holds the lock.
    for polls in 1.. {
        let run = Run::new(&case(FIREWALL_UP, &[]));
        let mut stuck = run.start(Apply("A"), 1, true);
        for _ in 0..polls {
            stuck.poll();
        }
        if run.log.borrow().iter().any(|step| step.contains("flush")) {
            assert!(polls > APPLY_STEPS);
            return;
        }
        let mut waiting = run.start(Apply("A"), 2, true);
        waiting.poll();
        let installed = run.installed.clone();
        let sys = run.sys("shutdown".into(), 0..0);
        let mut shutdown = Task::new(async move {
            installed.shut_down(&sys, std::future::ready(())).await;
        });
        shutdown.run_until_blocked();
        assert!(shutdown.future.is_none(), "waited for the stuck call");
        // The next in line gets its turn before the process is gone.
        drop(stuck);
        waiting.run_until_blocked();
        nothing_left(&run).unwrap_or_else(|e| panic!("after {polls}: {e}"));
    }
}

/// Not only once the client leaves.
#[test]
fn a_failed_apply_is_undone_at_once() {
    for step in 0..APPLY_STEPS {
        let run = Run::new(&case(&[ApplyFails("A", step)], &[]));
        let (world, client, _) = run.route_state();
        // Rules that can't be added don't fail the apply as a whole.
        if world.routes_up() {
            assert!(client.is_some(), "step {step}");
            continue;
        }
        assert_eq!(client, None, "step {step}");
        routes_undone(&run).unwrap_or_else(|e| panic!("step {step}: {e}"));
    }
}

#[test]
fn failed_removal_stays_recorded() {
    let run = Run::new(&case(&[Load("A"), Apply("A")], &[]));
    let installed = run.installed.clone();
    // The helper tries it twice.
    let firewall = run.sys("unload".into(), 0..2);
    // After restoring rp_filter.
    let routes = run.sys("remove".into(), 1..2);
    let failed = Rc::new(std::cell::Cell::new(false));
    let seen = Rc::clone(&failed);
    Task::new(async move {
        let unload = installed.firewall.remove(&firewall).await;
        let remove = installed.routes.remove(&routes).await;
        seen.set(unload.is_err() && remove.is_err());
    })
    .run_until_blocked();
    assert!(failed.get());
    assert_eq!(run.firewall_state(), (Some("A".into()), Some("A".into())));
    let (world, client, _) = run.route_state();
    assert!(world.routes_up() && client.as_deref() == Some("A"));
}

/// What one removal does, before any later cleanup can make up for it.
#[test]
fn an_original_that_cannot_be_restored_does_not_stop_the_rest() {
    let two_interfaces = [Apply("A"), NetworkChange, Apply("A")];
    for removal in [RemoveFails(0), ShutDownFailsAt(1)] {
        let run = Run::new(&case(&two_interfaces, &[]));
        run.start(removal, 1, true).run_until_blocked();
        let (world, client, originals) = run.route_state();
        assert!(!world.routes_up(), "{removal:?}");
        assert_eq!(
            world.rp_filter[CABLE], "2",
            "{removal:?}: the one that fails"
        );
        assert_eq!(world.rp_filter[WIFI], "1", "{removal:?}: the other one");
        assert_eq!(originals.into_keys().collect::<Vec<_>>(), [CABLE]);
        assert_eq!(client.as_deref(), Some("A"), "to be tried again");
    }
}

#[test]
fn a_cleanup_ends_if_the_interface_is_gone() {
    let mut run = Run::new(&case(&[Apply("A"), Leave("A")], &[]));
    run.world.borrow_mut().rp_filter.remove(WIFI);
    // Enough to finish; it would go on for ever if it kept trying.
    for _ in 0..100 {
        run.tasks[0].poll();
    }
    assert!(run.tasks[0].future.is_none());
    let (world, client, originals) = run.route_state();
    assert!(!world.routes_up() && client.is_none() && originals.is_empty());
}

#[test]
fn a_load_is_not_repeated_once_the_helper_ends() {
    let run = Run::new(&case(&[], &[]));
    let mut load = run.start(LoadFails("A"), 1, true);
    load.poll();
    run.installed.firewall.close();
    load.run_until_blocked();
    assert_eq!(run.log.borrow().len(), 1, "{:?}", run.log.borrow());
}

#[test]
fn a_missing_file_is_told_from_other_errors() {
    use anyhow::Context;
    let not_there = std::fs::read("/nonexistent/rp_filter").context("write rp_filter");
    assert!(crate::routes::is_not_found(&not_there.unwrap_err()));
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    assert!(!crate::routes::is_not_found(&denied.into()));
}
