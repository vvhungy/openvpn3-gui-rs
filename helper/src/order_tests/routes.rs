//! Split tunneling: calls that install, renew and remove the routes.

use super::*;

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
