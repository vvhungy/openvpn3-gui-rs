//! The kill-switch: calls that load, check and remove the firewall.

use super::*;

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
