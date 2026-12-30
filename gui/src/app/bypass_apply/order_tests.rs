//! Runs overlapping changes of the split-tunnel routes in every order they can take, against
//! a stand-in for the helper and the tray.
//!
//! The sequences are the real ones. Each call to the stand-in pauses before and after its
//! effect, like a D-Bus call on its way there and back, and [`explore`] tries every choice
//! of who goes on at each pause. The real helper takes its calls one at a time, too, but it
//! can't order what the app makes of the replies.

mod stand;

use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Waker};

use super::*;
use crate::dialogs::KillSwitchToast as Toast;
use Event::*;
use stand::*;

type Running = Option<Pin<Box<dyn Future<Output = ()>>>>;

/// Go on with `task`. Returns whether it got any further: it may be waiting for its turn.
fn poll(world: &Stand, task: &mut Running) -> bool {
    let Some(future) = task else { return false };
    let before = world.steps.get();
    let done = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready();
    if done {
        *task = None;
    }
    done || world.steps.get() != before
}

/// Run `event` with nothing else going on.
fn alone(world: &Rc<Stand>, turn: &Rc<Turn>, event: Event) {
    let mut task: Running = Some(Box::pin(handle(world.clone(), turn.clone(), event)));
    while task.is_some() {
        assert!(poll(world, &mut task), "{event:?} is stuck");
    }
}

/// How a case is set up and run.
struct Case {
    /// Run one after the other first.
    before: Vec<Event>,
    /// Overlap in every way.
    events: Vec<Event>,
    prepare: fn(&Stand),
    /// Whether all share one queue, as in the app.
    one_queue: bool,
}

fn case(before: &[Event], events: &[Event]) -> Case {
    Case {
        before: before.to_vec(),
        events: events.to_vec(),
        prepare: |_| {},
        one_queue: true,
    }
}

/// Reaching this many orders is a failure: the rest was never looked at.
const MAX_ORDERS: usize = 200_000;

/// Try every choice of who goes on at each step, and `check` how it ends. Returns how many
/// orders there are, or what is wrong and in which order.
fn explore(
    case: &Case,
    check: impl Fn(&Rc<Stand>, &Rc<Turn>) -> Result<(), String>,
) -> Result<usize, String> {
    // Which task goes on at each step, and whether any that was tried there got further.
    let mut path: Vec<(usize, bool)> = vec![];
    let mut orders = 0;
    loop {
        let world = Rc::new(Stand::new());
        let turn = Rc::new(Turn::new(Known::NOTHING));
        for event in &case.before {
            alone(&world, &turn, *event);
        }
        (case.prepare)(&world);
        let mut tasks: Vec<Running> = case
            .events
            .iter()
            .map(|event| {
                let turn = match case.one_queue {
                    true => turn.clone(),
                    false => Rc::new(Turn::new(Known::NOTHING)),
                };
                Some(Box::pin(handle(world.clone(), turn, *event)) as _)
            })
            .collect();

        let mut started = vec![false; tasks.len()];
        let mut depth = 0;
        while tasks.iter().any(Option::is_some) {
            if depth == path.len() {
                path.push((0, false));
            }
            let (choice, _) = path[depth];
            // Joining the queue counts, too: it is what orders them.
            let joins = !std::mem::replace(&mut started[choice], true);
            let gets_on = poll(&world, &mut tasks[choice]);
            if !gets_on && !joins {
                break;
            }
            path[depth].1 = true;
            depth += 1;
        }
        if tasks.iter().all(Option::is_none) {
            orders += 1;
            assert!(orders < MAX_ORDERS, "too many orders");
            if let Err(wrong) = check(&world, &turn) {
                let order: Vec<_> = path.iter().map(|(choice, _)| choice).collect();
                return Err(format!("{:?} in the order {order:?}: {wrong}", case.events));
            }
        }
        // On to the next choice at the last step that has one left.
        loop {
            let Some((choice, got_on)) = path.pop() else {
                return Ok(orders);
            };
            if choice + 1 < case.events.len() {
                path.push((choice + 1, got_on));
                break;
            }
            if !got_on {
                return Err(format!("{:?}: nobody can go on", case.events));
            }
        }
    }
}

/// Routes and rules are as the user wants them, and the tray says so.
fn as_wanted(world: &Stand) -> Result<(), String> {
    let list = world.list();
    let helper = world.helper.borrow();
    let found = world.state();
    // After a loss they stay if there were any.
    let wanted = match (world.is_vpn_up(), world.is_lost.get()) {
        (true, _) => list.clone(),
        (false, true) if found != BypassState::Off => list.clone(),
        _ => vec![],
    };
    let state = match wanted.len() {
        0 => BypassState::Off,
        applied => BypassState::Active { applied, failed: 0 },
    };
    // Those that failed wait for the next VPN.
    let waits = world.is_lost.get() && found == BypassState::Failed;
    if !waits && (helper.routes != wanted || found != state) {
        let found = (&helper.routes, found);
        return Err(format!("{found:?} instead of {wanted:?}, {state:?}"));
    }
    let rules = world.are_rules_up().then_some(list);
    if helper.rules != rules {
        let found = &helper.rules;
        return Err(format!("rules for {found:?} instead of {rules:?}"));
    }
    if world.drift.get() {
        return Err("false alarm: drift".into());
    }
    Ok(())
}

#[track_caller]
fn holds(case: Case, check: impl Fn(&Rc<Stand>, &Rc<Turn>) -> Result<(), String>) {
    match explore(&case, check) {
        // One order means that nothing overlapped, so nothing was tested.
        Ok(orders) => assert!(orders > 1, "{:?}: only one order", case.events),
        Err(wrong) => panic!("after {:?}: {wrong}", case.before),
    }
}

/// Everything that can happen when nothing fails.
const EVENTS: [Event; 7] = [Connect, End, Drop, Save(&[]), Save(L2), Check, LookForDrift];

const BEFORE: [&[Event]; 5] = [
    &[],
    &[Connect],
    &[Connect, Connect],
    &[Connect, End],
    &[Connect, Drop],
];

fn with_slow_rules(before: &[Event], events: &[Event]) -> Case {
    let mut case = case(before, events);
    case.prepare = |world| world.slow_rules.set(true);
    case
}

/// Every two of `events`, also twice the same. Not the other way round: every order of
/// them is tried anyway.
fn pairs(events: &[Event]) -> Vec<[Event; 2]> {
    let from = |i: usize| events[i..].iter().map(move |second| [events[i], *second]);
    (0..events.len()).flat_map(from).collect()
}

/// Run `test` for everything that may have come before, side by side.
fn whatever_came_before(test: impl Fn(&'static [Event]) + Sync) {
    std::thread::scope(|scope| {
        for before in BEFORE {
            let test = &test;
            scope.spawn(move || test(before));
        }
    });
}

#[test]
fn whatever_overlaps_routes_and_rules_are_as_wanted_and_the_tray_says_so() {
    whatever_came_before(|before| {
        for events in pairs(&EVENTS) {
            holds(with_slow_rules(before, &events), |world, _| {
                as_wanted(world)
            });
        }
        for [first, second] in pairs(&[Connect, End, Drop, Save(&[]), Save(L2)]) {
            for third in [Connect, Save(&[])] {
                holds(case(before, &[first, second, third]), |world, _| {
                    as_wanted(world)
                });
            }
        }
    });
}

/// Wherever it comes, one more check puts it right.
#[test]
fn a_restarted_helper_and_another_network_are_made_up_for() {
    for upset in [HelperRestarts, NetworkChanges] {
        for event in EVENTS {
            for before in BEFORE {
                holds(with_slow_rules(before, &[event, upset]), |world, turn| {
                    alone(world, turn, Check);
                    // That was not a false one: the helper had lost them.
                    world.drift.set(false);
                    as_wanted(world)
                });
            }
        }
    }
}

/// The check loads the rules again while others change the list, or have their turn just
/// then, so that it can't send the list itself.
#[test]
fn a_new_helper_gets_the_newest_list_whoever_sends_it() {
    const L1_AGAIN: Event = Save(L1);
    for before in [
        &[Connect, HelperRestarts][..],
        &[Connect, Drop, HelperRestarts],
    ] {
        for events in [
            &[Check, L1_AGAIN][..],
            &[Check, Save(L2)],
            &[Check, Connect, Save(L2)],
            &[Check, L1_AGAIN, Save(L2)],
        ] {
            holds(case(before, events), |world, turn| {
                alone(world, turn, Check);
                as_wanted(world)
            });
        }
    }
}

/// Nobody notices the restart at once: there are no routes to miss, and the new helper has
/// got rules from somebody.
#[test]
fn what_the_app_knew_of_the_old_helper_is_worth_nothing() {
    let overlap = [CheckRoutes, OthersLoadRules, Check, Save(L2), Drop, Connect];
    for before in [
        &[ApplyWillFail, Connect, HelperRestarts][..],
        &[ApplyWillFail, Connect, Drop, HelperRestarts],
        &[Connect, HelperRestarts],
        &[Connect, Drop, HelperRestarts],
    ] {
        for events in pairs(&overlap) {
            holds(case(before, &events), |world, turn| {
                alone(world, turn, Check);
                as_wanted(world)
            });
        }
    }
}

/// A call fails, whoever makes it, and the next checks do what was left undone.
#[test]
fn what_failed_is_done_by_the_next_check() {
    let failing: [fn(&Stand); 4] = [
        |world| world.failing_sets.set(1),
        |world| world.failing_applies.set(1),
        |world| world.failing_removals.set(1),
        |world| world.failing_reloads.set(1),
    ];
    whatever_came_before(|before| {
        for prepare in failing {
            for events in pairs(&EVENTS) {
                let mut case = case(before, &events);
                case.prepare = prepare;
                holds(case, |world, turn| {
                    alone(world, turn, Check);
                    // One of them may have been the one that failed.
                    alone(world, turn, Check);
                    as_wanted(world)
                });
            }
        }
    });
}

fn after(events: &[Event]) -> (Rc<Stand>, Rc<Turn>) {
    let (world, turn) = (Rc::new(Stand::new()), Rc::new(Turn::new(Known::NOTHING)));
    for event in events {
        alone(&world, &turn, *event);
    }
    (world, turn)
}

/// A new list that couldn't be sent, while the helper goes on with the old one, also if it
/// renews those routes.
#[test]
fn a_list_that_did_not_get_through_replaces_the_old_one_later() {
    for network_changes in [false, true] {
        let (world, turn) = after(&[Connect]);
        world.failing_sets.set(3);
        alone(&world, &turn, Save(L2));
        for _ in 0..2 {
            if network_changes {
                alone(&world, &turn, NetworkChanges);
            }
            alone(&world, &turn, Check);
            assert_eq!(world.state(), BypassState::Failed);
        }
        alone(&world, &turn, Check);
        as_wanted(&world).unwrap();
        // The failure once, and its end.
        let told = world.told.borrow();
        assert_eq!(*told, ["works", "Active", "failed", "works"]);
    }
}

/// Without a VPN that is up: the routes of the old list, renewed, don't pass for the new.
#[test]
fn renewed_routes_for_the_old_list_are_not_shown_as_the_new_ones() {
    let (world, turn) = after(&[Connect, Drop]);
    world.failing_sets.set(2);
    alone(&world, &turn, Save(L2));
    alone(&world, &turn, NetworkChanges);
    alone(&world, &turn, Check);
    assert_eq!(world.helper.borrow().routes, owned(L1));
    assert_eq!(world.state(), BypassState::Failed);
    // Once the helper has the list, it is still content with those routes.
    alone(&world, &turn, Check);
    assert_eq!(world.state(), LIVE_L2);
    as_wanted(&world).unwrap();
}

const LIVE_L2: BypassState = BypassState::Active {
    applied: 2,
    failed: 0,
};

/// The rules are gone as well then: the user hears of that once they are back, and of
/// nothing else.
#[test]
fn a_helper_that_is_gone_is_no_news_about_split_tunneling() {
    // Without a list there is nothing to miss. Whoever comes first notices.
    for first in [CheckRoutes, Check] {
        let (world, turn) = after(&[Connect, Save(&[]), HelperRestarts]);
        let told = world.told.borrow().len();
        world.cannot_start.set(true);
        alone(&world, &turn, CheckRoutes);
        assert_eq!(world.told.borrow().len(), told);
        world.cannot_start.set(false);
        for event in [first, Check, Check] {
            alone(&world, &turn, event);
        }
        as_wanted(&world).unwrap();
        assert_eq!(world.told.borrow()[told..], ["Restored"], "{first:?}");
    }
}

/// Whoever comes first after a helper has taken the rules with it, and whatever else fails:
/// the user hears that they were gone, or still are, and nothing milder hides that.
#[test]
fn the_time_without_rules_never_goes_unsaid() {
    for first in [
        Connect,
        End,
        OthersLoadRules,
        Check,
        CheckRoutes,
        Save(&[]),
        Save(L2),
    ] {
        for (sets, reloads, end) in [
            (0, 0, Toast::Restored),
            (1, 0, Toast::Restored),
            (0, 99, Toast::NotWorking),
            (99, 99, Toast::NotWorking),
        ] {
            let (world, turn) = after(&[Connect, Connect, HelperRestarts]);
            world.failing_sets.set(sets);
            world.failing_reloads.set(reloads);
            for event in [first, Check, Check] {
                alone(&world, &turn, event);
            }
            let told = world.told.borrow();
            assert_eq!(world.toast.get(), Some(end), "{first:?}: {told:?}");
        }
    }
}

/// It stays until somebody closes it, or something takes its place.
#[test]
fn the_warning_about_the_last_helper_does_not_outlast_it() {
    for first in [CheckRoutes, Check] {
        for (quiet, end) in [(false, "Restored"), (true, "Active")] {
            let (world, turn) = after(&[Connect, Save(&[]), Drop]);
            let told = world.told.borrow().len();
            world.failing_sets.set(1);
            alone(&world, &turn, Save(L2));
            alone(&world, &turn, HelperRestarts);
            world.quiet.set(quiet);
            for event in [first, Check] {
                alone(&world, &turn, event);
            }
            as_wanted(&world).unwrap();
            assert_eq!(world.told.borrow()[told..], ["Failed", end]);
        }
    }
}

/// Wherever the installation comes, also in the middle of a connect: two checks later all
/// is as if the helper had always been there.
#[test]
fn a_helper_that_is_installed_later_makes_up_for_everything() {
    for before in [
        &[Uninstall][..],
        &[Uninstall, Connect],
        &[Uninstall, Connect, End],
        &[Connect, Uninstall],
        &[Connect, Uninstall, Check],
        &[Connect, Drop, Uninstall],
        &[Connect, RemovePackage],
        &[Connect, RemovePackage, Check],
        &[Connect, RemovePackage, End],
        &[Connect, RemovePackage, End, Connect],
        &[Connect, Drop, RemovePackage],
    ] {
        for event in [Connect, End, Drop, Save(&[]), Save(L2), Check] {
            holds(with_slow_rules(before, &[event, Install]), |world, turn| {
                for _ in 0..2 {
                    alone(world, turn, Check);
                }
                as_wanted(world)
            });
        }
    }
}

/// The helper runs on with the rules it has, and can't be told of anything new.
#[test]
fn what_a_removed_package_kept_out_of_the_rules_gets_in_without_a_gap() {
    for before in [
        // The old ones were to go, and another VPN needs some now.
        &[Connect, RemovePackage, End, Connect][..],
        // For another setting, another VPN, or the one that is left.
        &[Connect, RemovePackage, OthersLoadRules],
        &[Connect, RemovePackage, Connect],
        &[Connect, Connect, RemovePackage, End],
    ] {
        let (world, turn) = after(before);
        assert!(world.are_rules_failing(), "{before:?}");
        let (told, loads) = (world.told.borrow().len(), world.loads.get());
        for event in [Install, Check] {
            alone(&world, &turn, event);
        }
        assert!(world.helper.borrow().rules.is_some(), "{before:?}");
        assert!(world.loads.get() > loads, "{before:?}");
        let told = &world.told.borrow()[told..];
        assert!(told.contains(&"Restored".into()), "{before:?}: {told:?}");
        assert!(!told.contains(&"Inactive".into()), "{before:?}: {told:?}");
        as_wanted(&world).unwrap();
    }
}

/// The user hears that it is missing, and that this is over, also the second time.
#[test]
fn a_missing_helper_is_told_once_until_it_is_there() {
    let (world, turn) = after(&[Save(&[]), Uninstall]);
    for _ in 0..2 {
        let told = world.told.borrow().len();
        for event in [Connect, Check, End, Connect, Check, Install, Check, Check] {
            alone(&world, &turn, event);
        }
        as_wanted(&world).unwrap();
        assert_eq!(world.told.borrow()[told..], ["HelperMissing", "Active"]);
        for event in [End, Uninstall] {
            alone(&world, &turn, event);
        }
    }
}

/// There may be a new list for them as well, which is no reason to try more often.
#[test]
fn while_the_rules_cannot_be_loaded_each_check_tries_once() {
    for upset in [HelperRestarts, Save(L2)] {
        let (world, turn) = after(&[Connect]);
        world.failing_reloads.set(99);
        for event in [upset, Check] {
            alone(&world, &turn, event);
        }
        for _ in 0..3 {
            let before = world.loads.get();
            alone(&world, &turn, Check);
            assert_eq!(world.loads.get(), before + 1, "{upset:?}");
        }
        world.failing_reloads.set(0);
        alone(&world, &turn, Check);
        as_wanted(&world).unwrap();
    }
}

/// That is for the checks only: what the user does is tried at once.
#[test]
fn a_new_list_does_not_wait_for_the_next_check_after_a_failure() {
    let (world, turn) = after(&[Connect]);
    world.failing_reloads.set(1);
    for event in [HelperRestarts, Check] {
        alone(&world, &turn, event);
    }
    assert_eq!(world.toast.get(), Some(Toast::NotWorking));
    alone(&world, &turn, Save(L2));
    assert_eq!(world.toast.get(), Some(Toast::Restored));
    as_wanted(&world).unwrap();
}

/// Everything is blocked but the networks in the list, and the user takes one off it.
#[test]
fn a_network_that_was_removed_is_blocked_without_a_vpn_too() {
    for list in [&[][..], L2] {
        let (world, turn) = after(&[Connect, Drop, Save(list)]);
        assert_eq!(world.helper.borrow().rules, Some(owned(list)));
        // It can't be sent: the user has to know, once.
        let (told, new) = (world.told.borrow().len(), &["10.9.0.0/16"]);
        *world.state.borrow_mut() = BypassState::Off;
        world.failing_sets.set(3);
        alone(&world, &turn, Save(new));
        for _ in 0..3 {
            alone(&world, &turn, Check);
        }
        assert_eq!(world.told.borrow()[told..], ["Failed", "Active"]);
        assert_eq!(world.helper.borrow().rules, Some(owned(new)));
    }
}

/// The rules were loaded while the helper didn't have the list, and block the networks.
#[test]
fn routes_that_come_late_get_through_the_firewall() {
    for reload_fails in [false, true] {
        let (world, turn) = after(&[]);
        world.failing_sets.set(1);
        alone(&world, &turn, Connect);
        assert_eq!(world.helper.borrow().rules, Some(vec![]));
        world.failing_reloads.set(reload_fails.into());
        alone(&world, &turn, Check);
        if reload_fails {
            let told = ["failed", "Active", "Failed", "works"];
            assert_eq!(*world.told.borrow(), told);
            alone(&world, &turn, Check);
            assert_eq!(world.told.borrow()[4..], ["Restored"]);
        } else {
            assert_eq!(*world.told.borrow(), ["failed", "Active", "works"]);
        }
        as_wanted(&world).unwrap();
    }
}

/// Nothing goes on, so nothing is loaded or sent again.
#[test]
fn when_all_is_well_the_checks_only_look() {
    for before in BEFORE {
        let (world, turn) = after(before);
        alone(&world, &turn, Check);
        let told = world.told.borrow().len();
        // Any of these would fail and be told.
        world.failing_sets.set(1);
        world.failing_applies.set(1);
        world.failing_removals.set(1);
        world.failing_reloads.set(1);
        for _ in 0..3 {
            alone(&world, &turn, Check);
        }
        as_wanted(&world).unwrap();
        assert_eq!(world.told.borrow().len(), told, "{before:?}");
        assert_eq!(world.failing_sets.get(), 1, "{before:?}");
        assert_eq!(world.failing_reloads.get(), 1, "{before:?}");
        assert_eq!(world.failing_removals.get(), 1, "{before:?}");
    }
}

/// The app without its queue. If this finds nothing, neither do the others.
#[test]
fn without_one_queue_the_tray_shows_the_older_result() {
    let mut without = case(&[Connect], &[End, Connect]);
    without.one_queue = false;
    let wrong = explore(&without, |world, _| as_wanted(world)).unwrap_err();
    assert!(wrong.contains("instead of"), "{wrong}");
}
