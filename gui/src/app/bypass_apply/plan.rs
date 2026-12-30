//! What has to be done about split tunneling: the decision only, without D-Bus. Pure (I6).
//!
//! The user's list goes three ways, and each can be behind: the helper has a list, the
//! routes were made for one, and so were the kill-switch rules. [`plan`] compares them
//! with the settings, whatever has happened.
//!
//! | Routes | with a VPN that is up | without one |
//! |---|---|---|
//! | `Off` | made | left alone |
//! | `Active`, `Drifted` | compared by the helper; made again if they are for another list, or if the user connects or saves | the same: they stay while it is paused, or after a drop. Removed once nobody needs them |
//! | `Failed` | made | made if the user saves a list or the helper still has those of another; else compared by the helper, which renews what it made before |
//! | `StillOn` | made | removed |
//!
//! Without any network in the list they are removed.

use crate::dbus::killswitch::HelperId;
use crate::tray::BypassState;

/// Why split tunneling is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// A VPN is up. The caller loads the kill-switch rules afterwards.
    Connected,
    /// The user has saved another list.
    Saved,
    /// The user has changed how the kill-switch works. The caller loads its rules afterwards.
    NewRules,
    /// A VPN has ended, or the user goes on without it, and nobody needs the rules.
    Ended,
    /// The regular check, or the network has changed.
    Check,
}

impl Why {
    /// The list goes into rules that aren't up yet.
    fn comes_before_rules(self) -> bool {
        matches!(self, Self::Connected | Self::Saved | Self::NewRules)
    }

    /// The user waits for the result, so they are told in any case.
    pub(super) fn is_awaited(self) -> bool {
        matches!(self, Self::Connected | Self::Saved)
    }
}

/// What the user has been told about rules that are behind the list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Told {
    #[default]
    Nothing,
    /// The list couldn't be sent.
    NotSent,
    /// They couldn't be loaded. That they are back is told where rules are loaded.
    NotLoaded,
}

/// What the app knows of the helper.
#[derive(Debug)]
pub(crate) struct Known {
    /// The one that all this is about. Another one has nothing of it.
    pub(super) helper: HelperId,
    /// The list it has. `None`: it can't be told.
    pub(super) given: Option<Vec<String>>,
    /// The list that the routes were made for. `None`: there are none, or not the right ones.
    pub(super) made_for: Option<Vec<String>>,
    /// The rules may have been made with another list than the helper has now.
    pub(super) rules_behind: bool,
    pub(super) told_rules: Told,
}

impl Known {
    pub(super) const NOTHING: Self = Self {
        helper: None,
        given: None,
        made_for: None,
        rules_behind: false,
        told_rules: Told::Nothing,
    };

    /// `helper` is the one there is now.
    pub(super) fn meet(&mut self, helper: HelperId) {
        if self.helper != helper {
            self.helper = helper;
            self.given = None;
            self.made_for = None;
        }
    }

    /// `helper` has taken `list`. Rules that are up may be of the one it had before.
    pub(super) fn gave(&mut self, helper: HelperId, list: Vec<String>) {
        self.meet(helper);
        let list = Some(list);
        self.rules_behind |= self.given != list;
        self.given = list;
    }
}

/// How things are.
#[derive(Debug, Clone, Copy)]
pub(super) struct Now<'a> {
    pub why: Why,
    /// The networks in the settings.
    pub wanted: &'a [String],
    pub vpn_up: bool,
    /// Kill-switch rules may be up. The helper writes its list into them.
    pub rules_up: bool,
    pub state: &'a BypassState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Routes {
    Leave,
    /// Have the helper compare them, and renew them if needed.
    Compare,
    Make,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Plan {
    /// Send the list to the helper. Comes first: the rest is made of it.
    pub give: bool,
    pub routes: Routes,
}

pub(super) fn plan(known: &Known, now: Now) -> Plan {
    let routes = routes(known, now);
    let differs = known.given.as_deref() != Some(now.wanted);
    // Otherwise the next connect does it. Without a network in the list, don't start the
    // helper just to say so, unless rules are about to be made.
    let matters = now.rules_up
        || *now.state != BypassState::Off
        || (now.vpn_up && (!now.wanted.is_empty() || now.why.comes_before_rules()));
    Plan {
        // Always before making routes: it may have started again unnoticed.
        give: routes == Routes::Make || (differs && matters),
        routes,
    }
}

fn routes(known: &Known, now: Now) -> Routes {
    let live = matches!(
        now.state,
        BypassState::Active { .. } | BypassState::Drifted { .. }
    );
    let made_for = known.made_for.as_deref();
    match now.state {
        // Removing them flushes routing table 100, which other tools may use too.
        BypassState::Off if !now.vpn_up || now.wanted.is_empty() => Routes::Leave,
        _ if now.wanted.is_empty() => Routes::Remove,
        _ if now.vpn_up => {
            let right = live && made_for == Some(now.wanted);
            if right && !now.why.is_awaited() {
                Routes::Compare
            } else {
                Routes::Make
            }
        }
        BypassState::StillOn => Routes::Remove,
        _ if now.why == Why::Ended => Routes::Remove,
        // They should be there, but the helper has started since or has made others.
        _ if live && made_for != Some(now.wanted) => Routes::Make,
        // It may be that list that wouldn't do.
        BypassState::Failed if now.why == Why::Saved => Routes::Make,
        _ => Routes::Compare,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE: BypassState = BypassState::Active {
        applied: 1,
        failed: 0,
    };
    const DRIFTED: BypassState = BypassState::Drifted {
        missing: 1,
        extra: 0,
        prev_applied: 1,
        prev_failed: 0,
    };
    const STATES: [BypassState; 5] = [
        BypassState::Off,
        ACTIVE,
        DRIFTED,
        BypassState::Failed,
        BypassState::StillOn,
    ];
    const WHYS: [Why; 5] = [
        Why::Connected,
        Why::Saved,
        Why::NewRules,
        Why::Ended,
        Why::Check,
    ];

    fn l1() -> Vec<String> {
        vec!["10.1.0.0/16".into()]
    }

    fn l2() -> Vec<String> {
        vec!["10.2.0.0/16".into()]
    }

    /// The helper has L1, and the routes were made for `made_for`.
    fn known(made_for: Option<Vec<String>>) -> Known {
        Known {
            given: Some(l1()),
            made_for,
            ..Known::NOTHING
        }
    }

    /// Every situation in which `wanted` is the list.
    fn all<'a>(wanted: &'a [String], states: &'a [BypassState]) -> Vec<Now<'a>> {
        let mut all = vec![];
        for state in states {
            for why in WHYS {
                for (vpn_up, rules_up) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    all.push(Now {
                        why,
                        wanted,
                        vpn_up,
                        rules_up,
                        state,
                    });
                }
            }
        }
        all
    }

    #[test]
    fn routes_that_this_app_has_not_made_are_never_removed() {
        for wanted in [vec![], l1()] {
            for now in all(&wanted, &[BypassState::Off]) {
                assert_ne!(plan(&known(None), now).routes, Routes::Remove, "{now:?}");
            }
        }
    }

    #[test]
    fn without_networks_all_that_may_be_there_is_removed() {
        for now in all(&[], &STATES) {
            let expected = match now.state {
                BypassState::Off => Routes::Leave,
                _ => Routes::Remove,
            };
            assert_eq!(plan(&known(Some(l1())), now).routes, expected, "{now:?}");
        }
    }

    #[test]
    fn with_a_vpn_only_the_right_routes_are_left_as_they_are() {
        for made_for in [None, Some(l1()), Some(l2())] {
            let wanted = l1();
            for now in all(&wanted, &STATES).into_iter().filter(|now| now.vpn_up) {
                let right = made_for == Some(l1()) && [ACTIVE, DRIFTED].contains(now.state);
                let expected = match right && !now.why.is_awaited() {
                    true => Routes::Compare,
                    false => Routes::Make,
                };
                let plan = plan(&known(made_for.clone()), now);
                assert_eq!(plan.routes, expected, "{now:?}");
            }
        }
    }

    #[test]
    fn without_a_vpn_routes_are_never_set_up_but_follow_the_list() {
        let wanted = l2();
        let without = |states| {
            let all = all(&wanted, states).into_iter();
            all.filter(|now| !now.vpn_up).collect::<Vec<_>>()
        };
        for now in without(&[BypassState::Off]) {
            assert_eq!(plan(&known(None), now).routes, Routes::Leave, "{now:?}");
        }
        for now in without(&[ACTIVE, DRIFTED]) {
            // Of the old list, gone with the helper, or the right ones.
            for (made_for, otherwise) in [
                (Some(l1()), Routes::Make),
                (None, Routes::Make),
                (Some(l2()), Routes::Compare),
            ] {
                let expected = match now.why {
                    Why::Ended => Routes::Remove,
                    _ => otherwise,
                };
                assert_eq!(plan(&known(made_for), now).routes, expected, "{now:?}");
            }
        }
    }

    #[test]
    fn after_a_failure_without_a_vpn_only_the_user_starts_another_attempt() {
        let wanted = l1();
        for now in all(&wanted, &[BypassState::Failed]) {
            if !now.vpn_up {
                let expected = match now.why {
                    Why::Saved => Routes::Make,
                    Why::Ended => Routes::Remove,
                    Why::Connected | Why::NewRules | Why::Check => Routes::Compare,
                };
                assert_eq!(plan(&known(None), now).routes, expected, "{now:?}");
            }
        }
    }

    #[test]
    fn another_helper_has_nothing_of_what_the_last_one_had() {
        let id = |id: &str| Some(id.to_string());
        let mut known = Known::NOTHING;
        // Whether the rules have to be loaded again after this.
        let gave = |known: &mut Known, helper| {
            known.rules_behind = false;
            known.gave(helper, l1());
            known.rules_behind
        };
        assert!(gave(&mut known, id(":1.5")));
        known.made_for = Some(l1());
        known.meet(id(":1.5"));
        assert!(!gave(&mut known, id(":1.5")));
        assert_eq!(known.made_for, Some(l1()));
        // Not even if it is the one that answers.
        assert!(gave(&mut known, id(":1.9")));
        assert_eq!((&known.given, &known.made_for), (&Some(l1()), &None));
        known.meet(None);
        assert_eq!(known.given, None);
    }

    /// Whatever is behind and matters now is brought up to date.
    #[test]
    fn the_helper_gets_the_list_whenever_something_is_made_of_it() {
        let wanted = l2();
        for now in all(&wanted, &STATES) {
            let matters = now.vpn_up || now.rules_up || *now.state != BypassState::Off;
            assert_eq!(plan(&known(None), now).give, matters, "{now:?}");
        }
        // Up to date: only sent along with new routes.
        let wanted = l1();
        for now in all(&wanted, &STATES) {
            let plan = plan(&known(Some(l1())), now);
            assert_eq!(plan.give, plan.routes == Routes::Make, "{now:?}");
        }
    }

    /// Who doesn't use split tunneling doesn't have the helper started for it.
    #[test]
    fn the_regular_check_leaves_the_helper_alone_without_a_list() {
        let now = Now {
            why: Why::Check,
            wanted: &[],
            vpn_up: true,
            rules_up: false,
            state: &BypassState::Off,
        };
        let nothing = Plan {
            give: false,
            routes: Routes::Leave,
        };
        assert_eq!(plan(&Known::NOTHING, now), nothing);
        // But a list from before must not get into the rules.
        for now in [
            Now {
                rules_up: true,
                ..now
            },
            Now {
                why: Why::Connected,
                ..now
            },
            Now {
                why: Why::NewRules,
                ..now
            },
        ] {
            assert!(plan(&Known::NOTHING, now).give, "{now:?}");
        }
    }
}
