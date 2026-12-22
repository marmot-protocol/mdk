//! Deterministic membership departure and re-entry scenarios.
//!
//! This family keeps most cases small so they can assert exact state, input
//! closure, and active decryptability cheaply. Two incident-shaped arms use a
//! wider group to make all or a seed-selected handful of unrelated incumbents
//! race to commit the same SelfRemove before the departed identity is invited
//! again. The catalog owns
//! interactions that broad membership and large-group workloads only reach
//! incidentally: repeated fresh-Welcome re-entry, self-update/removal races,
//! self-leave, and stale pre-removal Welcomes.

use crate::family::{
    accept_all_outbound, deliver_and_tick, invite, labelled_confirmations, labels,
    payload_count_assert, publication_selector, remove_member, send_app, with_occurrence,
};
use crate::{
    GeneratedScenarioCase, GeneratedSubjectKind, ScenarioAssertionV2, ScenarioPredicateV2,
    ScenarioSpec, ScenarioStep, ScenarioTransportClass, TraceExpectation,
};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

pub const MEMBERSHIP_REENTRY_FAMILY: &str = "membership-reentry/v1";
pub const MEMBERSHIP_REENTRY_GENERATOR_VERSION: &str = "2";

const ARM_COUNT: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReentryArm {
    SingleCycle,
    DoubleCycle,
    TripleCycleWithRestarts,
    SelfUpdateBetweenCycles,
    SelfUpdateRemovalRace,
    SelfLeaveThenReentry,
    SelfLeaveRemovalRace,
    StaleWelcomeThenFreshReentry,
    SelfLeaveMultiCommitterReentry,
    SelfLeavePartialMultiCommitterReentry,
}

impl ReentryArm {
    fn from_index(case_index: u64) -> Self {
        match case_index % ARM_COUNT {
            0 => Self::SingleCycle,
            1 => Self::DoubleCycle,
            2 => Self::TripleCycleWithRestarts,
            3 => Self::SelfUpdateBetweenCycles,
            4 => Self::SelfUpdateRemovalRace,
            5 => Self::SelfLeaveThenReentry,
            6 => Self::SelfLeaveRemovalRace,
            7 => Self::StaleWelcomeThenFreshReentry,
            8 => Self::SelfLeaveMultiCommitterReentry,
            _ => Self::SelfLeavePartialMultiCommitterReentry,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::SingleCycle => "single-cycle",
            Self::DoubleCycle => "double-cycle",
            Self::TripleCycleWithRestarts => "triple-cycle-with-restarts",
            Self::SelfUpdateBetweenCycles => "self-update-between-cycles",
            Self::SelfUpdateRemovalRace => "self-update-removal-race",
            Self::SelfLeaveThenReentry => "self-leave-then-reentry",
            Self::SelfLeaveRemovalRace => "self-leave-removal-race",
            Self::StaleWelcomeThenFreshReentry => "stale-welcome-then-fresh-reentry",
            Self::SelfLeaveMultiCommitterReentry => "self-leave-multi-committer-reentry",
            Self::SelfLeavePartialMultiCommitterReentry => {
                "self-leave-partial-multi-committer-reentry"
            }
        }
    }
}

pub fn generate_membership_reentry_family(seed: u64, cases: usize) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_membership_reentry_case(seed, case_index as u64))
        .collect()
}

pub fn generate_membership_reentry_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x4d45_4d42_4552_5348 ^ case_index.rotate_left(19));
    let arm = ReentryArm::from_index(case_index);
    let wide_incident_arm = matches!(
        arm,
        ReentryArm::SelfLeaveMultiCommitterReentry
            | ReentryArm::SelfLeavePartialMultiCommitterReentry
    );
    let clients = if wide_incident_arm {
        labels([
            "alice", "bob", "carol", "david", "erin", "frank", "grace", "heidi",
        ])
    } else {
        labels(["alice", "bob", "carol", "david"])
    };
    let victim = if wide_incident_arm {
        if rng.gen_bool(0.5) { "grace" } else { "heidi" }
    } else if rng.gen_bool(0.5) {
        "carol"
    } else {
        "david"
    };
    let mut delivery_order = clients.clone();
    delivery_order.shuffle(&mut rng);
    let stale = arm == ReentryArm::StaleWelcomeThenFreshReentry;
    let invitees = if stale {
        without(&clients[1..], victim)
    } else {
        clients[1..].to_vec()
    };
    let mut steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("membership-reentry-{case_index}"),
            invitees,
            required_features: vec![],
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
    ];
    if stale {
        deliver_and_tick(&mut steps, &without(&delivery_order, victim));
    } else {
        deliver_and_tick(&mut steps, &delivery_order);
    }
    steps.push(ScenarioStep::ClearEvents {
        clients: clients.clone(),
    });
    let mut epoch = 1;
    let cycles = match arm {
        ReentryArm::DoubleCycle | ReentryArm::SelfUpdateBetweenCycles => 2,
        ReentryArm::TripleCycleWithRestarts => 3,
        _ => 1,
    };
    for cycle in 0..cycles {
        match arm {
            ReentryArm::SingleCycle
            | ReentryArm::DoubleCycle
            | ReentryArm::TripleCycleWithRestarts
            | ReentryArm::SelfUpdateBetweenCycles => {
                if arm == ReentryArm::SelfUpdateBetweenCycles {
                    let pending = format!("self-update-{cycle}");
                    steps.push(ScenarioStep::SelfUpdate {
                        client: victim.into(),
                        pending: pending.clone(),
                    });
                    steps.push(ScenarioStep::accept_publication(victim, &pending));
                    deliver_and_tick(&mut steps, &delivery_order);
                    epoch += 1;
                    assert_client_state(&mut steps, "alice", epoch, clients.len());
                }
                let pending = format!("remove-{cycle}");
                steps.push(remove_member("alice", victim, &pending));
                steps.push(ScenarioStep::accept_publication("alice", &pending));
                deliver_and_tick(&mut steps, &delivery_order);
            }
            ReentryArm::SelfUpdateRemovalRace => {
                steps.push(ScenarioStep::SelfUpdate {
                    client: victim.into(),
                    pending: "racing-self-update".into(),
                });
                steps.push(remove_member("alice", victim, "racing-remove"));
                steps.push(ScenarioStep::accept_publication(
                    victim,
                    "racing-self-update",
                ));
                steps.push(ScenarioStep::accept_publication("alice", "racing-remove"));
                settle_twice(&mut steps, &delivery_order);
            }
            ReentryArm::SelfLeaveThenReentry | ReentryArm::SelfLeaveRemovalRace => {
                steps.push(ScenarioStep::Leave {
                    client: victim.into(),
                });
                if arm == ReentryArm::SelfLeaveRemovalRace {
                    let pending = "remove-against-self-leave";
                    steps.push(remove_member("alice", victim, pending));
                    steps.push(ScenarioStep::accept_publication("alice", pending));
                    settle_twice(&mut steps, &delivery_order);
                } else {
                    steps.push(ScenarioStep::DeliverAll);
                    steps.push(ScenarioStep::Tick {
                        clients: vec!["alice".into()],
                    });
                    steps.push(accept_all_outbound("alice"));
                    deliver_and_tick(&mut steps, &delivery_order);
                }
            }
            ReentryArm::StaleWelcomeThenFreshReentry => {
                let incumbents = without(&delivery_order, victim);
                steps.push(invite("alice", [victim], "stale-invite"));
                steps.push(ScenarioStep::accept_publication("alice", "stale-invite"));
                steps.push(ScenarioStep::WithholdMessage {
                    selector: publication_selector("stale-invite", ScenarioTransportClass::Welcome),
                    label: "stale-original-welcome".into(),
                });
                deliver_and_tick(&mut steps, &incumbents);
                epoch += 1;
                assert_client_state(&mut steps, "alice", epoch, clients.len());

                steps.push(remove_member("alice", victim, "remove-before-welcome"));
                steps.push(ScenarioStep::accept_publication(
                    "alice",
                    "remove-before-welcome",
                ));
                steps.push(ScenarioStep::WithholdMessage {
                    selector: publication_selector(
                        "remove-before-welcome",
                        ScenarioTransportClass::GroupMessage,
                    ),
                    label: "trusted-removal-after-stale-welcome".into(),
                });
                deliver_and_tick(&mut steps, &incumbents);
                epoch += 1;
                assert_client_state(&mut steps, "alice", epoch, clients.len() - 1);

                steps.push(ScenarioStep::ReleaseWithheld {
                    label: "stale-original-welcome".into(),
                });
                steps.push(ScenarioStep::Tick {
                    clients: vec![victim.into()],
                });
                if rng.gen_bool(0.5) {
                    steps.push(ScenarioStep::RestartClient {
                        client: victim.into(),
                    });
                }
                // Create the fresh re-invitation while the victim still trusts the
                // stale active view. Keep one byte-identical duplicate aside so the
                // first delivery can pin the retryable refusal and the second can
                // prove the same Welcome succeeds after trusted removal.
                let pending = "readd-0";
                steps.push(invite("alice", [victim], pending));
                steps.push(ScenarioStep::accept_publication("alice", pending));
                steps.push(ScenarioStep::DuplicateMessage {
                    selector: publication_selector(pending, ScenarioTransportClass::Welcome),
                });
                steps.push(ScenarioStep::WithholdMessage {
                    selector: with_occurrence(
                        publication_selector(pending, ScenarioTransportClass::Welcome),
                        1,
                    ),
                    label: "fresh-reentry-welcome-retry".into(),
                });
                deliver_and_tick(&mut steps, &incumbents);
                epoch += 1;
                assert_client_state(&mut steps, "alice", epoch, clients.len());

                // The fully validated offer is durable, but cannot change active
                // membership without consent. Delivery itself no longer fails.
                steps.push(ScenarioStep::Tick {
                    clients: vec![victim.into()],
                });
                assert_client_state(&mut steps, victim, epoch - 2, clients.len());

                // A newer Welcome cannot authenticate its own lineage. Only after
                // the victim applies the commit from its currently trusted branch
                // does the held byte-identical Welcome become a valid re-entry.
                steps.push(ScenarioStep::ReleaseWithheld {
                    label: "trusted-removal-after-stale-welcome".into(),
                });
                settle_twice(&mut steps, &delivery_order);
                steps.push(ScenarioStep::ReleaseWithheld {
                    label: "fresh-reentry-welcome-retry".into(),
                });
                deliver_and_tick(&mut steps, &delivery_order);
                assert_client_state(&mut steps, victim, epoch, clients.len());
                probe_after_readd(&mut steps, &delivery_order, victim, case_index, cycle);
                continue;
            }
            ReentryArm::SelfLeaveMultiCommitterReentry
            | ReentryArm::SelfLeavePartialMultiCommitterReentry => {
                steps.push(ScenarioStep::Leave {
                    client: victim.into(),
                });
                let incumbents = without(&delivery_order, victim);
                let committers = if arm == ReentryArm::SelfLeaveMultiCommitterReentry {
                    // Every remaining member observes the standalone SelfRemove before
                    // any resulting commit is delivered. Each therefore stages and
                    // publishes a legitimate sibling commit for the same next epoch,
                    // matching the production incident's unrelated-incumbent fork.

                    &incumbents[..]
                } else {
                    // Only a seed-selected handful of incumbents reach their delayed
                    // auto-commit before the first sibling commit arrives. The rest
                    // ingest one of those commits before their timer fires and follow
                    // the winner directly. This preserves the production-shaped
                    // partial-impact timing in which most members progress while a
                    // few early committers must rewind and replay the shared proposal.

                    &incumbents[..rng.gen_range(2..=4).min(incumbents.len())]
                };
                deliver_and_tick(&mut steps, committers);
                for incumbent in committers {
                    steps.push(accept_all_outbound(incumbent));
                }
                settle_twice(&mut steps, &delivery_order);
                for incumbent in &incumbents {
                    assert_client_state(&mut steps, incumbent, epoch + 1, clients.len() - 1);
                }
            }
        }
        epoch += 1;
        if !wide_incident_arm {
            assert_client_state(&mut steps, "alice", epoch, clients.len() - 1);
        }
        if arm == ReentryArm::TripleCycleWithRestarts {
            steps.push(ScenarioStep::RestartClient {
                client: victim.into(),
            });
        }
        let pending = format!("readd-{cycle}");
        steps.push(invite("alice", [victim], &pending));
        steps.push(ScenarioStep::accept_publication("alice", &pending));
        deliver_and_tick(&mut steps, &delivery_order);
        epoch += 1;
        assert_client_state(&mut steps, "alice", epoch, clients.len());
        assert_client_state(&mut steps, victim, epoch, clients.len());
        probe_after_readd(&mut steps, &delivery_order, victim, case_index, cycle);
    }

    let mut expected = labelled_confirmations(&steps).collect::<Vec<_>>();
    steps.push(ScenarioStep::ProbeBidirectionalDecryptability {
        clients: clients.clone(),
    });
    steps.push(ScenarioStep::ObserveExact {
        clients: clients.clone(),
    });
    expected.push(TraceExpectation::ClientsConverged {
        clients: clients.clone(),
        epoch: Some(epoch),
        member_count: Some(clients.len()),
    });
    expected.push(TraceExpectation::ClientsExactlyEquivalent {
        clients: clients.clone(),
    });
    expected.push(TraceExpectation::NoPendingWork {
        clients: if stale {
            clients.clone()
        } else {
            without(&clients, victim)
        },
    });
    if !stale {
        expected.push(TraceExpectation::NoPendingWorkExceptRetainedJoinCommit {
            client: victim.into(),
        });
    }
    expected.push(TraceExpectation::ClientsBidirectionallyDecryptable {
        clients: clients.clone(),
    });

    GeneratedScenarioCase {
        family_name: MEMBERSHIP_REENTRY_FAMILY.into(),
        generator_version: MEMBERSHIP_REENTRY_GENERATOR_VERSION.into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario: ScenarioSpec {
            name: format!(
                "{MEMBERSHIP_REENTRY_FAMILY}/case-{case_index}/{}",
                arm.name()
            ),
            spec_version: "3".into(),
            clients,
            topology: Default::default(),
            steps,
        },
        expected_outcomes: expected,
    }
}

fn probe_after_readd(
    steps: &mut Vec<ScenarioStep>,
    delivery_order: &[String],
    victim: &str,
    case_index: u64,
    cycle: usize,
) {
    let payload = format!("membership-reentry:{case_index}:{cycle}:{victim}");
    steps.push(send_app(victim, payload.clone()));
    steps.push(accept_all_outbound(victim));
    deliver_and_tick(steps, delivery_order);
    steps.push(payload_count_assert("alice", payload, 1));
}

fn settle_twice(steps: &mut Vec<ScenarioStep>, delivery_order: &[String]) {
    deliver_and_tick(steps, delivery_order);
    deliver_and_tick(steps, delivery_order);
}

fn without(delivery_order: &[String], excluded: &str) -> Vec<String> {
    delivery_order
        .iter()
        .filter(|client| client.as_str() != excluded)
        .cloned()
        .collect()
}

fn assert_client_state(steps: &mut Vec<ScenarioStep>, client: &str, epoch: u64, members: usize) {
    steps.push(ScenarioStep::Assert {
        assertion: ScenarioAssertionV2::Exactly {
            predicate: ScenarioPredicateV2::ClientState {
                client: client.into(),
                epoch: Some(epoch),
                member_count: Some(members),
            },
        },
    });
}
