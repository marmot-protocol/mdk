use cgka_conformance_simulator::lifecycle_model::{
    JoinerState, LifecycleActionKind as Action, LifecycleModel, LifecycleState, PassPhase,
    minimal_admin_starvation_trace,
};
use cgka_conformance_simulator::{ScenarioSpec, compile_scenario};
use std::collections::HashMap;

const FAIR: LifecycleModel = LifecycleModel {
    fair_after_input_closure: true,
};

type Path = Vec<Action>;

#[derive(Default, Debug)]
struct Findings {
    unequal_history: Option<Path>,
    broken_freeze: Option<Path>,
    terminal: Option<Path>,
    cycle: Option<(usize, Path)>,
    stranded: Option<Path>,
    rejoined: Option<Path>,
}

// A depth marks a state on the current DFS path. None marks a completed subtree.
#[derive(Default)]
struct Search {
    visited: HashMap<LifecycleState, Option<usize>>,
    path: Path,
    findings: Findings,
}

impl Search {
    fn visit(
        &mut self,
        state: LifecycleState,
        model: LifecycleModel,
        step: &impl Fn(&LifecycleState, Action) -> Option<LifecycleState>,
    ) {
        if let Some(depth) = self.visited.get(&state) {
            if let Some(start) = *depth
                && !state.admin_applied
            {
                self.findings
                    .cycle
                    .get_or_insert_with(|| (start, self.path.clone()));
            }
            return;
        }
        self.visited.insert(state.clone(), Some(self.path.len()));
        let f = &mut self.findings;
        if state.phase == PassPhase::Settled && state.history_a != state.history_b {
            f.unequal_history.get_or_insert_with(|| self.path.clone());
        }
        if state.phase == PassPhase::Frozen
            && (state.frozen_revision.is_none()
                || state.staged_revision
                    != if state.crashed {
                        None
                    } else {
                        state.frozen_revision
                    })
        {
            f.broken_freeze.get_or_insert_with(|| self.path.clone());
        }
        if state.joiner == JoinerState::Stranded {
            f.stranded.get_or_insert_with(|| self.path.clone());
        }
        if state.joiner == JoinerState::RejoinedFresh {
            f.rejoined.get_or_insert_with(|| self.path.clone());
        }

        let mut terminal = true;
        for action in model.actions(&state) {
            let Some(next) = step(&state, action) else {
                continue;
            };
            terminal = false;
            self.path.push(action);
            // With monotone application, an unapplied endpoint implies an unapplied prefix.
            assert!(
                !state.admin_applied || next.admin_applied,
                "admin regressed: {:?}",
                self.path
            );
            self.visit(next, model, step);
            self.path.pop();
        }
        if terminal && !state.admin_applied {
            self.findings
                .terminal
                .get_or_insert_with(|| self.path.clone());
        }
        self.visited.insert(state, None);
    }
}

#[test]
fn fair_closed_input_model_satisfies_bounded_lifecycle_properties() {
    let mut search = Search::default();
    search.visit(LifecycleState::default(), FAIR, &|s, a| {
        FAIR.next_state(s, a)
    });
    assert!(search.visited.len() > 20);
    let f = search.findings;
    assert_eq!(f.unequal_history, None);
    assert_eq!(f.broken_freeze, None);
    assert_eq!(f.terminal, None);
    assert_eq!(f.cycle, None);
    let stranded = f.stranded.expect("no stranded joiner");
    let rejoined = f.rejoined.expect("no fresh rejoin");
    let replay = |path: &[Action]| replay(path, &|s, a| FAIR.next_state(s, a));
    assert_eq!(replay(&stranded).joiner, JoinerState::Stranded);
    let (repair, prefix) = rejoined.split_last().unwrap();
    assert_eq!(replay(prefix).joiner, JoinerState::Stranded);
    assert_eq!(*repair, Action::RepairJoinerWithFreshState);
    assert_eq!(replay(&rejoined).joiner, JoinerState::RejoinedFresh);
}

fn replay(
    path: &[Action],
    step: &impl Fn(&LifecycleState, Action) -> Option<LifecycleState>,
) -> LifecycleState {
    path.iter()
        .fold(LifecycleState::default(), |s, &a| step(&s, a).unwrap())
}

#[test]
fn frozen_crashes_are_reachable_without_forced_settlement() {
    // Fair closure forces SettlePass immediately after FreezePass.
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    let mut search = Search::default();
    search.visit(LifecycleState::default(), model, &|s, a| {
        model.next_state(s, a)
    });
    assert_eq!(search.findings.broken_freeze, None);
    assert!(
        search
            .visited
            .keys()
            .any(|s| s.phase == PassPhase::Frozen && s.crashed)
    );
}

#[test]
fn progress_rejects_an_unapplied_terminal() {
    let skip_admin = |state: &LifecycleState, action| {
        let mut next = FAIR.next_state(state, action)?;
        if action == Action::SettlePass {
            next.admin_applied = state.admin_applied;
        }
        Some(next)
    };
    let mut search = Search::default();
    search.visit(LifecycleState::default(), FAIR, &skip_admin);
    assert_eq!(search.findings.cycle, None);
    let path = search.findings.terminal.expect("missed unapplied terminal");
    let end = replay(&path, &skip_admin);
    assert!(!end.admin_applied);
    assert!(FAIR.actions(&end).is_empty());
}

#[test]
fn progress_rejects_a_repeatable_crash_even_with_an_exit() {
    let refund_crash = |state: &LifecycleState, action| {
        let mut next = FAIR.next_state(state, action)?;
        if action == Action::Restart {
            next.crash_budget = 1;
        }
        Some(next)
    };
    let mut search = Search::default();
    search.visit(LifecycleState::default(), FAIR, &refund_crash);
    assert_eq!(search.findings.terminal, None);
    let (start, path) = search.findings.cycle.expect("missed repeatable crash");
    assert_eq!(&path[start..], &[Action::Crash, Action::Restart]);
    let entry = replay(&path[..start], &refund_crash);
    assert!(!entry.admin_applied);
    assert!(FAIR.actions(&entry).contains(&Action::CloseInput));
    assert_eq!(replay(&path, &refund_crash), entry);
}

#[test]
fn administrative_starvation_trace_names_the_violated_assumption() {
    let trace = minimal_admin_starvation_trace();
    assert_eq!(
        trace.violated_assumption.as_deref(),
        Some("eventual_input_closure_or_fair_admin_scheduling")
    );
    assert_eq!(trace.actions[0].kind, Action::SelfUpdate);
    assert_eq!(trace.actions[0].action_id, "model-step-0:self_update");
    assert_eq!(trace.actions[1].action_id, "model-step-1:stop_unfairly");
    assert!(trace.states.last().unwrap().admin_pending);
    assert!(!trace.states.last().unwrap().admin_applied);
}

#[test]
fn crash_and_resource_recovery_preserve_frozen_membership() {
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    let mut state = LifecycleState {
        history_a: 2,
        history_b: 2,
        input_open: false,
        ..LifecycleState::default()
    };
    state = model.next_state(&state, Action::FreezePass).unwrap();
    let frozen = state.frozen_revision;
    assert_eq!(state.staged_revision, frozen);
    state = model.next_state(&state, Action::Crash).unwrap();
    assert_eq!(state.frozen_revision, frozen);
    assert_eq!(state.staged_revision, None);
    state = model.next_state(&state, Action::Restart).unwrap();
    assert_eq!(state.staged_revision, frozen);
    state = model.next_state(&state, Action::FailResource).unwrap();
    state = model.next_state(&state, Action::RecoverResource).unwrap();
    assert_eq!(state.phase, PassPhase::Frozen);
    assert_eq!(state.frozen_revision, frozen);
}

#[test]
fn applied_admin_progress_is_monotonic_across_later_settlement() {
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    let state = LifecycleState {
        history_a: 2,
        history_b: 2,
        input_open: false,
        phase: PassPhase::Frozen,
        frozen_revision: Some(2),
        staged_revision: Some(2),
        admin_pending: false,
        admin_applied: true,
        ..LifecycleState::default()
    };
    let settled = model
        .next_state(&state, Action::SettlePass)
        .expect("a valid later pass settles");
    assert!(settled.admin_applied);
}

#[test]
fn committed_counterexample_is_canonical_scenario_ir_with_stable_action_ids() {
    let trace = minimal_admin_starvation_trace();
    let spec: ScenarioSpec = serde_json::from_str(include_str!(
        "../../../../formal/liveness/counterexamples/admin-starvation.scenario.json"
    ))
    .expect("counterexample is Scenario IR JSON");
    let compiled = compile_scenario(&spec).expect("counterexample compiles");
    let tail = &compiled.actions[4..];
    assert_eq!(
        tail.iter()
            .map(|a| a.schedule.action_id.as_str())
            .collect::<Vec<_>>(),
        [
            "step-4:self_update",
            "step-5:update_admin_policy",
            "step-6:barrier"
        ]
    );
    assert_eq!(trace.actions.len(), 2);
    assert!(trace.scenario_step_kinds().eq([
        tail[0].schedule.action_type.as_str(),
        tail[2].schedule.action_type.as_str()
    ]));
    assert!(
        matches!(&tail[1].step, cgka_conformance_simulator::ScenarioStep::UpdateAdminPolicy {client, admins, pending} if client == "alice" && admins == &["alice", "bob"] && pending == "admin-change")
    );
}
