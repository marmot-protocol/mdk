use std::collections::BTreeSet;

use cgka_conformance_simulator::mutation_adequacy::{
    SemanticMutation, run_all_mutation_sentinels, run_mutation_sentinel,
};

#[tokio::test]
async fn every_targeted_semantic_mutation_is_killed() {
    let results = run_all_mutation_sentinels().await;
    assert_eq!(results.len(), SemanticMutation::ALL.len());
    for result in results {
        assert!(
            result.killed(),
            "mutation {} survived with observation {:?}",
            result.mutation.id(),
            result.baseline_observation
        );
    }
}

#[tokio::test]
async fn every_sentinel_starts_from_expected_baseline_observation() {
    let expected = [
        (SemanticMutation::SelectorComparisonOrder, "witnessed"),
        (SemanticMutation::WitnessSenderEpochDeduplication, "deeper"),
        (SemanticMutation::AppWitnessAdmissionRemoval, "witnessed"),
        (SemanticMutation::CutoffBoundaryAdmission, "exact-boundary"),
        (
            SemanticMutation::FrozenMemberPersistence,
            "phase:Frozen:durable:Some(2):staged:Some(2)",
        ),
        (
            SemanticMutation::SchedulerDeadlineRearm,
            "phase:Collecting:frozen:None",
        ),
        (SemanticMutation::PublicationAcknowledgement, "pending:1->0"),
    ];
    assert_eq!(expected.len(), SemanticMutation::ALL.len());
    for (mutation, baseline) in expected {
        assert_eq!(
            run_mutation_sentinel(mutation).await.baseline_observation,
            baseline,
            "{mutation:?}"
        );
    }
}

#[test]
fn mutation_matrix_has_exactly_one_row_per_executable_mutant() {
    let matrix = include_str!("../../MUTATION_MATRIX.md");
    let ids: BTreeSet<&str> = SemanticMutation::ALL
        .iter()
        .map(|mutation| mutation.id())
        .collect();
    for id in &ids {
        assert_eq!(
            matrix.matches(&format!("`{id}`")).count(),
            1,
            "matrix must contain exactly one row for {id}"
        );
    }
    assert_eq!(matrix.matches("| `").count(), ids.len());
}
