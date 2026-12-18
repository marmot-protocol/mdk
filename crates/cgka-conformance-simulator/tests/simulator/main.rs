#[path = "../support/offline_catchup.rs"]
mod offline_catchup;

mod app_history_repair_diagnostic;
mod app_large_group;
mod app_recovery_expansion;
mod asymmetric_relay_release;
mod candidate_state_graph;
mod canonical_scenarios;
mod canonicalization_contract;
mod failure_capsules;
mod generated_policy_cases;
mod issue_494_admin_promote_delivery;
mod large_group_family;
mod membership_reentry_family;
mod node_protocol;
mod offline_catchup_family;
mod offline_catchup_regression;
mod openmls_replay_probe;
mod policy_case_tamarin_drift;
mod pq_pressure_and_chaos;
mod process_campaign_runner;
mod reinit;
mod report_runner;
mod scenario_ir;
mod sqlite_storage_modes;
mod stateful_generator;
mod vector_artifacts;
