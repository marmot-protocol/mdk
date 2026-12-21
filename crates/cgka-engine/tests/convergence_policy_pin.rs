//! Default-build convergence policy pin proofs (mdk#970).
//!
//! This target deliberately runs without the `test-policy-overrides` feature,
//! proving that ordinary debug and release consumers both reject non-v1 policy:
//!
//! ```sh
//! just test-convergence-policy-pin
//! ```
//!
//! CI and `just fast-ci` / `just ci` invoke that recipe separately from the
//! feature-enabled integration-test matrix.

use cgka_engine::EngineBuilder;
use cgka_engine::canonicalization::CanonicalizationPolicy;
#[cfg(not(feature = "test-policy-overrides"))]
use cgka_engine::openmls_projection::OpenMlsProjectionError;
#[cfg(not(feature = "test-policy-overrides"))]
use cgka_traits::error::EngineError;
use storage_sqlite::SqliteAccountStorage;

mod support;
use support::{StubPeeler, pad32, proof_signer};

fn build_engine() -> cgka_engine::Engine<SqliteAccountStorage> {
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(pad32(b"pin-policy"))
        .account_identity_proof_signer(proof_signer(b"pin-policy"))
        .peeler(Box::new(StubPeeler))
        .build()
        .expect("pinned default engine builds")
}

#[test]
fn set_convergence_policy_accepts_pinned_v1_baseline() {
    let mut engine = build_engine();
    engine
        .set_convergence_policy(CanonicalizationPolicy::default())
        .expect("pinned v1 baseline must be accepted");
}

#[cfg(not(feature = "test-policy-overrides"))]
#[test]
fn default_build_set_convergence_policy_rejects_non_pinned() {
    let mut engine = build_engine();
    let err = engine
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect_err("normal builds must reject non-v1 policies");
    assert!(
        matches!(err, OpenMlsProjectionError::InvalidPolicy(_)),
        "expected InvalidPolicy, got {err:?}"
    );
}

#[cfg(not(feature = "test-policy-overrides"))]
#[test]
fn default_build_rejects_non_pinned_absolute_pass_cap() {
    let mut engine = build_engine();
    let err = engine
        .set_convergence_policy(CanonicalizationPolicy {
            max_convergence_pass_ms: 5_001,
            ..CanonicalizationPolicy::default()
        })
        .expect_err("normal builds must pin the absolute pass cap");
    assert!(matches!(err, OpenMlsProjectionError::InvalidPolicy(_)));
}

#[cfg(not(feature = "test-policy-overrides"))]
#[test]
fn default_build_builder_rejects_non_default_max_past_epochs() {
    let result = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(pad32(b"pin-policy-epochs"))
        .account_identity_proof_signer(proof_signer(b"pin-policy-epochs"))
        .peeler(Box::new(StubPeeler))
        .max_past_epochs(1)
        .build();
    match result {
        Err(EngineError::Other(reason)) => assert_eq!(
            reason,
            "max_past_epochs must equal the pinned v1 app-message window"
        ),

        Ok(_) => panic!("normal builds must pin max_past_epochs to v1"),
        Err(err) => panic!("expected EngineError::Other, got {err:?}"),
    }
}
