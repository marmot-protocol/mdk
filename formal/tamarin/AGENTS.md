# AGENTS.md - formal/tamarin

Agent map for the Tamarin proof directory. [`README.md`](README.md) explains what the model proves, the selector order,
and how lemmas map to Rust tests.

## Files

| Path | Owns |
| --- | --- |
| `distributed_convergence_v0.spthy` | Abstract convergence, lifecycle, delivery-order, and app-output lemmas. |
| `policy_cases.json` | Shared bounded policy cases used by Rust and Tamarin generation. |
| `Makefile` | `prove` (`prove-lemmas`, then `prove-controls`) and `interactive` targets used by the root `Justfile`. |
| `prove_tamarin.py` | Batch proof runner and narrow GHC RTS `<<loop>>` crash retry shared with `formal/pairing`. |
| `test_prove_tamarin.py` | Contract tests for `prove_tamarin.py` and `make prove-lemmas` retry boundaries. |
| `prover_check.py` | One prover run with a deadline, retry, and receipt, and the concurrent control runner. Shared with `formal/pairing`. |
| `test_prover_check.py` | Contract tests for the deadline and the crash-only retry. |
| `verify_convergence.py` | Negative controls: each weakens one rule and must falsify one lemma. |
| `test_verify_convergence.py` | Contract tests: controls match the model and README, slices only remove rules, and a surviving mutant fails `make prove`. |
| `README.md` | Human explanation of what the model proves and how proofs map to tests. |

Rust consumers: `crates/cgka-conformance-simulator/src/policy_cases.rs`, `src/bin/cgka-policy-casegen.rs`,
`tests/simulator/generated_policy_cases.rs`, and `tests/simulator/policy_case_tamarin_drift.rs` (generated `Init_Generated_Family_*` rules
and `generated_*_executable` lemmas must match the committed model).

## Rules

- Keep model scenario names aligned with Rust test or fixture names so grep connects model, unit/property test, and
  integration scenario.
- Model only the global convergence properties that need proof. Storage schema, parsing, and simple max-by-input
  behavior belong in Rust tests. Temporal/liveness claims belong in `formal/liveness` (TLA+), not here.
- When adding, removing, or renaming a lemma, update the README's Proof Inventory table: every lemma belongs to exactly
  one category.
- When adding a safety lemma or a guard, check that deleting the guard falsifies a lemma. If it does not, every scenario
  already satisfies the guard: add a scenario that violates it. Give a new lemma family a control in
  `verify_convergence.py` and a row in the README's Negative Controls table.
- When a control no longer matches the model, update its snippet to the new guard. Never drop the control to get green.
- Keep the README selector order in step with `crates/cgka-engine/src/convergence.rs`.
- If `policy_cases.json` changes, run `just policy-casegen` and
  `cargo nextest run -p cgka-conformance-simulator --test simulator -E 'test(/^generated_policy_cases::/) | test(/^policy_case_tamarin_drift::/)'`.
- If the `.spthy` file changes, run `just tamarin` (requires `tamarin-prover` on `PATH`; warnings fail the target).

## Boundaries

Tamarin proves the abstract design. Rust tests prove the implementation follows that design with real OpenMLS bytes,
storage, and engine state.
