### Breaking changes

- `cgka-engine`: canonicalization takes finished branches only. `CanonicalizationInput` has `candidates`, a list of
  `MaterializedCandidate`, in place of `candidate_branches`, and `canonicalize` replaces
  `canonicalize_with_materialized_candidates`. `PeeledMessageKind::Commit` is gone: a commit reaches the decision as
  part of the branch it leads to, and is dropped with a branch that is too old even when no other one wins (mdk#5144).
