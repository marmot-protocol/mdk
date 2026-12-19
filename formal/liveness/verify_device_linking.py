#!/usr/bin/env python3
"""Run pinned TLC and require named model defects and reachability witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def build_cases(worktree: Path, model: str) -> list[tuple]:
    cases = [
        ('positive', model, (worktree / 'formal/liveness/DeviceLinking.fair.cfg').read_text(),
         'Model checking completed. No error has been found.', False),
        ('unfair', model, (worktree / 'formal/liveness/DeviceLinking.unfair.cfg').read_text(),
         'Temporal properties were violated.', True),
    ]
    mutations = [
        ('signer', ' /\\ signer = TargetSigner /\\ rosterState = "bound"', ' /\\ rosterState = "bound"', 'WelcomeBound'),
        ('fresh-ref', 'ref = s.expectedRef /\\ group = TargetGroup', 'group = TargetGroup', 'WelcomeBound'),
        ('roster', ' /\\ signer = TargetSigner /\\ rosterState = "bound"', ' /\\ signer = TargetSigner', 'WelcomeBound'),
        ('roster-key-binding', ' /\\ signer = TargetSigner /\\ rosterState = "bound"',
         ' /\\ signer = TargetSigner /\\ rosterState \\in {"unbound", "bound"}', 'WelcomeBound'),
        ('link-profile', ' /\\ signer = TargetSigner /\\ rosterState = "bound"',
         ' /\\ signer = TargetSigner /\\ rosterState \\in {"missing_link_profile", "bound"}', 'WelcomeBound'),
        ('private-kp-during-seed-hold',
         'IssuePrivateKp == /\\ Live /\\ s.trusted /\\ s.seedHold \\in {"adopted", "expired"}',
         'IssuePrivateKp == /\\ Live /\\ s.trusted /\\ s.seedHold \\in {"held", "adopted", "expired"}',
         'SeedHoldBlocksPrivateKp'),
        ('durable',
         "s.waiting /\\ s.expected /\\ ~s.cancel /\\ ~s.cancelMarker /\\ ~s.expired\n                     /\\ s' = [s EXCEPT !.newConfirmSent",
         "~s.cancel /\\ ~s.cancelMarker /\\ ~s.expired\n                     /\\ s' = [s EXCEPT !.newConfirmSent",
         'DurableBeforeNewConfirm'),
        ('order', 's.newTap /\\ s.verifiedExisting', 's.newTap', 'OrderedConfirm'),
        ('withdrawal',
         'linkExpected == ~s.cancelMarker /\\ ~s.quarantined /\\ ~cutoffBlocks\n                           /\\ ref \\notin (s.consumedByOther \\cup s.consumedByJoin)\n                           /\\ s.expected /\\ ~s.expired',
         'linkExpected == ~s.cancelMarker /\\ ~s.quarantined /\\ ~cutoffBlocks\n                           /\\ ref \\notin (s.consumedByOther \\cup s.consumedByJoin)\n                           /\\ ~s.expired',
         'AdmissionRequiresLiveExpectation'),
        ('d41-cross-group-steal',
         '    /\\ IF s.expected /\\ ~s.expired /\\ ref = s.expectedRef\n       THEN s\' = [s EXCEPT !.lastRefusal = "d41_reserved"]',
         '    /\\ IF FALSE\n       THEN s\' = [s EXCEPT !.lastRefusal = "d41_reserved"]',
         'D41CrossGroupReserved'),
        ('move-promotes-on-join',
         'PromoteTrust == /\\ Live /\\ s.mode = "first" /\\ s.joined',
         'PromoteTrust == /\\ Live /\\ s.joined',
         'MoveKeepsOriginalTrustUntilMade'),
        ('cancel-marker-lost-on-crash',
         "Crash == /\\ Live /\\ ~s.crashUsed\n         /\\ s' = [s EXCEPT !.crashed = TRUE, !.crashUsed = TRUE,\n             !.cancel = FALSE,",
         "Crash == /\\ Live /\\ ~s.crashUsed\n         /\\ s' = [s EXCEPT !.crashed = TRUE, !.crashUsed = TRUE,\n             !.cancel = FALSE, !.cancelMarker = FALSE,",
         'DurableCancelBlocksAdmission'),
        ('ingest-skips-cancel-reconcile',
         'linkExpected == ~s.cancelMarker /\\ ~s.quarantined /\\ ~cutoffBlocks',
         'linkExpected == ~s.quarantined /\\ ~cutoffBlocks',
         'DurableCancelBlocksAdmission'),
        ('quarantine-admits-welcome',
         'linkExpected == ~s.cancelMarker /\\ ~s.quarantined /\\ ~cutoffBlocks',
         'linkExpected == ~s.cancelMarker /\\ ~cutoffBlocks',
         'QuarantineBlocksWelcome'),
        ('welcome-released-past-deadline',
         'ReleaseWelcome(ref) == /\\ ref \\in s.confirmedAdds /\\ ref \\notin s.emitted\n                       /\\ ref \\notin s.welcomeExpired',
         'ReleaseWelcome(ref) == /\\ ref \\in s.confirmedAdds /\\ ref \\notin s.emitted',
         'NoWelcomeReleasedPastDeadline'),
        ('omit-reset-cutoff',
         '    /\\ LET cutoffBlocks == s.resetCutoff /\\ preCutoff\n'
         '       IN IF ~s.quarantined /\\ ~cutoffBlocks',
         '    /\\ LET cutoffBlocks == FALSE\n'
         '       IN IF ~s.quarantined /\\ ~cutoffBlocks',
         'ResetCutoffEnforced'),
    ]
    for name, old, new, prop in mutations:
        assert model.count(old) == 1, (name, model.count(old))
        config = 'SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT ' + prop + '\n'
        cases.append(('mutant-' + name, model.replace(old, new), config,
                      'Invariant ' + prop + ' is violated.', True))
    cross_action_mutations = [
        ('restart-resets-expiry',
         "s' = [s EXCEPT !.crashed = FALSE, !.quarantined = FALSE,",
         "s' = [s EXCEPT !.crashed = FALSE, !.quarantined = FALSE, !.expired = FALSE,",
         'AdmissionRespectsAttemptHistory'),
        ('restart-rearms-withdrawn',
         "s' = [s EXCEPT !.crashed = FALSE, !.quarantined = FALSE,",
         "s' = [s EXCEPT !.crashed = FALSE, !.quarantined = FALSE, !.expected = s.waiting,",
         'AdmissionRespectsAttemptHistory'),
        ('withdraw-keeps-expectation',
         "!.expected = FALSE,\n                                      !.cancelMarker = FALSE,\n                                      !.retired = TRUE",
         "!.expected = TRUE,\n                                      !.cancelMarker = FALSE,\n                                      !.retired = TRUE",
         'AdmissionRespectsAttemptHistory'),
        ('record-stale-ref',
         "RecordExpectation == /\\ Live /\\ s.phase = \"record\" /\\ s.mode = \"first\" /\\ s.waiting\n                     /\\ ~s.expected /\\ ~s.cancel /\\ ~s.cancelMarker /\\ ~s.expired\n                     /\\ s' = [s EXCEPT !.expected = TRUE, !.expectedRef = s.attempt,",
         "RecordExpectation == /\\ Live /\\ s.phase = \"record\" /\\ s.mode = \"first\" /\\ s.waiting\n                     /\\ ~s.expected /\\ ~s.cancel /\\ ~s.cancelMarker /\\ ~s.expired\n                     /\\ s' = [s EXCEPT !.expected = TRUE, !.expectedRef = 1,",
         'AdmissionRespectsAttemptHistory'),
    ]
    for name, old, new, prop in cross_action_mutations:
        assert model.count(old) == 1, (name, model.count(old))
        cases.append(('mutant-' + name, model.replace(old, new),
                      'SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT ' + prop + '\n',
                      'Invariant ' + prop + ' is violated.', True))
    cleanup_guard = 'CleanWaitingRow == /\\ Live /\\ s.waiting /\\ ~s.expected /\\ ~s.joined'
    assert model.count(cleanup_guard) == 1
    blocked_cleanup = model.replace(cleanup_guard, cleanup_guard.replace('~s.expected', 's.expected'))
    cases.append(('mutant-cleanup', blocked_cleanup,
                  (worktree / 'formal/liveness/DeviceLinking.fair.cfg').read_text(),
                  'Temporal properties were violated.', True))
    seed_hold_fairness = '            /\\ WF_vars(ExpireSeedHold)'
    assert model.count(seed_hold_fairness) == 1
    unbounded_seed_hold = model.replace(seed_hold_fairness, '')
    cases.append(('mutant-seed-hold-never-expires', unbounded_seed_hold,
                  'SPECIFICATION Spec\nCONSTANT FairRun = TRUE\nPROPERTY SeedHoldEventuallyReleases\n',
                  'Temporal properties were violated.', True))
    for name, prop in [('join', 'NoSuccessfulJoin'),
                       ('fresh-same-group', 'NoFreshSameGroupJoin'),
                       ('partial-record-crash', 'NoPartialRecordCrash'),
                       ('pending-old-peer-work', 'NoLateOldPeerWork'),
                       ('move-made', 'NoMoveMade'),
                       ('durable-cancel-crash', 'NoDurableCancelCrash'),
                       ('reset-cutoff-bypass', 'NoResetCutoffBypass'),
                       ('quarantine-restart-join', 'NoQuarantineRestartJoin'),
                       ('d41-refusal', 'NoD41Refusal'),
                       ('missing-link-profile-refusal', 'NoMissingLinkProfileRefusal'),
                       ('other-group-consume', 'NoOtherGroupConsume'),
                       ('post-cutoff-ordinary-join', 'NoPostCutoffOrdinaryJoin'),
                       ('seed-adopted', 'NoSeedAdopted'),
                       ('seed-hold-expired', 'NoSeedHoldExpired'),
                       ('private-kp-issued', 'NoPrivateKpIssued')]:
        cases.append(('witness-' + name, model,
                      'SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT ' + prop + '\n',
                      'Invariant ' + prop + ' is violated.', True))
    return cases


if __name__ == "__main__":
    run_suite(
        "DeviceLinking",
        "Check bounded linking safety, progress and sensitivity.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={"unfair", "mutant-cleanup", "mutant-seed-hold-never-expires"},
    )
