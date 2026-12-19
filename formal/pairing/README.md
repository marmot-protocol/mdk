# Device-pairing authentication model

`device_pairing_v1.spthy` describes the symbolic security boundary between
code comparison, the ordered confirmations, indirect MLS Welcome key-package
binding, device-roster key binding (`marmot#521`), `0x0020` link-profile
enforcement (`marmot#565`), cross-group KeyPackage reservation (`D41`), and
`kind 478` account post-quantum seed handoff (`linked_by` chain, `mdk#4174`).
It is separate from the convergence model in
[`../tamarin`](../tamarin/): that model starts with already-validated input.
Temporal linking, Welcome deadlines, quarantine, durable cancel markers,
`SEED_HOLD_SECS` finite-hold release, restart, and progress properties belong
to `DeviceLinking.tla` under [`../liveness`](../liveness/), not this theory.

The protocol source is Marmot's
[`features/device-pairing.md`](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-pairing.md),
[`features/device-group.md`](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-group.md),
and device-roster key binding (`marmot#521`). The model introduces no protocol
behavior or wire format.

## Claims and attacker

The attacker reads, changes, delays, replays and injects all network traffic.
This includes the capabilities of an account-key holder: the account's gift
wrapping is deliberately not treated as authentication between devices. The
attacker can choose its own DH exponents, HPKE-sealed joiner secrets for known
public KeyPackages, and signing keys, and can construct validly signed Welcomes
under those keys, including under the confirmed group id or for other groups.
Honest device-local ephemeral, KeyPackage init, and MLS leaf-signing secrets
are not compromised.

The theory uses one configured account, unbounded fresh honest role instances
and Tamarin's built-in DH, hash, signing, and asymmetric-encryption
(`aenc`/`adec`) theories. HKDF, HMAC, the MLS confirmation tag, and
`ML-DSA-44` seed-to-public-key derivation (`kdf/2`, `mac/2`, `confirm_tag/2`,
`pq_pk/1`) are public uninterpreted function symbols, while
`aenc(~joiner_secret, kp_init_pk)` and `aenc(account_seed, kp_init_pk)` model
asymmetric sealing so only the holder of `~kp_init` can decrypt while anyone
may encrypt to known inputs. Honest device-local
ephemeral, KeyPackage init, MLS leaf-signing, and founder-originated account
ML-DSA-44 seed secrets are not compromised. Multiple honest existing identities
may share a device-group id with distinct leaf-signing keys, and an honest new
device keeps a persistent slot and MLS leaf-signing key across multiple pairing
sessions (including moving from a first device group into a second device
group).
Each role independently derives its SAS term from the shared secret, session,
account, KeyPackageRef, approver slot and both public keys. `CodeCompare` checks
equality of those actual derived terms. It does not assume equality of the
desired confirmed group or Welcome signer; those are learned later from the
authenticated existing-device confirmation.

This is an ideal comparison assumption. The real seven-emoji code has only
42 bits. The theory neither proves the one-in-2^42 guessing bound nor models
truncation collisions, repeated guessing budgets, human comparison mistakes
or a compromised display. It also does not verify X25519, HKDF, HMAC, HPKE,
constant-time code, MLS cryptography or parsing of bytes.

| Lemma | Contract |
| --- | --- |
| `pairing_successful_link_and_welcome` | A complete honest exchange and Welcome admission are reachable. |
| `pairing_distinct_honest_approvers_share_a_group` | Two distinct honest devices can approve separate links into the same group. |
| `pairing_same_session_mismatched_codes_reachable` | Substituted network keys can produce different codes for the same session. |
| `pairing_other_sender_welcome_then_real_one_reachable` | A valid attacker-signed same-id Welcome can be rejected before the real one joins. |
| `pairing_unbound_roster_welcome_rejected_then_real_one_reachable` | A confirmed-sender Welcome whose roster binds the new device's slot/ref to another key is rejected before the real one joins. |
| `pairing_missing_link_profile_welcome_rejected_then_real_one_reachable` | A confirmed-sender bound-roster `0x0020` Welcome lacking required `0x8011` and/or `0x800d` (`marmot#565`) is rejected without consuming `ReservedKeyPackage`, and the real link-profile Welcome still joins. |
| `pairing_pq_seed_handoff_reachable` | Honest `kind 478` account PQ seed handoff from the authenticated `linked_by` approver after Welcome admission is reachable. |
| `pairing_move_into_second_device_group_reachable` | One honest new-device identity can complete Welcome admission into a first device group and subsequently initiate a fresh pairing that reaches an authenticated existing-device confirmation into a second device group. |
| `pairing_withdrawn_kp_can_join_other_group_reachable` | A KeyPackage released by withdrawing a waiting link can subsequently join another group. |
| `pairing_new_confirmation_follows_existing_confirmation` | A new-device confirmation has a prior matching existing-device confirmation. |
| `pairing_confirmed_group_and_sender_agree` | The existing confirmation verified by the new device agrees on session, account, publication event, KeyPackageRef, approver slot, group and signer. |
| `pairing_existing_link_requires_new_confirmation` | An existing device establishes the matching link only after the new device sends its confirmation. |
| `pairing_welcome_sender_matches_confirmation` | The expected-sender guard holds on accepted Welcomes; the authenticated-link theorem below establishes the origin. |
| `pairing_welcome_requires_authenticated_existing_link` | Accepted Welcome evidence traces back to an established matching existing-device link. |
| `pairing_welcome_indirect_kp_binding` | Accepted Welcome joiner secrets and KeyPackage init keys trace back to a matching `ExistingWelcome` via HPKE decapsulation and `GroupInfo` `confirmation_tag` verification. |
| `pairing_welcome_binds_roster_key` | Accepted device-group Welcomes must trace back to a matching bound-roster `ExistingWelcomeSent` (never `ExistingWelcomeUnboundRoster`), enforcing `marmot#521` inline roster binding (`slot`, `KeyPackageRef`, and added leaf signature key). |
| `pairing_welcome_requires_pq_link_profile` | Accepted `0x0020` device-group Welcomes must carry `<'req_0x8011','req_0x800d'>` and trace back to `ExistingWelcomeWithLinkProfile` (never `ExistingWelcomeMissingLinkProfile`), enforcing `marmot#565` link-profile rules. |
| `pairing_pq_seed_requires_authenticated_linker` | Any `kind 478` account PQ seed accepted by a newly linked device traces back to the device group's `AccountPqSeedOrigin` and a `PqSeedSent` from its authenticated `linked_by` approver (never an unauthenticated attacker, non-`linked_by` sibling, or conflicting seed). |
| `pairing_pq_seed_secret` | The founder-originated account PQ seed never leaks to the Dolev-Yao network attacker (`not (Ex #k. K(seed) @k)`). |
| `pairing_d41_reserved_kp_blocks_other_group` | A confirmed link reserves its `KeyPackageRef` exclusively until `LinkWithdrawn` releases it (`D41`). |
| `pairing_withdrawn_link_rejects_welcome` | Once a waiting link is withdrawn (`LinkWithdrawn`), its device-group Welcome can no longer be accepted. |

The state space is not a bounded Rust execution. The symbolic rules permit
unbounded fresh role instances and attacker traffic. A completed all-traces
proof is about those rules under their assumptions, not arbitrary execution of
the Rust runtime. An incomplete or timed-out search establishes no property.

## Implementation correspondence

Correspondence was read at MDK `ef619c9b5b2e31cc69f7effdcffc877fa16f5a4d`.

| Modeled action or fact | Production owner | Existing implementation evidence |
| --- | --- | --- |
| `NewRequest`, `ExistingCheckReveal` | `marmot-pairing/src/sas.rs::commitment`; the two role state machines | `pairing_attack_substituted_reveal_key_fails_the_commitment`, `pairing_attack_swapped_key_package_ref_fails_the_commitment` |
| Independent code derivations and `CodeCompare` | `sas.rs::SharedSecret::code`, `sas_info`; actual user comparison is a host obligation | `pairing_attack_substituted_answer_key_shows_different_codes`, `pairing_attack_swapped_key_package_ref_changes_the_code`, independent `pairing-v1.json` vectors |
| `ExistingConfirm`, `NewVerifyAndConfirm` | `ExistingDevicePairing::confirm_link`; `NewDevicePairing::on_confirm`, `confirm_match`, `confirm_and_link`; `SharedSecret::mac`, `verify_mac` | `pairing_confirmations_go_in_a_fixed_order`, `pairing_attack_wrong_group_id_fails_the_confirmation`, `pairing_swapped_welcome_signer_fails_the_confirmation`, `pairing_attack_replayed_confirmation_from_another_session_fails` |
| `ExistingVerifyNewConfirm` | `ExistingDevicePairing::on_confirm` and `link_tracked` | `pairing_lost_existing_device_confirmation_adds_nothing`, `pairing_lost_new_device_confirmation_adds_nothing_and_drops_the_link` |
| `NewLink`, `ReservedKeyPackage`, `CancelWaitingLink`, `AcceptOtherGroupWelcome*` | `ConfirmedLink::allows_welcome_for`; `group_lifecycle.rs::do_join_welcome` D41 cross-group reservation and `withdraw_confirmed_device_link` | `a_waiting_links_key_package_joins_no_other_group`, `a_welcome_after_the_wait_or_a_withdrawal_is_refused` |
| `ExistingWelcome*`, `AcceptWelcome`, `RejectUnboundRosterWelcome`, `RejectMissingLinkProfileWelcome` | `group_lifecycle.rs::validate_welcome_device_group_expectation` / `do_join_welcome` (HPKE `JoinBuilder`, `GroupInfo` signature, `confirmation_tag`, `DeviceGroupWelcomeExpectation`, `marmot#521` inline roster binding, `marmot#565` `0x0020` link profile requiring `0x8011` and `0x800d`) and `roster_key_binding.rs` | `the_link_welcome_joins_and_consumes_its_expectation`, `a_welcome_from_another_leaf_is_refused_and_the_real_one_still_joins`, `a_welcome_by_another_key_package_of_the_device_is_refused`, `a_welcome_whose_roster_binds_the_new_device_elsewhere_is_refused`, `pq_device_group_welcome_requires_the_link_profile`, `a_rejection_after_confirm_stops_the_link_before_its_commit`, `receivers_hold_a_device_group_commit_to_key_binding` |
| `DeviceGroup` seed origin, `ExistingSendPqSeed`, `ExistingSendConflictingPqSeed`, `OtherSiblingSendPqSeed`, `NewAcceptPqSeed` | `crates/marmot-app/src/client/account_pq_seed.rs` (`try_account_pq_seed_upkeep`, `receive_account_pq_seed`, `adopt_account_pq_seed`, `holds_account_key`) | `a_linked_device_takes_the_account_key_and_peers_see_one_key`, `conflicting_and_malformed_seeds_are_refused`, `a_classical_device_group_never_carries_the_account_seed`, `a_seed_sent_while_the_linked_device_is_closed_is_taken_after_it_reopens` (`crates/marmot-app/src/tests/device_pairing/account_pq_seed.rs`) |
| `NewDevice` identity reuse across groups | `device_group_moves.rs` (`prepare_device_group_move`) + `marmot-pairing` new-device slot/leaf continuity | `a_move_welcome_joins_without_cutting_original_trust`, `a_move_keeps_old_trust_until_made_and_retries_its_atomic_cut_after_reopen` |

These named Rust tests execute production pairing, OpenMLS/storage, or app
seed-handoff paths. They are correspondence witnesses, not a mechanically
checked refinement between every Tamarin transition and Rust. The theory does
not run Rust.

The pairing crate has no storage or async suspension: a role call is modeled
as one transition. `CodeCompare` combines the two honest user approvals after
comparing independently derived codes; it does not claim to preserve the
timing of the taps relative to message receipt. `NewVerifyAndConfirm` combines
verification and sending, so their action facts share a timepoint. The runtime
must durably record the expected link before publishing that confirmation;
that crash boundary is not modeled here.

`!NewLink` is persistent historical evidence of an authenticated link, not a
model of a retained database row. Linear `KeyPackageToken`,
`ReservedKeyPackage`, and `ReleasedKeyPackage` enforce D41 one-shot KeyPackage
exclusivity across a waiting link, withdrawal, and ordinary non-reserved joins
(`AcceptOtherGroupWelcomeBeforeLink` and `AcceptOtherGroupWelcomeAfterWithdrawal`
allow any unauthenticated non-link Welcome referencing `ref`, proving D41 even
against minimal-prerequisite other-group Welcomes). `!PublishedKeyPackage` is
consulted at `ExistingWelcome` and `ExistingWelcomeUnboundRoster` rather than
during the DH/SAS steps so the confirmation handshake stays minimal.
Rejected Welcomes do not consume `ReservedKeyPackage`. `AcceptWelcome` models
indirect MLS `KeyPackageRef` binding explicitly: HPKE seals `joiner_secret` to
the KeyPackage's `kp_init_pk`, `GroupInfo` signs `confirmation_tag` over
`GroupContext` (carrying the added leaf and the `marmot#521` roster entry
binding `slot`, `KeyPackageRef`, and added leaf signature key), and
`confirmation_tag` derives from `joiner_secret`. It assumes OpenMLS enforces
that cryptographic linkage without modeling tree hashing or AEAD encryption.
Likewise, `NewAcceptPqSeed` models the case where the linker's `0x8011` device-group
leaf PQ public key is fixed at Welcome admission (`linker_pq_pk`); it does not model
a transitive linker rotating its leaf PQ key after approving a downstream link while
still awaiting its own upstream `kind 478` seed.
Rust also checks expiry/delivery deadlines (`#3708`), rewind-restore quarantine
(`#3281`/`#3395`), durable cancel markers (`#3946`), `awaited_by_a_link` reset
cutoff bypass, and Move trust-cut timing; `formal/liveness/DeviceLinking.tla`
and their implementation tests own those behaviors.

## Checking and sensitivity

Use the installed/pinned Tamarin toolchain used for the existing model; no
additional verifier or dependency is needed. The development compatibility
probe used Tamarin 1.12.0 and Maude 3.5.1.

```sh
just tamarin
```

This runs the existing convergence theory first, then this verifier's timeout
regression and pairing model/control gate. The same checks run in the existing
formal CI job. To select only the pairing theory and controls, run
`python3 formal/pairing/verify_pairing.py --out target/formal-pairing`.

The gate verifies every declared lemma on the baseline theory in one prover run,
then requires the named falsification for each control below. Two controls run
at a time by default. Set `--control-jobs` to 1 for a serial comparison or up
to 4 on larger hosts. Each budget starts when its worker runs the check.
The report follows inventory order regardless of completion order. The gate keeps
the original source untouched and writes synthetic mutant theories, prover
logs, command/timing/hash receipts and a report in a fresh timestamped output
directory. Compact named outcomes and hashes are also printed in the job log;
formal CI uploads the complete synthetic evidence even when a check fails.
A timeout, tool error, missing summary, omitted lemma, incomplete
proof or unexpected control result fails the gate. Default budgets are 900
seconds for the baseline theory run and 360 seconds per control; command-line
options may change those wall-time budgets, not the theory or proof domain.
On timeout the runner sends SIGTERM, waits at most two seconds, then escalates
to SIGKILL with a bounded reap wait. Its separate process-control regression
uses a synthetic prover that demonstrably ignores SIGTERM; a killed process
is never counted as proof. If even the final reap wait expires, the receipt
records `SIGKILL-unreaped` with no exit status and fails the check; it does not
claim that an unresponsive process has exited.

`pairing_confirmed_group_and_sender_agree`,
`pairing_existing_link_requires_new_confirmation`, and
`pairing_welcome_requires_pq_link_profile` are marked `reuse`; later
lemmas can use their conclusions. The gate requires all three lemmas' own proofs in
the baseline verification run, so they are not unchecked authentication
assumptions. The nine exists-trace
lemmas establish reachability and keep the safety antecedents from being the
only evidence. Tamarin may exit zero with an incomplete or falsified lemma;
successful process exit alone is not the gate.

Sensitivity checks mutate the symbolic model in isolated scratch files:

- Remove the Welcome sender from the existing confirmation's MAC value at
  both derivation/verification sites. A network rewrite of the advertised
  sender must falsify `pairing_confirmed_group_and_sender_agree`.
- Remove the expected-sender equality in `AcceptWelcome`. A valid
  attacker-signed Welcome must falsify both the guard-presence lemma
  `pairing_welcome_sender_matches_confirmation` and the substantive theorem
  `pairing_welcome_requires_authenticated_existing_link`, in separate selected
  runs of the same mutant.
- Allow `NewApproved` to send its confirmation before receiving and verifying
  the existing device's confirmation, using the matching honest identity's
  actual group and public signing key. This must falsify
  `pairing_new_confirmation_follows_existing_confirmation` because of the
  missing earlier event, rather than invented metadata. This mutant reads the
  identity fact's public projection and reveals no secret key.
- Remove the `confirmation_tag` equality in `AcceptWelcome`. A Welcome whose
  HPKE-sealed `joiner_secret` was replaced by an adversary secret while reusing
  a genuine signed `GroupInfo` must falsify `pairing_welcome_indirect_kp_binding`.
- Remove the `roster_tag_key == new_leaf_pk` equality in `AcceptWelcome`. A
  Welcome carrying an unbound roster entry from `ExistingWelcomeUnboundRoster`
  must falsify `pairing_welcome_binds_roster_key`.
- Remove the `req_v3 == 'req_0x8011'` equality in `AcceptWelcome`
  (`omit-pq-link-profile-v3`). A Welcome from
  `ExistingWelcomeMissingLinkProfile` omitting `0x8011` must falsify
  `pairing_welcome_requires_pq_link_profile`.
- Remove the `req_devices == 'req_0x800d'` equality in `AcceptWelcome`
  (`omit-pq-link-profile-devices`). A Welcome from
  `ExistingWelcomeMissingLinkProfile` omitting `0x800d` must falsify
  `pairing_welcome_requires_pq_link_profile`.
- Remove the `msg_sender_pk == expected_linker_key` equality in
  `NewAcceptPqSeed` (`omit-pq-seed-linker-sender-check`). A `kind 478` seed
  signed by another existing device in the same group (`OtherSiblingSendPqSeed`,
  not `linked_by`) must falsify
  `pairing_pq_seed_requires_authenticated_linker`.
- Remove the `pq_pk(seed) == linker_pq_pk` equality in `NewAcceptPqSeed`
  (`omit-pq-seed-leaf-key-check`). A conflicting seed from
  `ExistingSendConflictingPqSeed` whose derived public key does not match the
  linker's `0x8011` leaf key must falsify
  `pairing_pq_seed_requires_authenticated_linker`.
- Strip MLS encryption, signature verification, and leaf-key checks in
  `NewAcceptPqSeed` (`accept-unauthenticated-pq-seed`). An unauthenticated
  attacker injecting a forged seed must falsify
  `pairing_pq_seed_requires_authenticated_linker`.
- Allow `AcceptOtherGroupWelcomeAfterWithdrawal` to consume
  `ReservedKeyPackage` instead of `ReleasedKeyPackage`. Another group's Welcome
  consuming a waiting link's reserved KeyPackage must falsify
  `pairing_d41_reserved_kp_blocks_other_group`.
- Emit a distinct `WithdrawnReservedKeyPackage` fact from `CancelWaitingLink`
  and add `AcceptWelcomeAfterWithdrawal` to accept a device-group Welcome from
  it (acyclic equivalent of leaving the expectation live after withdrawal
  without creating a `CancelWaitingLink` self-loop). Accepting a device-group
  Welcome after withdrawal must falsify
  `pairing_withdrawn_link_rejects_welcome`.

These twelve mutation types require thirteen named falsifications. The ordering
and confirmed-binding lemmas deliberately share the same authenticated input
in the baseline's atomic verification-and-confirmation rule; they are not
independent cryptographic arguments.

These are model mutations, not mutations of production Rust. The independent
runtime tests remain necessary. Preserve the exact model hash, tool versions,
individual lemma results, commands, time budgets and counterexamples with each
verification run; a previous result does not cover later model edits.
