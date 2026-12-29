### Breaking changes

- `cgka-traits`: a storage backend no longer implements `CapabilityStorage`, `ConvergencePolicyStorage`,
  `GroupStorage::delete_transport_group_route`, `MessageStorage::release_message_for_replay_without_stall_evidence`,
  `MessageStorage::delete_pending_application_events`, `DisbandCandidateStorage::disband_candidate`,
  `ConvergencePassStorage::list_convergence_passes` and
  `RatchetTreeCustodyStorage::condemn_group_ratchet_tree_blobs`. Only tests used them. `GroupStateImage` has no
  `convergence_policy` any more (mdk#5144).
- `cgka-engine`: `Engine::set_group_convergence_policy` is gone; the policy of `Engine::set_convergence_policy` holds
  for every group. Canonicalization no longer takes and returns the messages that wait to be sent: gone are
  `OutboundIntent`, the `outbound_intents` of `CanonicalizationInput`, `OpenMlsCanonicalizationBatch` and
  `canonicalize_stored_openmls_messages`, and `queued_outbound_intents` and `publishable_outbound_messages` in the
  result. So are the `CanonicalizationError` variants that nothing ever returned: `UnsupportedPolicy`,
  `MlsValidationFailed`, `OutboundIntentStale` and `StorageUnavailable` (mdk#5144).
