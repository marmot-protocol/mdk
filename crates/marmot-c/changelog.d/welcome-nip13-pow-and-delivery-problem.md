### Breaking changes

- `MarmotInviteDeliveryProblem` adds `MARMOT_INVITE_DELIVERY_PROBLEM_PROOF_OF_WORK_REQUIRED` for Welcomes refused by all answering inbox relays for NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive C switches must handle it.
