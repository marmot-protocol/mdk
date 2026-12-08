### Breaking changes

- `InviteDeliveryProblemFfi` adds `ProofOfWorkRequired` (Swift `.proofOfWorkRequired`, Kotlin `PROOF_OF_WORK_REQUIRED`) for Welcomes refused by all answering inbox relays for NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive `switch` / `when` matches must handle it.
