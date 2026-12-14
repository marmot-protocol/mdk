### Added
- `MarmotAppRuntime::begin_nip46_onboarding(session, options)` adopts a verified `Ready` MDK-owned NIP-46 session into MDK's durable interactive onboarding flow (`OnboardingSnapshot` / `AccountSetup`), enforcing session ownership, `unlinked` and `local_signing` gating, rollback on failure, cold-restart restoration without starting the normal account worker before `snapshot.ready`, and `Nip46Error` mapping to `WaitingForSigner` (`SignerUnavailable` / `SignerRejected`) across signing steps.

### Fixed
- `AccountSetup::cancel_onboarding` and `AccountSetup::recover_onboarding` now finish active NIP-46 adoptions and erase local NIP-46 session credentials when signing out a NIP-46 account, so a cancelled or recovered sign-in does not leave an active pairing behind or block a subsequent sign-in.
- `SetupRecords::onboarding_worker_allowed` no longer admits normal account worker startup when `OnboardingStep::KeyPackage` is paused in `WaitingForSigner` with signer error findings (`SignerRejected` / `SignerUnavailable`).
