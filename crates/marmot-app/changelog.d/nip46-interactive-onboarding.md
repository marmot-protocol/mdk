### Added
- `MarmotAppRuntime::begin_nip46_onboarding(session, options)` adopts a verified `Ready` MDK-owned NIP-46 session into MDK's durable interactive onboarding flow (`OnboardingSnapshot` / `AccountSetup`), enforcing session ownership, `unlinked` and `local_signing` gating, rollback on failure, cold-restart restoration without starting the normal account worker before `snapshot.ready`, and `WaitingForSigner` (`SignerUnavailable` / `SignerRejected`) error mapping across signing steps.

### Changed
- External-signer unanswered/unavailable errors during interactive onboarding (for both NIP-46 and host external signers) now map to `WaitingForSigner` / `SignerUnavailable` with `ReconnectSigner` and `Retry` actions instead of `RetryableFailure`.

### Fixed
- `MarmotAppRuntime::nip46_resume` now returns an already-restored live NIP-46 session without blocking behind an active foreground onboarding transaction, so hosts can retrieve the session handle mid-signing after a cold restart to inspect and service `auth_url` challenges while still serializing with session adoption and teardown.
- `AccountSetup::cancel_onboarding` and `AccountSetup::recover_onboarding` now finish active NIP-46 adoptions and erase local NIP-46 session credentials when signing out a NIP-46 account, so a cancelled or recovered sign-in does not leave an active pairing behind or block a subsequent sign-in.
- `SetupRecords::onboarding_worker_allowed` no longer admits normal account worker startup when `OnboardingStep::KeyPackage` is paused in `WaitingForSigner` with signer error findings (`SignerRejected` / `SignerUnavailable`), stopping any worker for such checkpoints until the user retries.
