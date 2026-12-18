### Added
- `MarmotAppRuntime::begin_nip46_onboarding`, `Marmot::begin_nip46_onboarding`, and `marmot_begin_nip46_onboarding` adopt a verified `Ready` MDK-owned NIP-46 session into MDK's durable interactive multi-step onboarding flow (`OnboardingSnapshot` / `AccountSetup`) without publishing relay lists or KeyPackages upfront, preserving full restart/suspend restoration (`restore_nip46_sessions` + `nip46_resume`), `cancel_onboarding` / `recover_onboarding` session teardown, and `WaitingForSigner` / `ReconnectSigner` error mapping across all signing steps.

### Changed
- External-signer unanswered/unavailable errors during interactive onboarding (including host external signers and NIP-46 sessions) now map to `WaitingForSigner` / `SignerUnavailable` with `ReconnectSigner` and `Retry` actions, and paused KeyPackage `WaitingForSigner` checkpoints with signer error findings no longer keep a background account worker running until retried.
