### Breaking changes

- `RuntimePerformanceOperation` gains `ConversationPresentationIdentityHydration` and `ConversationPresentationRemaining` for conversation presentation phase latency diagnostics; exhaustive Rust matches on `RuntimePerformanceOperation` must add these two arms (`#1967`).

### Fixed

- Batch conversation window identity hydration in `nostr-directory` (`Directory::profile_summaries_for_account_ids_with_handles` / `DirectoryProfileSummary`) and `MarmotApp::conversation_window_presentation` so bounded windows issue `O(stores * ceil(ids / 900))` chunked profile-summary queries instead of per-identity follow/key-package/profile SQL fan-out, bound peak memory by discarding unused `extra` metadata per chunk, tolerate corrupt non-profile directory columns during presentation hydration, and record privacy-safe phase diagnostics (`#1967`).
