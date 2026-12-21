### Breaking changes

- `RuntimePerformanceOperation` gains `ConversationPresentationIdentityHydration` and `ConversationPresentationRemaining` for conversation presentation phase latency diagnostics; exhaustive Rust matches on `RuntimePerformanceOperation` must add these two arms (`#1967`).

### Fixed

- Batch conversation window identity hydration in `MarmotApp::conversation_window_presentation` using chunked per-store `O(stores * ceil(ids / 900))` profile-summary reads (`Directory::profile_summaries_for_account_ids_with_handles` / `DirectoryProfileSummary`) instead of per-identity directory entry lookups, eliminating `identities x stores` SQL fan-out, discarding unused `extra` profile metadata per chunk to bound peak memory, ensuring corrupt non-profile directory columns (follow tables, relay lists, key-package evidence) no longer fail conversation presentation hydration, and recording privacy-safe phase timing diagnostics (`#1967`).
