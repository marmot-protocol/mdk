### Breaking changes

- Added `lineage_hop_index: u32` (`#[serde(default)]`) to `storage_sqlite::TimelineMessageRecord` so `canonical_order_key()` preserves hop-shifted chronology when returned records stamp `group_id_hex` to the lineage head (`Part of #3976`).

### Added

- Extended SQLite timeline queries, window opening/anchor recovery, edits, reactions, poll tallies/vote pages, moderation removals/reports, agent items, cache rebuilds, post-stitch cross-hop reprojection (`reproject_stitched_chain_if_needed_tx`), and `account_projection` (`GROUP_STANDING_COLUMNS`, hidden stub suppression, visible `app_messages`, and insert-order continuity) to span stitched multi-hop `ReInit` lineage chains (`Part of #3976`).
