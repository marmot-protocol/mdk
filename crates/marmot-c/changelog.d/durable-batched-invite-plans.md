### Added

- Added `marmot_invite_members_with_plan`, `marmot_invite_plans`, `marmot_invite_plan`, `marmot_invite_members_with_plan_free`, `marmot_app_invite_plan_free`, `marmot_app_invite_plan_list_free`, and `MarmotInviteMembersWithPlanResult` / `MarmotAppInvitePlan*` C ABI types for durable SQLite-backed multi-batch invitations, while keeping `marmot_invite_members*` atomically single-Commit.
