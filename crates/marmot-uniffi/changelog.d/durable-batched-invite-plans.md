### Added

- Added `Marmot::invite_members_with_plan`, `Marmot::invite_plans`, and `Marmot::invite_plan` alongside additive `InviteMembersWithPlanResultFfi`, `AppInvitePlanFfi`, `AppInvitePlanHoldReasonFfi`, and related plan inspection types for durable SQLite-backed multi-batch invitations, while keeping `Marmot::invite_members*` atomically single-Commit (`GroupCommitPending` when a durable plan is active).
