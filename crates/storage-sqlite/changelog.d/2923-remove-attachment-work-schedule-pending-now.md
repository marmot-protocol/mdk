### Breaking changes

- Removed the unused `AttachmentWorkSchedule::pending_now` field and its `attachment_worker_demand` subquery now that the account worker watchdog has been retired (`#2923`).
