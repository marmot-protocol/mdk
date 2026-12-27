### Added

- Added `SqliteAccountStorage::set_storage_work_observer` (`StorageWorkSignal`, `StorageWorkObserver`) to emit coalesced post-commit wakeups outside SQLite locks whenever `attachment_worker_demand` rows are inserted/updated or `media_files` / `attachment_partial` rows are deleted, with zero notifications on rolled-back transactions or savepoints (`#2923`, `#3265`).
