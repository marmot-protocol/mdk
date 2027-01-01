### Breaking changes

- Removed `SqliteAccountStorage::post_join_work_owed`; `marmot-app` was its only caller and now uses `SqliteAccountStorage::list_owed_post_join_group_ids` and `SqliteAccountStorage::group_has_owed_post_join` (external callers inspecting owed post-join work directly can use `MaintenanceStorage::group_maintenance` and `MaintenanceStorage::list_maintenance_obligations`, `#5329`).
