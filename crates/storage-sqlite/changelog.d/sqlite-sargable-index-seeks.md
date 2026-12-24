### Fixed

- Split optional-filter `(?N IS NULL OR ...)` SQL predicates in `pending_application_authority_batch`, recovery re-check updates, single-route recovery coverage un-covers, and relay-scoped staged recovery usage so SQLite seeks existing primary-key and composite indexes instead of scanning unrelated rows.
