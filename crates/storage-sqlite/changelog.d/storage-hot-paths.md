### Changed

- Reduce database-open migration queries, secret-buffer and checkpoint copies, and repeated work in chat lists, directory search, receipt cleanup, and timeline reads and rebuilds. Clean OpenMLS stores skip legacy-key probes while retaining legacy import and rollback compatibility.
