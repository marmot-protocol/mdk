### Breaking changes

- Added shared-root schema migration `0008_network_policy`. Opening a root applies it even when no proxy is configured. Older binaries refuse the migrated schema; schema downgrade is not supported.
