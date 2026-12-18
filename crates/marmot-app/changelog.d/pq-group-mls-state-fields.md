### Breaking changes

- Added `AppGroupMlsState.ciphersuite` (`u16`) and `AppGroupMlsState.leaf_count` (`u32`) so callers and conformance harnesses can inspect a group's active MLS ciphersuite and total device leaf count alongside its deduplicated account `member_count`.
