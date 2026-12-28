//! Free-disk admission. The app supplies the policy (its configured reserve);
//! the store measures the volume and compares. There is no byte budget for
//! retained media: free disk is the only limit (mdk#2314).

use std::path::Path;

/// How much free space must remain on the volume after a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskPolicy {
    /// Bytes the account keeps free for everything else on the device.
    pub reserve_bytes: u64,
}

/// The outcome of an admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    /// Not enough room. `headroom` is the free space beyond the reserve the
    /// work needs: retry once the volume has that much plus the reserve.
    StorageFull {
        headroom: u64,
    },
}

impl DiskPolicy {
    /// Admits work that will still write `needed` bytes on a volume with
    /// `free` bytes available.
    pub fn admit(&self, free: u64, needed: u64) -> Admission {
        if free >= self.reserve_bytes.saturating_add(needed) {
            Admission::Admitted
        } else {
            Admission::StorageFull { headroom: needed }
        }
    }

    /// Bytes a download of a `body`-byte attachment still writes when
    /// `checkpointed` bytes of its wire checkpoint are already on disk: the
    /// rest of the checkpoint, then the store file published from it. Every
    /// download disk check uses this one rule, with `checkpointed` as large
    /// as the caller can vouch for. Never less than the store file.
    pub fn download_need(body: u64, checkpointed: u64) -> u64 {
        body.saturating_mul(2)
            .saturating_sub(checkpointed)
            .max(body)
    }

    /// Bytes sending a `body`-byte attachment writes locally: its staged
    /// file. The wire ciphertext streams to the server and is never stored.
    pub fn send_need(body: u64) -> u64 {
        body
    }

    /// Bytes a handoff copy of a `body`-byte attachment writes: the plaintext
    /// file the host borrows.
    pub fn handoff_need(body: u64) -> u64 {
        body
    }

    /// Bytes caching a `body`-byte avatar or group image writes: its whole
    /// store file, framing included.
    pub fn cache_need(body: u64) -> u64 {
        crate::format::file_bytes(body)
    }

    /// Bytes moving a `body`-byte legacy database body into the store
    /// writes: its whole store file, framing included. The database rows it
    /// came from are deleted afterwards, so they free nothing on the volume
    /// until compaction.
    pub fn migration_need(body: u64) -> u64 {
        crate::format::file_bytes(body)
    }

    /// The inverse of [`Self::download_need`]: the fewest checkpointed bytes
    /// with which a download of `body` bytes still writes at most
    /// `available`, or `None` when even a complete checkpoint leaves too
    /// little for the store file. The need falls as the checkpoint grows, so
    /// every larger checkpoint fits too. For filtering many downloads by one
    /// threshold, as readmission does.
    pub fn checkpoint_needed(body: u64, available: u64) -> Option<u64> {
        (available >= body).then(|| body.saturating_mul(2).saturating_sub(available))
    }
}

/// Bytes the caller can use on the volume holding `path`.
pub fn free_space(path: &Path) -> std::io::Result<u64> {
    Ok(fs_private::disk_space(path)?.available)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_keeps_the_reserve_free() {
        let policy = DiskPolicy { reserve_bytes: 40 };
        let needed = DiskPolicy::download_need(50, 0);
        assert_eq!(needed, 100);
        assert_eq!(policy.admit(140, needed), Admission::Admitted);
        assert_eq!(
            policy.admit(139, needed),
            Admission::StorageFull { headroom: 100 }
        );
    }

    #[test]
    fn the_checkpoint_threshold_is_exactly_the_need_inverted() {
        for body in [0, 1, 7, 50, 1 << 20] {
            for available in [0, 1, body / 2, body, body + 3, 2 * body, 3 * body] {
                for checkpointed in [0, 1, body / 3, body, 2 * body, 3 * body] {
                    let fits = DiskPolicy::download_need(body, checkpointed) <= available;
                    let threshold = DiskPolicy::checkpoint_needed(body, available);
                    assert_eq!(
                        fits,
                        threshold.is_some_and(|needed| checkpointed >= needed),
                        "body {body} available {available} checkpointed {checkpointed}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_migration_needs_its_whole_store_file() {
        assert_eq!(DiskPolicy::migration_need(0), crate::format::file_bytes(0));
        let body = 3 * 65_536 + 1;
        assert!(DiskPolicy::migration_need(body) > body);
        assert_eq!(
            DiskPolicy::migration_need(body),
            crate::format::file_bytes(body)
        );
    }

    #[test]
    fn a_saved_checkpoint_lowers_the_need_to_the_store_file() {
        assert_eq!(DiskPolicy::download_need(50, 20), 80);
        assert_eq!(DiskPolicy::download_need(50, 50), 50);
        assert_eq!(DiskPolicy::download_need(50, 1 << 40), 50);
    }

    #[test]
    fn send_handoff_and_cache_needs_match_their_contracts() {
        for body in [0, 1, 42, 3 * 65_536 + 1] {
            assert_eq!(DiskPolicy::send_need(body), body);
            assert_eq!(DiskPolicy::handoff_need(body), body);
            assert_eq!(
                DiskPolicy::cache_need(body),
                crate::format::file_bytes(body)
            );
        }
    }

    #[test]
    fn free_space_queries_the_underlying_volume_and_propagates_errors() {
        let dir = tempfile::tempdir().unwrap();
        let available = free_space(dir.path()).unwrap();
        assert!(available > 1);
        let err = free_space(&dir.path().join("does-not-exist")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
