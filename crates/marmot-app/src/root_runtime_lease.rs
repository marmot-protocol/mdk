//! Exclusive ownership of a production Marmot root across processes.
//!
//! SQLite WAL locking protects individual transactions. This lease protects the
//! larger stateful-runtime boundary: two independently hydrated Marmot runtimes
//! must not process and persist the same account root concurrently.

use std::io;
use std::path::{Path, PathBuf};

use crate::AppError;

/// Stable owner-only lock file kept at the Marmot root.
///
/// This file must never be unlinked or replaced while a runtime may hold it:
/// advisory locks attach to the inode, not the pathname.
pub const MARMOT_ROOT_RUNTIME_LOCK_FILE: &str = ".marmot-runtime.lock";

/// Prepared installation directory for hosts that coordinate runtime ownership.
/// The host must keep this directory in place while a runtime uses it.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct PreparedMarmotRoot(PathBuf);

impl PreparedMarmotRoot {
    pub fn prepare(path: &Path) -> Result<Self, AppError> {
        crate::network_policy::resolve_root(path).map(Self)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Install this root's saved policy, as the free
    /// [`crate::install_network_policy`] does. It takes the root's lease for
    /// the read, shared where the platform supports shared leases and
    /// exclusive elsewhere, so it runs alongside other shared holders such as
    /// CLI commands and the daemon, but fails with
    /// [`AppError::NetworkPolicyUnavailable`] while a client or a reset holds
    /// the root exclusively, before it installs anything.
    pub fn install_network_policy(&self) -> Result<(), AppError> {
        crate::network_policy::install_network_policy_on_prepared_root(self.as_path())
    }
}

/// Nonblocking ownership of one production Marmot root (exclusive by default).
///
/// The kernel releases the underlying advisory lock when this value is dropped
/// or the process exits, including abrupt iOS termination. `MarmotApp` keeps the
/// lease in an `Arc`, so every app/runtime clone must be gone before ownership
/// is released.
#[derive(Debug)]
pub struct MarmotRootRuntimeLease {
    #[cfg(any(unix, windows))]
    _lease: fs_private::PrivateExclusiveFileLease,
    #[cfg(not(any(unix, windows)))]
    _unsupported: (),
}

impl MarmotRootRuntimeLease {
    /// Try to acquire exclusive ownership of `root` without waiting.
    ///
    /// [`AppError::RuntimeBusy`] means another process/runtime owns the root and
    /// the caller should either retry later (foreground app) or take its
    /// bounded fallback path (notification extension). Other failures retain
    /// their I/O classification. A missing root is created owner-only; the mode
    /// of an existing externally managed root is preserved.
    pub fn try_acquire(root: impl AsRef<Path>) -> Result<Self, AppError> {
        Self::try_acquire_with(root.as_ref(), false)
    }

    /// Admit a CLI command or daemon without excluding other CLI operations.
    /// This does not coordinate sessions between CLI processes; it prevents
    /// overlap with an exclusive root operation such as a reset.
    #[cfg(unix)]
    pub fn try_acquire_shared(root: impl AsRef<Path>) -> Result<Self, AppError> {
        Self::try_acquire_with(root.as_ref(), true)
    }

    fn try_acquire_with(root: &Path, shared: bool) -> Result<Self, AppError> {
        #[cfg(not(unix))]
        let _ = shared;
        #[cfg(unix)]
        let prepared_root = fs_private::prepare_directory_path(
            root,
            fs_private::PRIVATE_DIR_MODE,
            fs_private::ExistingDirectoryMode::Preserve,
        )?;
        #[cfg(not(unix))]
        fs_private::create_dir_all_private(root)?;

        #[cfg(unix)]
        {
            let name = std::ffi::OsStr::new(MARMOT_ROOT_RUNTIME_LOCK_FILE);
            let lease = if shared {
                prepared_root.try_acquire_private_shared_file_lease(name)
            } else {
                prepared_root.try_acquire_private_exclusive_file_lease(name)
            };
            match lease {
                Ok(lease) => Ok(Self { _lease: lease }),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    Err(AppError::RuntimeBusy)
                }
                Err(error) => Err(AppError::Io(io::Error::new(
                    error.kind(),
                    format!("acquire Marmot root runtime lease: {error}"),
                ))),
            }
        }

        #[cfg(windows)]
        {
            let path = root.join(MARMOT_ROOT_RUNTIME_LOCK_FILE);
            match fs_private::try_acquire_private_exclusive_file_lease(&path) {
                Ok(lease) => Ok(Self { _lease: lease }),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    Err(AppError::RuntimeBusy)
                }
                Err(error) => Err(AppError::Io(io::Error::new(
                    error.kind(),
                    format!("acquire Marmot root runtime lease: {error}"),
                ))),
            }
        }

        #[cfg(not(any(unix, windows)))]
        {
            Err(AppError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "exclusive Marmot root ownership is unsupported on this platform",
            )))
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use crate::{MarmotApp, MarmotAppConfig};
    use marmot_account::AccountHome;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    #[test]
    fn root_lease_creates_a_private_root_and_lock_file() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("Marmot");

        let lease = MarmotRootRuntimeLease::try_acquire(&root).unwrap();

        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            fs_private::PRIVATE_DIR_MODE
        );
        assert_eq!(
            std::fs::metadata(root.join(MARMOT_ROOT_RUNTIME_LOCK_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            fs_private::PRIVATE_FILE_MODE
        );
        drop(lease);
    }

    #[cfg(unix)]
    #[test]
    fn root_lease_preserves_an_existing_shared_root_mode() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o750)).unwrap();

        let lease = MarmotRootRuntimeLease::try_acquire(root.path()).unwrap();

        let root_mode = std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(root_mode, 0o750);
        let lock_mode = std::fs::metadata(root.path().join(MARMOT_ROOT_RUNTIME_LOCK_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, fs_private::PRIVATE_FILE_MODE);
        drop(lease);
    }

    #[cfg(unix)]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixtures create files and directories under a temporary directory"
    )]
    fn root_lease_rejects_symlink_root_and_lock_file() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let target_root = parent.path().join("target-root");
        let linked_root = parent.path().join("linked-root");
        std::fs::create_dir(&target_root).unwrap();
        symlink(&target_root, &linked_root).unwrap();
        assert!(matches!(
            MarmotRootRuntimeLease::try_acquire(&linked_root),
            Err(AppError::Io(_))
        ));
        assert!(!target_root.join(MARMOT_ROOT_RUNTIME_LOCK_FILE).exists());

        let root = parent.path().join("real-root");
        std::fs::create_dir(&root).unwrap();
        let target_file = parent.path().join("target-file");
        std::fs::write(&target_file, b"unchanged").unwrap();
        std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&target_file, root.join(MARMOT_ROOT_RUNTIME_LOCK_FILE)).unwrap();
        assert!(matches!(
            MarmotRootRuntimeLease::try_acquire(&root),
            Err(AppError::Io(_))
        ));
        assert_eq!(std::fs::read(&target_file).unwrap(), b"unchanged");
        assert_eq!(
            std::fs::metadata(&target_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644,
            "symlink target mode must not be tightened"
        );
    }

    #[test]
    fn exclusive_root_app_clones_retain_ownership() {
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            root.path(),
            Vec::new(),
            AccountHome::open(root.path()),
            MarmotAppConfig::white_noise(),
        )
        .unwrap();
        let clone = app.clone();

        assert!(matches!(
            MarmotRootRuntimeLease::try_acquire(root.path()),
            Err(AppError::RuntimeBusy)
        ));
        drop(app);
        assert!(matches!(
            MarmotRootRuntimeLease::try_acquire(root.path()),
            Err(AppError::RuntimeBusy)
        ));

        drop(clone);
        drop(MarmotRootRuntimeLease::try_acquire(root.path()).unwrap());
    }

    #[test]
    fn reconcile_pending_credential_cleanups_runs_on_exclusive_app_open_and_skips_when_runtime_busy()
     {
        use marmot_account::{
            AccountHomeError, AccountHomeResult, AccountSecretStore, AccountSummary,
        };
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct TrackingSecretStore {
            keys: Mutex<HashMap<String, String>>,
            fail_remove: AtomicBool,
            remove_calls: AtomicUsize,
        }

        impl AccountSecretStore for TrackingSecretStore {
            fn has_secret_for_label(&self, _label: &str) -> AccountHomeResult<bool> {
                Ok(false)
            }

            fn has_secret_for_account_id(&self, account_id_hex: &str) -> AccountHomeResult<bool> {
                Ok(self.keys.lock().unwrap().contains_key(account_id_hex))
            }

            fn write_secret(
                &self,
                account: &AccountSummary,
                keys: &nostr::prelude::Keys,
            ) -> AccountHomeResult<()> {
                self.keys.lock().unwrap().insert(
                    account.account_id_hex.clone(),
                    keys.secret_key().to_secret_hex(),
                );
                Ok(())
            }

            fn load_secret(
                &self,
                account: &AccountSummary,
            ) -> AccountHomeResult<nostr::prelude::Keys> {
                let secret = self
                    .keys
                    .lock()
                    .unwrap()
                    .get(&account.account_id_hex)
                    .ok_or_else(|| {
                        AccountHomeError::SecretNotFound(account.account_id_hex.clone())
                    })?
                    .clone();
                nostr::prelude::Keys::parse(&secret).map_err(|_| AccountHomeError::InvalidSecretKey)
            }

            fn write_raw_secret(
                &self,
                account: &AccountSummary,
                secret: &[u8; 32],
            ) -> AccountHomeResult<()> {
                self.keys
                    .lock()
                    .unwrap()
                    .insert(account.account_id_hex.clone(), hex::encode(secret));
                Ok(())
            }

            fn load_raw_secret(
                &self,
                account: &AccountSummary,
            ) -> AccountHomeResult<zeroize::Zeroizing<[u8; 32]>> {
                let secret = self
                    .keys
                    .lock()
                    .unwrap()
                    .get(&account.account_id_hex)
                    .ok_or_else(|| {
                        AccountHomeError::SecretNotFound(account.account_id_hex.clone())
                    })?
                    .clone();
                let mut raw = zeroize::Zeroizing::new([0_u8; 32]);
                hex::decode_to_slice(secret.trim(), &mut *raw)
                    .map_err(|_| AccountHomeError::InvalidSecretKey)?;
                Ok(raw)
            }

            fn remove_secret(&self, account: &AccountSummary) -> AccountHomeResult<()> {
                self.remove_calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_remove.load(Ordering::SeqCst) {
                    return Err(AccountHomeError::SecretStore(
                        "injected removal failure".into(),
                    ));
                }
                self.keys.lock().unwrap().remove(&account.account_id_hex);
                Ok(())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let store = Arc::new(TrackingSecretStore::default());
        let home = AccountHome::open_with_secret_store(root.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let nsec = nostr::nips::nip19::ToBech32::to_bech32(keys.secret_key()).unwrap();
        let account = home.import_nostr_account(&nsec).unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&account.label),
            Err(AccountHomeError::SecretStore(_))
        ));
        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.store(0, Ordering::SeqCst);

        let cleanups_dir = root.path().join(".pending-credential-cleanups");
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 1);

        let owner = MarmotRootRuntimeLease::try_acquire(root.path()).unwrap();
        let busy = MarmotApp::try_with_relays_and_account_home_and_config(
            root.path(),
            Vec::new(),
            AccountHome::open_with_secret_store(root.path(), store.clone()),
            MarmotAppConfig::white_noise(),
        );
        assert!(matches!(busy, Err(AppError::RuntimeBusy)));
        assert_eq!(store.remove_calls.load(Ordering::SeqCst), 0);
        assert!(
            store
                .has_secret_for_account_id(&account.account_id_hex)
                .unwrap()
        );
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 1);
        drop(owner);

        // A mismatched unleased AccountHome must never be reconciled when a
        // different root is leased.
        let other_root = tempfile::tempdir().unwrap();
        let _other_app = MarmotApp::try_with_relays_and_account_home_and_config(
            other_root.path(),
            Vec::new(),
            AccountHome::open_with_secret_store(root.path(), store.clone()),
            MarmotAppConfig::white_noise(),
        )
        .unwrap();
        assert_eq!(store.remove_calls.load(Ordering::SeqCst), 0);
        assert!(
            store
                .has_secret_for_account_id(&account.account_id_hex)
                .unwrap()
        );
        drop(_other_app);

        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            root.path(),
            Vec::new(),
            AccountHome::open_with_secret_store(root.path(), store.clone()),
            MarmotAppConfig::white_noise(),
        )
        .unwrap();
        assert_eq!(store.remove_calls.load(Ordering::SeqCst), 1);
        assert!(
            !store
                .has_secret_for_account_id(&account.account_id_hex)
                .unwrap()
        );
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
        drop(app);
    }
}
