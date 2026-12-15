//! A test model of the Android keyring backend, for exercising how network
//! policy keys behave under its persistence rules without a device.
//!
//! The pinned `android-native-keyring-store` keeps each named store (vault) in
//! its own `SharedPreferences` file, `keyring-{name}`; the default store is
//! `keyring-default`, opened when the keyring is set up. A process loads a file
//! into memory the first time it opens it and from then on reads only that
//! copy. An edit changes the copy first, then `commit()` writes the whole copy
//! back to disk, replacing whatever other processes wrote to that file since
//! this one loaded it. The pinned backend ignores `commit()`'s result, so a
//! failed disk write still reports success; a patched backend returns it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use keyring_core::api::{CredentialApi, CredentialStoreApi};
use keyring_core::{Credential, CredentialStore, Entry, Error, Result};

type Values = HashMap<String, Vec<u8>>;

/// The vendor string of the pinned backend, which [`AndroidKeyringProcess`]
/// reports in [`CommitFailure::Ignored`] mode.
const PINNED_VENDOR: &str = "Android SharedPreferences/KeyStore, https://github.com/open-source-cooperative/android-native-keyring-store";

/// The file of the default store, which the keyring opens at setup.
const DEFAULT_FILE: &str = "keyring-default";

/// What a backend does when the disk write of `commit()` fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitFailure {
    /// Report success, as the pinned backend does.
    Ignored,
    /// Return an error, as a backend that propagates `commit()` would.
    Reported,
}

/// The `SharedPreferences` files every process shares, by file name.
#[derive(Debug, Default)]
pub struct AndroidKeyringDisk {
    files: Mutex<HashMap<String, Values>>,
    /// Commits to let through before the next one fails; `usize::MAX` means
    /// none fails.
    commits_before_failure: AtomicUsize,
}

impl AndroidKeyringDisk {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::default(),
            commits_before_failure: AtomicUsize::new(usize::MAX),
        })
    }

    /// Let `successes` commits through, then fail every later one until
    /// [`Self::heal`].
    pub fn fail_commits_after(&self, successes: usize) {
        self.commits_before_failure
            .store(successes, Ordering::SeqCst);
    }

    pub fn heal(&self) {
        self.commits_before_failure
            .store(usize::MAX, Ordering::SeqCst);
    }

    fn commit_succeeds(&self) -> bool {
        self.commits_before_failure
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| match left {
                0 => None,
                usize::MAX => Some(usize::MAX),
                left => Some(left - 1),
            })
            .is_ok()
    }

    fn files(&self) -> std::sync::MutexGuard<'_, HashMap<String, Values>> {
        self.files
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// One process's view of the keyring: each file as it was when the process
/// first opened it, plus its own edits.
#[derive(Debug)]
pub struct AndroidKeyringProcess {
    disk: Arc<AndroidKeyringDisk>,
    loaded: Mutex<HashMap<String, Arc<Mutex<Values>>>>,
    on_failure: CommitFailure,
}

/// The process whose keyring code under test runs in, set by [`run_in`].
static CURRENT: Mutex<Option<Arc<AndroidKeyringProcess>>> = Mutex::new(None);

/// Run keyring code in `process` from now on, as if this test process were
/// it: the default store and every named store open in its view.
pub fn run_in(process: &Arc<AndroidKeyringProcess>) {
    keyring_core::set_default_store(process.clone());
    *CURRENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(process.clone());
}

/// The process set by [`run_in`], if any.
#[must_use]
pub fn current() -> Option<Arc<AndroidKeyringProcess>> {
    CURRENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

impl AndroidKeyringProcess {
    /// Start a process. Setting up the keyring opens the default store, so
    /// its file is loaded as it is now.
    #[must_use]
    pub fn start(disk: &Arc<AndroidKeyringDisk>, on_failure: CommitFailure) -> Arc<Self> {
        let process = Arc::new(Self {
            disk: disk.clone(),
            loaded: Mutex::default(),
            on_failure,
        });
        process.file(DEFAULT_FILE);
        process
    }

    /// The named store `name`, in its own file, loaded when first opened.
    #[must_use]
    pub fn vault(self: &Arc<Self>, name: &str) -> Arc<CredentialStore> {
        let file = format!("keyring-{name}");
        self.file(&file);
        Arc::new(Vault {
            process: self.clone(),
            file,
        })
    }

    /// Whether this backend reports a commit that did not reach disk.
    #[must_use]
    pub fn confirms_persistence(&self) -> bool {
        self.on_failure == CommitFailure::Reported
    }

    fn file(&self, name: &str) -> Arc<Mutex<Values>> {
        self.loaded
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(name.to_owned())
            .or_insert_with(|| {
                Arc::new(Mutex::new(
                    self.disk.files().get(name).cloned().unwrap_or_default(),
                ))
            })
            .clone()
    }

    fn entry(&self, file: &str, service: &str, user: &str) -> Entry {
        Entry::new_with_credential(Arc::new(Cred {
            id: format!("{user}\u{0}{service}"),
            file: file.to_owned(),
            cache: self.file(file),
            disk: self.disk.clone(),
            on_failure: self.on_failure,
        }))
    }

    fn vendor(&self) -> String {
        match self.on_failure {
            CommitFailure::Ignored => PINNED_VENDOR.to_owned(),
            CommitFailure::Reported => {
                "Android SharedPreferences model with reported commits".into()
            }
        }
    }
}

#[derive(Debug)]
struct Vault {
    process: Arc<AndroidKeyringProcess>,
    file: String,
}

#[derive(Debug)]
struct Cred {
    id: String,
    file: String,
    cache: Arc<Mutex<Values>>,
    disk: Arc<AndroidKeyringDisk>,
    on_failure: CommitFailure,
}

impl Cred {
    fn cache(&self) -> std::sync::MutexGuard<'_, Values> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Edit this process's copy of the file, then write the whole copy back.
    fn commit(&self, edit: impl FnOnce(&mut Values)) -> Result<()> {
        let mut cache = self.cache();
        edit(&mut cache);
        if self.disk.commit_succeeds() {
            self.disk.files().insert(self.file.clone(), cache.clone());
            return Ok(());
        }
        match self.on_failure {
            CommitFailure::Ignored => Ok(()),
            CommitFailure::Reported => Err(Error::PlatformFailure("commit failed".into())),
        }
    }
}

impl CredentialApi for Cred {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        self.commit(|values| {
            values.insert(self.id.clone(), secret.to_vec());
        })
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        self.cache().get(&self.id).cloned().ok_or(Error::NoEntry)
    }

    fn delete_credential(&self) -> Result<()> {
        if !self.cache().contains_key(&self.id) {
            return Err(Error::NoEntry);
        }
        self.commit(|values| {
            values.remove(&self.id);
        })
    }

    fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        None
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl CredentialStoreApi for Vault {
    fn vendor(&self) -> String {
        self.process.vendor()
    }

    fn id(&self) -> String {
        self.file.clone()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> Result<Entry> {
        Ok(self.process.entry(&self.file, service, user))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The default store, in `keyring-default`.
impl CredentialStoreApi for AndroidKeyringProcess {
    fn vendor(&self) -> String {
        AndroidKeyringProcess::vendor(self)
    }

    fn id(&self) -> String {
        DEFAULT_FILE.into()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> Result<Entry> {
        Ok(self.entry(DEFAULT_FILE, service, user))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
