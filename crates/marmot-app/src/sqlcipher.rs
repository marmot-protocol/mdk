//! SQLCipher key derivation, salt persistence, and legacy-database migration.
//!
//! This module owns the security-critical key-material derivation for the
//! per-account-device SQLCipher databases: stable per-database salts, the HKDF
//! v2 key derivation, the legacy (v1) key derivation kept for migration, the
//! crash-safe salt-write/rekey sequence, and recovery for interrupted or
//! pre-fix bricked migrations.
//!
//! HKDF output is presented as a raw 256-bit SQLCipher key. Existing salted
//! passphrase databases are rekeyed once under a durable, versioned marker.
//! Recovery probes the raw key first, then the salted passphrase and legacy
//! key. Successful raw-key verdicts are cached in-process (mdk#1439); either
//! migration marker always forces recovery (mdk#568).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "app-performance-telemetry"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};
use zeroize::Zeroizing;

use crate::{AppError, MarmotApp};

mod open_lock;
pub(crate) use open_lock::{DatabaseOpenGuard, database_open_lock};

const SQLCIPHER_SALT_SUFFIX: &str = ".salt";
const SQLCIPHER_MIGRATION_MARKER_SUFFIX: &str = ".salt-migrating";
const SQLCIPHER_RAW_MARKER_SUFFIX: &str = ".raw-key-migrating";
const SQLCIPHER_RAW_MARKER_V1: &[u8] = b"raw-key-v1\n";
const SQLCIPHER_SALT_LEN: usize = 32;
/// Maximum bytes read from a SQLCipher salt file (64 hex chars plus optional
/// surrounding whitespace). Rejects oversized files without unbounded allocation.
const SQLCIPHER_SALT_MAX_FILE_BYTES: usize = 128;
const SQLCIPHER_KEY_LEN: usize = 32;

/// Bound on the in-process v2-open verdict cache. Three databases per account
/// (session, account projection, directory cache), so this covers ~85 accounts
/// per process; overflow evicts oldest-first and an evicted entry simply pays
/// one recovery probe on its next open. Tracked per the long-lived-state
/// discipline in `docs/marmot-architecture/runtime-state-bounds.md`.
const SQLCIPHER_V2_VERDICT_CACHE_CAPACITY: usize = 256;

/// Aggregate, privacy-safe counters for the opt-in app-performance export:
/// every run is a raw-key recovery probe and every skip uses a cached verdict.
/// Passphrase KDFs run only while upgrading old databases. Counts only, no keys.
#[cfg(any(test, feature = "app-performance-telemetry"))]
static SQLCIPHER_MIGRATION_PROBE_RUNS: AtomicU64 = AtomicU64::new(0);
#[cfg(any(test, feature = "app-performance-telemetry"))]
static SQLCIPHER_MIGRATION_PROBE_SKIPS: AtomicU64 = AtomicU64::new(0);

/// Process-local cache of probe verdicts: database file -> salt whose derived
/// raw v2 key was *observed* to open that database earlier in this process (a
/// successful probe, or a rekey this process performed). A verdict lets the
/// healthy steady-state path skip the second keyed open (mdk#1439).
///
/// Safety rules:
/// - A verdict is recorded only after the database at that path was observed
///   opening under the v2 key derived from that exact salt. Never on the
///   fresh-database path, where no database file has been observed yet.
/// - A durable migration marker always forces the probe, verdict or not: the
///   marker means a migration may have been interrupted, and those crash
///   windows must keep the mdk#568 self-heal.
/// - A cache miss, an invalidated entry, or any doubt means probe. Eviction
///   and removal-invalidation only ever cause an *extra* probe.
static SQLCIPHER_V2_VERDICTS: LazyLock<Mutex<SqlcipherV2VerdictCache>> =
    LazyLock::new(|| Mutex::new(SqlcipherV2VerdictCache::new()));

/// Aggregate probe run/skip counts since process start
/// `(runs, skips)`, exported via the app-performance telemetry snapshot.
#[cfg(any(test, feature = "app-performance-telemetry"))]
pub(crate) fn sqlcipher_migration_probe_counters() -> (u64, u64) {
    (
        SQLCIPHER_MIGRATION_PROBE_RUNS.load(Ordering::Relaxed),
        SQLCIPHER_MIGRATION_PROBE_SKIPS.load(Ordering::Relaxed),
    )
}

/// Counts one probe run or skip. The app-performance recorder gets the reader first, so no
/// snapshot misses a count.
#[cfg(any(test, feature = "app-performance-telemetry"))]
fn count_sqlcipher_migration_probe(counter: &AtomicU64) {
    marmot_observability::hand_in_sqlcipher_probe_counters(sqlcipher_migration_probe_counters);
    counter.fetch_add(1, Ordering::Relaxed);
}

struct SqlcipherV2VerdictCache {
    by_path: HashMap<PathBuf, [u8; SQLCIPHER_SALT_LEN]>,
    insertion_order: VecDeque<PathBuf>,
}

impl SqlcipherV2VerdictCache {
    fn new() -> Self {
        Self {
            by_path: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    fn contains(&self, db_path: &Path, salt: &[u8; SQLCIPHER_SALT_LEN]) -> bool {
        self.by_path.get(db_path) == Some(salt)
    }

    fn record(&mut self, db_path: PathBuf, salt: [u8; SQLCIPHER_SALT_LEN]) {
        if self.by_path.insert(db_path.clone(), salt).is_none() {
            self.insertion_order.push_back(db_path);
        }
        while self.by_path.len() > SQLCIPHER_V2_VERDICT_CACHE_CAPACITY {
            let Some(evicted) = self.insertion_order.pop_front() else {
                break;
            };
            self.by_path.remove(&evicted);
        }
    }

    fn invalidate(&mut self, db_path: &Path) {
        if self.by_path.remove(db_path).is_some() {
            self.insertion_order.retain(|path| path != db_path);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_path.len()
    }
}

/// Cache key for verdicts. Canonicalizing merges spellings of the same file
/// (e.g. symlinked roots such as `/var` vs `/private/var`); on any failure the
/// literal path is used, which can only split an entry into two — never merge
/// two different databases into one verdict.
fn sqlcipher_verdict_cache_key(db_path: &Path) -> PathBuf {
    fs::canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf())
}

fn lock_sqlcipher_v2_verdicts() -> std::sync::MutexGuard<'static, SqlcipherV2VerdictCache> {
    SQLCIPHER_V2_VERDICTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn sqlcipher_v2_verdict_cached(db_path: &Path, salt: &[u8; SQLCIPHER_SALT_LEN]) -> bool {
    lock_sqlcipher_v2_verdicts().contains(&sqlcipher_verdict_cache_key(db_path), salt)
}

fn sqlcipher_v2_verdict_record(db_path: &Path, salt: &[u8; SQLCIPHER_SALT_LEN]) {
    lock_sqlcipher_v2_verdicts().record(sqlcipher_verdict_cache_key(db_path), *salt);
}

fn sqlcipher_v2_verdict_invalidate(db_path: &Path) {
    lock_sqlcipher_v2_verdicts().invalidate(&sqlcipher_verdict_cache_key(db_path));
}

/// Test-only per-path count of recovery probes actually executed, so tests can
/// assert how often the full keyed probe open ran for one database regardless
/// of other tests sharing this process (the aggregate counters above are
/// process-global and would race under parallel test execution).
#[cfg(test)]
static PROBE_ATTEMPTS_BY_PATH: LazyLock<Mutex<HashMap<PathBuf, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
fn record_probe_attempt_for_test(db_path: &Path) {
    let mut attempts = PROBE_ATTEMPTS_BY_PATH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *attempts
        .entry(sqlcipher_verdict_cache_key(db_path))
        .or_insert(0) += 1;
}

#[cfg(test)]
fn probe_attempts_for_test(db_path: &Path) -> usize {
    PROBE_ATTEMPTS_BY_PATH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&sqlcipher_verdict_cache_key(db_path))
        .copied()
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SqlcipherDatabaseKind {
    Session,
    AccountProjection,
    DirectoryCache,
}

impl SqlcipherDatabaseKind {
    fn hkdf_info_label(self) -> &'static [u8] {
        match self {
            Self::Session => b"marmot-app/session-sqlcipher-key/v2",
            Self::AccountProjection => b"marmot-app/account-projection-sqlcipher-key/v2",
            Self::DirectoryCache => b"marmot-app/directory-cache-sqlcipher-key/v2",
        }
    }

    fn legacy_hash_label(self) -> &'static [u8] {
        match self {
            Self::Session | Self::AccountProjection => b"marmot-app-sqlcipher-key-v1",
            Self::DirectoryCache => b"marmot-app-directory-cache-sqlcipher-key-v1",
        }
    }
}

impl MarmotApp {
    pub(crate) fn sqlcipher_key_locked(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
        database: &DatabaseOpenGuard<'_>,
        kind: SqlcipherDatabaseKind,
    ) -> Result<SqlCipherKey, AppError> {
        let db_path = database.path;
        let salt = self.sqlcipher_salt(label, keys, db_path, kind)?;
        Ok(SqlCipherKey::raw(*derive_sqlcipher_key_material(
            label, keys, &salt, kind,
        )?))
    }

    pub(crate) fn external_sqlcipher_key(
        &self,
        label: &str,
        account_id_hex: &str,
        database: &DatabaseOpenGuard<'_>,
        kind: SqlcipherDatabaseKind,
    ) -> Result<SqlCipherKey, AppError> {
        let db_path = database.path;
        let allow_create = !self.account_storage_path(label).try_exists()?
            && !self.legacy_account_projection_path(label).try_exists()?
            && !self.directory_cache_path(label).try_exists()?;
        let mode = if allow_create {
            marmot_account::ExternalSecretMode::Create
        } else {
            marmot_account::ExternalSecretMode::Existing
        };
        let secret = self.account_home().external_database_secret(label, mode)?;
        let salt = self.external_sqlcipher_salt(db_path)?;
        let material =
            derive_external_sqlcipher_key_material(label, account_id_hex, &secret, &salt, kind)?;
        let raw_key = SqlCipherKey::raw(*material);
        if db_path.exists() {
            if !sqlcipher_raw_marker_path(db_path).exists()
                && sqlcipher_v2_verdict_cached(db_path, &salt)
            {
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                count_sqlcipher_migration_probe(&SQLCIPHER_MIGRATION_PROBE_SKIPS);
            } else {
                if !probe_raw_sqlcipher(db_path, &raw_key)? {
                    let passphrase = SqlCipherKey::new(hex::encode(&material))?;
                    rekey_legacy_sqlcipher_database(db_path, &passphrase, &raw_key)?;
                }
                clear_raw_sqlcipher_marker(db_path)?;
                sqlcipher_v2_verdict_record(db_path, &salt);
            }
        }
        Ok(raw_key)
    }

    #[cfg(test)]
    pub(crate) fn sqlcipher_key(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
        path: &Path,
        kind: SqlcipherDatabaseKind,
    ) -> Result<SqlCipherKey, AppError> {
        let lock = database_open_lock(path);
        self.sqlcipher_key_locked(label, keys, &lock.lock(), kind)
    }

    fn external_sqlcipher_salt(
        &self,
        db_path: &Path,
    ) -> Result<[u8; SQLCIPHER_SALT_LEN], AppError> {
        let salt_path = sqlcipher_salt_path(db_path);
        if salt_path.exists() {
            return read_sqlcipher_salt(&salt_path);
        }
        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        publish_or_read_sqlcipher_salt(&salt_path, &salt)
    }

    fn sqlcipher_salt(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
        db_path: &Path,
        kind: SqlcipherDatabaseKind,
    ) -> Result<[u8; SQLCIPHER_SALT_LEN], AppError> {
        let probe = self
            .inner
            .startup_diagnostics
            .observe(crate::NativeStartupStage::SaltRead);
        let result = self.sqlcipher_salt_observed(label, keys, db_path, kind, &probe);
        probe.finish(result.is_ok());
        result
    }
    fn sqlcipher_salt_observed(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
        db_path: &Path,
        kind: SqlcipherDatabaseKind,
        probe: &crate::startup_diagnostics::NativeStartupProbe,
    ) -> Result<[u8; SQLCIPHER_SALT_LEN], AppError> {
        let salt_path = sqlcipher_salt_path(db_path);
        let marker_path = sqlcipher_migration_marker_path(db_path);

        if salt_path.exists() {
            let salt = read_sqlcipher_salt(&salt_path)?;
            // The salt is durable, so the v2 key is reproducible. But an existing
            // on-disk database may not yet honor that key: a migration can have
            // been interrupted between making the salt durable and committing
            // `PRAGMA rekey`, leaving the database still legacy-keyed. There are
            // two shapes of this:
            //   * a marker is present — an interrupted migration started by the
            //     crash-safe path below, or
            //   * NO marker is present, but the database is still legacy-keyed —
            //     the pre-fix mdk#568 bricked state, where the salt was written
            //     before the rekey and the process crashed in between. No marker
            //     was written back then, so a marker check alone never recovers
            //     these already-bricked accounts.
            // Probe the raw key first; old salted passphrase and legacy keys
            // are attempted only when that probe fails.
            //
            // The probe must run whenever the migration marker exists or this
            // process has not yet established that this database opens under
            // the v2 key for this salt — those are the crash windows the mdk#568
            // self-heal exists for. Once a verdict has been established, the
            // healthy steady-state path skips the probe so a repeated open of
            // the same database avoids a second keyed open (mdk#1439).
            if db_path.exists() {
                if !marker_path.exists()
                    && !sqlcipher_raw_marker_path(db_path).exists()
                    && sqlcipher_v2_verdict_cached(db_path, &salt)
                {
                    #[cfg(any(test, feature = "app-performance-telemetry"))]
                    count_sqlcipher_migration_probe(&SQLCIPHER_MIGRATION_PROBE_SKIPS);
                } else {
                    let observation = self.inner.product_analytics.begin(
                        crate::ProductFamily::Storage,
                        "recovery",
                        crate::ProductUnit::Attempt,
                    );
                    probe.phase(crate::NativeStartupStage::RecoveryProbe);
                    let recovery =
                        finish_interrupted_sqlcipher_migration(label, keys, db_path, kind, &salt);
                    if let Some(observation) = observation {
                        observation.finish(match &recovery {
                            Ok(true) => "performed",
                            Ok(false) => "no_work_due",
                            Err(_) => "failure",
                        });
                    }
                    recovery?;
                    // Success means the database was just observed opening
                    // under the v2 key (the probe) or was just rekeyed to it.
                    sqlcipher_v2_verdict_record(db_path, &salt);
                }
            }
            let _ = fs::remove_file(&marker_path);
            return Ok(salt);
        }

        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        if db_path.exists() {
            // Legacy (v1-keyed) database present: migrate it to the salted v2
            // key. The ordering here is crash-safety critical:
            //   1. drop a durable migration marker,
            //   2. persist the salt atomically (so the v2 key is reproducible
            //      after a crash),
            //   3. rekey legacy -> v2,
            //   4. clear the marker.
            // A crash at any point before step 4 leaves the marker set, so the
            // next open runs recovery instead of deriving a v2 key the on-disk
            // database cannot honor.
            write_sqlcipher_migration_marker(&marker_path)?;
            // A publication failure leaves the marker for the next open's
            // recovery probe; never rekey with a salt we did not publish.
            write_sqlcipher_salt(&salt_path, &salt)?;
            let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(label, keys, kind))?;
            let new_key =
                SqlCipherKey::raw(*derive_sqlcipher_key_material(label, keys, &salt, kind)?);
            let observation = self.inner.product_analytics.begin(
                crate::ProductFamily::Storage,
                "recovery",
                crate::ProductUnit::Attempt,
            );
            probe.phase(crate::NativeStartupStage::RecoveryRekey);
            let rekey = rekey_legacy_sqlcipher_database(db_path, &legacy_key, &new_key);
            if let Some(observation) = observation {
                observation.finish(if rekey.is_ok() {
                    "performed"
                } else {
                    "failure"
                });
            }
            // Keep the durable salt and markers: even an error after a
            // committed rekey must leave the new key reproducible.
            rekey?;
            // The rekey committed: the database is now v2-keyed under this
            // salt, so later opens in this process can skip the probe.
            sqlcipher_v2_verdict_record(db_path, &salt);
            let _ = fs::remove_file(&marker_path);
        } else {
            // Fresh database: no rekey needed. Persist the salt atomically so a
            // crash mid-write cannot leave a truncated salt that bricks the
            // fresh database on the next open.
            return publish_or_read_sqlcipher_salt(&salt_path, &salt);
        }

        Ok(salt)
    }
}

fn sqlcipher_salt_path(db_path: &Path) -> PathBuf {
    let Some(file_name) = db_path.file_name() else {
        return db_path.with_extension("salt");
    };
    let mut salt_file_name = file_name.to_os_string();
    salt_file_name.push(SQLCIPHER_SALT_SUFFIX);
    db_path.with_file_name(salt_file_name)
}

fn sqlcipher_migration_marker_path(db_path: &Path) -> PathBuf {
    let Some(file_name) = db_path.file_name() else {
        return db_path.with_extension("salt-migrating");
    };
    let mut marker_file_name = file_name.to_os_string();
    marker_file_name.push(SQLCIPHER_MIGRATION_MARKER_SUFFIX);
    db_path.with_file_name(marker_file_name)
}

fn read_sqlcipher_salt(path: &Path) -> Result<[u8; SQLCIPHER_SALT_LEN], AppError> {
    let file = File::open(path)?;
    let mut raw = Vec::new();
    file.take((SQLCIPHER_SALT_MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > SQLCIPHER_SALT_MAX_FILE_BYTES {
        return Err(AppError::SqlcipherKeyDerivation(
            "SQLCipher salt file exceeds maximum size".to_owned(),
        ));
    }
    let raw = std::str::from_utf8(&raw).map_err(|_| {
        AppError::SqlcipherKeyDerivation("SQLCipher salt file is not valid UTF-8".to_owned())
    })?;
    let bytes = hex::decode(raw.trim())?;
    bytes
        .try_into()
        .map_err(|_| AppError::SqlcipherKeyDerivation("invalid SQLCipher salt length".to_owned()))
}

fn sqlcipher_raw_marker_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.file_name().unwrap_or_default().to_os_string();
    name.push(SQLCIPHER_RAW_MARKER_SUFFIX);
    db_path.with_file_name(name)
}

fn check_raw_sqlcipher_marker(db_path: &Path) -> Result<(), AppError> {
    match fs::read(sqlcipher_raw_marker_path(db_path)) {
        Ok(bytes) if bytes == SQLCIPHER_RAW_MARKER_V1 => Ok(()),
        Ok(_) => Err(AppError::SqlcipherKeyDerivation(
            "unsupported SQLCipher raw-key migration version".to_owned(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn sync_sqlcipher_directory(db_path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    if let Some(parent) = db_path.parent() {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

fn clear_raw_sqlcipher_marker(db_path: &Path) -> Result<(), AppError> {
    match fs::remove_file(sqlcipher_raw_marker_path(db_path)) {
        Ok(()) => sync_sqlcipher_directory(db_path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Publish complete private bytes without ever replacing existing key material.
/// The unique staging file is synced before publishing it; readers can
/// see either no destination or the complete file, never a partial salt/secret.
/// Android uses a per-destination lock and rename because app SELinux domains
/// forbid hard links. Other platforms retain atomic hard-link publication.
fn write_private_new(path: &Path, contents: &[u8]) -> Result<(), AppError> {
    #[cfg(target_os = "android")]
    let publish = fs_private::rename_noreplace_with_lock;
    #[cfg(not(target_os = "android"))]
    let publish = |source: &Path, destination: &Path| {
        fs::hard_link(source, destination)?;
        let _ = fs::remove_file(source);
        Ok(())
    };
    write_private_new_using(path, contents, publish)
}

// The publisher consumes the staging pathname on success. Never unlink it a
// second time: after rename (or unlink), another thread can reuse that name.
pub(crate) fn write_private_new_using(
    path: &Path,
    contents: &[u8],
    publish: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), AppError> {
    if let Some(parent) = path.parent()
        && !parent.is_dir()
    {
        // Do not chmod an existing host-managed directory (e.g. macOS's
        // protected temporary directory); only create missing private parents.
        fs_private::create_dir_all_private(parent)?;
    }
    let mut sequence = 0_u64;
    let (mut file, tmp_path) = loop {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".tmp.{}.{}", std::process::id(), sequence));
        sequence += 1;
        let tmp = path.with_file_name(name);
        match fs_private::create_new_private(&tmp) {
            Ok(file) => break (file, tmp),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };
    let result = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        // Every publisher must preserve the complete winning bytes. Android's
        // helper holds its file lock across the existence check and rename;
        // the database-open lock alone cannot protect account-shared secrets.
        publish(&tmp_path, path)
    })();
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_sqlcipher_salt(path: &Path, salt: &[u8; SQLCIPHER_SALT_LEN]) -> Result<(), AppError> {
    write_private_new(path, hex::encode(salt).as_bytes())
}

fn publish_or_read_sqlcipher_salt(
    path: &Path,
    salt: &[u8; SQLCIPHER_SALT_LEN],
) -> Result<[u8; SQLCIPHER_SALT_LEN], AppError> {
    match write_sqlcipher_salt(path, salt) {
        Ok(()) => Ok(*salt),
        Err(AppError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            read_sqlcipher_salt(path)
        }
        Err(error) => Err(error),
    }
}

fn write_sqlcipher_migration_marker(path: &Path) -> Result<(), AppError> {
    match write_private_new(path, b"migrating\n") {
        Err(AppError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

/// Recover either rekey generation. The durable salt reproduces both the raw
/// key and its former hex passphrase; pre-salt databases use the legacy key.
fn finish_interrupted_sqlcipher_migration(
    label: &str,
    keys: &nostr::prelude::Keys,
    db_path: &Path,
    kind: SqlcipherDatabaseKind,
    salt: &[u8; SQLCIPHER_SALT_LEN],
) -> Result<bool, AppError> {
    if !db_path.exists() {
        // No database to migrate (e.g. interrupted before the fresh-DB path even
        // created a file). The durable salt is authoritative for the next open.
        return Ok(false);
    }

    let material = derive_sqlcipher_key_material(label, keys, salt, kind)?;
    let new_key = SqlCipherKey::raw(*material);
    if probe_raw_sqlcipher(db_path, &new_key)? {
        clear_raw_sqlcipher_marker(db_path)?;
        return Ok(false);
    }

    let passphrase = SqlCipherKey::new(hex::encode(&material))?;
    let conn = Connection::open(db_path)?;
    if open_hardened_sqlcipher(&conn, &passphrase, SqlCipherHardening::cipher_only()).is_ok() {
        rekey_sqlcipher_connection(db_path, &conn, &new_key)?;
        return Ok(true);
    }
    drop(conn);

    let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(label, keys, kind))?;
    rekey_legacy_sqlcipher_database(db_path, &legacy_key, &new_key).map(|()| true)
}

fn probe_raw_sqlcipher(db_path: &Path, key: &SqlCipherKey) -> Result<bool, AppError> {
    check_raw_sqlcipher_marker(db_path)?;
    fs_private::ensure_private_db_files(db_path)?;
    let conn = Connection::open(db_path)?;
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    count_sqlcipher_migration_probe(&SQLCIPHER_MIGRATION_PROBE_RUNS);
    #[cfg(test)]
    record_probe_attempt_for_test(db_path);
    Ok(open_hardened_sqlcipher(&conn, key, SqlCipherHardening::cipher_only()).is_ok())
}

fn derive_sqlcipher_key_material(
    label: &str,
    keys: &nostr::prelude::Keys,
    salt: &[u8; SQLCIPHER_SALT_LEN],
    kind: SqlcipherDatabaseKind,
) -> Result<Zeroizing<[u8; SQLCIPHER_KEY_LEN]>, AppError> {
    // Both the account-secret copy and the derived key are wiped on drop.
    let secret = Zeroizing::new(keys.secret_key().to_secret_bytes());
    let hkdf = Hkdf::<Sha256>::new(Some(salt), secret.as_ref());
    let mut info = Vec::new();
    encode_hkdf_part(&mut info, b"marmot-app-sqlcipher-key");
    encode_hkdf_part(&mut info, kind.hkdf_info_label());
    encode_hkdf_part(&mut info, label.as_bytes());
    encode_hkdf_part(&mut info, keys.public_key().to_bytes().as_slice());
    let mut output = Zeroizing::new([0_u8; SQLCIPHER_KEY_LEN]);
    hkdf.expand(&info, output.as_mut())
        .map_err(|_| AppError::SqlcipherKeyDerivation("HKDF output length rejected".to_owned()))?;
    Ok(output)
}

fn derive_external_sqlcipher_key_material(
    label: &str,
    account_id_hex: &str,
    secret: &[u8; SQLCIPHER_KEY_LEN],
    salt: &[u8; SQLCIPHER_SALT_LEN],
    kind: SqlcipherDatabaseKind,
) -> Result<Zeroizing<[u8; SQLCIPHER_KEY_LEN]>, AppError> {
    let account_id = hex::decode(account_id_hex)?;
    let hkdf = Hkdf::<Sha256>::new(Some(salt), secret);
    let mut info = Vec::new();
    encode_hkdf_part(&mut info, b"marmot-app-external-signer-sqlcipher-key");
    encode_hkdf_part(&mut info, kind.hkdf_info_label());
    encode_hkdf_part(&mut info, label.as_bytes());
    encode_hkdf_part(&mut info, &account_id);
    let mut output = Zeroizing::new([0_u8; SQLCIPHER_KEY_LEN]);
    hkdf.expand(&info, output.as_mut())
        .map_err(|_| AppError::SqlcipherKeyDerivation("HKDF output length rejected".to_owned()))?;
    Ok(output)
}

fn legacy_sqlcipher_key_material(
    label: &str,
    keys: &nostr::prelude::Keys,
    kind: SqlcipherDatabaseKind,
) -> String {
    // Wipe the account-secret copy and the raw digest (the legacy DB key) on
    // drop; the returned hex string is moved straight into `SqlCipherKey`,
    // which zeroizes it.
    let mut hasher = Sha256::new();
    hasher.update(kind.legacy_hash_label());
    hasher.update(label.as_bytes());
    hasher.update(keys.public_key().to_bytes());
    hasher.update(Zeroizing::new(keys.secret_key().to_secret_bytes()));
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
    hex::encode(&digest)
}

fn encode_hkdf_part(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn rekey_legacy_sqlcipher_database(
    db_path: &Path,
    legacy_key: &SqlCipherKey,
    new_key: &SqlCipherKey,
) -> Result<(), AppError> {
    fs_private::ensure_private_db_files(db_path)?;
    let conn = Connection::open(db_path)?;
    // Enable cipher_memory_security before keying and pin cipher_compatibility
    // after keying, matching storage-sqlite, so the rekey open does not depend
    // on SQLCipher defaults and key material is wiped from the heap.
    open_hardened_sqlcipher(&conn, legacy_key, SqlCipherHardening::cipher_only())?;
    rekey_sqlcipher_connection(db_path, &conn, new_key)
}

fn rekey_sqlcipher_connection(
    db_path: &Path,
    conn: &Connection,
    new_key: &SqlCipherKey,
) -> Result<(), AppError> {
    check_raw_sqlcipher_marker(db_path)?;
    match write_private_new(&sqlcipher_raw_marker_path(db_path), SQLCIPHER_RAW_MARKER_V1) {
        Err(AppError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        result => result?,
    }
    sync_sqlcipher_directory(db_path)?;
    conn.pragma_update(None, "secure_delete", true)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "rekey", new_key.as_secret_str())?;
    // Reopen before clearing intent or recording a cached verdict. This
    // verification is not an interrupted-migration probe for telemetry.
    let verified = Connection::open(db_path)?;
    open_hardened_sqlcipher(&verified, new_key, SqlCipherHardening::cipher_only())?;
    clear_raw_sqlcipher_marker(db_path)
}

pub(crate) fn remove_sqlite_file_set(path: &Path) -> Result<(), AppError> {
    // The database file is going away: any cached verdict for it is stale.
    sqlcipher_v2_verdict_invalidate(path);
    for candidate in [
        path.to_path_buf(),
        PathBuf::from(format!("{}-wal", path.display())),
        PathBuf::from(format!("{}-shm", path.display())),
    ] {
        match fs::remove_file(candidate) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;

    use marmot_account::AccountHome;

    use crate::{MarmotApp, SESSION_DB_FILE};

    #[test]
    fn sqlcipher_keys_use_stable_per_database_salts() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let session_path = app.account_dir("alice").join(SESSION_DB_FILE);
        let projection_path = app.legacy_account_projection_path("alice");

        let session_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &session_path,
                SqlcipherDatabaseKind::Session,
            )
            .unwrap();
        let repeated_session_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &session_path,
                SqlcipherDatabaseKind::Session,
            )
            .unwrap();
        let projection_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        assert_eq!(
            session_key.as_secret_str(),
            repeated_session_key.as_secret_str()
        );
        assert_ne!(session_key.as_secret_str(), projection_key.as_secret_str());
        assert!(sqlcipher_salt_path(&session_path).exists());
        assert!(sqlcipher_salt_path(&projection_path).exists());
    }

    #[test]
    #[cfg(unix)]
    fn sqlcipher_salt_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let salt_path = dir.path().join("session.sqlite.salt");
        write_sqlcipher_salt(&salt_path, &[0x5a; SQLCIPHER_SALT_LEN]).unwrap();

        assert_eq!(
            std::fs::metadata(&salt_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "salt is key-derivation material and must be owner-only"
        );
    }

    #[test]
    #[cfg(unix)]
    fn leftover_permissive_salt_temp_file_does_not_leak_its_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let salt_path = dir.path().join("session.sqlite.salt");
        // A crash and pid reuse left the first staging candidate behind at
        // permissive permissions. Exclusive creation must skip this inode.
        let tmp_path = dir
            .path()
            .join(format!("session.sqlite.salt.tmp.{}.0", std::process::id()));
        std::fs::write(&tmp_path, b"stale").unwrap();
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_sqlcipher_salt(&salt_path, &[0x5a; SQLCIPHER_SALT_LEN]).unwrap();

        assert_eq!(std::fs::read(&tmp_path).unwrap(), b"stale");
        assert_eq!(
            read_sqlcipher_salt(&salt_path).unwrap(),
            [0x5a; SQLCIPHER_SALT_LEN]
        );
        assert_eq!(
            std::fs::metadata(&salt_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "final salt must be owner-only even when the temp inode pre-existed"
        );
    }

    #[test]
    fn sqlcipher_key_migrates_legacy_database_to_salted_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();
        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('kept');",
            )
            .unwrap();
        }

        let salted_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        assert!(sqlcipher_salt_path(&projection_path).exists());
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", salted_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");

        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", legacy_key.as_secret_str())
            .unwrap();
        assert!(
            conn.query_row("SELECT value FROM marker", [], |row| row
                .get::<_, String>(0))
                .is_err()
        );
    }

    #[test]
    fn sqlcipher_recovers_legacy_db_after_interrupted_migration() {
        // Simulate a crash that left the salt durable (so the v2 key is
        // reproducible) and the migration marker present, but the legacy DB was
        // never rekeyed (the `PRAGMA rekey` transaction rolled back). Before the
        // fix this bricked the account: the salt was present, the v2 key was
        // derived, and the still-legacy-keyed DB could not be opened. Recovery
        // must re-run the rekey and open cleanly.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        #[cfg(feature = "product-analytics-export")]
        let app = {
            let mut configured = app;
            configured.inner_mut().product_analytics =
                marmot_observability::test_product_collector();
            configured.set_usage_diagnostics_consent(true).unwrap();
            configured
        };
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();

        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('kept');",
            )
            .unwrap();
        }

        // Persist the v2 salt and drop the migration marker, mimicking the
        // crash window between salt-write and rekey-commit.
        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        write_sqlcipher_salt(&sqlcipher_salt_path(&projection_path), &salt).unwrap();
        write_sqlcipher_migration_marker(&sqlcipher_migration_marker_path(&projection_path))
            .unwrap();
        assert!(sqlcipher_migration_marker_path(&projection_path).exists());

        let recovered_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        // Marker cleared, data preserved, DB opens under the recovered v2 key.
        assert!(!sqlcipher_migration_marker_path(&projection_path).exists());
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", recovered_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");
        #[cfg(feature = "product-analytics-export")]
        {
            let rows = app.inner.product_analytics.test_payloads();
            assert!(
                rows.iter()
                    .any(|row| row["eventName"] == "mdk_storage_summary"
                        && row["props"]["operation"] == "recovery"
                        && row["props"]["outcome"] == "performed")
            );
            assert!(!serde_json::to_string(&rows).unwrap().contains("alice"));
        }
    }

    #[test]
    fn sqlcipher_recovery_idempotent_when_rekey_already_committed() {
        // The other crash window: the rekey committed (DB is already v2-keyed)
        // but the process died before clearing the marker. Recovery must detect
        // the DB already opens under the v2 key and simply clear the marker,
        // without attempting a legacy-key rekey that would fail.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();

        // Create a legacy DB and run a normal migration to a v2 key.
        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('kept');",
            )
            .unwrap();
        }
        let v2_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        // The DB is now v2-keyed. Re-introduce a stale marker as if the process
        // had died after committing the rekey but before removing it.
        write_sqlcipher_migration_marker(&sqlcipher_migration_marker_path(&projection_path))
            .unwrap();

        let recovered_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        assert_eq!(recovered_key.as_secret_str(), v2_key.as_secret_str());
        assert!(!sqlcipher_migration_marker_path(&projection_path).exists());
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", recovered_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");
    }

    #[test]
    fn sqlcipher_recovers_pre_fix_bricked_db_with_salt_present_no_marker() {
        // The pre-fix mdk#568 bricked state: the vulnerable code wrote the salt to
        // disk and then crashed before `PRAGMA rekey` committed, so the database
        // is still legacy-keyed. Crucially that code never wrote a migration
        // marker, so the salt-present branch sees `.salt` with NO `.salt-migrating`
        // sidecar. A marker-only recovery check would skip these accounts and
        // they would stay bricked forever. Opening must self-heal: probe the v2
        // key, find it fails, and re-run the legacy -> v2 rekey.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();

        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('kept');",
            )
            .unwrap();
        }

        // Persist the v2 salt but write NO migration marker, exactly as the
        // pre-fix vulnerable code did before crashing mid-rekey.
        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        write_sqlcipher_salt(&sqlcipher_salt_path(&projection_path), &salt).unwrap();
        assert!(sqlcipher_salt_path(&projection_path).exists());
        assert!(!sqlcipher_migration_marker_path(&projection_path).exists());

        let recovered_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();

        // The existing salt is kept as the v2 salt and the DB is rekeyed to it,
        // so data is preserved and the DB opens under the recovered v2 key.
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", recovered_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");

        // And the legacy key no longer opens it (the rekey really happened).
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", legacy_key.as_secret_str())
            .unwrap();
        assert!(
            conn.query_row("SELECT value FROM marker", [], |row| row
                .get::<_, String>(0))
                .is_err()
        );
    }

    #[test]
    fn sqlcipher_salt_written_atomically_with_no_temp_residue() {
        // A fresh-DB salt write must be atomic: the readable salt is exactly 64
        // hex chars (32 bytes) and no `.tmp` residue is left behind.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let session_path = app.account_dir("alice").join(SESSION_DB_FILE);

        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &session_path,
                SqlcipherDatabaseKind::Session,
            )
            .unwrap();

        let salt_path = sqlcipher_salt_path(&session_path);
        assert!(salt_path.exists());
        let raw = fs::read_to_string(&salt_path).unwrap();
        assert_eq!(raw.trim().len(), SQLCIPHER_SALT_LEN * 2);
        // read_sqlcipher_salt enforces the exact length; a truncated write would
        // fail here.
        read_sqlcipher_salt(&salt_path).unwrap();

        // No leftover temp files in the salt's directory.
        let salt_dir = salt_path.parent().unwrap();
        for entry in fs::read_dir(salt_dir).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            assert!(!name.contains(".tmp."), "unexpected temp residue: {name}");
        }
    }

    /// Write a durable v2 salt and create a database already keyed with the
    /// derived v2 key — the healthy steady state every open lands in once a
    /// database has been migrated or created fresh.
    fn create_healthy_v2_database(
        label: &str,
        keys: &nostr::prelude::Keys,
        db_path: &Path,
        kind: SqlcipherDatabaseKind,
    ) {
        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        write_sqlcipher_salt(&sqlcipher_salt_path(db_path), &salt).unwrap();
        let v2_key =
            SqlCipherKey::raw(*derive_sqlcipher_key_material(label, keys, &salt, kind).unwrap());
        let conn = Connection::open(db_path).unwrap();
        open_hardened_sqlcipher(&conn, &v2_key, SqlCipherHardening::cipher_only()).unwrap();
        conn.execute_batch(
            "CREATE TABLE marker (value TEXT NOT NULL);
             INSERT INTO marker (value) VALUES ('kept');",
        )
        .unwrap();
    }

    #[test]
    fn a_counted_probe_reaches_every_performance_snapshot() {
        // The counters are process-global atomics shared with every test in this process, so
        // compare a fresh recorder's snapshots around the counts instead of exact values.
        let snapshot = || crate::AppPerformanceTelemetry::default().snapshot();
        let before = snapshot();
        count_sqlcipher_migration_probe(&SQLCIPHER_MIGRATION_PROBE_RUNS);
        count_sqlcipher_migration_probe(&SQLCIPHER_MIGRATION_PROBE_SKIPS);
        let after = snapshot();
        assert!(after.sqlcipher_migration_probe_runs > before.sqlcipher_migration_probe_runs);
        assert!(after.sqlcipher_migration_probe_skips > before.sqlcipher_migration_probe_skips);
    }

    #[test]
    fn sqlcipher_probe_runs_at_most_once_for_healthy_v2_database_across_opens() {
        // mdk#1439 acceptance: a healthy v2-keyed database opened repeatedly in
        // one process runs the interrupted-migration raw-key probe at most once. The first
        // open establishes the verdict; later opens reuse it.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();
        create_healthy_v2_database(
            "alice",
            &keys,
            &projection_path,
            SqlcipherDatabaseKind::AccountProjection,
        );

        let first_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            1,
            "the first open of a database with no cached verdict must probe"
        );

        for _ in 0..3 {
            let key = app
                .sqlcipher_key(
                    "alice",
                    &keys,
                    &projection_path,
                    SqlcipherDatabaseKind::AccountProjection,
                )
                .unwrap();
            assert_eq!(key.as_secret_str(), first_key.as_secret_str());
        }
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            1,
            "steady-state reopens of the same database must skip the probe"
        );
    }

    #[test]
    fn sqlcipher_probe_reruns_whenever_migration_marker_is_present() {
        // mdk#1439 acceptance: a durable migration marker always forces the
        // recovery probe, even when a verdict for this database+salt is already
        // cached — the marker means a migration may have been interrupted, and
        // those crash windows keep the mdk#568 self-heal.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();
        create_healthy_v2_database(
            "alice",
            &keys,
            &projection_path,
            SqlcipherDatabaseKind::AccountProjection,
        );

        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(probe_attempts_for_test(&projection_path), 1);

        // Stale marker: the rekey committed but the process died before the
        // marker was cleared. The cached verdict must not suppress the probe.
        write_sqlcipher_migration_marker(&sqlcipher_migration_marker_path(&projection_path))
            .unwrap();
        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            2,
            "a marker-present open must re-run the recovery probe even with a cached verdict"
        );
        assert!(!sqlcipher_migration_marker_path(&projection_path).exists());

        // Marker cleared: the steady-state skip applies again.
        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(probe_attempts_for_test(&projection_path), 2);
    }

    #[test]
    fn sqlcipher_verdict_invalidation_forces_reprobe_after_file_set_removal() {
        // A cached verdict must never cause a legacy-keyed database to be
        // opened with the wrong assumption. Removing the database file set
        // invalidates the verdict, so when a legacy-keyed database later
        // appears at the same path (with the salt still durable), the probe
        // runs again and self-heals it.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();
        create_healthy_v2_database(
            "alice",
            &keys,
            &projection_path,
            SqlcipherDatabaseKind::AccountProjection,
        );

        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(probe_attempts_for_test(&projection_path), 1);

        // The database goes away (account/cache reset); the salt survives.
        remove_sqlite_file_set(&projection_path).unwrap();
        assert!(!projection_path.exists());

        // A legacy-keyed database appears at the same path.
        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('restored');",
            )
            .unwrap();
        }

        let recovered_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            2,
            "an invalidated verdict must force the probe again"
        );
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", recovered_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "restored");
    }

    #[test]
    fn sqlcipher_probe_runs_when_database_appears_after_salt_only_open() {
        // The fresh-database path (salt durable, no database file yet) must not
        // record a verdict: no database has been observed opening under the v2
        // key. If a legacy-keyed database then appears at that path, the probe
        // still runs and heals it.
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let projection_path = app.legacy_account_projection_path("alice");
        fs::create_dir_all(projection_path.parent().unwrap()).unwrap();
        let mut salt = [0_u8; SQLCIPHER_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        write_sqlcipher_salt(&sqlcipher_salt_path(&projection_path), &salt).unwrap();

        let _ = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            0,
            "no database file means no probe and no verdict"
        );

        let legacy_key = SqlCipherKey::new(legacy_sqlcipher_key_material(
            "alice",
            &keys,
            SqlcipherDatabaseKind::AccountProjection,
        ))
        .unwrap();
        {
            let conn = Connection::open(&projection_path).unwrap();
            conn.pragma_update(None, "key", legacy_key.as_secret_str())
                .unwrap();
            conn.execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker (value) VALUES ('appeared');",
            )
            .unwrap();
        }

        let recovered_key = app
            .sqlcipher_key(
                "alice",
                &keys,
                &projection_path,
                SqlcipherDatabaseKind::AccountProjection,
            )
            .unwrap();
        assert_eq!(
            probe_attempts_for_test(&projection_path),
            1,
            "a database never observed under the v2 key must be probed"
        );
        let conn = Connection::open(&projection_path).unwrap();
        conn.pragma_update(None, "key", recovered_key.as_secret_str())
            .unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "appeared");
    }

    #[test]
    fn sqlcipher_v2_verdict_cache_is_salt_scoped() {
        let mut cache = SqlcipherV2VerdictCache::new();
        let path = PathBuf::from("/tmp/mdk-verdict-cache-salt-scope.sqlite");
        let salt_a = [0xaa; SQLCIPHER_SALT_LEN];
        let salt_b = [0xbb; SQLCIPHER_SALT_LEN];

        cache.record(path.clone(), salt_a);
        assert!(cache.contains(&path, &salt_a));
        assert!(
            !cache.contains(&path, &salt_b),
            "a verdict for one salt must not vouch for another salt"
        );

        // A salt rotation replaces the verdict rather than stacking.
        cache.record(path.clone(), salt_b);
        assert!(!cache.contains(&path, &salt_a));
        assert!(cache.contains(&path, &salt_b));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn raw_rekey_and_downgrade() {
        // No marker, intent durable, and rekey committed before process death.
        for kind in [
            SqlcipherDatabaseKind::Session,
            SqlcipherDatabaseKind::AccountProjection,
            SqlcipherDatabaseKind::DirectoryCache,
        ] {
            for crash_window in 0..3 {
                let dir = tempfile::tempdir().unwrap();
                let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
                app.account_home().create_account("alice").unwrap();
                let keys = app.account_home().load_signing_keys("alice").unwrap();
                let path = dir.path().join("old.sqlite");
                let salt = [0x5a; SQLCIPHER_SALT_LEN];
                write_sqlcipher_salt(&sqlcipher_salt_path(&path), &salt).unwrap();
                let material = derive_sqlcipher_key_material("alice", &keys, &salt, kind).unwrap();
                let passphrase = SqlCipherKey::new(hex::encode(&material)).unwrap();
                let raw = SqlCipherKey::raw(*material);
                {
                    let conn = Connection::open(&path).unwrap();
                    open_hardened_sqlcipher(&conn, &passphrase, SqlCipherHardening::cipher_only())
                        .unwrap();
                    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
                    conn.execute_batch(
                        "CREATE TABLE marker (value TEXT NOT NULL);
                         INSERT INTO marker VALUES ('kept');",
                    )
                    .unwrap();
                    if crash_window != 0 {
                        write_private_new(
                            &sqlcipher_raw_marker_path(&path),
                            SQLCIPHER_RAW_MARKER_V1,
                        )
                        .unwrap();
                    }
                    if crash_window == 2 {
                        conn.pragma_update(None, "rekey", raw.as_secret_str())
                            .unwrap();
                    }
                }

                let recovered = app.sqlcipher_key("alice", &keys, &path, kind).unwrap();
                assert!(!sqlcipher_raw_marker_path(&path).exists());
                {
                    let conn = Connection::open(&path).unwrap();
                    open_hardened_sqlcipher(&conn, &recovered, SqlCipherHardening::cipher_only())
                        .unwrap();
                    let value: String = conn
                        .query_row("SELECT value FROM marker", [], |row| row.get(0))
                        .unwrap();
                    assert_eq!(value, "kept");
                    // Explicit offline downgrade: original hex passphrase, not x'...'.
                    conn.pragma_update(None, "synchronous", "FULL").unwrap();
                    conn.pragma_update(None, "rekey", passphrase.as_secret_str())
                        .unwrap();
                }
                let conn = Connection::open(&path).unwrap();
                open_hardened_sqlcipher(&conn, &passphrase, SqlCipherHardening::cipher_only())
                    .unwrap();
                let value: String = conn
                    .query_row("SELECT value FROM marker", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(value, "kept");
                drop(conn);
                let conn = Connection::open(&path).unwrap();
                assert!(
                    open_hardened_sqlcipher(&conn, &raw, SqlCipherHardening::cipher_only())
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn raw_marker_forces_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let path = dir.path().join("raw.sqlite");
        let kind = SqlcipherDatabaseKind::Session;
        create_healthy_v2_database("alice", &keys, &path, kind);
        app.sqlcipher_key("alice", &keys, &path, kind).unwrap();
        write_private_new(&sqlcipher_raw_marker_path(&path), SQLCIPHER_RAW_MARKER_V1).unwrap();
        app.sqlcipher_key("alice", &keys, &path, kind).unwrap();
        assert_eq!(probe_attempts_for_test(&path), 2);
        assert!(!sqlcipher_raw_marker_path(&path).exists());
        write_private_new(&sqlcipher_raw_marker_path(&path), b"raw-key-v99\n").unwrap();
        assert!(app.sqlcipher_key("alice", &keys, &path, kind).is_err());
        assert!(sqlcipher_raw_marker_path(&path).exists());
    }

    #[test]
    fn failed_rekey_keeps_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let path = dir.path().join("locked.sqlite");
        let kind = SqlcipherDatabaseKind::Session;
        let legacy =
            SqlCipherKey::new(legacy_sqlcipher_key_material("alice", &keys, kind)).unwrap();
        let blocker = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&blocker, &legacy, SqlCipherHardening::cipher_only()).unwrap();
        blocker
            .execute_batch(
                "CREATE TABLE marker (value TEXT NOT NULL);
             INSERT INTO marker VALUES ('kept');
             BEGIN IMMEDIATE;",
            )
            .unwrap();

        assert!(app.sqlcipher_key("alice", &keys, &path, kind).is_err());
        let salt = read_sqlcipher_salt(&sqlcipher_salt_path(&path)).unwrap();
        assert!(sqlcipher_migration_marker_path(&path).exists());
        assert!(sqlcipher_raw_marker_path(&path).exists());
        blocker.execute_batch("ROLLBACK").unwrap();
        drop(blocker);

        let recovered = app.sqlcipher_key("alice", &keys, &path, kind).unwrap();
        assert_eq!(
            read_sqlcipher_salt(&sqlcipher_salt_path(&path)).unwrap(),
            salt
        );
        assert!(!sqlcipher_migration_marker_path(&path).exists());
        assert!(!sqlcipher_raw_marker_path(&path).exists());
        let conn = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&conn, &recovered, SqlCipherHardening::cipher_only()).unwrap();
        let value: String = conn
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");
    }

    #[test]
    fn raw_rekey_wal_crash_recovers() {
        const CRASH_ROOT: &str = "MDK_SQLCIPHER_WAL_CRASH_ROOT";
        let kind = SqlcipherDatabaseKind::Session;
        if let Some(root) = std::env::var_os(CRASH_ROOT) {
            let root = PathBuf::from(root);
            let path = root.join("crashed.sqlite");
            let home = AccountHome::open(&root);
            let keys = home.load_signing_keys("alice").unwrap();
            let salt = read_sqlcipher_salt(&sqlcipher_salt_path(&path)).unwrap();
            let material = derive_sqlcipher_key_material("alice", &keys, &salt, kind).unwrap();
            let old_key = SqlCipherKey::new(hex::encode(&material)).unwrap();
            let conn = Connection::open(&path).unwrap();
            open_hardened_sqlcipher(&conn, &old_key, SqlCipherHardening::cipher_only()).unwrap();
            conn.execute_batch(
                "PRAGMA wal_autocheckpoint=0;
                 PRAGMA synchronous=FULL;
                 INSERT INTO marker VALUES ('wal-committed');",
            )
            .unwrap();
            write_private_new(&sqlcipher_raw_marker_path(&path), SQLCIPHER_RAW_MARKER_V1).unwrap();
            sync_sqlcipher_directory(&path).unwrap();
            conn.pragma_update(None, "rekey", SqlCipherKey::raw(*material).as_secret_str())
                .unwrap();
            // Skip SQLite's close-time checkpoint, leaving committed raw-key WAL
            // frames over the old-key main file, as after process death.
            std::process::exit(0);
        }

        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let path = dir.path().join("crashed.sqlite");
        let salt = [0x5a; SQLCIPHER_SALT_LEN];
        write_sqlcipher_salt(&sqlcipher_salt_path(&path), &salt).unwrap();
        let material = derive_sqlcipher_key_material("alice", &keys, &salt, kind).unwrap();
        let old_key = SqlCipherKey::new(hex::encode(&material)).unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            open_hardened_sqlcipher(&conn, &old_key, SqlCipherHardening::cipher_only()).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE marker (value TEXT NOT NULL);
                 INSERT INTO marker VALUES ('kept');",
            )
            .unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlcipher::tests::raw_rekey_wal_crash_recovers",
                "--nocapture",
            ])
            .env(CRASH_ROOT, dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(path.with_file_name("crashed.sqlite-wal").exists());
        assert!(sqlcipher_raw_marker_path(&path).exists());

        let recovered = app.sqlcipher_key("alice", &keys, &path, kind).unwrap();
        let conn = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&conn, &recovered, SqlCipherHardening::cipher_only()).unwrap();
        let values: String = conn
            .query_row(
                "SELECT group_concat(value, ',') FROM (SELECT value FROM marker ORDER BY rowid)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(values, "kept,wal-committed");
        let integrity: String = conn
            .pragma_query_value(None, "integrity_check", |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        assert!(!sqlcipher_raw_marker_path(&path).exists());
    }

    #[test]
    fn external_raw_rekey_recovers() {
        for crash_window in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
            let public_key = nostr::prelude::Keys::generate().public_key().to_hex();
            let account = app
                .account_home()
                .add_external_signer_account(&public_key)
                .unwrap();
            let path = app.account_storage_path(&account.label);
            let salt = app.external_sqlcipher_salt(&path).unwrap();
            let secret = app
                .account_home()
                .external_database_secret(
                    &account.label,
                    marmot_account::ExternalSecretMode::Create,
                )
                .unwrap();
            let material = derive_external_sqlcipher_key_material(
                &account.label,
                &account.account_id_hex,
                &secret,
                &salt,
                SqlcipherDatabaseKind::Session,
            )
            .unwrap();
            let passphrase = SqlCipherKey::new(hex::encode(&material)).unwrap();
            {
                let conn = Connection::open(&path).unwrap();
                open_hardened_sqlcipher(&conn, &passphrase, SqlCipherHardening::cipher_only())
                    .unwrap();
                conn.execute_batch(
                    "CREATE TABLE marker (value TEXT); INSERT INTO marker VALUES ('kept');",
                )
                .unwrap();
                if crash_window != 0 {
                    write_private_new(&sqlcipher_raw_marker_path(&path), SQLCIPHER_RAW_MARKER_V1)
                        .unwrap();
                }
                if crash_window == 2 {
                    conn.pragma_update(None, "rekey", SqlCipherKey::raw(*material).as_secret_str())
                        .unwrap();
                }
            }
            let lock = database_open_lock(&path);
            let guard = lock.lock();
            let key = app
                .external_sqlcipher_key(
                    &account.label,
                    &account.account_id_hex,
                    &guard,
                    SqlcipherDatabaseKind::Session,
                )
                .unwrap();
            let conn = Connection::open(&path).unwrap();
            open_hardened_sqlcipher(&conn, &key, SqlCipherHardening::cipher_only()).unwrap();
            let value: String = conn
                .query_row("SELECT value FROM marker", [], |row| row.get(0))
                .unwrap();
            assert_eq!(value, "kept");
            assert!(!sqlcipher_raw_marker_path(&path).exists());
        }
    }

    #[test]
    fn sqlcipher_v2_verdict_cache_is_bounded_and_evicts_oldest_first() {
        let mut cache = SqlcipherV2VerdictCache::new();
        let salt = [0x5a; SQLCIPHER_SALT_LEN];
        for index in 0..(SQLCIPHER_V2_VERDICT_CACHE_CAPACITY + 10) {
            cache.record(
                PathBuf::from(format!("/tmp/mdk-verdict-cache-churn-{index}.sqlite")),
                salt,
            );
        }

        assert_eq!(cache.len(), SQLCIPHER_V2_VERDICT_CACHE_CAPACITY);
        for index in 0..10 {
            assert!(
                !cache.contains(
                    &PathBuf::from(format!("/tmp/mdk-verdict-cache-churn-{index}.sqlite")),
                    &salt
                ),
                "the oldest entries must be evicted first"
            );
        }
        for index in 10..(SQLCIPHER_V2_VERDICT_CACHE_CAPACITY + 10) {
            assert!(
                cache.contains(
                    &PathBuf::from(format!("/tmp/mdk-verdict-cache-churn-{index}.sqlite")),
                    &salt
                ),
                "recent entries must survive eviction"
            );
        }
    }

    #[test]
    fn sqlcipher_v2_verdict_cache_invalidate_removes_the_entry() {
        let mut cache = SqlcipherV2VerdictCache::new();
        let path = PathBuf::from("/tmp/mdk-verdict-cache-invalidate.sqlite");
        let other = PathBuf::from("/tmp/mdk-verdict-cache-invalidate-other.sqlite");
        let salt = [0x5a; SQLCIPHER_SALT_LEN];

        cache.record(path.clone(), salt);
        cache.record(other.clone(), salt);
        cache.invalidate(&path);

        assert!(!cache.contains(&path, &salt));
        assert!(cache.contains(&other, &salt));
        // Re-recording after invalidation works and keeps the bound intact.
        cache.record(path.clone(), salt);
        assert!(cache.contains(&path, &salt));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn read_sqlcipher_salt_rejects_oversized_files_and_omits_account_paths() {
        let dir = tempfile::tempdir().unwrap();
        let account_label = "secret-account-label-98765";
        let account_dir = dir.path().join(account_label);
        fs::create_dir_all(&account_dir).unwrap();

        // Valid 32-byte hex salt with trailing newline still parses.
        let valid_path = account_dir.join("valid.sqlite.salt");
        fs::write(
            &valid_path,
            format!("{}\n", "5a".repeat(SQLCIPHER_SALT_LEN)),
        )
        .unwrap();
        assert_eq!(
            read_sqlcipher_salt(&valid_path).unwrap(),
            [0x5a; SQLCIPHER_SALT_LEN]
        );

        let wrong_len_path = account_dir.join("session.sqlite.salt");
        fs::write(&wrong_len_path, "abcd").unwrap();
        let wrong_len_err = read_sqlcipher_salt(&wrong_len_path).unwrap_err();
        assert!(matches!(wrong_len_err, AppError::SqlcipherKeyDerivation(_)));
        let rendered = wrong_len_err.to_string();
        assert!(
            !rendered.contains(account_label),
            "salt length error must not leak account path: {rendered}"
        );

        // Oversized file filled with invalid-hex non-whitespace bytes must be
        // rejected on size cap as SqlcipherKeyDerivation, not Hex/unbounded read.
        let oversized_path = account_dir.join("oversized.sqlite.salt");
        fs::write(&oversized_path, "z".repeat(4096)).unwrap();
        let oversized_err = read_sqlcipher_salt(&oversized_path).unwrap_err();
        assert!(
            matches!(oversized_err, AppError::SqlcipherKeyDerivation(_)),
            "oversized salt file must be rejected before hex decode, got: {oversized_err:?}"
        );
        let rendered = oversized_err.to_string();
        assert!(
            !rendered.contains(account_label),
            "oversized salt error must not leak account path: {rendered}"
        );
    }
}

#[cfg(test)]
#[path = "sqlcipher/concurrency_tests.rs"]
mod concurrency_tests;
