use std::{collections::HashMap, sync::Arc, time::Duration};

use super::{MarmotAppRuntime, blocking_app_task, wait_for_runtime_shutdown};
use crate::account_context::AccountContext;
use crate::{AppError, BlockListSnapshot, BlockedUser, MarmotApp};
use tokio::sync::watch;

/// How long a stream waits before it repeats a failed read.
const READ_RETRY: Duration = Duration::from_secs(1);

pub struct RuntimeBlockListSubscription {
    pub snapshot: BlockListSnapshot,
    app: MarmotApp,
    label: String,
    /// Tells this account from a later one under the same label.
    context: Arc<AccountContext>,
    revision: u64,
    changes: watch::Receiver<HashMap<Vec<u8>, u64>>,
    /// A change was seen whose list is still to be read. Kept here because a
    /// caller may drop [`Self::recv`] at any point and call it again.
    read_owed: bool,
    stopping: watch::Receiver<bool>,
}
impl RuntimeBlockListSubscription {
    /// The next block list, or `None` once the runtime stops. It is `None` too
    /// when a change finds the account gone. A read that fails is repeated.
    pub async fn recv(&mut self) -> Option<BlockListSnapshot> {
        loop {
            if !self.read_owed {
                tokio::select! {
                    _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
                    result = self.changes.changed() => result.ok()?,
                }
                self.read_owed = true;
            }
            let (app, label) = (self.app.clone(), self.label.clone());
            let read = blocking_app_task(move || {
                Ok(app
                    .account_storage(&label)?
                    .app_storage()
                    .block_list_snapshot()?)
            });
            let read = read.await;
            if !Arc::ptr_eq(&self.context, &self.app.account_context(&self.label)) {
                return None;
            }
            match read {
                Ok(snapshot) => {
                    self.read_owed = false;
                    if snapshot.revision != self.revision {
                        self.revision = snapshot.revision;
                        return Some(snapshot);
                    }
                }
                Err(error) => {
                    tracing::debug!(
                        target: "marmot_app::runtime",
                        method = "block_list_subscription_recv",
                        error_kind = error.privacy_safe_kind(),
                        "block list read failed; trying again"
                    );
                    tokio::select! {
                        _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
                        () = tokio::time::sleep(READ_RETRY) => {}
                    }
                }
            }
        }
    }
}
impl MarmotAppRuntime {
    pub async fn block_user(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .set_user_blocked(&account.label, user_account_id_hex, true)
            .await
    }
    pub async fn unblock_user(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .set_user_blocked(&account.label, user_account_id_hex, false)
            .await
    }
    pub fn get_blocked_users(&self, account_ref: &str) -> Result<Vec<BlockedUser>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        Ok(self
            .accounts
            .app
            .account_storage(&account.label)?
            .app_storage()
            .block_list_snapshot()?
            .users)
    }
    pub fn is_user_blocked(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<bool, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let key = crate::parse_account_id_hex(user_account_id_hex)?;
        Ok(self
            .accounts
            .app
            .account_storage(&account.label)?
            .app_storage()
            .is_user_blocked(&key)?)
    }
    pub fn subscribe_blocked_users(
        &self,
        account_ref: &str,
    ) -> Result<RuntimeBlockListSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let app = self.accounts.app.clone();
        let changes = app.inner.block_list_updates.subscribe();
        let context = app.account_context(&account.label);
        let snapshot = app
            .account_storage(&account.label)?
            .app_storage()
            .block_list_snapshot()?;
        Ok(RuntimeBlockListSubscription {
            revision: snapshot.revision,
            snapshot,
            label: account.label,
            context,
            app,
            changes,
            read_owed: false,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }
}
