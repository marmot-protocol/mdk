//! Per-namespace command handlers dispatched from the crate-root `execute` flow.

pub(crate) mod account;
pub(crate) mod chats;
pub(crate) mod debug;
pub(crate) mod follows;
pub(crate) mod groups;
pub(crate) mod key_package;
pub(crate) mod media;
pub(crate) mod messages;
pub(crate) mod nip46;
pub(crate) mod notifications;
pub(crate) mod profile;
pub(crate) mod relay_stats;
pub(crate) mod relays;
pub(crate) mod settings;
pub(crate) mod sync;
pub(crate) mod users;

pub(crate) mod devices;

use crate::{WnError, ensure_signing_ready, resolve_account};
use marmot_account::{AccountHome, AccountSummary};
use marmot_app::{MarmotApp, MarmotAppRuntime};

struct SigningContext<'a> {
    account_home: &'a AccountHome,
    app: &'a MarmotApp,
    runtime: &'a MarmotAppRuntime,
}

impl SigningContext<'_> {
    async fn account(&self, flag: Option<String>) -> Result<AccountSummary, WnError> {
        let account = resolve_account(self.account_home, flag)?;
        ensure_signing_ready(self.runtime, &account).await?;
        self.app.status(&account.label)?;
        Ok(account)
    }

    async fn group(
        &self,
        flag: Option<String>,
        hex_id: &str,
    ) -> Result<(AccountSummary, String, cgka_traits::GroupId), WnError> {
        let account = self.account(flag).await?;
        let id = cgka_traits::GroupId::new(hex::decode(hex_id)?);
        let canonical = hex::encode(id.as_slice());
        Ok((account, canonical, id))
    }
}
