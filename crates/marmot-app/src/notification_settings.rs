//! Which messages may notify: the account's switches, and each chat's mute and
//! mode.
use crate::conversions::{
    chat_notification_mode_to_account, chat_notification_settings_from_account,
    notification_settings_from_account,
};
use crate::{
    AppError, ChatNotificationMode, ChatNotificationSettings, MarmotApp, NotificationSettings,
};
use marmot_account::AccountSummary;

impl MarmotApp {
    pub fn notification_settings(
        &self,
        account_ref: &str,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.notification_settings(&account.label, &account.account_id_hex)?,
        ))
    }

    fn chat_notification_target(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<(AccountSummary, storage_sqlite::SqliteAppStorage, String), AppError> {
        let account = self.ready_account(account_ref)?;
        let group = self
            .group(&account.label, group_id_hex)?
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.to_owned()))?;
        let storage = self.account_storage(&account.label)?.app_storage();
        Ok((account, storage, group.group_id_hex))
    }

    pub fn chat_notification_settings(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.chat_notification_settings(&group)?;
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn set_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        muted_until_ms: Option<i64>,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.set_chat_muted(&group, muted_until_ms)?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn clear_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.clear_chat_muted(&group)?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    /// Set a chat's notification mode. `All` is stored too, so a later `ReInit`
    /// stitch cannot replace it with a predecessor's mode. The mute is left as
    /// it is. The mode is this device's own: it is not part of the
    /// small state shared with the account's other devices.
    pub fn set_chat_notification_mode(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        mode: ChatNotificationMode,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings =
            storage.set_chat_notification_mode(&group, chat_notification_mode_to_account(mode))?;
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn set_local_notifications_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.set_local_notifications_enabled(
                &account.label,
                &account.account_id_hex,
                enabled,
            )?,
        ))
    }

    pub fn set_native_push_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.set_native_push_enabled(&account.label, &account.account_id_hex, enabled)?,
        ))
    }
}
