//! Per-domain `impl Marmot` command blocks for the UniFFI surface.
//!
//! [`crate::lib`] keeps the [`Marmot`](crate::Marmot) struct, the UniFFI
//! scaffolding, construction/lifecycle methods, broadly-shared free helpers,
//! and the re-exports. Each sub-module here adds an `impl Marmot { ... }` block
//! for one app-API domain, mirroring the split already used in
//! `crate::conversions`. The blocks keep every `#[uniffi::export]` attribute
//! attached to the same methods, so the generated bindings are unaffected.

mod account;
mod audit;
mod backups;
mod chat_list;
mod compromise_warning;
mod device_link;
mod device_security;
mod directory;
mod draft;
mod emoji_set;
mod group;
mod history_import;
mod history_notice;
mod linked_device;
mod local_submissions;
mod media;
mod message;
mod nostr_verification;
mod peer_pq_keys;
pub use local_submissions::{LocalSendAcceptanceFfi, LocalSendStatusFfi, MediaUploadSubmissionFfi};
mod notification;
mod onboarding;
mod push;
mod reference;
mod relay;
mod sign_in;
mod sticker;
mod subscription;
mod telemetry;
mod timeline;

pub use group::{
    CreateGroupOptionsFfi, DirectConversationOptionsFfi, InitialGroupImageFfi,
    MemberKeyPackagePrewarmSummaryFfi, PreparedGroupImageUploadFfi,
    PreparedGroupImageUploadStateFfi,
};
pub use media::parse_media_imeta_tag;
pub use nostr_verification::verify_public_nostr_event_json;
pub use onboarding::OnboardingSubscription;
pub use reference::decode_reference;

mod product_analytics;
mod public_event_preview;
pub use public_event_preview::{PublicEventPreviewFfi, PublicEventPreviewStateFfi};

mod presentation;

mod chat_window;

mod conversation_window;
pub mod user_blocks;

mod avatar;
pub mod moderation;

mod attachment_history;

mod attachment_access;
mod attachment_storage;

mod attachment_controls;
pub use attachment_controls::AttachmentTransferSubscription;

mod account_attachment_history;
mod startup_diagnostics;

fn ffi_list<T, U, E>(result: Result<T, E>) -> Result<Vec<U>, crate::MarmotKitError>
where
    T: IntoIterator,
    T::Item: Into<U>,
    crate::MarmotKitError: From<E>,
{
    Ok(crate::conversions::convert_vec(result?))
}

#[cfg(test)]
mod test_support {
    use crate::Marmot;
    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountSetupReadiness, AccountSetupRequest, AccountSetupResult, MarmotApp};
    use nostr_sdk::local_relay::MockRelay;
    use std::time::Duration;
    use tempfile::TempDir;

    pub(super) fn on_large_stack<F: Future<Output = ()> + 'static>(name: &str, body: fn() -> F) {
        std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(body());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    pub(super) fn kit(app: MarmotApp) -> Marmot {
        Marmot {
            runtime: app.runtime(),
            app,
        }
    }

    pub(super) fn offline_alice() -> (TempDir, Marmot) {
        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        (dir, kit(app))
    }

    pub(super) async fn relay_home() -> (MockRelay, String, TempDir) {
        let relay = MockRelay::run().await.expect("start mock relay");
        let url = relay.url().await.to_string();
        let dir = tempfile::tempdir().expect("tempdir");
        (relay, url, dir)
    }

    pub(super) async fn mock_kit() -> (MockRelay, TempDir, Marmot, String) {
        let (relay, url, dir) = relay_home().await;
        let app = MarmotApp::with_relay(dir.path(), url.clone());
        (relay, dir, kit(app), url)
    }

    pub(super) fn setup_request(url: String) -> AccountSetupRequest {
        let endpoint = TransportEndpoint(url);
        AccountSetupRequest {
            default_relays: vec![endpoint.clone()],
            bootstrap_relays: vec![endpoint],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            ..Default::default()
        }
    }

    pub(super) async fn create_identity(kit: &Marmot, url: String) -> AccountSetupResult {
        kit.runtime
            .create_identity(setup_request(url))
            .await
            .expect("create identity")
    }

    pub(super) async fn network_identity(kit: &Marmot, url: String) -> (String, String) {
        let account = create_identity(kit, url).await.account;
        wait_for_network_ready(kit, &account.account_id_hex).await;
        (account.account_id_hex, account.label)
    }

    pub(super) async fn wait_for_network_ready(kit: &Marmot, account_ref: &str) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while kit.runtime.account_setup_readiness(account_ref).unwrap()
                != AccountSetupReadiness::NetworkReady
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("generated identity must become network-ready");
    }

    pub(super) async fn create_group(
        kit: &Marmot,
        account: &str,
        name: &str,
        members: Vec<String>,
    ) -> String {
        kit.create_group(account.to_owned(), name.to_owned(), members, None)
            .await
            .expect("create group")
            .group_id_hex
            .expect("selected members create a group")
    }
}
