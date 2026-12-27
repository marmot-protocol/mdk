//! Opens the gift wraps in an account's Nostr inbox, and seals the Welcomes and
//! recovery messages the account sends. A Welcome from a blocked sender is
//! refused here, and a pairing message goes to the pairing inbox. What the last
//! wrap held waits in a [`PeelSlot`] for the client.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use cgka_traits::TransportMessage;
use cgka_traits::engine::OutboundWelcome;
use cgka_traits::error::PeelerError;
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::peeler::InboxSealer;
use cgka_traits::types::MemberId;
use marmot_forensics::v5::{LocalId, NostrEventRef, UnwrapReason, UnwrapResult};
use transport_nostr_peeler::{AccountGiftWrap, NostrInboxSealer, WelcomePeelProvenance};

/// What the sealer learned from the one delivery the client is taking in. The
/// client empties the slot just before the engine gets the delivery, and takes
/// what it holds just after.
#[derive(Default)]
pub(crate) struct PeelSlot {
    /// The delivery whose peel the v5 audit log wants, if it records one.
    armed: Option<(Vec<u8>, LocalId, NostrEventRef)>,
    completed: Option<PeelCompletion>,
    /// The wrap held a pairing or a group recovery message.
    private_control: bool,
}

pub(crate) struct PeelCompletion {
    pub receive_id: LocalId,
    pub outer: NostrEventRef,
    pub result: UnwrapResult,
    pub reason: Option<UnwrapReason>,
    pub provenance: Option<WelcomePeelProvenance>,
    pub elapsed_us: u64,
}

impl PeelSlot {
    pub(crate) fn arm(&mut self, message: &TransportMessage, receive: (LocalId, NostrEventRef)) {
        self.armed = Some((message.id.as_slice().to_vec(), receive.0, receive.1));
        self.completed = None;
        self.private_control = false;
    }

    pub(crate) fn take(&mut self) -> (bool, Option<PeelCompletion>) {
        self.armed = None;
        (
            std::mem::take(&mut self.private_control),
            self.completed.take(),
        )
    }
}

/// App-owned inbox boundary: apply invitation policy only after the one
/// authenticated inner decode, and observe that same peel without repeating it.
pub(crate) struct AccountInboxSealer {
    pub inner: NostrInboxSealer,
    pub slot: Arc<Mutex<PeelSlot>>,
    pub storage: storage_sqlite::SqliteAppStorage,
    pub account_storage: Option<storage_sqlite::SqliteAccountStorage>,
    /// Takes the pairing messages among the gift wraps to the account.
    pub pairing: Option<super::device_pairing::PairingInbox>,
}

impl AccountInboxSealer {
    /// Open a gift wrap to the account once: a Welcome peels as before, and
    /// a pairing message goes to the pairing inbox and recovery keeps its
    /// authenticated control payload. Other rumors are still refused.
    async fn open_welcome(
        &self,
        msg: &TransportMessage,
    ) -> Result<(PeeledMessage, Option<WelcomePeelProvenance>), PeelerError> {
        let opened = self.inner.open_account_gift_wrap(msg).await?;
        if let AccountGiftWrap::Other(unwrapped) = &opened {
            // Remember the authenticated inner kind before the engine
            // refuses this non-Welcome, even when pairing is disabled or
            // its content cannot be admitted to the pairing inbox.
            if marmot_pairing::PAIRING_KINDS.contains(&unwrapped.rumor.kind.as_u16()) {
                self.slot.lock().unwrap().private_control = true;
            }
            if let Some(pairing) = &self.pairing {
                pairing.offer(unwrapped);
            }
        }
        let (peeled, mut provenance) = opened.into_welcome()?;
        if let Some(prov) = provenance.as_mut()
            && prov.key_package_event_id.is_none()
            && let Some(kp_ref) = prov.key_package_ref.as_deref()
            && let Some(account_storage) = &self.account_storage
            && let Ok(lifecycles) =
                cgka_traits::storage::MaintenanceStorage::list_key_package_lifecycles(
                    account_storage,
                )
            && let Some((event_id, _)) = lifecycles
                .iter()
                .flat_map(|(_, state)| state.held_publications())
                .find(|(_, held_ref)| *held_ref == kp_ref)
            && let Ok(bytes) = <[u8; 32]>::try_from(event_id.as_slice())
        {
            prov.key_package_event_id = Some(bytes);
        }
        Ok((peeled, provenance))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl InboxSealer for AccountInboxSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        let started = Instant::now();
        let result = self
            .open_welcome(msg)
            .await
            .and_then(|(peeled, provenance)| {
                // The caller holds the account policy lock through admission and
                // projection. Only an authenticated sender-identified Welcome checks
                // blocklists prior to MLS processing; `kind 442` Welcomes authenticate
                // their author inside MLS and check `WelcomeAuthorBlockChecker` there.
                if matches!(
                    &peeled.content,
                    cgka_traits::PeeledContent::Welcome {
                        pq_welcome: None,
                        ..
                    }
                ) {
                    let sender = peeled
                        .sender
                        .as_ref()
                        .ok_or(PeelerError::InvalidSignature)?;
                    let blocked = self
                        .storage
                        .is_user_blocked(&hex::encode(sender.as_slice()))
                        .map_err(|_| {
                            PeelerError::Backend("Welcome policy storage failed".into())
                        })?;
                    if blocked {
                        self.storage
                            .dismiss_blocked_welcome(&hex::encode(msg.id.as_slice()))
                            .map_err(|_| {
                                PeelerError::Backend("Welcome dismissal storage failed".into())
                            })?;
                        return Err(PeelerError::WrongRecipient);
                    }
                }
                Ok((peeled, provenance))
            });
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut slot = self.slot.lock().unwrap();
        // Retain the already authenticated classification even without audit
        // capture, and even if runtime recovery processing subsequently fails.
        slot.private_control |= matches!(&result, Ok((peeled, _))
            if matches!(&peeled.content, cgka_traits::PeeledContent::GroupRecovery { .. }));
        if let Some((id, receive_id, outer)) = slot.armed.take()
            && id == msg.id.as_slice()
            && !slot.private_control
        {
            let (outcome, reason, provenance) = match &result {
                Ok((_, provenance)) => (UnwrapResult::Validated, None, provenance.clone()),
                Err(error) => {
                    let (outcome, reason) = match error {
                        PeelerError::WrongRecipient
                        | PeelerError::NotAddressedToThisDevice
                        | PeelerError::LegacyWelcomeRejected => {
                            (UnwrapResult::Rejected, UnwrapReason::WrongRecipient)
                        }
                        PeelerError::InvalidSignature => {
                            (UnwrapResult::Rejected, UnwrapReason::InvalidSignature)
                        }
                        PeelerError::Malformed(_) => {
                            (UnwrapResult::Rejected, UnwrapReason::InvalidEncoding)
                        }
                        PeelerError::DecryptFailed => {
                            (UnwrapResult::Failed, UnwrapReason::UnwrapFailed)
                        }
                        PeelerError::MissingContext { .. }
                        | PeelerError::Storage(_)
                        | PeelerError::Backend(_) => {
                            (UnwrapResult::Failed, UnwrapReason::InternalFailed)
                        }
                        PeelerError::StaleEpoch { .. } | PeelerError::WrapFailed(_) => {
                            (UnwrapResult::Failed, UnwrapReason::Unclassified)
                        }
                    };
                    (outcome, Some(reason), None)
                }
            };
            slot.completed = Some(PeelCompletion {
                receive_id,
                outer,
                result: outcome,
                reason,
                provenance,
                elapsed_us,
            });
        }
        result.map(|(peeled, _)| peeled)
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_welcome(welcome).await
    }

    async fn seal_welcome_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner
            .seal_welcome_with_pow(welcome, pow_difficulty)
            .await
    }

    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        self.inner
            .seal_welcome_for_pow(welcome, pow_difficulty)
            .await
    }

    async fn rewrap_welcome_with_pow(
        &self,
        message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        self.inner
            .rewrap_welcome_with_pow(message, rewrap_material, pow_difficulty)
            .await
    }

    fn message_pow_difficulty(&self, message: &TransportMessage) -> u8 {
        self.inner.message_pow_difficulty(message)
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_len(welcome)
    }

    fn sealed_welcome_len_with_pow(&self, welcome: &OutboundWelcome, pow_difficulty: u8) -> usize {
        self.inner
            .sealed_welcome_len_with_pow(welcome, pow_difficulty)
    }

    fn sealed_welcome_content_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_content_len(welcome)
    }
}
