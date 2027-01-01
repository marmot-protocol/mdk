//! When a failed Add of a sibling device to a chat may run again.
//!
//! Every Add spends one of the sibling's private KeyPackages, also when no
//! relay takes its Commit. The sibling keeps at most 300 of them for this
//! device and ciphersuite, each for 30 days, and never learns that one was
//! spent, so a chat that refuses every Add would in time use up what every
//! other chat needs (mdk#5405). The direct post-link pass (`linked_device_chats.rs`) and gap
//! filling (`sibling_chat_gaps.rs`) share these waits: neither takes over the
//! retries the other holds back. Memory-only; a restart forgets them.

use std::collections::HashMap;

use cgka_traits::GroupId;
use cgka_traits::app_components::DeviceSlotId;
use storage_sqlite::ReceivedPrivateKeyPackage;

use super::AppClient;
use crate::AppError;

/// The wait after the first failure. It doubles with each further one, so a
/// chat waits about as long as it has been failing.
const FIRST_WAIT_SECS: u64 = 60;
const MAX_WAIT_SECS: u64 = 24 * 60 * 60;

struct Retry {
    /// Failures in a row.
    failures: u32,
    /// The Unix second the next Add may run, until a pass has seen it arrive.
    at: Option<u64>,
}

#[derive(Default)]
pub(crate) struct SiblingAddRetries(HashMap<(GroupId, DeviceSlotId), Retry>);

impl SiblingAddRetries {
    fn failed(&mut self, chat: &GroupId, slot: &DeviceSlotId, now: u64) {
        let retry = self.0.entry((chat.clone(), *slot)).or_insert(Retry {
            failures: 0,
            at: None,
        });
        let wait = FIRST_WAIT_SECS
            .saturating_mul(2_u64.saturating_pow(retry.failures))
            .min(MAX_WAIT_SECS);
        retry.failures = retry.failures.saturating_add(1);
        retry.at = Some(now.saturating_add(wait));
    }

    /// Until when `chat` takes no Add of `slot`, if it has to wait.
    pub(crate) fn waits_until(&self, chat: &GroupId, slot: &DeviceSlotId, now: u64) -> Option<u64> {
        self.0
            .get(&(chat.clone(), *slot))
            .and_then(|retry| retry.at)
            .filter(|at| *at > now)
    }

    /// Stop waking for the waits that are over. Their failures still count
    /// until an Add succeeds.
    pub(super) fn end_waits(&mut self, now: u64) {
        for retry in self.0.values_mut() {
            retry.at = retry.at.filter(|at| *at > now);
        }
    }

    /// `chat` holds `slot`.
    pub(super) fn added(&mut self, chat: &GroupId, slot: &DeviceSlotId) {
        self.0.remove(&(chat.clone(), *slot));
    }

    pub(super) fn forget_chat(&mut self, chat: &GroupId) {
        self.0.retain(|(held, _), _| held != chat);
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        self.0.values().filter_map(|retry| retry.at).min()
    }
}

impl AppClient {
    /// [`Self::add_sibling_to_chat`], holding the next try back if it fails.
    pub(super) async fn add_sibling_to_chat_or_wait(
        &mut self,
        chat: &GroupId,
        slot: &DeviceSlotId,
        candidate: ReceivedPrivateKeyPackage,
    ) -> Result<(), AppError> {
        let added = self.add_sibling_to_chat(chat, slot, candidate).await;
        if added.is_ok() {
            self.sibling_add_retries.added(chat, slot);
        } else {
            let now = self.wall_now_seconds();
            self.sibling_add_retries.failed(chat, slot, now);
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chat that refuses every Add for a KeyPackage's 30 days spends a
    /// small part of the 300 the sibling keeps, and other chats do not wait.
    #[test]
    fn a_chat_that_always_refuses_spends_few_key_packages() {
        let (refusing, other, slot): (_, _, DeviceSlotId) =
            (GroupId::new(vec![1]), GroupId::new(vec![2]), [7; 32]);
        let mut retries = SiblingAddRetries::default();
        let (mut now, mut adds) = (0, 0);
        while now < 30 * 24 * 60 * 60 {
            retries.failed(&refusing, &slot, now);
            adds += 1;
            let at = retries.waits_until(&refusing, &slot, now).unwrap();
            assert_eq!(retries.next_due(), Some(at));
            assert_eq!(retries.waits_until(&other, &slot, now), None);
            now = at;
            retries.end_waits(now);
            assert_eq!(retries.waits_until(&refusing, &slot, now), None);
            assert_eq!(retries.next_due(), None);
        }
        assert_eq!(adds, 40);

        retries.added(&refusing, &slot);
        retries.failed(&refusing, &slot, now);
        assert_eq!(
            retries.waits_until(&refusing, &slot, now),
            Some(now + FIRST_WAIT_SECS),
            "a success starts the waits over"
        );
    }
}
