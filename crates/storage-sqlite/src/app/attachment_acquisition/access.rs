//! Read-only retained-asset discovery. Looking up bytes never registers demand.
use super::*;
use crate::SqliteAppStorage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedAttachmentAsset {
    pub reference: AttachmentAssetRef,
    pub byte_count: u64,
}

impl SqliteAppStorage {
    /// Metadata only for the exact original source slot. None means no currently
    /// readable retained asset; it does not imply that a download was requested.
    pub fn retained_attachment_asset(
        &self,
        group: &str,
        message: &str,
        source: &str,
        index: u32,
        now: u64,
    ) -> StorageResult<Option<RetainedAttachmentAsset>> {
        let conn = self.lock()?;
        let group = crate::app::reinit_lineage::message_hop_or_group_hex_tx(&conn, group, message)?;
        conn.query_row(
            &format!(
                "SELECT q.token,{RETAINED_BYTE_LEN},
                        (SELECT store_epoch FROM chat_presentation_meta WHERE id=1)
                 FROM attachment_acquisition q
                 WHERE q.group_id_hex=?1 AND q.message_id_hex=?2
                   AND q.source_message_id_hex=?3 AND q.attachment_index=?4
                   AND q.state=3 AND {RETAINED_BODY} AND {SOURCE_MATCH}
                   AND (q.expires_at IS NULL OR q.expires_at>?5)"
            ),
            params![group.as_str(), message, source, index, u64_to_i64(now)?],
            |r| {
                Ok(RetainedAttachmentAsset {
                    reference: AttachmentAssetRef {
                        store_epoch: r.get(2)?,
                        token: r.get(0)?,
                    },
                    byte_count: nonnegative(r, 1)?,
                })
            },
        )
        .optional()
        .storage()
    }
}

impl SqliteAppStorage {
    /// The published descriptor of one original source slot: its `imeta`
    /// tag (as stored JSON) and source epoch, for naming a local copy of a
    /// retained body. `None` unless the slot is a currently readable retained
    /// asset, under exactly the conditions of
    /// [`Self::retained_attachment_asset`]. Reads no bytes and grants
    /// nothing: callers still read the body through
    /// [`Self::retained_attachment_read`].
    pub fn retained_attachment_descriptor(
        &self,
        group: &str,
        message: &str,
        source: &str,
        index: u32,
        now: u64,
    ) -> StorageResult<Option<(String, Option<u64>)>> {
        let conn = self.lock()?;
        let group = crate::app::reinit_lineage::message_hop_or_group_hex_tx(&conn, group, message)?;
        conn.query_row(
            &format!(
                "SELECT q.slot_json,q.source_epoch FROM attachment_acquisition q
                 WHERE q.group_id_hex=?1 AND q.message_id_hex=?2
                   AND q.source_message_id_hex=?3 AND q.attachment_index=?4
                   AND q.state=3 AND {RETAINED_BODY} AND {SOURCE_MATCH}
                   AND (q.expires_at IS NULL OR q.expires_at>?5)"
            ),
            params![group.as_str(), message, source, index, u64_to_i64(now)?],
            |r| {
                let epoch: Option<i64> = r.get(1)?;
                Ok((r.get(0)?, epoch.and_then(|e| u64::try_from(e).ok())))
            },
        )
        .optional()
        .storage()
    }
}

impl AttachmentAssetRef {
    /// Opaque locator, not an authorization grant. Contains no URL/key material.
    pub fn to_opaque(&self) -> String {
        format!(
            "1:{}:{}",
            hex::encode(&self.store_epoch),
            hex::encode(&self.token)
        )
    }
    pub fn from_opaque(value: &str) -> StorageResult<Self> {
        if value.len() != 67 {
            return Err(invalid("invalid attachment asset reference"));
        }
        let mut parts = value.split(':');
        if parts.next() != Some("1") {
            return Err(invalid("invalid attachment asset reference"));
        }
        let decode = |part: Option<&str>| {
            let part = part
                .filter(|v| v.len() == 32)
                .ok_or_else(|| invalid("invalid attachment asset reference"))?;
            hex::decode(part).map_err(|_| invalid("invalid attachment asset reference"))
        };
        let store_epoch = decode(parts.next())?;
        let token = decode(parts.next())?;
        if parts.next().is_some() {
            return Err(invalid("invalid attachment asset reference"));
        }
        Ok(Self { store_epoch, token })
    }
}
