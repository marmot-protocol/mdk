use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Keep each transport fanout's schedule beside its record (mdk#3952): the
/// record's JSON without its exact event and target. Working out when
/// maintenance is next due reads every fanout, and a retained Welcome's
/// event is tens of kilobytes, so decoding whole records cost the account
/// worker about 60 ms after every send. A record that is not JSON keeps no
/// schedule; listing schedules then fails on it, as listing records did.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE cgka_transport_fanout ADD COLUMN schedule BLOB;
         UPDATE cgka_transport_fanout
            SET schedule = CAST(
                json_remove(CAST(record AS TEXT), '$.exact_message', '$.target') AS BLOB
            )
          WHERE json_valid(CAST(record AS TEXT));",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use crate::deserialize;
    use cgka_traits::maintenance::{
        DurableTransportFanout, TransportFanoutAttemptState, TransportFanoutSchedule,
        TransportFanoutTarget,
    };
    use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::types::{MemberId, MessageId};
    use cgka_traits::{Timestamp, TransportEndpoint, TransportPublishTarget};
    use rusqlite::{Connection, params};

    /// A fanout saved before this migration gets the schedule a write now
    /// stores: its record's own retry facts, read back without the event.
    #[test]
    fn existing_fanouts_get_their_schedules() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 236).unwrap();
        let recipient = MemberId::new(vec![7; 32]);
        let fanout = DurableTransportFanout {
            id: MessageId::new(vec![1; 32]),
            group_id: None,
            evolution_id: Some(MessageId::new(vec![2; 32])),
            exact_message: TransportMessage {
                id: MessageId::new(vec![1; 32]),
                payload: vec![9; 4_096],
                timestamp: Timestamp(10),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: recipient.clone(),
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Inbox {
                recipient,
                endpoints: vec![TransportEndpoint("wss://inbox.example".into())],
            },
            targets: vec![TransportFanoutTarget {
                endpoint: TransportEndpoint("wss://inbox.example".into()),
                state: TransportFanoutAttemptState::AttemptedFailed,
                attempt_count: 2,
                last_attempt_at: Some(Timestamp(20)),
                failure_code: Some("timeout".into()),
            }],
            required_acks: 1,
            evolution_confirmed: true,
            possible_exposure: false,
            created_at: Timestamp(10),
            bounded_until: Some(Timestamp(30)),
        };
        conn.execute(
            "INSERT INTO cgka_transport_fanout (id, group_id, insert_order, record)
             VALUES (?1, NULL, 1, ?2)",
            params![fanout.id.as_slice(), serde_json::to_vec(&fanout).unwrap()],
        )
        .unwrap();
        run_through(&mut conn, 237).unwrap();
        let schedule: Vec<u8> = conn
            .query_row("SELECT schedule FROM cgka_transport_fanout", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            deserialize::<TransportFanoutSchedule>(&schedule).unwrap(),
            TransportFanoutSchedule {
                id: MessageId::new(vec![1; 32]),
                evolution_id: Some(MessageId::new(vec![2; 32])),
                evolution_confirmed: true,
                targets: fanout.targets.clone(),
                bounded_until: Some(Timestamp(30)),
            }
        );
        assert!(
            !String::from_utf8(schedule)
                .unwrap()
                .contains("exact_message"),
            "the schedule leaves the event out"
        );
    }
}
