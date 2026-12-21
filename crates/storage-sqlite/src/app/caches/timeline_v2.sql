CREATE TABLE message_timeline (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    source_message_id_hex TEXT,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    plaintext TEXT NOT NULL,
    kind INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    timeline_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    reply_to_message_id_hex TEXT,
    media_json TEXT,
    reactions_json TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_by_message_id_hex TEXT, invalidation_status TEXT, source_epoch INTEGER, timeline_order_class INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN source_epoch IS NOT NULL THEN 1
        WHEN source_message_id_hex IS NULL THEN 2
        ELSE 0
    END
) VIRTUAL, timeline_order_primary INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN source_epoch IS NOT NULL THEN source_epoch
        ELSE timeline_at
    END
) VIRTUAL, timeline_order_phase INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN kind = 1210
         AND source_message_id_hex IS NULL
         AND source_epoch IS NOT NULL THEN 0
        ELSE 1
    END
) VIRTUAL, timeline_order_at INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN kind = 1210
         AND source_message_id_hex IS NULL
         AND source_epoch IS NOT NULL THEN 0
        ELSE timeline_at
    END
) VIRTUAL, edit_json TEXT, deletion_source TEXT NOT NULL DEFAULT 'unknown', recipient_confirmed INTEGER NOT NULL DEFAULT 0, timeline_order_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE INDEX idx_message_timeline_order
    ON message_timeline (group_id_hex, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_search
    ON message_timeline (group_id_hex, plaintext COLLATE NOCASE);
CREATE INDEX idx_message_timeline_group_kind_order
    ON message_timeline (group_id_hex, kind, timeline_at DESC, message_id_hex DESC);
CREATE INDEX idx_message_timeline_group_kind_unread
    ON message_timeline (group_id_hex, kind, deleted, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_account_order
    ON message_timeline (timeline_at DESC, message_id_hex DESC);
CREATE INDEX idx_message_timeline_reply_lookup
    ON message_timeline (group_id_hex, reply_to_message_id_hex, message_id_hex)
    WHERE reply_to_message_id_hex IS NOT NULL;
CREATE INDEX idx_message_timeline_group_received
             ON message_timeline(group_id_hex, received_at);
CREATE INDEX idx_message_timeline_chat_preview
    ON message_timeline (
        group_id_hex,
        CASE
            WHEN direction = 'sent'
             AND (invalidation_status = 'local_publish_failed'
                  OR recipient_confirmed = 1) THEN 0
            WHEN direction = 'sent'
             AND source_message_id_hex IS NULL
             AND invalidation_status IS NULL THEN 2
            ELSE 1
        END DESC,
        timeline_order_class DESC,
        timeline_order_primary DESC,
        timeline_order_phase DESC,
        timeline_order_at DESC,
        message_id_hex DESC
    );
CREATE INDEX idx_message_timeline_group_canonical_order
    ON message_timeline (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        timeline_order_seq,
        message_id_hex
    );
CREATE TRIGGER chat_list_unread_dirty_after_timeline_insert
AFTER INSERT ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT NEW.group_id_hex, NEW.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = NEW.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER chat_list_unread_dirty_after_timeline_update
AFTER UPDATE ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT NEW.group_id_hex, NEW.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = NEW.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER chat_list_unread_dirty_after_timeline_delete
AFTER DELETE ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT OLD.group_id_hex, OLD.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = OLD.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER attachment_source_delete AFTER DELETE ON message_timeline
WHEN OLD.media_json IS NOT NULL BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER attachment_source_update AFTER UPDATE ON message_timeline
WHEN (OLD.media_json IS NOT NULL OR NEW.media_json IS NOT NULL) AND (
     OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.message_id_hex IS NOT NEW.message_id_hex
  OR OLD.source_message_id_hex IS NOT NEW.source_message_id_hex OR OLD.source_epoch IS NOT NEW.source_epoch
  OR OLD.kind IS NOT NEW.kind OR OLD.deleted IS NOT NEW.deleted
  OR OLD.invalidation_status IS NOT NEW.invalidation_status OR OLD.media_json IS NOT NEW.media_json
  OR OLD.sender IS NOT NEW.sender OR OLD.timeline_at IS NOT NEW.timeline_at OR OLD.received_at IS NOT NEW.received_at)
BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
    INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,source_message_id_hex,
        source_epoch,sender,timeline_at,received_at,order_class,order_primary,order_phase,order_at,slot_json,visible)
    SELECT * FROM attachment_history_source WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
END;
CREATE TRIGGER attachment_acquisition_source_INSERT AFTER INSERT ON message_timeline BEGIN
    DELETE FROM attachment_acquisition
    WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
      AND NOT EXISTS(SELECT 1 FROM chat_attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json)
      AND NOT EXISTS(SELECT 1 FROM reaction_attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json);
END;
CREATE TRIGGER attachment_acquisition_source_UPDATE AFTER UPDATE ON message_timeline BEGIN
    DELETE FROM attachment_acquisition
    WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
      AND NOT EXISTS(SELECT 1 FROM chat_attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json)
      AND NOT EXISTS(SELECT 1 FROM reaction_attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json);
END;
CREATE TRIGGER attachment_emoji_tags_changed AFTER UPDATE OF tags_json ON message_timeline
        WHEN OLD.tags_json IS NOT NEW.tags_json AND EXISTS (
            SELECT 1 FROM attachment_history WHERE group_id_hex=NEW.group_id_hex
                AND message_id_hex=NEW.message_id_hex AND visible=1
        ) BEGIN
            UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
        END;
CREATE TRIGGER attachment_source_insert AFTER INSERT ON message_timeline
        WHEN NEW.kind IN (9,1111) AND NEW.media_json IS NOT NULL AND NEW.deleted=0 AND NEW.invalidation_status IS NULL
         AND (NEW.source_message_id_hex IS NOT NULL OR EXISTS(
             SELECT 1 FROM app_event_imports i
             WHERE i.group_id_hex=NEW.group_id_hex AND i.message_id_hex=NEW.message_id_hex)) BEGIN
            INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,source_message_id_hex,
                source_epoch,sender,timeline_at,received_at,order_class,order_primary,order_phase,order_at,slot_json,visible)
            SELECT * FROM attachment_history_source WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
        END;
