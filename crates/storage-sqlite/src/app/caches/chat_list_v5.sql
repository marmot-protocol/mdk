CREATE TABLE chat_list_unread_messages (
    group_id_hex           TEXT NOT NULL
                           REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    message_id_hex         TEXT NOT NULL,
    mentions_local         INTEGER NOT NULL CHECK (mentions_local IN (0, 1)),
    timeline_order_class   INTEGER NOT NULL,
    timeline_order_primary INTEGER NOT NULL,
    timeline_order_phase   INTEGER NOT NULL,
    timeline_order_at      INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE TABLE chat_list_unread_ready_groups (
    group_id_hex TEXT PRIMARY KEY
                 REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE chat_list_unread_dirty_messages (
    group_id_hex   TEXT NOT NULL
                   REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE TABLE chat_list_navigation_meta (
             id INTEGER PRIMARY KEY CHECK(id = 1),
             revision INTEGER NOT NULL DEFAULT 0
                 CHECK(typeof(revision) = 'integer' AND revision >= 0),
             pin_rewrite_in_progress INTEGER NOT NULL DEFAULT 0
                 CHECK(pin_rewrite_in_progress IN (0, 1))
         );
CREATE INDEX idx_chat_list_unread_messages_first
    ON chat_list_unread_messages (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        message_id_hex
    );
CREATE INDEX idx_chat_list_unread_mentions
         ON chat_list_unread_messages (group_id_hex, message_id_hex)
         WHERE mentions_local = 1;
INSERT INTO chat_list_navigation_meta (id) VALUES (1);
