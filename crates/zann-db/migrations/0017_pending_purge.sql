ALTER TABLE pending_changes RENAME TO previous_pending_changes;
CREATE TABLE pending_changes (
    id BLOB PRIMARY KEY NOT NULL,
    storage_id BLOB NOT NULL,
    vault_id BLOB NOT NULL,
    item_id BLOB NOT NULL,
    operation INTEGER NOT NULL CHECK (operation IN (1, 2, 3, 4, 5)),
    payload_enc BLOB,
    checksum TEXT,
    path TEXT,
    name TEXT,
    type_id TEXT,
    base_seq INTEGER,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    metadata TEXT,
    CHECK (length(id) = 16),
    CHECK (length(storage_id) = 16),
    CHECK (length(vault_id) = 16),
    CHECK (length(item_id) = 16)
);

INSERT INTO pending_changes SELECT * FROM previous_pending_changes;
DROP TABLE previous_pending_changes;

CREATE UNIQUE INDEX idx_pending_changes_storage_item
    ON pending_changes(storage_id, item_id);
CREATE INDEX idx_pending_changes_storage_vault_created
    ON pending_changes(storage_id, vault_id, created_at);
CREATE INDEX idx_pending_changes_storage_created
    ON pending_changes(storage_id, created_at);
