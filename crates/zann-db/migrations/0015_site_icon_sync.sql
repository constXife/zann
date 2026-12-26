ALTER TABLE site_icons ADD COLUMN host_enc BLOB
    CHECK (host_enc IS NULL OR length(host_enc) BETWEEN 1 AND 381);
ALTER TABLE site_icons ADD COLUMN published INTEGER NOT NULL DEFAULT 0
    CHECK (published IN (0, 1));

CREATE INDEX site_icons_unpublished ON site_icons (storage_id, vault_id, host_tag)
    WHERE published = 0 AND host_enc IS NOT NULL;

CREATE TABLE site_icon_sync (
    storage_id BLOB NOT NULL,
    vault_id BLOB NOT NULL,
    remote_seq INTEGER NOT NULL DEFAULT 0 CHECK (remote_seq >= 0),
    legacy_after BLOB,
    legacy_done INTEGER NOT NULL DEFAULT 0 CHECK (legacy_done IN (0, 1)),
    PRIMARY KEY (storage_id, vault_id),
    FOREIGN KEY (storage_id, vault_id) REFERENCES local_vaults(storage_id, id) ON DELETE CASCADE
);
