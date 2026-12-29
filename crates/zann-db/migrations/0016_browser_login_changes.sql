-- One bounded stream per vault, shared by independent in-memory readers.
-- A new vault with a reused UUID must never inherit a reader's checkpoint.
CREATE TABLE browser_login_changes (
    storage_id BLOB NOT NULL,
    vault_id BLOB NOT NULL,
    epoch BLOB NOT NULL CHECK (length(epoch) = 16),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    item_id BLOB,
    CHECK ((seq = 0 AND item_id IS NULL) OR (seq > 0 AND item_id IS NOT NULL AND length(item_id) = 16)),
    PRIMARY KEY(storage_id, vault_id, seq),
    FOREIGN KEY(storage_id, vault_id) REFERENCES local_vaults(storage_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

INSERT INTO browser_login_changes
SELECT storage_id, id, randomblob(16), 0, NULL FROM local_vaults;

CREATE TRIGGER browser_login_start AFTER INSERT ON local_vaults BEGIN
    INSERT INTO browser_login_changes VALUES (NEW.storage_id, NEW.id, randomblob(16), 0, NULL);
END;

-- An account deletion cascades after the parent vault has already gone.
-- In that case there is no stream to append to.
CREATE VIEW browser_login_touch AS
SELECT storage_id, vault_id, item_id FROM browser_login_changes;

CREATE TRIGGER browser_login_append INSTEAD OF INSERT ON browser_login_touch BEGIN
    INSERT INTO browser_login_changes
    SELECT storage_id, vault_id, epoch, seq + 1, NEW.item_id
    FROM browser_login_changes
    WHERE storage_id = NEW.storage_id AND vault_id = NEW.vault_id
      AND EXISTS (SELECT 1 FROM local_vaults WHERE storage_id = NEW.storage_id AND id = NEW.vault_id)
    ORDER BY seq DESC LIMIT 1;
END;

CREATE TRIGGER browser_login_trim AFTER INSERT ON browser_login_changes
WHEN NEW.seq >= 8192 BEGIN
    DELETE FROM browser_login_changes
    WHERE storage_id = NEW.storage_id AND vault_id = NEW.vault_id AND seq = NEW.seq - 8192;
END;

CREATE TRIGGER browser_login_insert AFTER INSERT ON items_cache
WHEN NEW.type_id = 'login' AND NEW.deleted_at IS NULL BEGIN
    INSERT INTO browser_login_touch VALUES (NEW.storage_id, NEW.vault_id, NEW.id);
END;

CREATE TRIGGER browser_login_delete AFTER DELETE ON items_cache
WHEN OLD.type_id = 'login' AND OLD.deleted_at IS NULL BEGIN
    INSERT INTO browser_login_touch VALUES (OLD.storage_id, OLD.vault_id, OLD.id);
END;

CREATE TRIGGER browser_login_update AFTER UPDATE OF
    storage_id, vault_id, id, type_id, deleted_at, name, payload_enc ON items_cache
WHEN OLD.storage_id != NEW.storage_id OR OLD.vault_id != NEW.vault_id OR OLD.id != NEW.id
  OR OLD.type_id != NEW.type_id OR OLD.deleted_at IS NOT NEW.deleted_at
  OR OLD.name IS NOT NEW.name OR OLD.payload_enc != NEW.payload_enc BEGIN
    INSERT INTO browser_login_touch
    SELECT OLD.storage_id, OLD.vault_id, OLD.id
    WHERE OLD.type_id = 'login' AND OLD.deleted_at IS NULL
      AND (OLD.storage_id != NEW.storage_id OR OLD.vault_id != NEW.vault_id OR OLD.id != NEW.id
        OR NEW.type_id != 'login' OR NEW.deleted_at IS NOT NULL);
    INSERT INTO browser_login_touch
    SELECT NEW.storage_id, NEW.vault_id, NEW.id
    WHERE NEW.type_id = 'login' AND NEW.deleted_at IS NULL;
END;
