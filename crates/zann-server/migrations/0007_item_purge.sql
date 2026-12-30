-- A purged item keeps only a terminal deletion generation for offline clients.
ALTER TABLE items DROP CONSTRAINT items_payload_bounds,
    ADD CONSTRAINT items_payload_bounds CHECK (
        octet_length(payload_enc) BETWEEN 1 AND 262400 OR
        (octet_length(payload_enc) = 0 AND deleted_at IS NOT NULL AND
         path = id::text AND tags IS NULL AND NOT favorite AND rotation_candidate_enc IS NULL)
    );

CREATE FUNCTION guard_purged_item() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF octet_length(OLD.payload_enc) = 0 AND octet_length(NEW.payload_enc) <> 0 THEN
        RAISE EXCEPTION 'purged item cannot be restored' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_purged_item BEFORE UPDATE ON items
    FOR EACH ROW EXECUTE FUNCTION guard_purged_item();
