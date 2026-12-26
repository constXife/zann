CREATE TABLE account_site_icons (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    host_tag TEXT NOT NULL CHECK (length(host_tag) = 64),
    seq BIGINT GENERATED ALWAYS AS IDENTITY,
    sealed BYTEA NOT NULL CHECK (octet_length(sealed) BETWEEN 1025 AND 1405),
    PRIMARY KEY (user_id, vault_id, host_tag)
);

CREATE UNIQUE INDEX account_site_icons_page ON account_site_icons (user_id, vault_id, seq);
