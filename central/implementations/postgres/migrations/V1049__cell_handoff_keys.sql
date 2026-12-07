-- The key a cell seals a hand-over with (versolauth/versola#557). A sign-in taken by one cell for a user another holds, and a registration
-- begun in one cell for a user another will hold, travel between the cells as a signed seal (ES256, in a cookie). Central generates one
-- EC P-256 key pair for each cell when the cell is created: the public half goes to every `auth` in the cells sync, to verify a seal with,
-- and the private half only to that cell, encrypted to the RSA key its `auth` proved itself with. A cell holds no secret of its own for this
-- and an operator has nothing to configure.
--
-- One row per cell, written in the transaction that creates the cell and removed in the one that deletes it, explicitly: a cell with no
-- row (one that existed before this table) simply has no key until it is created again, and cannot hand over. Whether a cell may be
-- deleted is the service's to decide, and the key is not a reason to refuse or to keep it.
CREATE TABLE cell_handoff_keys (
    cell_id     TEXT PRIMARY KEY REFERENCES cells (id),
    -- Random, not derived from the cell: it is the `kid` of every seal the cell signs, so a verifier finds the key by it.
    key_id      TEXT        NOT NULL,
    -- The public JWK as published, with `kid`, `alg` and `use`.
    public_key  JSONB       NOT NULL,
    -- AES-GCM over the PKCS#8 bytes, under the same `clientSecretsSecret` that protects the private signing keys of the tenants (`jwks.private_key`)
    -- and client and resource secrets at rest: no new key material and no new trust boundary. Never returned by any admin route.
    private_key BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);

-- A key id names one key.
CREATE UNIQUE INDEX cell_handoff_keys_key_id_idx ON cell_handoff_keys (key_id);
