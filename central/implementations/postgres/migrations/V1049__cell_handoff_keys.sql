-- The key a cell seals a hand-over with (versolauth/versola#557). A sign-in taken by one cell for a user another holds, and a registration
-- begun in one cell for a user another will hold, travel between the cells as a signed seal (ES256, in a cookie). Central generates one
-- EC P-256 key pair for each cell when the cell is created: the public half goes to every `auth` in the cells sync, to verify a seal with,
-- and the private half only to that cell, encrypted to the RSA key its `auth` proved itself with. A cell holds no secret of its own for this
-- and an operator has nothing to configure.
--
-- A cell has one key at a time and, while a key is being replaced, two: the one it signs with and the one it will sign with from `sign_from`.
-- A key is made with the cell, in the transaction that creates it, and removed in the one that deletes it, explicitly: a cell with no row (one
-- that existed before this table) simply has no key until it is created again, and cannot hand over. Whether a cell may be deleted is the
-- service's to decide, and the key is not a reason to refuse or to keep it.
--
-- Which row signs, which are published and which are retired is the service's to decide (`CellHandoffKey`): the signing key is the row with
-- the greatest `sign_from` that has passed, every row is published, and a row is deleted once the key that followed it has signed for long
-- enough that no seal of it is left to verify.
CREATE TABLE cell_handoff_keys (
    -- Random, not derived from the cell: it is the `kid` of every seal the cell signs, so a verifier finds the key by it.
    key_id      TEXT PRIMARY KEY,
    cell_id     TEXT        NOT NULL REFERENCES cells (id),
    -- The public JWK as published, with `kid`, `alg` and `use`.
    public_key  JSONB       NOT NULL,
    -- AES-GCM over the PKCS#8 bytes, under the same `clientSecretsSecret` that protects the private signing keys of the tenants (`jwks.private_key`)
    -- and client and resource secrets at rest: no new key material and no new trust boundary. Never returned by any admin route.
    private_key BYTEA       NOT NULL,
    -- The instant from which the cell signs with this key. A key is published from the moment it is a row, so that the cells that verify have read
    -- it before the first seal signed with it arrives; the first key of a cell signs at once (`sign_from` is `created_at`).
    sign_from   TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);

-- The keys of a cell: what rotation reads under the lock of the cell, and what is deleted with it.
CREATE INDEX cell_handoff_keys_cell_idx ON cell_handoff_keys (cell_id, sign_from);

-- A key added or removed changes what every replica of central serves in the cells sync without its cell's row changing, so it is announced as
-- a change of the cells (`notify_cell_change` of V1041): every replica reloads them.
CREATE TRIGGER cell_handoff_keys_notify
AFTER INSERT OR UPDATE OR DELETE ON cell_handoff_keys
FOR EACH STATEMENT EXECUTE FUNCTION notify_cell_change();
