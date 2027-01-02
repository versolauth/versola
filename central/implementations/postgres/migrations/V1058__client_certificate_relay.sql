-- An edge that ends the mutual TLS of certificate-bound clients hands the client's certificate to the user's cell
-- (versolauth/versola#547). Two things have to be said before a cell believes such a certificate, and both are said here.
--
-- `edge_certificate_relays`: which edges may hand one over, one row per edge an operator has decided about. No row is the
-- same as `relays_client_certificates = false`. A deleted edge takes its row with it, so that an edge registered again
-- under the same id starts without the permission.
CREATE TABLE edge_certificate_relays (
    edge_id                    TEXT PRIMARY KEY REFERENCES edges(id) ON DELETE CASCADE,
    relays_client_certificates BOOLEAN NOT NULL
);

-- `client_certificate_relay_tenants`: the tenants that accept a client certificate handed over by the edges that serve
-- them. A row is the consent; withdrawing it deletes the row.
CREATE TABLE client_certificate_relay_tenants (
    tenant_id   TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    accepted_at TIMESTAMPTZ NOT NULL
);

-- `edge_certificate_bounds`: a certificate that names this edge id and was issued before `not_before` is not renewed by
-- central and not taken by a cell, which is how a copied key is put out of use without waiting for its certificate to
-- expire. Deliberately no reference to `edges`: the bound belongs to the id, not to one life of it, so a certificate of a
-- deleted edge does not count again when the id is registered anew.
CREATE TABLE edge_certificate_bounds (
    edge_id    TEXT PRIMARY KEY,
    not_before TIMESTAMPTZ NOT NULL
);

-- When the certificate starts to be valid, which is what a bound is compared with; an issuer dates it a little before
-- the moment of issue. Empty for a certificate issued before this column.
ALTER TABLE edge_certificates ADD COLUMN not_before TIMESTAMPTZ;
