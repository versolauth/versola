-- An edge that ends the mutual TLS of certificate-bound clients hands the client's certificate to the user's cell
-- (versolauth/versola#547).
--
-- `edge_certificate_relays`: what an operator decided about an edge handing such certificates over, one row per edge
-- decided about. No row is an edge nobody decided about: it relays if it is the operator's own, and a partner's never
-- does. Deliberately no reference to `edges`: a permission withdrawn from an id stays withdrawn when the edge is deleted
-- and registered again under the same id, which is how an edge is rebuilt.
CREATE TABLE edge_certificate_relays (
    edge_id                    TEXT PRIMARY KEY,
    relays_client_certificates BOOLEAN NOT NULL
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
