-- A cell has two addresses (versolauth/versola#547). `internal_url` is its main listener, where an edge sends what a client or a browser asked
-- for (the OAuth and OpenID Connect surface). `service_url` is its additional listener, where central and an edge make their own calls: a user,
-- a move, a tombstone, the antifraud lists, the account page, a handoff. The second is never published, so those routes have no path from
-- outside the deployment.
--
-- A cell registered before this is given its internal address here, which is not where the service routes are any more: an operator sets the
-- real one (PUT /configuration/cells), and until then central's calls to that cell find no route.
ALTER TABLE cells ADD COLUMN service_url TEXT;
UPDATE cells SET service_url = internal_url;
ALTER TABLE cells ALTER COLUMN service_url SET NOT NULL;
