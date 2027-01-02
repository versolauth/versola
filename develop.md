# Development

How to run, test and build Versola locally. For production see [`deploy.md`](deploy.md); for
Kubernetes see [`k8s/README.md`](k8s/README.md).

1. [Running from source](#running-from-source)
2. [Testing and formatting](#testing-and-formatting)
3. [Environment config generation](#environment-config-generation) — `scripts/gen-env.scala`
4. [Docker images](#docker-images)
5. [Services, ports and certificates](#services-ports-and-certificates) — probes, native apps, mTLS
6. [Secrets (OpenBao)](#secrets-openbao)
7. [CI/CD pipeline](#cicd-pipeline)

---

## Running from source

Requires a JDK, [sbt](https://www.scala-sbt.org/), Docker,
[scala-cli](https://scala-cli.virtuslab.org/install), nginx, Node.js/npm and an OpenSSL 3 `openssl`
on `PATH` (macOS's LibreSSL lacks `-copy_extensions`; e.g. `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH`).

1. **Generate the dev config.** Answer `local` at the Name prompt
   ([details](#environment-config-generation)); it writes `auth/dev/env.conf`, `central/dev/env.conf`,
   `edge/dev/env.conf`, and the certificates under `edge/dev/internal-tls/` and `auth/dev/mtls/`:
   ```bash
   scala-cli run scripts/gen-env.scala
   ```
2. **Start Postgres** (and optionally Jaeger):
   ```bash
   docker-compose -f services.yml up -d postgres
   docker-compose -f services.yml up -d jaeger
   ```
3. **Build the login forms** that `central`, `auth` and `util` need (generated, gitignored):
   ```bash
   cd central-ui
   npm install
   npm run build:forms   # forms -> central/src/main/resources/forms, common.css -> util/src/main/resources/versola/forms
   npm run dev           # optional: the admin dashboard on port 3000
   ```
4. **Start the services**, each in its own terminal. They need `RUN_MIGRATIONS=true` against a fresh
   Postgres: without it a service only *validates* its schema on startup (deliberate for real
   deployments, see [`RUN_MIGRATIONS`](deploy.md#run_migrations)) and fails at once.
   ```bash
   PORT=9001 DPORT=9002 MPORT=9011 RUN_MIGRATIONS=true sbt -Denv.path=central/dev/env.conf "project central-postgres-impl; run"
   PORT=9003 DPORT=9004 APORT=9007 MPORT=9008 RUN_MIGRATIONS=true sbt -Denv.path=auth/dev/env.conf "project auth-postgres-impl; run"
   nginx -c "$(pwd)/edge/dev/internal-tls/nginx.conf"      # TLS terminator in front of auth; start it before edge
   PORT=9005 DPORT=9006 RUN_MIGRATIONS=true sbt -Denv.path=edge/dev/env.conf "project edge-postgres-impl; run"
   ```
   `MPORT` does anything only when the service's `env.conf` has a `mutual-tls` block (the `local`
   target writes one for auth and one for central). Central's is required: it is the only listener
   the edge surface is served on, and edge, which syncs from it, refuses to start without
   `central.mutual-tls`.
5. **Log in** at <http://localhost:9005/login/central-admin> with `admin` / `Admin1234!`, OTP `123456`.

**Why the nginx terminator is not optional.** `central-admin` is registered as `tls_client_auth` by
edge (#353: the `default` tenant is on the FAPI 2.0 security profile, which admits no `client_secret`
client). Its certificate, `edge/dev/internal-tls/central-admin.{crt,key}`, is signed by the
terminator's CA and carried in `central/dev/env.conf`'s `bootstrap.central-admin-mtls`. Edge reaches
auth through the terminator (`versola-internal-url`) because an RFC 8705 client certificate is
presented in a TLS handshake and auth reads one only from a header; the terminator forwards it in
`ssl-client-cert`. Without it every edge → auth call is refused, and edge cannot push
`central-admin`'s request to `/par`.

The other targets differ. `docker-local` and `vps` need neither the terminator nor a certificate in
the config: central issues `central-admin`'s certificate itself through step-ca and renews it, and edge
presents it to auth's own mutual-TLS listener (`native` in `edge.conf`); the proxy in front of auth
clears `ssl-client-cert`, so a certificate cannot be asserted from outside. Redeploying over a
deployment from before this keeps `central-admin` on its `client_secret` and central then refuses to
boot ("A client's authentication method is fixed when it is created"): delete the `central-admin`
client or start from empty volumes. The interactive and k8s targets get no `central-admin-mtls`, so
`central-admin` stays on its `client_secret` there and central logs that it is outside the tenant's profile.

---

## Testing and formatting

```bash
sbt compile                      # all services
sbt Test/compile                 # also compiles e2e
sbt test                         # unit tests; needs Postgres and the built forms, see below
sbt e2e/test                     # end-to-end; needs the services staged as in CI's "Stage services for e2e tests" step
sbt tools/test                   # scripts/gen-env.scala
cd central-ui && npm run test:unit && npm run test:ui   # Vitest, Playwright
```

**Database-reading e2e specs:** the e2e specs that read or write the services' own database need `E2E_DB_URL` (auth's)
and `E2E_CENTRAL_DB_URL` (central's), the JDBC URLs of the database the staged services use. They have no default, so a
spec never aims at a developer's unrelated local Postgres; without them those specs fail with a message naming the
variable. `E2E_DB_USER`/`E2E_DB_PASSWORD` and `E2E_CENTRAL_DB_USER`/`E2E_CENTRAL_DB_PASSWORD` default to `dev`/`1234`,
what the `local` target of `scripts/gen-env.scala` writes.

**Antifraud load scenarios:** `loadgen` with `role = antifraud` drives the phone-OTP flow with and without antifraud against a local
stack, counting the SMS sent and the latency antifraud adds; commands and profiles are in
[`loadgen/antifraud/README.md`](loadgen/antifraud/README.md).

**Postgres for `sbt test`:** `docker-compose -f services.yml up -d --build postgres`. It serves TLS (and
still accepts plaintext), so every spec, `PostgresTlsConnectionSpec` included, runs against it; the CA it
generates is written to `target/postgres-tls/ca.crt` (the container runs as the `postgres` user, so on
Linux run `mkdir -p target/postgres-tls && chmod a+w target/postgres-tls` first). To run next to another
stack or worktree, publish it elsewhere with `POSTGRES_PORT=5433` and run the tests with
`POSTGRES_HOST=localhost:5433`; `POSTGRES_TLS_HOST` and `POSTGRES_TLS_CA` override where the TLS spec
connects and which CA it trusts.

### Formatting

Scala code is formatted with scalafmt per `.scalafmt.conf` (CLI: `scalafmt`; it reads the pinned version
from the config). Before a push run `scalafmt --mode diff --diff-branch origin/main` and commit the
result; `scalafmt --test` checks without writing.

The project-wide reformat commit is listed in `.git-blame-ignore-revs`, so it does not hide the real
author of each line in `git blame`. GitHub honours that file on its own; for local `git blame` (and IDE
annotate) run once per clone:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

---

## Environment config generation

The `scripts/gen-env.scala` script generates HOCON config files for all three services
(`auth`, `central`, `edge`) with freshly generated RSA-2048 key pairs and random secrets.
It requires [scala-cli](https://scala-cli.virtuslab.org/install).

```bash
scala-cli run scripts/gen-env.scala
```

The script first asks for the environment **Name** (default `local`):

- **`local`** — runs non-interactively. All remaining prompts are skipped and defaults are
  used (`localhost`-based — auth/central/edge are assumed to share one network, e.g. run
  directly via `sbt` or with `network_mode: host`). Files are written to the service dev
  directories consumed by `sbt` (see below):
    - `auth/dev/env.conf`
    - `central/dev/env.conf`
    - `edge/dev/env.conf`

  central's required `partition-id` is `local` here. Every target takes `--partition-id=<id>`; `vps` also reads `PARTITION_ID`, and
  an interactive target asks. Without an answer it is `default`, and it cannot be changed after central's first start.

  This is the only target that sets auth's optional `cell-id` (`local-1`), so the stack
  `sbt e2e/test` drives issues its authorization codes, refresh tokens and PAR `request_uri`s
  (and the public session id, the `sid` claim, and the `__Host-SSO_CONVERSATION` cookie) with the `v1.<cell>.` routing prefix and names the cell in the `cell` JOSE header parameter of
  access tokens (#547, #558, #606).
  Every other target leaves the key commented out, which keeps those values exactly as they
  were; an unprefixed value is accepted either way.
- **`docker-local`** — also runs non-interactively, for the case where auth/central/edge
  each run in their own container on one Docker Compose bridge network, sitting behind
  nginx as the entry point for application traffic (used by `versola bootstrap local`). Files are
  written to `.local/env/docker-local/` (see below). The proxy (`2821`), OpenBao (`8200`) and the
  diagnostic ports (central `8091`, auth `8081`, edge `8096`) are published on `127.0.0.1` only.
  Diagnostics serve `/metrics`, `/liveness` and `/readiness`; the CLI polls `/readiness` from the host.
  Listeners inside the containers remain reachable on the Compose network.

  Defaults split into two kinds, and it matters which is which:
    - **Real network calls between containers** (Postgres, `central`'s and `edge`'s calls
      to `auth`'s admin API) point at the other container's Compose service name, e.g.
      `http://auth:8080`, `jdbc:postgresql://postgres:5432/...` — containers on a bridge
      network can't reach each other via `localhost`.
    - **Anything a browser has to load** (auth/edge's own public URLs, the post-login
      redirect) points at the proxy's published port instead, `http://localhost:2821` — a
      browser outside the Compose network has no way to resolve `auth` or `edge` as
      hostnames, and edge's own port isn't published to the host at all.

    `edge` needs both at once for one thing: `EdgeConfig.versolaUrl` (public — the
    browser redirect, and the token `iss` check) vs `EdgeConfig.internalUrl` (real
    network call — edge's own token/userinfo exchange with `auth`), which resolves
    from the optional `EdgeConfig.versolaInternalUrl` field and falls back to
    `versolaUrl` when it's absent, so configs generated before this field existed
    keep working. Getting this backwards doesn't fail loudly; it 404s or
    connection-refuses partway through a login that otherwise looks like it's
    working.
- **`vps`** — also runs non-interactively, for a real server deployed with
  `versola bootstrap vps` / `versola configure vps` (see [`deploy.md`](deploy.md)).
  auth/central/edge run with `network_mode: host` there, and Postgres is by default a
  native install or a managed cluster rather than a container this manages (with
  `POSTGRES_MODE=bundled` the compose file also runs one, see below), so real network
  calls point at `127.0.0.1` (Postgres at `POSTGRES_HOST`) instead of a Compose service name,
  and the public URL is the actual domain (`AUTH_URL`, e.g. `https://id.versola.io`)
  instead of a local port. The reverse proxy in front of them is not configured here:
  `versola-cli` generates and runs it. Files are written to `.local/env/vps/`.

  Every secret field is a `${VAR}` placeholder here too, same as `docker-local` —
  see "Secrets (OpenBao)" below. vps additionally placeholders Postgres's password
  and the admin bootstrap password, which `docker-local` doesn't: `docker-local`'s
  Postgres is a throwaway container this same run also creates, while vps's Postgres
  role lives on a server this script doesn't control — the password generated here
  becomes the real one only on the first `configure` against an empty OpenBao, and
  `versola-cli` then writes the SQL that gives the role that password to a file and prints the command to run it (deploy.md, "Database, role and schemas").

  **`POSTGRES_MODE=bundled`** (an input of `versola-tools`, next to `POSTGRES_HOST`; default `external`, which
  leaves the bundle exactly as it was) adds a `postgres` service to the compose file: the pinned
  `postgres:<major>.<minor>` image on `network_mode: host`, listening on `127.0.0.1:5432` only, a
  `pg_isready` healthcheck that `migrate`, `central`, `auth` and `edge` wait for, and the external volume
  `versola-postgres-data-vps` for its data (`PGDATA=/var/lib/postgresql/data`, no major in the path). Its
  first start (an empty data directory, and only then) creates the database and, through
  `postgres-init-schemas.sh`, the role from the configs `gen-env` wrote (`VERSOLA_PG_ROLE`, not a
  superuser) owning it and the `auth`, `central` and `edge` schemas, so there is no manual SQL; the
  superuser `postgres` is left without a password and loopback TCP needs `scram-sha-256`. The
  password comes from a `postgres.secrets.env` that holds `POSTGRES_PASSWORD` and nothing else of auth's
  secrets; `versola-cli` writes it next to the other `*.secrets.env`. `POSTGRES_HOST` is then
  `127.0.0.1:5432` (the default; any other value is refused), the URLs get `sslmode=disable` from the
  loopback rule above, and `POSTGRES_CA_FILE` is refused. The check is
  `sh docker/versola-tools/test/entrypoint-postgres-mode.test.sh`.
- **any other name** — runs interactively, prompting for service URLs and Postgres
  credentials. Files are written to `.local/env/<name>/` (`auth.conf`, `central.conf`,
  `edge.conf`).

**A further cell** (`--cell-id=<id> --central-public-jwk-file=<central.service-public-key.jwk of the first run>`) writes `auth.conf`
and `auth.generated-secrets.env` for one more `auth` of an installation that already runs, and no `central.conf`. Every secret is generated fresh in every run, on
every target, and central refuses to move a user between cells whose `passwords-secret`, `refresh-tokens-secret`, `sessions-secret`,
`session-cookie-secret`, `user-agent-cookie-secret`, `antifraud-subject-secret`, issuer or mutual-TLS external URL differ (`cell_settings_differ`). So a
further cell for `vps` and `k8s` also takes `--shared-secrets-from=<auth.generated-secrets.env of the first cell>`, which copies those six secrets,
`JWT_PRIVATE_KEY` (the key central publishes the tenant's tokens under) and `CLIENT_SECRETS_SECRET`; the service key pair, the cell id, the database
password and the secrets only that cell uses are still generated for it. `docker-local` takes the flag but does not need it (its
placeholders resolve against the stand's one OpenBao, where an existing value wins), and the run fails without it for `vps` and `k8s`. The issuer and the mutual-TLS external URL are
the same by `--auth-url` and `--mtls-domain`. The table of what is shared and what is the cell's own is in `k8s/README.md`.

---

## Docker images

The runtime images no longer bundle sbt -- `docker build` copies an already
built application from `<module>/target/universal/stage` (same as CI, see
`ci-cd.yml`'s "Stage services for release images" step), it doesn't build it.
Stage the module first, then build:

```bash
sbt "auth-postgres-impl/stage"
docker build -t versola-auth -f docker/Dockerfile.auth .
```

Run the Docker image (mount config file):
```bash
docker run -p 8080:8080 -p 8081:8081 \
  -v $(pwd)/auth/dev/env.conf:/app/config/env.conf:ro \
  versola-auth
```

To build central or edge locally:
```bash
sbt "central-postgres-impl/stage"
docker build -t versola-central -f docker/Dockerfile.central .

sbt "edge-postgres-impl/stage"
docker build -t versola-edge -f docker/Dockerfile.edge .
```

(`central` additionally expects the forms already built (`npm run build:forms`, see [Running from source](#running-from-source)) before staging, same as CI's `build` job.)

You can override the config path via `CONFIG_PATH` environment variable:
```bash
docker run -p 8080:8080 -p 8081:8081 \
  -v /path/to/your/env.conf:/custom/path/env.conf:ro \
  -e CONFIG_PATH=/custom/path/env.conf \
  versola-auth
```

(The Dockerfiles `EXPOSE 8080 9345`, but the diagnostics server listens on
`DPORT`, 8081 by default — publish that one.)

---

## Services, ports and certificates

### HTTP Server

Metrics, liveness, and readiness probes are served on the diagnostics port (`DPORT`, default 8081):
- `GET /metrics`
- `GET /liveness`
- `GET /readiness`

The application API is served on the main port (`PORT`, default 8080). Services may expose a
separate internal application surface on `APORT` (default 8082); auth serves there, and only there, what `central` and `edge`
ask of it (users, moves between cells, the antifraud lists, Account Settings), so its main port carries the OAuth and OpenID
Connect surface alone and `APORT` is never published.
Auth and central may also expose a third surface on `MPORT` (default 8083); `MBIND_HOST` sets where it
binds, `BIND_HOST` unless set, since it is the one listener a deployment may need to reach from outside
the host or cluster. Central's is the edge surface, described under "The edge surface" below. Auth's is RFC 8705 §5's mutual-TLS
listener, terminating TLS itself and demanding a client certificate on the handshake, rather
than reading one from a header a proxy forwarded. It is served only when `auth/dev/env.conf`
carries a `mutual-tls` block -- absent one, `MPORT` does nothing. `scripts/gen-env.scala`'s
`local` target writes that block, plus the certificate it presents and a client certificate
signed by the same CA (`auth/dev/mtls/{ca,server,client}.{crt,key}`) for e2e's own use --
see `MutualTlsListenerSpec`. The `docker-local`/`vps`/`k8s` configs do carry the block, and the bundle / chart
issue the certificate it names -- see [Certificate storage and rotation](#certificate-storage-and-rotation-440).

The ports are configured via `PORT`, `DPORT`, `APORT`, and `MPORT` environment variables.

### Request body limits

A request body is bounded by the server before a route runs; a larger one is answered `413` and no route sees it. Every listener of every service
is zio-http's `Server.Config.default`, which reads a body whole and refuses one over 100 KiB, except where a service says otherwise:

| Service and listener | Largest body |
| --- | --- |
| `edge`, every listener (the pages of a sign-in and the issuer's endpoints, `/native/*`, the resource proxy, the mutual-TLS listener) | 100 KiB. `IssuerFront.BodyLimit` is the same figure; the server answers first, with a bare `413`, and edge's own check (the page "The request is too large", or `{"error":"request_too_large"}` on the issuer's endpoints, `issuer_body_too_large`) is reached only if the server were configured for larger bodies |
| `central`, every listener | 100 KiB |
| `auth`, every route but the two below | 100 KiB (`RequestBodyLimits.DefaultMax`, kept by a middleware because auth's server hands bodies over as a stream) |
| `auth`, `POST /users/arrivals` (central moving a user in) | 3 MiB (`UserMoveController.MaxArrivalBody`) |
| `auth`, `POST /cell/tombstones/import` (central retiring a cell) | 2 MiB (`TombstoneController.MaxImportBody`) |

Whatever stands in front of a service (an ingress, a gateway, a mesh) needs a limit of its own at least as large; between cells, `k8s/README.md` ("The network between the releases") says which.

### Client certificates through EST (RFC 7030)

The `local` target also writes `est { enabled = true, ca-certificates = ... }` (the CA central issues from) into `auth/dev/env.conf`
and a `client-identity { max-age = "20 seconds", renew-window = 1.0 }` into `central/dev/env.conf`: a client registered with `estEnrollment` enrols at `/.well-known/est/simpleenroll` on auth and renews at
`/.well-known/est/simplereenroll` on `MPORT`, and the short chain is what lets `EstEnrollmentSpec` watch it end and be extended.
Central issues from the CA of `client-certificate-authority` (the one `auth/dev/mtls/trusted-clients.crt` trusts). The e2e spec drives
`openssl` as the client; see [`deploy.md`](deploy.md#client-certificates-through-est-rfc-7030) for the deployment side.

`scripts/est-smoke.sh` is a runbook for a running stand (not run by CI): it creates a test client, enrols with openssl, calls
`/token` over the mutual-TLS origin, renews, checks the old certificate, revokes and deletes the client. It reads
`AUTH_URL`, `AUTH_MTLS_URL`, `CENTRAL_ADMIN_URL` and `CENTRAL_ADMIN_SECRET` from the environment, refuses to run unless every
host is in `EST_SMOKE_ALLOWED_HOSTS`, never prints a token or a key, and waits for the renew window up to
`EST_SMOKE_MAX_WAIT_SECONDS` (the window is a third of the certificate's life by default).

### Native apps through edge (#420)

The `native { ... }` block that the `local` target writes into `edge/dev/env.conf` switches on edge's
`POST /native/{start,complete,token,revoke}/{clientId}` endpoints; without the block every one of them
answers 404.

Edge authenticates to auth there as an edge-fronted native client (`applicationType = native`,
`tls_client_auth`), calling auth's `MPORT` listener directly and pinning `auth/dev/mtls/server.crt`. The
client certificate it presents is the `edgeClientCertificate` that central syncs. That certificate has to
be issued by a CA named in auth's `mutual-tls.trusted-certificates`, because the HTTP server passes auth
only the leaf certificate, never the chain.

A registration can ask central to issue that certificate (`issueEdgeClientCertificate`, #440)
instead of supplying it: central signs one from its `client-certificate-authority` and registers
the client `tls_client_auth` by its subject (`CN=<client>,OU=<tenant>,O=Versola`). The `local`
target points that CA at the terminator's (`edge/dev/internal-tls/ca.{crt,key}`), the one issuer
nginx advertises, and writes `auth/dev/mtls/trusted-clients.crt` -- the listener's own CA plus the
terminator's -- as the listener's `trusted-certificates`, so one issued certificate serves an
edge-fronted web client through nginx and a native one on `MPORT`. Without a
`client-certificate-authority`, central refuses such a registration.

### Edge's own mutual-TLS listener, and edge as a caller of `/userinfo`

An API behind edge's `/resources` can be called with a token bound to the *caller's* client certificate
(RFC 8705 §3). Edge's plain listener cannot see that certificate, so edge also serves
`/resources/{resourceId}/{path}` -- and nothing else -- on `MPORT` (unset: 8083, `MBIND_HOST`) when
`edge/dev/env.conf` has a `mutual-tls { certificate, private-key, trusted-certificates, external-url }` block.
`trusted-certificates` is the CA(s) of the callers; a `Bearer` token with `cnf.x5t#S256` is accepted only for
the certificate it names. The `local` target writes the block, generates the listener's own certificate
(`edge/dev/mtls/{ca,server}.{crt,key}`) and trusts `auth/dev/mtls/ca.crt` for callers, so e2e's
`EdgeResourcesMutualTlsSpec` signs a bank's certificate with that CA.

Auth cannot verify the caller's token holder for such a request, so edge calls `/userinfo` over its **own**
certificate (the one it presents to central) to auth's mutual-TLS listener (`native.auth-mutual-tls-url`).
Auth takes it as the proof when the certificate names exactly one edge (`urn:versola:edge:<id>`) and was
signed by a certificate in `mutual-tls.edge-trusted-certificates` -- a CA that issues edge certificates and
nothing else, which `auth` checks is a CA at startup; the listener's `trusted-certificates` must also contain it, so
that the handshake succeeds. Central must still list the edge (`GET /configuration/edges/registry`, which `auth` syncs)
and have assigned it the tenant of the token's client, so deleting an edge cuts its certificate off. The
`local` target sets it to `central/dev/mtls/ca.crt` (which signed `edge-client.*`) and adds that CA to
`auth/dev/mtls/trusted-clients.crt`. Without it, a key-bound token or a certificate-bound token of a caller
fails on an endpoint with `fetchUserInfo`.

### The edge surface on central (#554)

Central serves what an edge reads (`GET /edge/sync/*`) and the certificate signing an edge enrols
through (`POST /edge/clients/edge-certificate/sign`) on one listener only: its `MPORT` mutual-TLS
listener, configured by `mutual-tls { certificate, private-key, trusted-certificates }`. Every other
central route, and auth's `/configuration/*` reads, stay on the main listener, which refuses an edge
token.

The listener is meant to be reachable from wherever an edge runs, so it is not left to network
placement. Two things are required of every call: the TLS handshake presents a certificate that
chains to `trusted-certificates`, and that certificate carries the URI name
`urn:versola:edge:<edge id>` for the same edge the signed token names (`authorizeEdge`). The first
keeps strangers off the port; the second means a certificate issued to one edge cannot be used with
another's token, and a stolen token is useless without a certificate. `trusted-certificates` must
therefore vouch for **edge certificates only** -- a dedicated CA or issuer, not the one that signs
auth's clients' certificates, and not a public CA.

On the edge, `central { url = "https://...", mutual-tls { certificate, private-key,
trusted-certificates = [...] } }`: the certificate it presents and a **pin** on central's own leaf
(a list, for the overlap-window rotation under (2) below; a CA is refused at startup). Edge refuses to
start without it. The certificate files are read at startup, so renewing them -- cert-manager
rewrites the mounted Secret, step-ca's renewal rewrites the file -- takes effect on the next
restart; issue edge certificates with a lifetime comfortably longer than the interval between
restarts you can guarantee. Nothing is registered in central when an edge certificate is renewed:
the URI name is the only link, which is why it is a name and not a pinned fingerprint.

`local` writes `central/dev/mtls/{ca,server,edge-client}.{crt,key}` (a CA of its own, central's
leaf, and `edge-default`'s certificate) for both services and e2e's `EdgeSyncSurfaceSpec`.
`MPORT=9011` there. docker-local: `mtls-init` issues `central-server.*` and `edge-client.*`
into the shared `/app/mtls` volume; k8s: the chart's `pki` block (cert-manager).

vps (the compose bundle that `versola-cli` deploys) splits the roles across three intermediates of one
step-ca root, so the rule above is enforced by the handshake and not only by the name: `central`
trusts `/app/mtls/edge-ca.crt`, which holds the **edge** intermediate and nothing else, so a client
certificate (from the **client** intermediate) does not complete the handshake, and `auth` trusts
`/app/mtls/auth-trust.crt` (client + edge; its `edge-trusted-certificates` is `/app/mtls/edge-ca.crt`, the
edge intermediate alone: `/userinfo` takes a call over a certificate that intermediate signed and that
names an edge as the proof that the edge verified the token's holder -- see "Edge's own mutual-TLS listener" below). The listener
leaves come from the **server** intermediate (365 days), the edge identity of the local edge from the edge
intermediate (365 days; `versola configure vps --cert-lifetime-days N`, 0 = unlimited). **`central` signs edge identities itself** (`/edge/enroll`,
`/edge/certificate/renew`) with the edge intermediate, so that its listener, which trusts only that
intermediate, accepts them: `mtls-init` puts `edge-ca.crt` and `edge-ca.key` (unencrypted PKCS#8, 0600)
into `versola-central-ca-*` -- the volume only central mounts, `/app/ca`, never the shared
`/app/mtls` -- and `central.conf` gets `edge-certificate-authority { certificate, private-key }`. That
is acceptable because central already decides which edges exist (registering one and enrolling it are
both its admin API). Clients' certificates are still signed by the client intermediate through
step-ca's `central` provisioner (`client-certificates`). `central`'s `MPORT` is bound to loopback there (`MBIND_HOST`);
central's `APORT` (8094, not auth's 8082) is the enrollment listener (`POST /edge/enroll` only), also loopback. A remote edge or
an external client reaches them only through public names that are opt-in
(`versola configure vps --mtls-domain`, `--central-mtls-domain`, `--central-domain`), which
`versola-cli`'s proxy forwards; the first two are added to the leaf's SAN by `mtls-init` through
`MTLS_DOMAIN` / `CENTRAL_MTLS_DOMAIN` of `versola-tools`. The local edge keeps using
`https://127.0.0.1:8083` and `:8093`, never the public names.

### Certificate storage and rotation (#440)

Three certificate relationships exist in the mTLS work, with different rotation properties:

| | What | Shape in config | Rotation |
|---|---|---|---|
| 1 | auth's trust anchor for incoming client certificates (`mutual-tls.trusted-certificates`) | PEM path; the file may hold **several CAs** | overlap window: keep outgoing + incoming CA in the file, reissue clients, drop the outgoing CA |
| 2 | edge's pin on auth's own listener certificate (`native.trusted-certificates`, `versola-internal-trusted-certificates`) | **list** of PEM paths, each a **leaf** (a CA is refused at startup, in every certificate of every file) | overlap window: publish `[old leaf, new leaf]` on every edge, cut auth over to the new certificate, drop the old pin |
| 2b | edge's own certificate on central's `MPORT` listener, and central's trust anchor for it (`mutual-tls.trusted-certificates`) | PEM paths; the edge's certificate must carry `urn:versola:edge:<id>`; edge pins central's leaf as in (2) | the deployment re-issues the edge certificate from the edge CA (vps: `mtls-init`, 365 days by default, `MTLS_INIT_PHASE=identity`) and restarts the edge -- no registration in central; a CA change follows (1) |
| 3 | client certificates of edge-fronted clients | the edge enrols for it (`enrollEdgeClientCertificate`, key on the edge) -- or `edgeClientCertificate` in central (PEM + PKCS#8 key) | 14-day certificates; the edge renews at a third of the lifetime left, or central renews the one it issued at 4 days left |

**(1) CA rotation.** Netty loads every certificate in the file, so no code is involved --
`ClientCaBundleRotationSpec` proves that clients issued by either CA connect while both are in
the file and that dropping one ends it. The order matters: add the incoming CA and restart auth
(it reads the file at startup); reissue every client certificate from the incoming CA and let
`cert-sync` (or a human) put it into central; only then remove the outgoing CA. Under Kubernetes
trust-manager maintains that union (`pki.trustBundle`, [k8s/README.md](k8s/README.md)).

**(2) Pin rotation.** Both fields are lists, e.g.

```hocon
native {
  trusted-certificates = ["/certs/auth-mtls-old.crt", "/certs/auth-mtls-new.crt"]
}
versola-internal-trusted-certificates = ["/certs/auth-internal.crt"]
```

and the TLS client accepts a server certificate matching *any* entry. Roll it out as: (a) put
`{old, new}` on every edge and restart them; (b) switch auth to the new certificate and restart
it; (c) once every edge has the new set, drop the old entry. Edge reads the files at startup, so
a changed file needs a restart. A single-element list is the previous behaviour; the previous
bare-string form (`trusted-certificates = "/path"`) no longer parses -- wrap it in `[...]`.

In the vps bundle the overlap is built in. Edge's pins are always the pairs
`/app/mtls/server.crt` + `server.next.crt` (auth) and `central-server.crt` + `central-server.next.crt`
(central); `<name>.next.crt` is a copy of the current leaf until a replacement is staged. `mtls-init`
(`docker/versola-tools/mtls-init.sh`, whose header is the contract) does the steps of (a)-(c)
as phases of `MTLS_INIT_PHASE`, run with
`docker compose run --rm -e MTLS_INIT_PHASE=<phase> mtls-init` and driven by `versola certs renew`
and `rollout`:

1. `prepare`: for each server leaf that is due, write the replacement as `<name>.next.crt` and
   `<name>.next.key`; the current pair is untouched. Printing `mtls-init: staged <name>` and
   `mtls-init: changed`. Repeating it keeps what is staged, so a renewal cut off here goes on to 3.
2. Restart `edge`: it now pins old and new.
3. `commit`: the staged pair becomes the current pair (`mtls-init: committed <name>`); `<name>.next.crt`
   stays as a copy of it. With nothing staged it prints nothing.
4. Restart the service whose leaf changed (`auth` or `central`).

`all` (the default, what `up` runs) skips the choreography and replaces what is due in place, with
the short gap described in [deploy.md](deploy.md#mutual-tls-certificates); `identity` renews only
`edge-client`, which nobody pins; `report` changes nothing and prints one line per certificate,
`mtls-init: cert <file> notBefore=<UTC> notAfter=<UTC> subject=<CN or URN>`, for `doctor` and `status`.
`docker/versola-tools/test/mtls-init.test.sh` runs every phase against a throwaway step-ca in Docker.
`docker/versola-tools/test/step-ca-init.test.sh` checks that creating the CA (`step-ca-init.sh`, which both compose
fragments run instead of the image's own init) and starting it print nothing secret, that a CA the image made
is left as it is, and that the fragments' own lines removing the unused `versola` provisioner do so once and keep
`central`'s.

**(3a) Client certificates the edge enrols for (#463) -- preferred.** Register an edge-fronted client with
`"enrollEdgeClientCertificate": true` (and `mtlsAuth`, or none for `CN=<client>,OU=<tenant>,O=Versola`).
Central stores **neither a certificate nor a key** -- only that the client is enrolled
(`edge_certificate_enrollment`, with when and for which edge the last certificate was signed). Each edge
replica generates its own EC P-256 key (held in the process and sent nowhere; the TLS stack needs a file, so it is written to the owner-only directory `ClientCertificateFiles` removes on a graceful shutdown), and the client sync tells it
what the certificate must say (`edgeCertificateSubject`); it sends a PKCS#10 request for exactly that to
`POST /edge/clients/edge-certificate/sign`, authenticated as the edge itself (the signed token it
syncs with -- only a registered edge may call it, and it is not on the admin API). Central checks the client
is enrolled and that the request is signed by its own key and names exactly the registered subject and
alternative names, has the CA sign it (below), checks the result carries what `mtlsAuth` expects, and
returns the chain. The edge renews when a third of the lifetime is left -- on its ordinary client sync, so
no new schedule -- keeps the current certificate if the CA is briefly unavailable, and enrols again after a
restart. Replicas hold different certificates carrying the same subject, which is what auth recognises the
client by. Mutually exclusive with `issueEdgeClientCertificate` and with supplying `edgeClientCertificate`, and only for a native app fronted by edge (`applicationType: native`): a web client's tokens are bound to its certificate (RFC 8705 §3) and replicas enrolling separately would not share it, so a web client takes `issueEdgeClientCertificate`.

**(3b) Client certificates issued by central** (`issueEdgeClientCertificate`), where central generates the key
pair and stores the certificate and key encrypted, then renews it itself. Kept for deployments that have
clients registered this way; (3a) is the one to use for new ones.

**Issuing, and the CAs both modes sign through.** For (3b), register an edge-fronted client with
`"issueEdgeClientCertificate": true` (and `mtlsAuth`) and central generates an EC P-256 key pair and
a PKCS#10 request whose subject and SAN are built from the `mtlsAuth` it registers, has a CA sign it,
validates that the result names what `mtlsAuth` expects, and stores it as `edgeClientCertificate`. It
renews every certificate it issued once less than `renew-before` remains (checked every
`check-interval`), and `POST /configuration/clients/edge-certificate/renew?clientId=` renews one now.
A certificate you supply yourself through an update stops central renewing that client's.

Where `mtlsAuth` is left out, the client is recognised by the subject `CN=<client>,OU=<tenant>,O=Versola`
(what a registration has always got from `client-certificate-authority`, above). Central normally
holds **no CA key**: the signing is delegated through `ClientCertificateIssuer`, configured by the
`client-certificates` block of `central.conf`:

```hocon
client-certificates {
  validity     = "14 days"
  renew-before = "4 days"
  # exactly one of:
  step-ca       { url = "https://step-ca:9000", root-certificate = "/app/ca/root_ca.crt",
                  provisioner = "central", provisioner-key = "/app/ca/provisioner.json" }
  cert-manager  { issuer-name = "versola-client-ca" }   # + issuer-kind, issuer-group, namespace
}
```

- **step-ca** (docker-local, vps): a one-time token from a JWK provisioner (`central`, which the
  compose file creates with a 14-day maximum and a template that keeps the request's subject and
  limits the certificate to client authentication). The provisioner key is the only thing central
  holds; a CA created before that template existed keeps the default one, which rewrites the subject
  to the bare CN -- central then refuses a longer `subject_dn` registration with that reason.
- **cert-manager** (k8s): a `CertificateRequest` created with the pod's service account, which may only
  create, get and delete those in its namespace.
- **`client-certificate-authority`** (the `local` stack, or any deployment that already has one): the one
  backend where central holds the CA's certificate *and key*. Used when no `client-certificates` block
  names a CA; it signs the request itself, leaf only, and gets the same renewal. Prefer the other two.

Which clients central issued for is recorded in `client_certificate_issuance` (serial, expiry; no key
material) -- the beginning of the audit trail #462 designs. Generating keys on edge instead of in
central is #463.

**Externally issued certificates.** `versola-tools`' `cert-sync` command (`migrate-tool`'s
`CertSyncTool`) still copies certificates something else issued (cert-manager through the chart's
`pki.clients`, or by hand) into central: it reads `$CERT_SYNC_DIR/<client-id>/tls.{crt,key}` and `PUT`s
`/configuration/clients` with only `edgeClientCertificate` whenever the content changes
(`CENTRAL_URL`, `CENTRAL_SECRET`/`CENTRAL_SECRET_FILE`/`CENTRAL_RESOURCE_SECRET`,
`CERT_SYNC_INTERVAL_SECONDS`; `0` runs one pass). Off by default. Keys must be unencrypted PKCS#8.

---

## Secrets (OpenBao)

1. [How it works](#how-it-works)
2. [Automatic setup](#automatic-setup)
3. [Changing a stored secret](#changing-a-stored-secret)
4. [Moving a deployment that already has secrets](#moving-a-deployment-that-already-has-secrets)
5. [Running OpenBao yourself](#running-openbao-yourself---setup-openbao)
6. [The secret schema (adding a secret)](#the-secret-schema-adding-a-secret)
7. [How the CLI applies the schema](#how-the-cli-applies-the-schema)

### How it works

For `docker-local` and `vps`, `auth.conf`, `central.conf` and `edge.conf` never contain a secret's
value. Every secret field (JWT signing key, session and cookie secrets, Postgres password, admin
bootstrap password, …) is a required `${VAR}` HOCON placeholder (`secretField`/`secretKeyField` in
`gen-env.scala` say why it is required and not optional). `versola-cli` resolves each one against an
[OpenBao](https://openbao.org/) server before it starts anything:

- an existing value in OpenBao **wins** over the freshly generated candidate, so secrets survive every
  reconfigure;
- a missing one is generated and stored, except secrets the schema marks
  `generate-on-first-install-only`, which are an error on an upgrade
  ([schema](#the-secret-schema-adding-a-secret));
- the result is written to `<service>.secrets.env` beside the configs, which Compose passes to the
  containers. The services never talk to OpenBao.

The code is `internal/openbao` and `internal/deploy/secrets.go` in `versola-cli`.

Secrets live at `secret/versola/<target>/{auth,central,edge}` (KV v2), where `<target>` is `local` or
`vps` — `versola-cli`'s names, not `docker-local`. One value is stored apart, at
`secret/versola/<target>/utils`: the private key of the `utils` client (`loadgen provision`'s
`provision.provisioner-private-key`), because nothing under a service's path may be a key that
`central` must not hold. A stored key wins over the one `gen-env` generates on each run and central's
public half is derived from it, so the pair survives reconfigures. `configure` leaves the resolved key in
the bundle directory as `utils.private-key.jwk` (mode `0600`).

### Automatic setup

`versola configure <target> <version>` (and `bootstrap`) starts the `versola-openbao-<target>`
container and, on its first run, **provisions it itself**: init with a single unseal key, unseal,
enable KV v2 and AppRole, write a policy limited to `secret/data/versola/<target>/*`, create the
`versola-<target>` role and store its credentials. It keeps two files in `~/.versola/openbao/`:

| File | Holds |
|---|---|
| `<target>.json` | the AppRole `role-id`/`secret-id` it reads and writes secrets with (`configure` prints only this file's path) |
| `<target>-admin.json` | the root token and unseal key |

OpenBao comes back **sealed** after every container restart; every command that logs in to it
(`configure`, `rollout`, `secrets plan|test|login`) first unseals it with the key in
`<target>-admin.json`, but only on a loopback address, and with `--setup-openbao` you unseal it yourself.
`configure` also recreates the container if it was stopped or its
`openbao.hcl` went away with an old bundle. **Keep a copy of both files off the machine** — neither value
is recoverable if lost. On `vps`, if saving `-admin.json` fails right after init, `configure` stops
instead of printing a root token into a server terminal; that instance is then unusable and its volume
has to be recreated.

The container and its data volume (`versola-openbao-file-<target>`) are named per target. Both targets
bind port 8200, so only one can run at a time on a machine; `configure` says so if the other is still up.

### Changing a stored secret

Use `bao kv patch`, which merges into a path; `bao kv put` **replaces the whole path** and wipes every
other key there. Then run `versola configure <target> <version>` again with the deployment's usual flags
(for `vps`, see [`deploy.md`](deploy.md#deploying-a-new-version)) and `versola up`, so the services get
the new value:

```bash
docker exec -it -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<root token> versola-openbao-vps \
  bao kv patch -mount=secret versola/vps/<service> KEY='<value>'
```

`POSTGRES_PASSWORD` is one password shared by `auth`, `central` and `edge` and must be identical under
all three: `configure` refuses to continue if the stored values disagree, and `gen-env` stops on `vps`
when the three `--*-postgres-password` flags differ. (`k8s` is the target with a password per service.)

### Moving a deployment that already has secrets

A fresh install needs none of this. It matters when a deployment that already runs with its own keys
(from before OpenBao) is moved under `versola-cli`: several values `gen-env` would generate fresh have
real, in-use counterparts, and each mismatch fails differently.

| Secret | What depends on it, and the failure with a fresh value |
|---|---|
| `POSTGRES_PASSWORD` | the existing Postgres role's real password; wrong → connection refused at startup |
| `JWT_PRIVATE_KEY` | `central` is the source of truth for signing keys (`JwksRepository`; auth caches a synced copy). Bootstrap seeding adds a key by `kid` instead of replacing, so a fresh one sits *beside* the real one, publishing a key nobody holds; auth matches its private key to a JWKS entry (an RSA key by modulus, an EC key by proof of possession: a challenge signed with the key must verify under the entry's public key) and the entry needs a usable `alg`, which is also the algorithm tokens are signed under. `gen-env` generates an EC P-256 key (`jwt-es256-<date>`, ES256) and publishes only its public half; a pre-existing RSA key is still accepted. Seed the real key so only one `kid` is in play |
| `CLIENT_SECRETS_SECRET` | encrypts existing OAuth client secrets in `central`; a fresh one cannot decrypt them. |
| `DIRECTORY_SECRET` | the key of the identifier MACs in `central`'s directory of users is derived from it (only `central` holds it); with a fresh one no phone, email or login is found and each registers a second account |
| `PASSWORDS_SECRET` | the key of every stored password hash (`PasswordService`); a fresh one fails every user's login |
| `REFRESH_TOKENS_SECRET` | the MAC key of every stored refresh token; a fresh one turns each, including on-device `offline_access` tokens, into `invalid_grant` |
| `EDGE_TOKEN_ENC_KEY` | the AES key (exactly 32 bytes, base64url) of the refresh tokens in edge's session table; with a fresh one every session fails to decrypt in `refreshSession`, a server error rather than a re-login |
| `CENTRAL_RESOURCE_SECRET` | `central` keeps its copy from first boot (create-only, AES-encrypted); `cert-sync` and operator tools present the store's value, so a fresh one is a 401 for them. Edge gets it by sync. A rotation through the admin API changes central's copy, not the store's |
| `EDGE_PRIVATE_KEY`, `EDGE_KEY_ID`, `EDGE_PUBLIC_JWK`, `JWKS_JSON` | `central` already trusts the real edge's public key (its `kid` must equal `EDGE_KEY_ID`, and it must be RSA); a fresh pair makes every edge → central sync 401. `JWKS_JSON` is `{"keys":[<jwk>,…]}` with the public key of `JWT_PRIVATE_KEY` (the same pair: same modulus for RSA, same point for EC) and an `alg`; the edge key is the one that must stay RSA, `JWT_PRIVATE_KEY` need not be |
| `AUTH_SERVICE_PRIVATE_KEY`, `AUTH_SERVICE_KEY_ID`, `AUTH_SERVICE_PUBLIC_JWK`, `CENTRAL_SERVICE_PRIVATE_KEY`, `CENTRAL_SERVICE_KEY_ID`, `CENTRAL_SERVICE_PUBLIC_JWK` | the two service keys (RSA 2048): `central` trusts the public half of auth's key (`AUTH_SERVICE_PUBLIC_JWK`, and the `publicKeys` of a registered cell, whose `kid` must equal `AUTH_SERVICE_KEY_ID`) and `auth` trusts the public half of central's. A fresh pair makes every call in that direction 401, and a cell registered with the old public key stops being recognised. Keep each pair together with its public half on the other side |
| `UTILITY_CLIENT_PUBLIC_JWK`, `UTILS_PRIVATE_KEY_JWK` | `central` re-applies the utility client's public key on every boot, so a fresh pair silently replaces the key loadgen and `versola-cli` authenticate with. Reuse the existing pair: the public half goes into central's path below; the private half is not under any service's path (`secret/versola/<target>/{auth,central,edge}`): `versola-cli` keeps it apart, at `secret/versola/<target>/utils`, and the first `configure` against an empty store generates a pair there (a stored key wins afterwards). Keep the existing private half wherever loadgen or the operator holds it (the `utils.private-key.jwk` a fresh `configure` writes is that new, unrelated key — ignore it). `gen-env`'s reuse path takes an EC P-256 private JWK; `k8s/README.md` covers a client seeded with a `client_secret` |

`ADMIN_BOOTSTRAP_PASSWORD` is deliberately absent: nothing outside `gen-env` owns it, so the generated
value is correct.

Existing values in OpenBao always win, but with automatic setup OpenBao exists only once `configure` has
run, and that first run already stores generated values. So the order is:

1. Run `versola configure vps …` once. It provisions OpenBao and stores generated values. It also writes
   a SQL file with a `CREATE ROLE`/`ALTER ROLE` for a new Postgres password and prints the command to run it — **don't run it**: the existing role keeps
   its real password, which goes into OpenBao in the next step. Don't run `migrate` or `up` yet.
2. Overwrite the generated values with the real ones (root token from `~/.versola/openbao/vps-admin.json`):
   ```bash
   docker exec -it -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<root token> versola-openbao-vps \
     bao kv patch -mount=secret versola/vps/auth \
       POSTGRES_PASSWORD='<real password>' JWT_PRIVATE_KEY='<real private key, base64>' \
       CLIENT_SECRETS_SECRET='<real value>' PASSWORDS_SECRET='<real value>' \
       REFRESH_TOKENS_SECRET='<real value>'
   docker exec -it -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<root token> versola-openbao-vps \
     bao kv patch -mount=secret versola/vps/central \
       POSTGRES_PASSWORD='<real password>' CLIENT_SECRETS_SECRET='<real value>' \
       EDGE_PUBLIC_JWK='<real public JWK, single-line JSON>' JWKS_JSON='{"keys":[<real auth public JWK>]}' \
       CENTRAL_RESOURCE_SECRET='<real value>' \
       UTILITY_CLIENT_PUBLIC_JWK='<public half of the existing utils key, single-line JSON>'
   docker exec -it -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<root token> versola-openbao-vps \
     bao kv patch -mount=secret versola/vps/edge \
       POSTGRES_PASSWORD='<real password>' EDGE_PRIVATE_KEY='<real private key, base64>' EDGE_KEY_ID='<real kid>' \
       EDGE_TOKEN_ENC_KEY='<real 32-byte base64url value>'
   ```
3. Run the same `versola configure vps …` again — it now resolves the real values into the bundle — then
   `versola migrate` and `versola up`.

With `--setup-openbao` nothing is stored before you do it: provision OpenBao by hand, write the real
values with `bao kv put` (a path's very first write — `kv patch` fails on a path that does not exist yet),
then `configure`.

If containers named `versola-auth`, `versola-central` or `versola-edge` already run under a different
Compose project (the vps compose file is always project `versola-vps`), the first `configure`/`up` fails
with a container-name conflict. Stop and remove those containers by name first; nothing stateful lives in
them (OpenBao's volume is external).

### Running OpenBao yourself (`--setup-openbao`)

`configure vps` and `bootstrap vps` accept `--setup-openbao`: the CLI then never calls OpenBao's admin
API and expects AppRole credentials stored beforehand with `versola secrets login vps`. Unsealing after
a restart is then yours too.

TLS is disabled (see `openbao.hcl.template`) but `bao`'s own default is https, so `BAO_ADDR` must be set
explicitly or every command fails with "server gave HTTP response to HTTPS client". With a small helper
(address `127.0.0.1:8200` on `vps`; `BAO_TOKEN` is passed through when set):

```bash
bao() { docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 ${BAO_TOKEN:+-e BAO_TOKEN} versola-openbao-vps bao "$@"; }

# 1. Initialize (first time only). Save BOTH the unseal key and the root token.
bao operator init -key-shares=1 -key-threshold=1
# 2. Unseal -- again after every container start or recreation.
bao operator unseal <unseal key>

# 3-4. KV v2 and AppRole (need the root token).
export BAO_TOKEN=<root token>
bao secrets enable -path=secret kv-v2
bao auth enable approle

# 5. A policy scoped to this target's own secrets only.
bao policy write versola-vps - <<'EOF'
path "secret/data/versola/vps/*" {
  capabilities = ["create", "read", "update"]
}
EOF

# 6. An AppRole role bound to that policy (long-lived credential for an unattended tool).
bao write auth/approle/role/versola-vps \
  token_policies="versola-vps" token_ttl=1h token_max_ttl=4h secret_id_ttl=0 token_num_uses=0

# 7. The credentials versola-cli needs.
bao read auth/approle/role/versola-vps/role-id
bao write -f auth/approle/role/versola-vps/secret-id
```

On Windows PowerShell, write the policy to a local file first with `-Encoding ascii` (the default
`utf8` adds a BOM that breaks OpenBao's HCL parser with "illegal char" at 1:1), `docker cp` it in and run
`bao policy write versola-vps <path>`.

Then store the credentials on the machine that runs `versola configure` (the server itself, for `vps`).
`<secret-id>` is a separate masked prompt, not an argument, so it never lands in shell history or `ps`:

```bash
versola secrets login vps http://127.0.0.1:8200 <role-id>
```

### The secret schema (adding a secret)

`scripts/gen-env.scala` declares every secret in one list, `SecretSchema.specs`, and writes it beside the
configs as `secrets.schema.json` (one per target; no values, so it needs no special permissions).
`versola-cli` uses it to find the secrets a new version needs that the store does not have yet.

Each entry has:

| Field | Meaning |
|---|---|
| `name`, `services` | what the secret is called and which services receive it. A value shared by several services is listed once; the same name in several entries is *separate* values (`k8s` has a `POSTGRES_PASSWORD` entry per service), so key a secret by `(name, service)`, never by name alone. `utils` is the holder of the `utils` client's private key, stored under `secret/versola/<target>/utils` |
| `type`, `size` | the shape, a promise about every value the store may hold, made only where the services enforce it. `base64url`: URL-safe base64 of exactly `size` bytes, as the `Secret.Bytes16`/`Bytes32` decoders require (written without padding, accepted with `=` padding — validate the decoded length, not the characters). `rsa-private-key`: PKCS#8 in standard base64, any modulus size. `signing-private-key`: PKCS#8 in standard base64, RSA (any modulus size) or EC (what `gen-env` generates), for `JWT_PRIVATE_KEY`. `opaque`: no shape or size, for values an operator can set (`POSTGRES_PASSWORD`, `ADMIN_BOOTSTRAP_PASSWORD`) and values decoded as a plain `Secret` of any length (`ACCOUNT_RESOURCE_SECRET`, `CENTRAL_RESOURCE_SECRET`, `EDGE_INTERNAL_SECRET`) |
| `group` | secrets that only work as a set (e.g. a signing key and the public JWKS carrying it); one `onMissing` for all members: take all or none |
| `onMissing` | what to do when the store lacks it. `generate`; `generate-on-first-install-only`, for a value something already depends on, so missing it on an upgrade is an error — either something outside the store holds it (`POSTGRES_PASSWORD`; the `utils` key pair, whose private half loadgen and `versola-cli` hold) or it protects stored data (`PASSWORDS_SECRET`, `REFRESH_TOKENS_SECRET`, `CLIENT_SECRETS_SECRET`, `CENTRAL_RESOURCE_SECRET`, `EDGE_TOKEN_ENC_KEY`, the JWT and edge key pairs); or `external`, supplied by the operator |
| `file` | where a value is written when it is not in a `*.generated-secrets.env` |
| `since` | the schema revision in which the entry appeared (everything the schema started with is 1) |

On `vps` `POSTGRES_PASSWORD` is one value for all three services; the users and URLs are separate flags
and are not checked.

**Revision.** The schema has its own revision, `SecretSchema.Revision` (`"revision"` at the top of
`secrets.schema.json`; not `schemaVersion`, which is the version of the file's *format*). It is how
`versola-cli` tells, on an upgrade, a secret that is new in this version (generate it) from one that was
lost from the store (for `generate-on-first-install-only`, stop). A reader treats a file without
`revision`/`since` as revision 1 / since 1. The revision is one number per file, shared by all targets, and
the consumer records the revision it last applied. Members of a group share one `since`; removing or
renaming a secret is not expressed by `since`.

**Adding a secret takes five edits that must agree:**

1. a `SecretSpec` in `SecretSchema.specs`;
2. raise `Revision` by one and give the new secret `since = Revision`. If you forget (for a
   `generate-on-first-install-only` secret), it looks like one that always existed and every upgrade
   refuses to continue on it as "lost" — a safe failure, never a silently regenerated value, but it
   fails every upgrade until fixed;
3. a `secretField`/`secretKeyField` placeholder in the service's config;
4. an entry in that service's `writeGeneratedSecrets` list;
5. for `k8s`, `versola.requiredSecretVars` in `k8s/versola/templates/_helpers.tpl`.

`gen-env` stops when the keys it writes differ from the schema; `sbt tools/test` covers the schema itself
(including that every `since` is within `1..Revision`) and `.github/scripts/check-secret-schema.sh` runs
the generator for `docker-local`, `vps` and `k8s` and compares the schema with what it wrote.

### How the CLI applies the schema

Before writing anything, `configure` (so also `bootstrap`, and `rollout` for the version it moves to)
builds a plan from three facts: the schema, what OpenBao holds, and the schema `revision` this machine
last deployed (recorded in `~/.versola/active/state.json`). A problem in the plan stops the run with
nothing written. A stored value always wins; the plan only decides what to do about a missing one. A
`generate` secret is generated whenever it is missing and an `external` one is reported missing; only
`generate-on-first-install-only` secrets depend on the state:

- **first install** (no record here, OpenBao empty): everything is generated.
- **upgrade** (record here, OpenBao not empty): a missing secret is generated only if it is new, i.e.
  its `since` is above the recorded revision; otherwise it is "lost" and the run stops — a fresh value
  would make stored data unreadable.
- **alarm** (record here, OpenBao empty) and **unknown** (no record here, OpenBao not empty): a missing
  one stops the run. `unknown` is also what a reinstall sees when OpenBao's volume outlived `uninstall`.
- **installing** (an earlier first install here did not finish): continues it; a half-written key
  group is generated again as a whole.
- **local**: throwaway, anything missing is generated.

A secret listed for several services is one value: stored copies that differ stop the run, a copy
missing where others are stored is filled from them. A group is taken whole or not at all; a group
stored only in part stops the run, unless it was left half-written by an unfinished first install or
is new since the deployed revision (then it is generated again whole). The `utils` key pair is outside
the plan (it has its own path and flow, see [How it works](#how-it-works)).

`versola secrets plan <target> <version>` prints the plan without applying it (read-only, non-zero exit
on problems, `--json` for scripts, never a value). **Run it before upgrading a production
deployment.** Escape hatches, on `configure`, `bootstrap` and `rollout`: `--generate-missing NAME,...`
(also on `secrets plan`, to preview it) lets the named secrets be generated although the plan would stop
(a key group only if every member is named), and `--allow-legacy-secrets` settles a release without
`secrets.schema.json` by the old rule — anything missing is generated — which is unsafe once OpenBao
holds secrets.

Versola's secret values are never printed by the CLI, only names and decisions. Two things are, by
design: OpenBao's own AppRole `role-id`/`secret-id`, on every `configure` and on every `rollout` /
`rollout --abort` step that prepares a version (not with `--setup-openbao`), and, on the first vps
`configure` against a new OpenBao, the Postgres role's password in the `CREATE ROLE`/`ALTER ROLE`
statements. For k8s a way to print values may be added behind an explicit flag; it is not implemented.

The state file is in layout 4 since `versola-cli` 0.2.10 (2 added the revision, 3 the Postgres host and
what a rolling upgrade records, 4 `--postgres-db`/`--postgres-ca`). An older CLI cannot read it and
stops with a "newer schema" error — copy `state.json` before the first run of a newer CLI if you may go
back. Details and examples: `versola-cli`'s README, "Secrets".

Not covered yet: the record and the "installing" mark live per machine (a second machine running
`configure` for the same OpenBao sees `unknown`); a soft-deleted KV v2 secret counts as missing; after
an interrupted first install followed by `uninstall` on vps, half-written key groups stop `configure`
and OpenBao has to be cleaned by hand (`uninstall` leaves its volume, `versola-openbao-file-vps`).

---

## CI/CD pipeline

`.github/workflows/ci-cd.yml`:

1. **On every push and PR to `main`** — builds and tests (`build` job).
2. **On a published release** — builds and pushes the images to
   `ghcr.io/versolauth/`, tagged with the release tag verbatim (no `v`):
   `versola-auth`, `versola-central`, `versola-edge`, and `versola-tools`, which
   also carries this release's admin console (`central-ui` is built in the
   `docker-tools` job) and every service's migrations.
3. **Manually (`workflow_dispatch`)** with a `test_tag` input — the same image
   builds, published under that tag, for trying a build on a server without
   cutting a release. The tag can't be `latest` or an existing git tag.

Nothing here deploys: production is updated with `versola-cli` from the server
itself — see [`deploy.md`](deploy.md#deploying-a-new-version).
