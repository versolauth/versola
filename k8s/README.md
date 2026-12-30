# Kubernetes

Three charts live here:

| Chart | Deploys |
|---|---|
| [`versola/`](versola) | the system itself: `auth`, `central`, `edge` and the admin `console` |
| [`versola-edge/`](versola-edge) | one `edge` that runs outside that cluster, enrolled through central ([section 10](#10-a-remote-edge)) |
| [`loadgen/`](loadgen) | the load emulator: a coordinator, a fleet of drivers and `mockapi`. It never deploys the system under test ([section 8](#8-the-load-emulator)) |

> **This is not how the shared production host runs.** That is Docker Compose on a single VPS driven by
> `versola-cli`, documented in [`../deploy.md`](../deploy.md). The two paths share the configuration
> *format* and nothing else: no `versola-cli`, no compose file, no `versola-proxy`, no OpenBao-backed
> `*.secrets.env`. `deploy.md` is a runbook for one specific machine; this file is an installation guide for
> a cluster you bring yourself.

## 1. What the charts do not bring

The charts bundle no Postgres, no secret backend and no Prometheus or Grafana. Each of the three is an
external prerequisite that must exist, and be reachable from the cluster, before the first install:

- **Postgres.** Services are configured with the connection URL of a database that already exists.
- **Secrets.** The charts consume ordinary Kubernetes Secrets, and Secrets populated by External Secrets
  Operator, Vault or anything else look the same to them. They never generate a secret and never insist on a
  particular source.
- **Observability.** See [section 11](#11-known-rough-edges).

## 2. Prerequisites

- **Kubernetes 1.28 or newer** for `loadgen`: the driver learns its shard number from the
  `apps.kubernetes.io/pod-index` label, which the StatefulSet controller sets from 1.28 (the feature gate is on by
  default there and the field is GA in 1.32). The `versola` chart alone has no such floor.
- **PostgreSQL reachable from the cluster.** The campaign topology runs one instance per service (see
  `docs/03-postgres-topology.md` in the loadgen-runbook repository); one instance holding three schemas is
  enough for a smaller setup. The services validate their schema at boot and refuse to start without
  migrations ([section 5](#5-applying-migrations)).
- **An ingress controller**, and an IngressClass you can name ([section 7](#7-ingress)).
- **`scala-cli`** on your workstation, for generating the configuration and for nothing else.
- **Helm.** Helm 4 applies manifests server-side, which matters for one detail in section 5.
- **Published images** under `ghcr.io/versolauth/`: `versola-auth`, `versola-central`, `versola-edge`,
  `versola-loadgen`, `versola-mockapi` and `versola-tools`. The last carries the migration tool and the
  console's static build; the console itself runs a stock nginx, and an init container copies the build out of
  the tools image. All of them are public, so no `imagePullSecrets` are needed. Both charts default an image's
  tag to the chart's `appVersion`, and CI checks that this tag was actually published.

## 3. Generating the configuration

Every service reads one HOCON file, `/app/config/env.conf`, in which each secret appears as a `${VAR}`
placeholder resolved from the environment. `scripts/gen-env.scala` produces that file, the placeholders and the
values behind them as one coherent set. That coherence is the point: some values have to agree across services
(`CLIENT_SECRETS_SECRET` is shared by auth and central; central holds edge's public key; and auth and central
each have a service key pair, with the private half and its `kid` at the signer and the public JWK at the other
side: `AUTH_SERVICE_PRIVATE_KEY`/`AUTH_SERVICE_KEY_ID` in auth with `AUTH_SERVICE_PUBLIC_JWK` in central,
`CENTRAL_SERVICE_PRIVATE_KEY`/`CENTRAL_SERVICE_KEY_ID` in central with `CENTRAL_SERVICE_PUBLIC_JWK` in auth), and
generating the pieces separately would let them drift.

Run it and answer `k8s` at the first prompt:

```bash
scala-cli run scripts/gen-env.scala
```

This mode stays interactive. It is an occasional bootstrap rather than something a pipeline repeats, the
topology it serves can have three independent Postgres instances, and auth's internal address differs from its
public one as soon as an Ingress is involved. A few prompts have defaults that are fine on a laptop and wrong in
a cluster, so do not accept them blindly:

| Prompt | Default | What to give instead |
|---|---|---|
| Auth internal URL | the public URL | the address an edge uses to reach auth's main port from inside the cluster, such as `http://versola-auth:8080` |
| Auth additional URL | `http://localhost:8082` | auth's additional port, where central and the edge make their own calls to auth, such as `http://versola-auth:8082`. Never an address that is published |
| Postgres URL (×3, one per service) | defaults to `localhost` | each service's real JDBC URL. Verified TLS (`sslmode=verify-full`) is the default and prod refuses to start without it; mount the database's CA bundle with the service's `extraVolumes`/`extraVolumeMounts` and set `postgres.ssl-root-cert` to its path (see [deploy.md](../deploy.md#postgres-tls)) |
| Postgres password (x3) | the placeholder `1234` | the real password of each service's role. The tool never contacts a database, so a wrong value is not caught here |
| Admin bootstrap password | the fixed development password `Admin1234!` (the `--admin-password` flag takes the same default when you leave it out) | a password only you know. It is the first admin login on a cluster that serves users, and the default is public in this repository |
| Environment name | defaults to `prod`, right for a deployment that serves users | `prod`, or any name ending in it, keeps production behaviour. Any other name (a campaign stand, `qa`) is a **test environment**: one-time codes are fixed and nothing is delivered, `/service/` is served. Never that for real users |

Every prompt also has a `--flag=value` form. Giving the flag skips that prompt, and a prompt you give no flag
for is still asked. Supply all of them and the run is non-interactive, which is what scripting the bootstrap
needs:

```bash
scala-cli run scripts/gen-env.scala -- \
  --target=k8s \
  --env=prod \
  --partition-id=kz \
  --auth-url=https://auth.example.com \
  --auth-internal-url=http://versola-auth:8080 \
  --auth-additional-url=http://versola-auth:8082 \
  --central-url=http://versola-central:8090 \
  --edge-url=https://edge.example.com \
  --auth-postgres-url='jdbc:postgresql://pg:5432/auth?currentSchema=auth' \
  --auth-postgres-user=versola_app --auth-postgres-password='...' \
  --central-postgres-url='jdbc:postgresql://pg:5432/auth?currentSchema=central' \
  --central-postgres-user=versola_app --central-postgres-password='...' \
  --edge-postgres-url='jdbc:postgresql://pg:5432/auth?currentSchema=edge' \
  --edge-postgres-user=versola_app --edge-postgres-password='...' \
  --admin-login=admin --admin-password='...' \
  --central-redirect-uris=https://edge.example.com/ \
  --otp=false --smtp=false
```

`--central-redirect-uris` is where the browser lands after signing in to the console: the console's own address,
on the same host as `--edge-url`, with that host's routes `[issuer, login, api, native, console]`. The generator adds
`<edge-url>/complete` itself; an entry ending in `/complete` in the first place sends the sign-in back to `/complete`
and ends it in `400 Missing query parameters state`. `central` applies it when it bootstraps an empty database. A console
on another host than `--edge-url` is not covered here.

`--otp` and `--smtp`, with their sub-flags (`--otp-url`, `--smtp-host` and so on), work the same way; the
`cliArgs` comment in `scripts/gen-env.scala` has the full flag-to-prompt mapping. A bare `--flag` without a
value means `true`.

The files land in `.local/env/k8s/`: `auth.conf`, `central.conf` and `edge.conf` hold the placeholders, and
`auth.generated-secrets.env`, `central.generated-secrets.env` and `edge.generated-secrets.env` hold the matching
`KEY=value` lines.

### The utility client

Two of central's generated values need a home outside these files.

`bootstrap.utility-client` is the client that `loadgen provision` authenticates as when it calls central's admin
API ([section 8](#8-the-load-emulator)). It is seeded for RFC 7523 `private_key_jwt` with DPoP-bound tokens,
which is what the default tenant's FAPI 2.0 profile admits (versolauth/versola#424). The generator creates a P-256
key pair. The public half is `UTILITY_CLIENT_PUBLIC_JWK` in `central.generated-secrets.env`. The private half is
written to `utils.private-key.jwk` (mode 0600), which belongs to no `*.generated-secrets.env` file, so central
never holds it. Whatever authenticates as `utils` needs that file: today that is `loadgen`, which reads its
contents as `provision.provisioner-private-key`, for example from a Secret of its own:

```bash
kubectl create secret generic versola-utils-key --from-file=private-key.jwk=.local/env/k8s/utils.private-key.jwk
```

Central seeds `utils` only once, so a second generator run would mint a pair whose public half central never sees
(versolauth/versola#380). To run the generator again against a deployment that already has its key, hand the key
back through the environment of that one command. A bare assignment on a line of its own would not reach
`scala-cli`:

```bash
UTILS_PRIVATE_KEY_JWK="$(kubectl get secret versola-utils-key -o jsonpath='{.data.private-key\.jwk}' | base64 -d)" \
  scala-cli run scripts/gen-env.scala
```

The generator then derives the public half from that key, writes it into `central.generated-secrets.env` and
rewrites the same private key to `utils.private-key.jwk`. (`versola-cli` does the equivalent for `docker-local` and
`vps`, out of OpenBao at `secret/versola/<target>/utils`.)

**Upgrading a deployment that seeded `utils` with a `client_secret`.** A client's authentication method is fixed
when the client is created, so central refuses to start on a `central.conf` that now carries `public-key-jwk`. The
error names the client, both methods and the setting. Either keep the previous `central.conf` block for
`bootstrap.utility-client`, or delete the `utils` client so the next boot registers it again with the new key, and
give `loadgen` the new private key.

`bootstrap.resource-secret` has no counterpart to match, since central is the only reader. It still has to be
present at central's *first* boot: central seeds each of the two secrets once, when it finds neither configured,
and a value added to the config later changes nothing on a deployment that is already seeded
(versolauth/versola#380).

### The `vps` mode

`vps` is the other mode that writes placeholders. It is non-interactive, built for the Deploy workflow, and takes
its inputs from `AUTH_URL`, `POSTGRES_HOST` and `ENV_NAME`. It assumes one VPS, one Postgres host with
`?currentSchema=` URLs and an internal auth address equal to the public one, which is wrong for a cluster. Use
`k8s`, unless you are scripting a non-interactive run such as the CI drift check
`.github/scripts/check-chart-secret-vars.sh`.

## 4. Two kinds of Secret

| Chart value | Holds | Shape |
|---|---|---|
| `services.<name>.config.existingSecret` | the service's `env.conf` | one key, `env.conf`; one Secret per service; mounted as a file |
| `secrets.existingSecret` | the values behind the `${VAR}` placeholders | one Secret shared by all three services; delivered as individual `secretKeyRef` entries |

The values live in one shared Secret because the generator yields one coherent set, and splitting it per service
would invent a boundary the data does not have. Each Deployment still pulls only the keys that service needs.

A key's name is not the variable's name. `versola.secretKeyFor` turns the variable into kebab case and prefixes
the service name, unless the name already starts with it. `CLIENT_SECRETS_SECRET` stays bare, because auth
and central must read the identical value.

| Variable | Service | Key in the Secret |
|---|---|---|
| `ACCESS_TOKENS_SECRET` | auth | `auth-access-tokens-secret` |
| `AUTH_CODES_SECRET` | auth | `auth-codes-secret` (the prefix is not doubled) |
| `EDGE_PUBLIC_JWK` | central | `central-edge-public-jwk` |
| `CLIENT_SECRETS_SECRET` | auth and central | `client-secrets-secret`: one key, one value |
| `DIRECTORY_SECRET` | central | `central-directory-secret`: 32 bytes; the key of central's directory of users is derived from it, and no auth is given it |
| `AUTH_SERVICE_PRIVATE_KEY`, `AUTH_SERVICE_KEY_ID` | auth | `auth-service-private-key`, `auth-service-key-id`: auth's own key pair, which signs its calls to central |
| `AUTH_SERVICE_PUBLIC_JWK` | central | `central-auth-service-public-jwk`: central holds the public half of auth's key |
| `CENTRAL_SERVICE_PRIVATE_KEY`, `CENTRAL_SERVICE_KEY_ID` | central | `central-service-private-key`, `central-service-key-id`: central's own key pair, which signs its calls to auth |
| `CENTRAL_SERVICE_PUBLIC_JWK` | auth | `auth-central-service-public-jwk`: auth holds the public half of central's key |
| `POSTGRES_PASSWORD` | auth, central, edge | `auth-postgres-password`, `central-postgres-password`, `edge-postgres-password` |

At the time of writing the shared Secret needs 36 keys (count the `secretKeyRef` entries of a render, or read
`versola.requiredSecretVars`). `versola.secretEnv` fails the template if `secrets.existingSecret` is unset, and a
key that is missing from the Secret shows up as an unresolved HOCON substitution when the service starts.

**Upgrading an existing Secret.** Edge now reads its native-app blob key from `EDGE_NATIVE_BLOB_KEY` rather than
from a literal in `edge.conf`, so the shared Secret needs one more key, `edge-native-blob-key`: 32 random bytes in
URL-safe base64 without padding, which the new `edge.generated-secrets.env` already contains. Add it before
upgrading the chart, or edge's pods will not start. Until it is regenerated, the old edge keeps the literal from
the `edge.conf` it was generated with. A native login that is in flight across the switch has to be restarted.

Build the config Secrets with `kubectl`, reading the file directly so no value passes through a terminal:

```bash
kubectl create secret generic auth-config -n versola \
  --from-file=env.conf=.local/env/k8s/auth.conf \
  --dry-run=client -o yaml | kubectl apply -f -
```

The shared Secret is built from the three generated `.env` files by applying the naming rule above. `secrets-from-env.sh`
does it, for the config Secrets as well, and reads every value through a private temporary file, never the command line:

```bash
k8s/secrets-from-env.sh versola .local/env/k8s versola-secrets --postgres-ca-secret=pg-ca
```

`--postgres-ca-secret` appends `postgres.ssl-root-cert = "/app/pg-ca/ca.crt"` to every `env.conf`: `gen-env` writes no such
line for the `k8s` target, and a verified (`verify-full`) connection to a database whose CA the JVM does not trust fails
without it. The CA itself is mounted by every service's own `extraVolumes` / `extraVolumeMounts` (central and edge accept
them too, although `values.yaml` lists them under `auth` only).

## 5. Applying migrations

The services validate their schema at boot and fail when it is missing; they do not migrate. `RUN_MIGRATIONS` is
`"false"` in the Deployment template. The chart's migration Job does the work (`migrations.*` in `values.yaml`):
on every `helm install` and `helm upgrade` it runs `versola-tools migrate` once, before the new pods start. If it
fails, the release fails and the Deployments are left as they were.

Setting `RUN_MIGRATIONS` through `services.<name>.extraEnv` does not work. It renders after the hardcoded entry,
so the container ends up with two `env` entries of the same name, and Helm 4's server-side apply rejects
`duplicate entries for key [name="RUN_MIGRATIONS"]`.

### What the Job reads

Nothing the Deployments do not already read, and less of it:

- **One container per enabled service** (`migrate-auth`, `migrate-central`, `migrate-edge`; a
  disabled service is not migrated), running side by side. The three schemas are independent.
  The Job fails if any container does.
- Each container mounts **only its own service's** `config.existingSecret` as `<service>.conf`, and
  gets **only that service's `POSTGRES_PASSWORD`** from `secrets.existingSecret`. The three configs
  all say `${POSTGRES_PASSWORD}` with a different value each, which is why there is no single
  container. The tool reads `postgres.url`, `user`, `password` and `ssl-root-cert` and tolerates every
  other unresolved placeholder, so token, signing and client secrets never reach the Job.
- A service's `extraVolumes` / `extraVolumeMounts` are mounted in its container too, so a
  `postgres.ssl-root-cert` path resolves exactly as it does in the Deployment.

Both Secrets must exist **before** `helm install`. A hook runs ahead of every other resource of the
release, so a Secret created by the same release, or by an operator that has not synced it yet,
is not there for it and the Job waits until `activeDeadlineSeconds`. The connection must reach
Postgres itself, not a transaction-pooling PgBouncer in front of it.

### Why a rolling update is safe

The order is *migrate, then roll the pods*, and it holds up for two reasons that live in the code:

- The old pods keep serving on the migrated schema. Migrations are written to be compatible with the
  previous release (`.claude/rules/database-migrations.md`: add, never drop or rename in the same
  release), and a service ignores a schema that is *ahead* of its build.
- If the Job did not run at all (the tool does not support Helm hooks, someone deleted it), the new
  pods stop at boot with the name of the missing migration instead of serving errors from a table that
  is not there.

`helm rollback` does not undo a migration, and does not run one. The previous version starts on the
newer schema for the same reason the old pods above do. A migration that cannot be survived by the
previous release has to be said so in its release notes; restoring the pre-upgrade `pg_dump` is the
only way back from it.

### Settings

| Value | Default | |
|---|---|---|
| `migrations.enabled` | `true` | Turn off only if something else migrates (below). |
| `migrations.hook` | `true` | A `pre-install,pre-upgrade` Helm hook. `false`: an ordinary Job. |
| `migrations.activeDeadlineSeconds` | `270` | Keep it **below** the `--timeout` of `helm upgrade` (5m unless set), or Helm gives up while the Job keeps running. Raise both for a long migration. |
| `migrations.lockTimeoutMs` | `5000` | A statement waiting longer for a lock gives up and the service's migration is retried, instead of queueing every query behind it while the old pods serve. `0` waits forever. |
| `migrations.lockRetries` / `connectRetries` | `3` / `3` | |
| `migrations.dryRun` | `false` | Reports the pending migrations and applies nothing. |
| `migrations.backoffLimit` | `1` | Job retries after a pod dies for its own reason, such as a node drain. |
| `migrations.ttlSecondsAfterFinished` | `86400` | How long a finished Job keeps its logs. |

A failed hook Job stays for its logs (`kubectl logs job/<release>-versola-migrate --all-containers`);
the next attempt replaces it. A succeeded one is removed.

### Without Helm hooks (Argo CD, Flux, plain manifests)

Set `migrations.hook=false`. The chart then renders an ordinary Job whose name carries a hash of what
it runs (image, arguments, environment, mounts), because a Job's pod template cannot be changed in
place. Ordering becomes the tool's job; put its annotations in `migrations.annotations`.

- **Argo CD:** `argocd.argoproj.io/hook: PreSync` and
  `argocd.argoproj.io/hook-delete-policy: BeforeHookCreation`. Argo CD ignores every `helm.sh/hook`
  as soon as one `argocd.argoproj.io/hook` exists, runs PreSync before the other resources of the
  Application, and cannot tell an install from an upgrade, so the Secrets must live outside this
  Application (or in an earlier sync wave) and the Job runs on every sync, which a migration that has
  nothing left to apply tolerates. Without a hook the pods start first and crash-loop until the Job
  has run.
- **Flux:** the HelmRelease runs the Helm hooks itself, so the default works; set
  `spec.upgrade.timeout` above `migrations.activeDeadlineSeconds`.
- **Plain manifests:** `helm template` and apply the Job first, wait for it, then the rest.

### By hand

With `migrations.enabled=false`, or for a one-off (`--dry-run`, a single service), run the same Job
yourself. It needs the same two things per service: the env.conf mounted as `<service>.conf` under
`/opt/versola-tools/config`, and `POSTGRES_PASSWORD` in the environment.
```bash
helm template versola k8s/versola -f values.yaml --set migrations.dryRun=true \
  -s templates/migrate-job.yaml | kubectl apply -f -
```

The tool creates each schema if it is absent and then migrates the three independently. With `--dry-run` it
reports what would be applied, even on a database that has no migration history yet, and changes nothing.

## 6. Installing the system

```bash
helm upgrade --install versola k8s/versola --namespace versola --create-namespace \
  --set services.auth.config.existingSecret=auth-config \
  --set services.central.config.existingSecret=central-config \
  --set services.edge.config.existingSecret=edge-config \
  --set secrets.existingSecret=versola-secrets \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set 'ingress.hosts[0].host=id.example.com' \
  --set 'ingress.hosts[0].routes={oidc,login,api}'
```

On a first install **auth and edge come up before central is answering**, and wait for it. Both
sync their configuration from central while building their own dependencies, and nothing orders
the three — a Helm install schedules them at once. A service in that state is `Running` and
`0/1` Ready, logging `Still waiting for the source of cache ...`
([#378](https://github.com/versolauth/versola/issues/378)).

How that ends depends on the outbound pool (`HTTP_CLIENT_POOL_KIND`, below):

- With `dynamic` (min 0, the default) the service becomes ready by itself once central binds its port, and
  `restartCount` stays 0.
- With `HTTP_CLIENT_POOL_KIND=fixed` it does **not**. The first request to central opens all the pool's
  connections, and when central refuses them the pool keeps one failed connection per slot (128 by
  default size). Each retry, every 5 seconds, consumes one of them, so the wait cannot recover inside
  its budget even though central is already listening. The service exits with code 1 after the two
  minutes and relies on the restart policy (`restartPolicy: Always` in Kubernetes,
  `restart: unless-stopped` in the compose templates); the restarted process builds a fresh pool
  and starts normally. Expect one restart on a cold install.

The wait is two minutes, and only for a central that cannot be *reached*. A central that answers
and rejects the request — wrong URL, wrong sync key — still fails startup within seconds rather
than spending the whole budget on something waiting cannot fix. Once the service has synced at
least once, a restart that finds central unreachable after the wait starts from the configuration
snapshot kept in its own database and becomes Ready on it, retrying central in the background
(`config_snapshot_age_seconds`, see deploy.md, #566); it does not restart.

### Availability: spread, disruption budgets, priority, autoscaling

Four things keep a node drain, a zone loss or a traffic peak from taking the login path with it
([#211](https://github.com/versolauth/versola/issues/211)). Every default below is a starting point, not
a guarantee — the right numbers depend on your traffic profile — and every one is overridable per
service under `services.<name>` (or `global` for the spread).

| | Default | What it does |
|---|---|---|
| Topology spread | on, **soft** (`ScheduleAnyway`) across hostname and zone | Replicas of one component are spread over nodes and zones. Soft, because a hard constraint leaves pods Pending on a cluster with fewer nodes or zones than replicas. A constraint with no `labelSelector` gets the component's own, so `auth` replicas spread among `auth` replicas. A component's own list **replaces** `global`'s; `[]` turns spreading off. |
| PodDisruptionBudget | on, `maxUnavailable: 1` | Rendered only for a service running more than one replica (`replicaCount`, or `autoscaling.minReplicas` under an HPA): with one, any budget either protects nothing or makes a drain hang. Set `minAvailable` instead (and `maxUnavailable: null`), not both. |
| PriorityClass | off | `priorityClasses.create: true` creates `versola-customer-facing` (auth, edge) and `versola-control-plane` (central), so node pressure evicts the admin plane first. Off because a PriorityClass is cluster-scoped and installing the chart should not need rights over cluster objects; `services.<name>.priorityClassName` names an existing class either way. |
| HorizontalPodAutoscaler | off | `services.<name>.autoscaling.enabled`. The Deployment then stops stating `replicas` (it would reset the autoscaler on every upgrade). |

**Do not scale these services on memory, and be careful with CPU.** The JVMs run a fixed heap
(`-Xms512m -Xmx512m`), so memory use is flat in load and says nothing about demand. CPU is a weak signal
too: token signing (ES256 by default, RSA on older deployments) and Argon2id hashing are the CPU-bound hot paths and both run behind semaphores, so
under load CPU saturates at what those admit instead of rising with demand, and a utilisation target can
sit below its threshold while requests queue. The default metric is CPU utilisation of the request
(`targetCPUUtilizationPercentage: 70`, which needs `resources.requests.cpu`); `autoscaling.metrics`
replaces it with any autoscaling/v2 metric list — a Pods metric from `/metrics` through an adapter, for
instance — and `autoscaling.behavior` slows scale-in. `central` is the admin plane and is better left at a
fixed replica count.

Check what the chart renders with `.github/scripts/check-chart-availability.sh`.

### Outbound connections: `HTTP_CLIENT_POOL_*`

auth, central and edge share one outbound HTTP client (calls to each other, and edge's calls to the resource backends it proxies). Its pool is per **target**: zio-http 3.11.6 keeps one pool per (scheme, host, port, proxy, SSL and timeout settings), so every backend gets its own pool of the configured size, not one pool shared by all. Set the variables through `services.<name>.extraEnv`; the resolved pool is logged once at startup (`outbound HTTP client pool: ...`), so an A/B run can check what a pod runs with. An invalid value falls back to its default. `dynamic` is the default kind because `fixed` opens all of a target's connections on first use (128 mTLS handshakes to auth); set `HTTP_CLIENT_POOL_KIND=fixed` to get the previous behaviour. `docker/versola-tools/compose.fragment.yml.template` in [#791](https://github.com/versolauth/versola/pull/791) sets `dynamic` explicitly for edge and becomes redundant with this default.

| Variable | Meaning | Default |
|---|---|---|
| `HTTP_CLIENT_POOL_KIND` | `dynamic` or `fixed` (an unknown value means `dynamic`) | `dynamic` |
| `HTTP_CLIENT_POOL_SIZE` | connections per target; for `dynamic` the maximum | `128` (zio-http's own default is 10) |
| `HTTP_CLIENT_POOL_MIN` | `dynamic` only: connections kept open when idle (not above the maximum) | `0` |
| `HTTP_CLIENT_POOL_TTL` | `dynamic` only: how long the pool must be unused before it shrinks to the minimum, a duration such as `30s` or `2m` | `30s` |

### Outbound timeouts: `HTTP_CLIENT_CONNECT_TIMEOUT`, `HTTP_CLIENT_BODY_READ_TIMEOUT`

The same client bounds how long a connection may take to open and how long a response body may take to read. Set them like the pool variables; a duration such as `10s` or `2m` replaces the default, `off` removes the bound, an invalid value falls back to the default.

| Variable | Meaning | Default |
|---|---|---|
| `HTTP_CLIENT_CONNECT_TIMEOUT` | opening a connection (zio-http's own default is no bound) | `5s` |
| `HTTP_CLIENT_BODY_READ_TIMEOUT` | reading a response body, counted from its headers; **a total, not an idle time**: a body that keeps dripping is cut at it | `30s` |

Before these, the only bound on a response body was the client's 50 s idle timeout, which every received byte restarts, so a peer sending one byte every 40 seconds held the call for as long as it liked; the guard's `requestTimeout` (`HTTP_CLIENT_GUARD_REQUEST_TIMEOUT`, `enforce` only) bounds the wait for the headers, not the body. **Changed behaviour:** a body that takes longer than `HTTP_CLIENT_BODY_READ_TIMEOUT` to arrive after its headers now fails the call (`edge` answers `502` for a proxied resource). `edge` collects a proxied resource's whole body in memory through this client, so a resource that legitimately answers slower than 30 s needs the variable raised, or `off`.

An HTTP/1.1 connection serves one request at a time, so the pool bounds a pod's throughput towards one backend at `size / backend latency`: with 10 connections and a 13 ms backend, ~780 requests/s however idle the CPU, and past that the requests queue (seen in the step-load test as a ~1 s p99 on one edge pod). Size it for `peak requests/s per pod x backend p99 latency`, with headroom. Neither kind fails when it is exhausted: the request waits for a free connection with no timeout of its own, so a pool that is too small shows as latency, never as errors. `http_client_active_requests{peer}` is the number of outbound requests in flight, queued ones included: it climbs first where a pool is too small.

What the kinds do (read from zio-http 3.11.6 and zio 2.1.26):

- `fixed`: exactly `size` connections per target, all opened when the target is first used (the first request waits for them) and kept for good. The default, unchanged from before this variable existed.
- `dynamic`: between `min` and `size` connections per target. `min` are opened on first use, more on demand up to `size`. The pool shrinks back to `min` only after it has seen no checkout or return for `TTL`; this is a pool-wide idle time, not a per-connection one, so under steady traffic the extra connections stay open. A connection that closed while pooled is discarded on checkout and another is tried.
- zio-http also has per-host sizes (`FixedPerHost`, `DynamicPerHost`); they are not exposed here.

Which to pick (provisional: this is reasoning from how pools behave, to be replaced by the A/B on the cluster, which is the point of the switch):

- Edge to many resource backends, long-lived keep-alive (reverse-proxy shape): `fixed 128` opens 128 connections to every backend it touches, idle or not. With many backends that is a lot of sockets, and memory in the pod and on the backends, and a rarely used backend holds them indefinitely. `dynamic` with a low `MIN` and a `SIZE` at the ceiling you would have used for `fixed` pays only for the backends in use. It costs a connection set-up when a burst arrives.
- Service-to-service (edge to auth, auth to central): few targets, steady traffic, usually in-cluster and often plain HTTP. `fixed` keeps warm connections ready for a burst, with no handshake on the request path; with so few targets the idle-socket cost is small. A TLS handshake (or mTLS through a mesh) makes a connection expensive to open, which favours a high `MIN` or `fixed` here.
- Stale idle connections: a backend, load balancer or mesh sidecar that closes idle connections after its own timeout leaves the client with dead sockets.
  - What zio-http does: it finds a closed pooled connection on checkout and takes another, so a connection that went stale while idle costs nothing. A `fixed` pool under low traffic holds idle connections the longest, so it is more exposed to the rest of this list. `dynamic` only helps once the whole pool has been idle for `TTL`, so keep `TTL` below the shortest idle timeout on the path.
  - What it cannot see: a connection the far side closes while the request is being written to it. That request fails once (`PrematureChannelClosureException`, or `Connection reset by peer` / `Broken pipe` when the far side's RST arrived first), and the next one is fine.
  - What the shared client does: it sends `GET`, `HEAD` and `OPTIONS` again once when that happens, if the body is known in full. Any other method, and a request whose body is a stream, is reported to the caller, since the far side may have acted on it or the first attempt may have consumed the body. What bounds the repeat is the guard's mode (`HTTP_CLIENT_GUARD_MODE`), as for every other retry: in `enforce` the peer's retry budget, so a peer that is down is not sent every `GET` twice, and a denial is counted in `http_client_retry_budget_denied_total`; in `shadow`, the default, the repeat is always made and a denial is only counted; with `off` there is no repeat. A peer exempt from the guard, and the time before the service is up, are read as `shadow`. Each repeat is counted in `http_client_closed_connection_retries_total{peer}`; a peer above zero is a connection closed under the client: raise the far side's idle timeout above the client's 50 s (which is not configurable); with a `dynamic` pool, a `HTTP_CLIENT_POOL_TTL` below it also closes an idle pool before the far side does.
  - What the log shows: the failed first attempt is logged as a `send-http` **warning**, since the caller never sees it when the repeat succeeds (it still counts in `http_client_requests_total` as an error: the call did fail). When the budget refuses the repeat the caller sees the failure, the line is an error and a second error line says the call was not sent again.
  - The order that keeps it rare: the client's idle timeout (50 s, zio-http's `idleTimeout`) below the load balancer or ingress (nginx: 60 s towards an upstream, 75 s towards a client) below the application.
- Burst cost: `dynamic` with `MIN=0` turns a burst into a burst of connects (TCP, plus TLS where used), visible as a latency step at the start of the burst; raise `MIN` to the steady-state concurrency to avoid it.
- Memory: each connection holds a socket and Netty channel buffers (and TLS state), small per connection but multiplied by targets x pods; compare pod memory and the backends' connection counts between the two kinds.


## 7. Ingress

Routing is expressed as route *groups*, not as paths. A host lists the groups it serves and exposes nothing else:
there is no catch-all group, so a path that no listed group names is simply not routed.

| Group | Backend | Paths |
|---|---|---|
| `oidc` | auth | `/authorize /token /par /introspect /revoke /userinfo /logout /.well-known/ /challenge` |
| `pages` | edge | `/authorize /logout /challenge`: the pages of a sign-in, where the issuer's address is an edge's (see "Cells" below). In place of `oidc` on that host, never beside it |
| `issuer` | edge | everything `oidc` is: `/authorize /logout /challenge` and `/token /par /introspect /revoke /userinfo /.well-known/`, each sent on to the cell it belongs to (see "Cells" below). In place of `oidc`, `pages` and `endpoints` on that host, never beside them |
| `endpoints` | auth | `/token /par /introspect /revoke /userinfo /.well-known/`: `oidc` without the pages |
| `login` | edge | `/login/ /complete /logout/` |
| `api` | edge | `/resources/ /permissions/` |
| `native` | edge | `/native/`: what a mobile app calls under FAPI 2.0 (#420). List it on any host whose native clients reach edge through the Ingress |
| `console` | console | `console.basePath` |

**The console's host needs `login` and `api` beside `console`.** With `console.mode: direct` the console calls edge's
routes on its own origin (`/permissions/`, `/resources/`) and signs in through `/complete` of that origin. A host that lists
only `console` serves the page and then shows "Access Denied" without ever redirecting to the sign-in
(`routes: [console, login, api]`).

`/logout` appears in two groups without overlapping: auth owns exactly `/logout`, and edge owns the `/logout/`
prefix.

**`ingress.className` is required** for the plain Ingress, and the render fails without it. An empty class falls
back to the cluster's default IngressClass, and a stock ingress-nginx install has none. The Ingress would render
and look right, yet no controller would claim it: the ADDRESS column stays empty and every request gets a bare
404 that reads as a routing mistake. Annotating a class as the default afterwards does not repair an Ingress that
was created without one, because the default is applied at admission; recreate it or patch
`spec.ingressClassName`. The Gateway API path (`ingress.gatewayAPI.enabled`) needs no class and renders without
one.

**Behind an Ingress, tell edge where the client's address is.** By default edge takes the peer of the connection
(`client-ip = "socket"`), and behind an ingress controller that peer is the controller's pod: the rate limits, the
antifraud address rules of auth and the audit log then see every client as one address, and a limit per address
refuses all of them together. Set `client-ip = "forwarded"` and `client-ip-header` in `edge.conf` to the header the
controller writes with the client's address (`X-Real-IP` with ingress-nginx; `gen-env --client-ip-header=X-Real-IP`
writes both), and only when edge can be reached
through that controller alone: edge then believes the header.

### Cells: the issuer's address is an edge's

A deployment of several cells (several `auth`, each with its own database; see the Cells page of the
documentation, `concepts/cells`) has one issuer address, and it is an edge's: edge serves the pages
of a sign-in and sends each request to the cell that holds it. Four things have to agree, and none
of them fails loudly when it does not:

| What | Where | Must be |
|---|---|---|
| `jwt.issuer` of every `auth` | `--auth-url` of `gen-env` | the edge's public address, the same in every cell |
| `versola-url` of the edge | `--auth-url` of `gen-env` | the same address |
| `versola-internal-url` of the edge | `--auth-internal-url` of `gen-env` | a real address of an `auth`, never the edge's own. It defaults to `--auth-url`, so leaving it out makes the edge call itself. With cells registered the edge calls each cell at the `internalUrl` of its registration instead |
| `cell-id` of each `auth` | `--cell-id` of `gen-env` | the cell's own id, different in every cell. Set it only once every instance runs a version that knows the `v1.<cell>.` prefix |
| `mutual-tls.external-url` of every `auth` | `--mtls-domain` (VPS) or the generated value | the same in every cell, and what the edge has as `native.auth-mutual-tls-external-url`. It is the issuer's name for the mutual-TLS listener, not the address of one cell's: a mobile app signs it into its proof before anyone knows which cell will answer, so a cell that names its listener differently refuses the proof and the sign-in of its users fails at `/native/complete` |

On the issuer's host list `issuer` in place of `oidc`, so that everything the discovery document advertises
leads to edge, which sends each request to the cell it belongs to:

```
--set 'ingress.hosts[0].host=id.example.com' \
--set 'ingress.hosts[0].routes={issuer,login,api,native}'
```

Edge serves `/authorize`, `/logout` and `/challenge` for a browser, and `/token`, `/par`, `/introspect`,
`/revoke`, `/userinfo` and the discovery and key documents for a relying party or a resource server (the
`IssuerFront` and `IssuerEndpoints` of edge). A code or a refresh token goes to the cell its routing key
names, an access token to the cell of its `cell` header, a pushed request is placed by weight, and a `421
moved` of a cell is followed once. Two things are left to an address of an `auth`:

- a client that authenticates by certificate (`tls_client_auth`, `self_signed_tls_client_auth`) or holds
  a certificate-bound token uses the mutual-TLS address, not the issuer's: edge passes no header a client
  wrote to `auth` on these routes (a tenant's certificate header would be forged by it), so `auth` refuses
  such a call arriving here (`invalid_client`, `invalid_token`);
- a host of an `auth` of its own with the `endpoints` group, for a client that is told to call that `auth`
  (the pages stay with edge: `pages` on the issuer host).

`pages` alone (the sign-in only) is still there for a host that keeps `endpoints` on an `auth`, and `oidc` is
what a single-`auth` installation lists: it needs no edge on the issuer's host.

One release of this chart runs one `auth`. A further cell is a further `auth` with its own database
and its own `cell-id`, registered on the Cells screen of the console with the address the edge reaches
it at; this chart does not render a second one: a further cell is a second release of it (with
`services.central.enabled: false` and `services.edge.enabled: false`, since central and edge exist once).

**The network between the releases.** The calls between cells go across releases, and with
`networkPolicy.enabled` a release's `auth` and `central` accept only that release's own pods, the
ingress controller and `networkPolicy.extraIngress`. So with the policy on, nothing crosses unless both
sides name the other, and nothing in the render says so:

| From | To | What it carries | Opened by |
| --- | --- | --- | --- |
| release 1's `central` | release 2's `auth` | the moves of users, the arrivals and tombstones, the cell's own checks | `extraIngress` of release 2 |
| release 1's `edge` | release 2's `auth` | the pages of a sign-in, `/token`, `/par`, `/userinfo`, the mutual-TLS listener | `extraIngress` of release 2 |
| release 2's `auth` | release 1's `central` | the configuration sync, the user directory, the handoff keys | `extraIngress` of release 1 |

A worked example, release 1 `versola` in the namespace `versola` and release 2 `versola-kz2` in the
namespace `versola-kz2` (peers in `extraIngress` are NetworkPolicy peers; a `namespaceSelector` and a
`podSelector` in one entry are both required, so the entry names the pods of one release and nothing else
in its namespace; `extraIngress` is not limited by port). Each further cell adds an entry of its own to
release 1's `extraIngress`: a cell that is not listed there cannot reach `central`, and its `auth` waits for it:

```yaml
# values of release 1 (versola): central lets the further cell's auth in
networkPolicy:
  enabled: true
  ingressControllerSelector: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}}
  extraIngress:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: versola-kz2}}
      podSelector: {matchLabels: {app.kubernetes.io/instance: versola-kz2, app.kubernetes.io/component: auth}}
```

```yaml
# values of release 2 (versola-kz2): auth lets release 1's central and edge in
services:
  central: {enabled: false}
  edge: {enabled: false}
networkPolicy:
  enabled: true
  ingressControllerSelector: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}}
  extraIngress:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: versola}}
      podSelector:
        matchLabels: {app.kubernetes.io/instance: versola}
        matchExpressions: [{key: app.kubernetes.io/component, operator: In, values: [central, edge]}]
```

Egress is not restricted by the chart; if the cluster restricts it, allow the same paths there. The addresses
are the cells' own: the `internalUrl` a cell is registered with is where the edge sends what a client or a browser
asked for, its `serviceUrl` (auth's additional port) is where central and the edge make their own calls to it, and
`central.url` of the further cell's `auth` is where it calls central, all by cluster DNS across the namespaces
(`http://versola-kz2-auth.versola-kz2.svc:8080`, `http://versola-kz2-auth.versola-kz2.svc:8082`,
`http://versola-central.versola.svc:8090`) unless they cross a gateway.

**Anything between the releases must pass the bodies the cells exchange.** A body is bounded in the services
(zio-http's own 100 KiB, except the two routes below), and an ingress, a gateway or a mesh between them
must allow at least the same, or a user cannot be moved and the cell's request is refused with `413` before it reaches the service:

| Path | Largest body |
| --- | --- |
| central → cell, an arrival of a moved user (`POST /users/arrivals`) | 3 MiB |
| central → cell, a tombstone import for a retired cell (`POST /cell/tombstones/import`) | 2 MiB |
| cell → central, every call | 100 KiB |
| edge → cell, the pages of a sign-in and the issuer's endpoints (`/token`, `/par`, ...) | 100 KiB |

For ingress-nginx between them that is `nginx.ingress.kubernetes.io/proxy-body-size: 4m` on the cell's
route (the default of 1 MiB refuses a user with many sessions); a mesh or gateway has its own limit
(Envoy's per-route buffer, a gateway's request-size policy) to raise to the same.

A cell is registered with its public key (`publicKeys`, a list of public RSA JWKs with a `kid`; a cell
cannot be registered without one), and central knows the cell by that key: it is how it tells which
cell calls. `gen-env` writes it, with the cell's key pair, in every run: the public JWK of this `auth`
is the file `auth.service-public-key.jwk` next to `auth.conf` in `.local/env/<target>/` (and is printed as
a line to register it), and the private half is `AUTH_SERVICE_PRIVATE_KEY` with `AUTH_SERVICE_KEY_ID`.
The first cell's key is also the one central's own configuration lists as `auth.public-keys`, so central
accepts that `auth` before any cell is registered. **Each further cell has a pair of its own**: central tells the cells
apart by it and refuses a second registration of the same key (no two cells share a key), so never copy a cell's service key pair to another.
A further cell is not a copy of the first one, and not a fresh run either: `gen-env` makes every secret fresh at random in every run, and
central compares what each cell holds and refuses to move a user between cells that differ (`409 cell_settings_differ`, on a move or a drain). So
a cell is made with `--shared-secrets-from=<the first cell's auth.generated-secrets.env>`, which takes the shared secrets from that file and
generates the rest:

| | Secrets and values | Why |
| --- | --- | --- |
| **The same in every cell** (copied by `--shared-secrets-from`) | `PASSWORDS_SECRET`, `REFRESH_TOKENS_SECRET`, `SESSIONS_SECRET`, `SESSION_COOKIE_SECRET`, `USER_AGENT_COOKIE_SECRET`, `ANTIFRAUD_SUBJECT_SECRET` | central compares them (`GET /cell/fingerprints`): a user moved to a cell that differs cannot sign in there, or loses the session that travels with them |
| | `JWT_PRIVATE_KEY` | every cell signs tokens with the one key central publishes for the tenant; a cell finds its key among those, so a key of its own is no key central lists |
| | `CLIENT_SECRETS_SECRET` | listed by the secret schema for `auth` and `central` together |
| **The same, by flag** | the issuer (`--auth-url`, `jwt.issuer`) and the mutual-TLS external URL (`--mtls-domain`, `mutual-tls.external-url`) | central compares them too; they are not secrets and are not in the file |
| **The cell's own** (always generated) | `AUTH_SERVICE_PRIVATE_KEY`, `AUTH_SERVICE_KEY_ID` (the pair central tells the cell by) | no two cells share a key |
| | `POSTGRES_PASSWORD` | the cell's own database |
| | `ACCESS_TOKENS_SECRET`, `AUTH_CODES_SECRET`, `CONVERSATION_COOKIE_SECRET`, `PAR_REQUESTS_SECRET`, `DPOP_NONCES_SECRET` | what a cell issues is redeemed in that cell (the routing key in front of a value names it), and central does not compare them |
| | `cell-id` | `--cell-id` |
| Central's, from `--central-public-jwk-file` | `CENTRAL_SERVICE_PUBLIC_JWK` | the one central that exists |

`gen-env` refuses a further cell for the `vps` and `k8s` targets without `--shared-secrets-from`, and the flag without `--central-public-jwk-file`.
The `docker-local` target takes the flag but does not need it: its secrets are placeholders that `versola-cli` resolves against the stand's one OpenBao, where an
existing value wins over the generated one. Only the targets that write `auth.generated-secrets.env` (`docker-local`, `vps`, `k8s`) can use the flag.

Two values of a further cell's run are not the defaults, and nothing fails loudly when they are:

- `--central-url` is the address the cell's `auth` calls `central` at. The default is the short Service name of the first
  release (`http://versola-central:8090`), which resolves only in its own namespace; a cell in another namespace never becomes
  Ready and logs `UnknownHostException`. Give `http://<release>-central.<namespace>.svc:8090`.
- `mutual-tls.external-url` must be equal in every cell (above), and `gen-env` derives it from the host of `--auth-internal-url`.
  Give a further cell `--mtls-external-url=<the first release's value>` (`https://versola-auth:8083` for the first release above),
  or the same `--auth-internal-url` as the first release.

A further cell's `auth` is not Ready until it is registered (`central` answers `401` to a key it does not know), so install its
release without `--wait`, or register the cell first, and let `edge` learn it: each `edge` pod reloads its topology every
`configuration-cache-refresh-interval` (5 minutes by default), and until then a sign-in of that cell's user ends in `503
handoff_failed`. `POST /service/configuration/sync` on every edge pod (not through the Service, which reaches one) shortens it.

Make a further cell's configuration with

```bash
scala-cli run scripts/gen-env.scala -- --target=k8s --cell-id=kz-2 \
  --central-public-jwk-file=<central.service-public-key.jwk written by the run that made central> \
  --shared-secrets-from=<auth.generated-secrets.env written by the run that made the first cell> \
  --auth-url=<the same issuer address as the first cell> …
```

— it writes that cell's `auth.conf` and `auth.generated-secrets.env` (and the edge's, which you do not
need) and no `central.conf`, since central already exists, and no `bootstrap` block or `ADMIN_BOOTSTRAP_PASSWORD`: the administrator lives in the one cell central names (the first), and a further cell that bootstrapped it too would refuse its sign-in instead of handing it over; the cell's own public key is in its
`auth.service-public-key.jwk`. Register the cell with the content of that file as its `publicKeys`.

There is no route group for central. `loadgen provision` reaches central through auth, with a
`client_credentials` token from `/token` (group `oidc`), and then through edge's generic resource proxy (group
`api`, path `/resources/`). Central's admin API is otherwise reached over cluster DNS, from inside the cluster.

## 8. The load emulator

[`loadgen/`](loadgen) deploys the instrument and never the system under test. It has the same two-Secret shape as
section 4, with two differences:

- **Each role needs a Secret of its own.** `role` lives in the config file, so one file cannot serve both. Both
  `driver.config.existingSecret` and `coordinator.config.existingSecret` are required, and the templates fail
  rather than render pods that would crash-loop without a config.
- **`envName` is a chart value**, injected as `ENV_NAME`. The config file says `env = ${ENV_NAME}`, and an empty
  `envName` fails the render.

`driver.replicaCount` is also `SHARD_COUNT`, and it must equal the `seed.shard-count` the population was seeded
with. Changing it after seeding leaves the new shards' rows owned by nobody.

### Keeping the emulator and the system apart

A driver that shares a node with auth contaminates the latencies it reports. Both charts accept
`nodeSelector`, `tolerations` and `affinity` under `global`, for every pod, and under each component. For example,
with a cloud node-group label:

```yaml
# k8s/versola values
global:
  nodeSelector:
    yandex.cloud/node-group-id: <group of the system under test>
```

```yaml
# k8s/loadgen values
global:
  nodeSelector:
    yandex.cloud/node-group-id: <group of the load emulator>
```

The rules:

- **A component's value replaces the global one**; nothing is merged. An empty component value inherits the
  global one, so a component cannot opt out by leaving its own empty.
- **The coordinator keeps its standby spread.** With more than one replica it prefers different nodes, and that
  survives a `nodeAffinity` you add. A `podAntiAffinity` of your own replaces the built-in one entirely.
- **A selector keeps this chart's pods on its group but does not keep other workloads off it.** For a group
  dedicated to the emulator, taint the group and add the matching toleration.
- **The three fields live under `global` or a component, never at the top level.** `--set
  nodeSelector.workload=loadgen` sets a path no template reads; Helm would install it happily and place nothing.
  Both charts refuse to render instead, and name the path they do read.
- **A pod whose selector matches no node stays Pending** with a "didn't match Pod's node affinity/selector"
  event; it does not schedule somewhere else. Run `kubectl get pods -o wide` before a run to confirm where
  everything landed.

### Reaching the system under test, and being reached

Traffic flows both ways. The drivers call auth and edge, through the Ingress or over cluster DNS. Edge calls
`mockapi`, because it proxies `/resources/` to the URI that `loadgen provision` registered in central. In one
cluster both directions work over cluster DNS; across clusters `mockapi` must be reachable from the system's
cluster.

`mockapi` is exposed as one Service per resource, and an nginx sidecar makes each look like an origin of its own.
It rewrites, for example, `proxy_pass http://127.0.0.1:8100/resources/core/`, so `GET /accounts` on the core port
arrives at mockapi as `GET /resources/core/accounts`. That is why the URI registered in central has to be a bare
origin with no path: a path such as `/resources/core` doubles the prefix, and every resource call returns a 404
that looks like an edge bug.

## 9. Certificates for mutual TLS

On by default (`pki.enabled: true`), so **cert-manager and trust-manager have to be installed before this chart** —
their `ClusterIssuer`/`Certificate`/`Bundle` CRDs are rendered. It wires up [cert-manager](https://cert-manager.io/)
for the three certificate relationships described in
[`../develop.md`](../develop.md#certificate-storage-and-rotation-440). The chart consumes
cert-manager (and, optionally, trust-manager); it installs neither. Opt out with
`pki.enabled: false`.

Out of the box you get: auth's mutual-TLS listener on `8083` (container and Service port), a CA
hierarchy (below), auth's and central's listener certificates, trust-manager `Bundle`s that auth and
central mount as their trust anchors, Reloader annotations on auth, central and edge, and a service
account for central that may create cert-manager `CertificateRequest`s in the release namespace —
nothing else. Central uses it to issue and renew edge-fronted clients' certificates itself: register
the client with `issueEdgeClientCertificate: true` and an `mtlsAuth`, and it asks the issuer named by
`CLIENT_CERT_ISSUER_NAME` (set by the chart; `scripts/gen-env.scala`'s `k8s` target writes the
`client-certificates` block that reads it) for a 14-day certificate, renewed at 4 days left.
`scripts/gen-env.scala` also writes the `mutual-tls` and `native` blocks with the paths below.

**One root, three CAs, one per role.** `pki` bootstraps a root (`<release>-versola-root-ca`) and below
it three intermediate CAs, each a `ClusterIssuer`: `server` signs the listener certificates of auth and
central, `edge` signs edge identities (`urn:versola:edge:<id>` and `urn:versola:edge-group:<group>`),
`client` signs client certificates. A certificate is then good only where its role says, because what
a listener trusts is the *intermediate* — never the root, which would admit every role everywhere:

| Listener | Trusts | ConfigMap (trust-manager `Bundle`) |
|---|---|---|
| auth's handshake | client CA + edge CA (an edge presents its identity to auth too) | `<release>-versola-client-ca` |
| auth's check of an edge's name | edge CA alone: a certificate may carry `urn:versola:edge:*` only if it chains to it | `<release>-versola-edge-ca` |
| central's handshake | edge CA alone, so a client certificate fails the handshake, not just an application check | `<release>-versola-edge-ca` |

Central signs the certificates it issues to edges (`POST /edge/enroll`, `/edge/certificate/renew`) with the
`edge` issuer, not the client one: the chart sets `EDGE_CERT_ISSUER_NAME` (and `_KIND`, `_GROUP` for an
operator's issuer) next to `CLIENT_CERT_ISSUER_NAME`, for central's `edge-certificates { cert-manager { } }`
block, which has the shape of `client-certificates`. Central's Role may create `CertificateRequest`s against any
issuer in the namespace, so it needs no change; an approver policy of your own must allow the edge issuer too.
Where that block is absent central uses the client issuer, whose certificates the listener's handshake refuses.

Edges pin the *leaf* of auth's and central's listener certificates, as before. Without trust-manager
(`pki.trustBundle.enabled: false`) the chart mounts each leaf Secret's `ca.crt` instead, which is the
root: everything still connects, but nothing is split. Chains were checked against a cert-manager
and trust-manager on kind: the edge identity verifies against the edge bundle and the client bundle, the
server leaf against neither, and an intermediate's Secret holds that one certificate in `tls.crt`.

**Upgrading from a chart with the single `<release>-versola-client-ca` root.** The client CA keeps its
name, its key and its subject (`Versola Client CA`), now as an intermediate under a new root, so the
client certificates it signed still chain to it and need no reissue. Auth's trust bundle now holds that
intermediate and the edge CA instead of the old root; pods restart through Reloader. The *edge identity*
and the listener leaves are reissued from the new `edge` and `server` CAs on the first sync (the
certificates' issuer changed), so edges that pin a leaf need the new pin, as at any leaf rotation.

`pki.clients` and `pki.certSync` are for certificates issued *outside* central (a cert-manager
`Certificate` per client, copied into central by `cert-sync`), and are off by default.

```yaml
# Everything below except `clients` is already the default.
services:
  auth:
    mutualTlsPort: 8083      # container + Service port, MPORT env
pki:
  enabled: true
  trustBundle:
    enabled: true
    sources: []              # additional CAs only, e.g. the incoming one during a rotation
  reloader: true             # Stakater Reloader restarts auth/edge on renewal
```

What that renders: a self-signed root, the three CA `ClusterIssuer`s (or point `pki.issuerRef` at an
issuer you already run, for all roles, or `pki.issuerRefs.{server,edge,client}` for one — a role with an
issuer of your own bootstraps no CA, and `trustBundle.sources` / `edgeSources` must then name its CA), a
leaf `Certificate` each for auth's and central's listener (`<release>-versola-auth-mtls`, PKCS#8) with
the public hosts of [section 9a](#9a-public-names-limits-and-network-policies) among their names, the
identity certificate of this release's own edge (both URIs), the two `Bundle`s, and central's service
account, `Role` and `RoleBinding`. Leaves and intermediates are cert-manager's to renew: leaves
`duration: 2160h`, `renewBefore: 720h`.

The chart generates no `env.conf`, so point yours at the files it mounts:

| Service | Mounted at | Use as |
|---|---|---|
| `auth` | `/app/mtls/server/tls.crt`, `tls.key` | `mutual-tls.certificate`, `.private-key` |
| `auth` | `/app/mtls/trust/ca.crt` | `mutual-tls.trusted-certificates` (client + edge CA bundle; without trust-manager the issuing root) |
| `auth` | `/app/mtls/edge-trust/ca.crt` | `mutual-tls.edge-trusted-certificates` (the edge CA alone) |
| `auth` | `/app/mtls/client-trust/ca.crt` | `est.ca-certificates` (EST `cacerts`; the client CA alone, **never the root**: the `<release>-client-only-ca` trust-manager bundle, or `pki.est.caSecret`; absent both, no mount) |
| `edge` | `/app/mtls/auth-pin/tls.crt` | `native.trusted-certificates = ["/app/mtls/auth-pin/tls.crt"]` (a leaf pin; edge gets only the certificate, never the key) |
| `central` | `/app/central-mtls/server/tls.crt`, `tls.key` | `mutual-tls.certificate`, `.private-key` (central's listener for the edge surface) |
| `central` | `/app/central-mtls/trust/ca.crt` | `mutual-tls.trusted-certificates` (the edge CA alone; without trust-manager the issuing root) |
| `edge` | `/app/central-mtls/client/tls.crt`, `tls.key` | `central.mutual-tls.certificate`, `.private-key` (the in-cluster edge's identity, from the edge CA, with both URIs) |
| `edge` | `/app/central-mtls/server-pin/tls.crt` | `central.mutual-tls.trusted-certificates = ["/app/central-mtls/server-pin/tls.crt"]` (a leaf pin on central's listener certificate) |

EST's `cacerts` hands this file to a bank, so it is the client CA alone and **never the root**, which signs the edge and server roles too. With trust-manager (`pki.trustBundle.enabled`) it is the bundle `<release>-client-only-ca` (the client CA and `pki.trustBundle.sources`). Without it the chart's `ca.crt` files are the root, so they are not used for this: give the client CA certificate as a Secret in the release namespace and name it in `pki.est.caSecret` (`name`, `key`, default `ca.crt`); the bootstrapped client CA's own Secret lives in `pki.trustNamespace` and cannot be mounted. With neither, nothing is mounted, and `pki.est.enabled: true` makes rendering fail with that reason, rather than auth failing at startup. `.github/scripts/check-chart-est-ca.sh` renders each mode and asserts the mounted source is not the root.

With `pki.issuerRef` set and no per-role issuers, edge identities and client certificates come from the **same CA**, so the edge CA is then the client CA and EST `cacerts` hands it out: a bank is told to trust the CA that also issues edge identities. Give the edge role its own issuer (`pki.issuerRefs.edge`) before enabling EST for partners.

Auth, central and edge read these once at startup, so a renewal needs a restart: set
`pki.reloader` with Stakater Reloader, or `kubectl rollout restart` after cert-manager renews. A
renewal restarts auth and edge together, so for zero-downtime rotation of auth's listener
certificate use the two-pin procedure (publish the next leaf on every edge before auth switches)
instead of relying on automatic renewal. Reloader is what the chart gives for hot replacement until
the services reload certificates themselves; each Deployment also keeps its `preStop` sleep
(`preStopSleepSeconds`) for connection draining, and a `PodDisruptionBudget` while it runs more than
one replica (section 6). **CA rotation** with `trustBundle`: add the incoming CA's Secret (in
trust-manager's trust namespace) to `sources` (or `edgeSources`) next to the bootstrapped one, reissue
what that CA signed, then remove the outgoing source.

**The edge surface on central (#554).** Central serves what an edge reads (`/edge/*`) on its own
mutual-TLS listener, `services.central.mutualTlsPort` (`8093`, MPORT), and nowhere else; edge's
`central.url` is `https://<release>-versola-central:8093`. `gen-env` writes it with the host of `--central-url`
(the same Service), or as `--central-mutual-tls-url` names it. Every call carries two proofs: the
handshake's certificate chains to the issuing CA, and carries the URI name
`urn:versola:edge:<id>` -- `pki.edgeCentral.edgeId`, which must equal the `id` in edge's
`env.conf` -- for the same edge the signed token names. cert-manager issues both certificates
(`pki.centralServer`, `pki.edgeCentral`) and renews them; nothing is registered in central when it
does, so a renewal needs only the restart Reloader gives edge and central. The chart's Service is
a ClusterIP by default, which is all an edge in the same cluster needs: it reaches central's and
auth's mutual-TLS ports by Service name (or loopback), never by a public domain. Edges outside the
cluster, partner edges' clients and external mutual-TLS clients need public names; see
[section 9a](#9a-public-names-limits-and-network-policies).

A **web** client that authenticates with a certificate (`tls_client_auth`, what a FAPI 2.0 tenant admits) needs
the same listener, and edge uses it by itself: with `versola-internal-url` plaintext (the chart's `http://versola-auth:8080`)
and the `native { }` block present, edge sends that client's `/par`, `/token` and the `/userinfo` of its
certificate-bound tokens to `native.auth-mutual-tls-url`, pinned to `native.trusted-certificates` (the pinned leaf must also name
the host of that URL: edge verifies the host it dials as well as the pin). Every other call
(a secret or key client, a key-bound token's `/userinfo`) stays on `versola-internal-url`. With a TLS terminator in front of
auth instead (`versola-internal-url` is `https`), nothing moves. With neither, the login is refused with
`CredentialNeedsTls` (versolauth/versola#551).

Registering a native client that central should issue for needs no certificate in the request — see
above. A client whose certificate you supply yourself (`edgeClientCertificate`) is left alone: central
renews only the certificates it issued.

---

## 9a. Public names, limits and network policies

Nothing here is reachable from outside the cluster by default, and none of it is needed for an edge
that runs next to central and auth. Turn a name on only for the case that needs it:

| Name | Set | For |
|---|---|---|
| `id.<domain>` | `ingress.hosts` (section 7) | browsers and OAuth clients; ordinary TLS at the Ingress |
| `id-mtls.<domain>` | `exposure.mtls.auth.host` | a **remote** edge (or any edge outside the cluster) calling auth, a partner edge's `tls_client_auth` client, external FAPI clients |
| `central-mtls.<domain>` | `exposure.mtls.central.host` | a **remote first-party** edge reading its configuration from central |
| `central.<domain>` | `exposure.central.host` | a new edge enrolling: it has no certificate yet, so this one is plain TLS |

A **partner** edge needs no name for central at all: it never reaches central, and the `central`
listener refuses its certificate. At most it uses `id.<domain>`, and `id-mtls.<domain>` for a client that
authenticates with a certificate.

```yaml
exposure:
  mtls:
    type: ingressPassthrough        # or gatewayTLSRoute, loadBalancer
    className: nginx                # ingress-nginx started with --enable-ssl-passthrough
    limits:
      enforcedBy: "NLB security group sg-0abc allows 198.51.100.0/24; per-source connection cap on the NLB"
    auth:    {host: id-mtls.example.com}
    central: {host: central-mtls.example.com}
  central:
    host: central.example.com
    className: nginx
    annotations: {cert-manager.io/cluster-issuer: letsencrypt}
    tls: [{hosts: [central.example.com], secretName: versola-central-tls}]
    limits: {connectionsPerIP: 10, requestsPerSecondPerIP: 5}
```

**The mutual-TLS hosts pass the TLS handshake through; they are never terminated.** The pod demands
the client certificate in that handshake. `ingressPassthrough` renders an Ingress per host with
ingress-nginx's `ssl-passthrough` (and, since the controller routes by SNI, a name per host);
`gatewayTLSRoute` a Gateway API `TLSRoute` on a listener in `Passthrough` mode; `loadBalancer` a
LoadBalancer Service per host. The public name is added to the matching listener certificate, so it
is in the names a client checks and a remote edge pins.

**Where a limit can and cannot be applied.** The chart refuses a public host unless a limit is
configured (`values.schema.json`), but it cannot apply every kind:

- A passthrough is TCP carrying a handshake the proxy does not read. ingress-nginx's
  `limit-connections`, `limit-rps` and `whitelist-source-range` annotations act in nginx's HTTP stage,
  which that traffic never reaches, so **they do not apply to `ingressPassthrough` and the chart does not
  render them** — doing so would claim a limit nothing enforces. For `ingressPassthrough` and
  `gatewayTLSRoute` the limit lives in front of the cluster: per-source connection and rate limits on
  the load balancer, a cloud firewall or security group, or the Gateway implementation's own policy
  resource. Write what you enforce and where into `exposure.mtls.limits.enforcedBy`; the chart cannot
  verify it, it is you saying the limit exists. (Also: behind a TCP load balancer without PROXY protocol
  the controller sees the balancer's address, not the client's.)
- The one limit the chart applies itself is a LoadBalancer Service's `loadBalancerSourceRanges`
  (`exposure.mtls.limits.sourceRanges`, `type: loadBalancer` only). With another type it is refused,
  since nothing would enforce it.
- `central.<domain>` is HTTP behind a terminating Ingress, so on ingress-nginx `connectionsPerIP`
  (`limit-connections`) and `requestsPerSecondPerIP` (`limit-rps`) apply and are rendered. Another
  controller ignores those annotations; use `enforcedBy`. `type: gatewayAPI` has no per-IP knob here and
  needs `enforcedBy`. Attempt limits per IP and per token belong to central itself (design F5), not the chart.
- A limit by certificate subject (per `client_id`, per `edge_id`) is applied only after authentication,
  by the services; no layer in front can see it.

**The enrollment host serves one route.** `central.<domain>` leads to central's enrollment listener
(`services.central.enrollmentPort`, `APORT`, `8094`), which is bound — and the Service port added — only
while `exposure.central.host` is set. The Ingress carries the single path `/edge/enroll`, `Exact`, as
well; the rest of central is not reachable through the host.

**`NetworkPolicy`** (`networkPolicy.enabled`, off by default: it needs a CNI that enforces it, and
`networkPolicy.ingressControllerSelector` must match your controller — the render refuses to guess).
Auth and central then accept traffic from the release's own pods, from the controller on the ports a
route leads to (auth's HTTP port when `ingress.enabled`, the published mutual-TLS port, the enrollment
port), from anyone on a LoadBalancer's mutual-TLS port (the balancer or firewall limits who), on the
diagnostics port from `metricsFrom` (empty: any pod), and from `extraIngress`. Egress is untouched.

## 10. A remote edge

[`versola-edge/`](versola-edge) is a minimal chart for **one edge outside this cluster** — another
region, another cloud, an operator's own site. Everything about the rest of the system is reached by
public name, so install the main chart's `exposure` first (section 9a).

1. In central, create the edge (`POST /configuration/edges`, with a `groupId`; or **Edges** in the admin console) and an
   enrollment token (`POST /configuration/edges/enrollment-tokens?edgeId=...`). The token is shown once, lives an
   hour and works once. Put it in a Secret: `kubectl create secret generic edge-enrollment --from-literal=token=...`.
   Central shows the edge's signing key once as well, at registration: keep the key id and the private key.
2. Copy the leaf certificate of central's listener (the Secret `<release>-versola-central-mtls`, `tls.crt`)
   to `central.pins`; do the same for auth's if the edge calls it (`auth.pins`). Pins are a *set*: put the
   next leaf beside the current one before the listener switches, so a rotation does not cut the edge off.
3. Generate the edge's `env.conf` with `scripts/gen-env.scala` (answer `k8s`) and put it into a Secret, and its secret vars into
   `secrets.existingSecret`, as for the main chart. For a remote edge give, besides the usual flags:

   | Flag | What |
   |---|---|
   | `--remote-edge=true` | The edge's `central` block carries no certificate (it comes from enrollment); the run ends `edge.conf` with `include file("/app/remote-edge/central.conf")`, the chart's file, so nothing is added by hand |
   | `--edge-id` | The id from step 1 |
   | `--edge-key-id`, `--edge-private-key-file` | The key central showed at registration (the file holds it as central showed it, base64url is fine). The run stops without them: a key generated here would not match what central holds |
   | `--edge-postgres-url` (and `--edge-postgres-user`, `--edge-postgres-password`) | The database the remote edge reaches. The run stops without the URL: the default is a local one |
   | `--auth-url` | Auth's public address. For a remote edge `versola-internal-url` is the same address, since the cluster's Service name is not reachable from outside; a first-party edge calls auth's mutual-TLS address (`native`) with its own certificate |

   `OnMissing.GenerateOnFirstInstallOnly` on `EDGE_KEY_ID` and `EDGE_PRIVATE_KEY` is schema metadata for `versola-cli`'s OpenBao resolution
   on `local` and `vps`; this script does not consult it, and with `--remote-edge` the two values come from the flags on every run, so a
   second run writes the same key again and replaces nothing (a run without the flags stops).

   A `--remote-edge` run writes only `edge.conf` and `edge.generated-secrets.env`: no `auth.conf`, `central.conf`, `secrets.schema.json` or
   `utils.private-key.jwk`, because the key is not one this run generated and central's public half of it is unknown, so those files would be
   wrong if applied.

   A remote edge gets no `security.internal-secret`: the `/service/*` surface it protects is the in-cluster one. Set `central.group` when
   the edge is not in the `default` group. `gen-env` also writes a `native` block, which needs auth's mutual-TLS address and pin: set
   `auth.mtlsUrl` and `auth.pins` (the chart's `central.conf` then carries the matching `native` block).

> **Verified how:** this procedure was verified by rendering the chart (`helm template`) and by loading the generated `edge.conf`, with the
> rendered `central.conf`, through the edge's own configuration parser. It has **not** been run end to end against a live `central`: no
> cluster install, no edge start, no enrollment. What an edge outside the cluster needs beyond what the flags above set (its own network
> path to `central`'s and `auth`'s public names, TLS in front of it, the Postgres reachable from its network) is not checked by any of that.

```bash
helm upgrade --install edge-eu k8s/versola-edge --namespace versola-edge --create-namespace \
  --set central.mtlsUrl=https://central-mtls.example.com \
  --set central.group=default \
  --set central.enrollment.url=https://central.example.com \
  --set central.enrollment.existingSecret=edge-enrollment \
  --set-file 'central.pins[0]=central-leaf.pem' \
  --set config.existingSecret=edge-config \
  --set secrets.existingSecret=edge-secrets
```

What it renders: a StatefulSet (one replica), a Service, an optional Ingress, a ConfigMap with
`central.conf` (the `central { url, mutual-tls { trusted-certificates }, identity { directory, group, enrollment { url, token-file } } }`
block the edge reads, plus the pins as files) and, if you pass `central.enrollment.token`
instead of `existingSecret`, the token Secret. The edge generates its key locally, enrolls once, keeps the key and
certificate chain on a PVC (`persistence`, on by default) and renews at a third of the certificate's life
left. **Without the PVC** the identity is gone with the pod: the edge enrolls again at every restart, which
needs a new token each time, so turn persistence off only for a throwaway. One replica, because a token enrolls
one identity; a second edge in the same place is a second release with its own edge id.

---

## 11. Known rough edges

| Issue | What | Chart fix |
|---|---|---|
| [#380](https://github.com/versolauth/versola/issues/380) | Central's admin API secret cannot be read or rotated after bootstrap has generated it. Set `bootstrap.resource-secret` before the first start. | none yet |

Every item listed here has an open issue and no chart-side fix.

### Observability

Observability is external by design. The Grafana dashboards are checked in under `dashboards/grafana/` at the
repository root, and neither chart installs them. Nothing here deploys Prometheus, and neither chart creates a
`ServiceMonitor` or `PodMonitor`. Both charts annotate every pod instead (`versola` through
`metrics.prometheusAnnotations`, on by default), so a scraper that works from those annotations with
`kubernetes_sd_configs`, such as vmagent or a vanilla Prometheus, finds every replica of every component without
any extra manifest.

**Do not point scrape targets at the Service DNS names** (`versola-auth`, `versola-central`, `versola-edge`). Each
is a ClusterIP Service in front of all the replicas, and kube-proxy picks a random backend for every new
connection. With `replicaCount` above 1 the `instance` label then stays constant while the pod behind it varies, so
`rate()` and `increase()` under-count and jitter, and the series have no `pod` label. This happened in the target
cluster: its vmagent scraped a static `job_name: versola-sut` target on the Service names and showed a several-fold
distortion during the 1M-run load campaign. [`monitoring/vmagent-values.yaml`](monitoring/vmagent-values.yaml) is the
fix. It is checked in because it used to exist only as a live release.

How to load the dashboard is described in [`dashboards/grafana/README.md`](../dashboards/grafana/README.md). It
selects series by `namespace` and `app_kubernetes_io_component`, which the vmagent job copies from the pod label
onto every series.
