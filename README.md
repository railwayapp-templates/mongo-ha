# MongoDB High Availability Template for Railway

MongoDB images for Railway's single-click HA template: a MongoDB replica set
(single primary, majority elections) behind an HAProxy edge, following the
same shape as [`redis-ha`](https://github.com/railwayapp-templates/redis-ha),
[`mysql-ha`](https://github.com/railwayapp-templates/mysql-ha) and
[`postgres-ha`](https://github.com/railwayapp-templates/postgres-ha) — a thin
Rust wrapper around the upstream database image handles membership,
process supervision, and health serving; HAProxy routes client traffic based
on what those wrappers report.

## Topology

```
Application
    ↓
MongoDB HA (HAProxy)
    └─ :27017 (write) → current replica set PRIMARY only
    ↓
MongoDB replica set
    ├─ MongoDB-1 (root)      ← initial primary
    ├─ MongoDB-2 (replica)   ← secondary, failover-ready
    └─ MongoDB-3 (replica)   ← secondary, failover-ready
```

- **MongoDB-1** is the root service — the node the template deploys first,
  and the node that initiates the replica set.
- **MongoDB-2** / **MongoDB-3** join the same set as secondaries.
- **MongoDB HA** is the HAProxy edge — the only thing clients should connect
  to. It exposes a single write port, `:27017`, health-checked against each
  node's `/role` endpoint so writes always land on whichever node is
  currently the primary.
- **v1 has no read port.** This template version is scoped to failover for
  the write path; a read-preference port over the secondaries is a future
  addition.

Minimum set size to tolerate a node loss is 3 — identical reasoning to
redis-ha's Sentinel quorum and mysql-ha's Group Replication majority: a
2-node set can't distinguish "the other node died" from "I'm the one
partitioned away."

### Connection strings carry `directConnection=true`

The edge fronts one server at a time. A MongoDB driver pointed at it WITHOUT
`directConnection=true` would read the primary's `hello` reply, learn the
members' private hostnames from it, and start dialing them itself — which
works inside the Railway project and fails through a public TCP proxy. The
template's `MONGO_URL` / `MONGO_PUBLIC_URL` therefore include the option;
keep it if you build a connection string by hand.

## The `/role` / `/health` contract

Every data node runs an HTTP server (the Rust wrapper) on port 8080, and
HAProxy never talks to MongoDB's wire protocol directly to make routing
decisions:

- `GET /health` — liveness. 200 if mongod answers `ping`, 503 otherwise.
- `GET /role` — the routing signal. 200 **only** when this node is the
  replica set PRIMARY **and** its own view of the set has a reachable
  majority; 503 in every other case, including when the node cannot confirm
  its own status. The body is JSON, one vocabulary shared with redis-ha and
  mysql-ha (the Railway dashboard reads it engine-blind):
  `{"role":"primary"}` on a 200; on a 503,
  `{"role":"replica","state":<stateStr>,"ready":<bool>}` for a member that is
  not the primary (`state` is mongod's own member state — `SECONDARY`,
  `STARTUP2`, `RECOVERING`, … — and `ready` is true only for a `SECONDARY`),
  `{"role":"fenced","state":"PRIMARY","ready":false}` for a primary without a
  majority, `{"role":"unknown","reason":…}` when mongod cannot be asked. Only
  the status code is the routing contract; the body is for people and
  dashboards.
- `GET /rs/state` — peer exchange (JSON): whether this node holds a set, its
  primary, whether it holds user data, and this node's own current oplog
  window (`oplog_window_seconds`, see Monitoring below). Consumed by peers'
  initiate guards.
- `POST /rs/keyfile` — the set's keyfile, to the root account only: the JSON
  `{username, password}` must name the configured root username, authenticate
  against this node's mongod, and that session must hold the `root` role on
  `admin` (`connectionStatus`). Anything else — a wrong password, or an
  `admin` user without `root` — is a 401.
- `POST /switchover` — ask THIS node to become the primary (Railway's
  "Make Leader"). Freezes the other secondaries, steps the current primary
  down with a catch-up window, and answers 200 once this node has won.

### Authentication

`POST /switchover` is the one route that changes the set, and it is
authenticated with the set's own secret: with `HEALTH_API_PASSWORD` set on a
data node, the route requires `Authorization: Basic
base64(HEALTH_API_USERNAME:HEALTH_API_PASSWORD)` (username default
`railway`) and answers `401` with `WWW-Authenticate: Basic
realm="railway-ha"` to a missing, malformed or wrong credential. The reads
(`/health`, `/role`, `/rs/state`) never require it — HAProxy's routing probe
and the peers' initiate guards read them — and `POST /rs/keyfile` keeps its
own credential: the configured root username and password proven against this
node's mongod, with the `root` role confirmed on that session — the one secret
a fresh member is guaranteed to hold.

Unset, the route is open, so a running set adopts enforcement without a
window where anything fails: callers send the credential whenever the node
has one, a node that does not enforce yet ignores the header, and the
variable turns enforcement on node by node as they redeploy. The Railway
template stamps `HEALTH_API_PASSWORD` as the set's
`MONGO_INITDB_ROOT_PASSWORD` on every data node, so new sets enforce from
day one; an existing set enforces once the variable is set on its data
nodes and they redeploy.

A password rotation moves the root password on every member without
redeploying it, so the variable a node booted with lags the password the set
enforces. When `HEALTH_API_PASSWORD` is the root password of that boot and the
volume pins a different one (`.railway-mongo-auth-pin`), the route accepts the
pinned password — the same rule mysql-ha and redis-ha apply. A dedicated
`HEALTH_API_PASSWORD` is compared as written.

HAProxy's write frontend marks a node UP only while its `/role` returns 200,
with `default-server fall 2 rise 2 on-marked-down shutdown-sessions` — the
first failed check switches probing to the fast interval (500ms), so a real
step-down pulls the node out ~500ms later, while a single slow check on a
healthy primary no longer severs every client connection. `shutdown-sessions`
forces every open client connection to reconnect and land on the new primary
once a node is genuinely marked down.

**This is the split-brain fence.** A primary that loses contact with the rest
of the set must answer 503, not 200, ahead of mongod's own step-down. Fail-
closed is the contract: an uncertain answer is a non-primary answer.

## Wrapper responsibilities

The `mongo-wrapper` binary (one per data node):

- **Keyfile.** Derives the internal-authentication keyfile from the shared
  `RS_KEY` (sha256 → base64) and writes it for mongod before spawning it;
  `--keyFile` implies authentication, so the root account the upstream
  entrypoint creates is enforced cluster-wide. The keyfile is the unsalted
  SHA-256 of `RS_KEY`, and the template stamps `RS_KEY` as a reference to the
  root password, so the keyfile is a deterministic function of that password:
  whoever holds the root password can derive it, the same trust the
  `/rs/keyfile` exchange grants.
- **Initiate guard.** mongod persists its replica set config and re-forms the
  set by itself on every restart; the one decision it does not make is how a
  node WITHOUT a config becomes a member. The wrapper queries its declared
  peers (`RS_SEEDS`) over `/rs/state` first. Any peer holding a set means
  this node joins it; a node may only `replSetInitiate` a brand-new set when
  every peer answers, none holds a set, and this node wins the tie-break —
  user data first (an adopted standalone volume must beat the fresh replicas
  its data hasn't reached), declared seed order second — and only after that
  verdict holds through a dwell. A peer whose name is authoritatively gone
  (continuous NXDOMAIN for `PEER_GONE_DWELL_SECONDS`) stops being waited on.
- **Self-adding joiners.** A joiner already named in the set's config just
  waits: the primary delivers the config over heartbeats and initial sync
  rebuilds it (a wiped volume rejoining under its old name). Otherwise the
  joiner adds itself through the primary with a safe `replSetReconfig`, so
  scale-up never needs the survivors' `RS_SEEDS` restamped.
- **Membership prune.** On the primary, a member the set cannot reach whose
  name has been NXDOMAIN for the whole prune dwell
  (`MEMBER_PRUNE_DWELL_SECONDS`, 5 minutes) is removed from the config, so a
  scale-down shrinks the majority requirement instead of leaving ghosts that
  vote against every future election. Anything short of that proof (a crash,
  a partition, a redeploy window) keeps the member. The prune dwell is
  shorter than the initiate waiver's on purpose: a member pruned while merely
  mid-redeploy comes back REMOVED, re-adds itself through the primary and
  catches up from its own data, whereas a wrong waiver is never undone.
- **Demote on shutdown.** On SIGTERM a primary runs `replSetStepDown` with a
  catch-up window before mongod is signaled, so a planned redeploy is a
  handoff, not a detection-timeout failover.
- **Credential pin.** `MONGO_INITDB_ROOT_PASSWORD` only initializes a fresh
  data dir, and `RS_KEY` (the keyfile's source) is stamped as a reference to
  it — so an edit of the variable would otherwise lock the wrapper out of its
  own mongod and, on the next redeploy, hand each member a keyfile the others
  refuse. The wrapper pins the password it PROVED against mongod and the
  keyfile the set runs with on the volume (`.railway-mongo-auth-pin`); a pin
  outranks the environment at boot, the drift is logged and reported, and a
  properly rotated stored user (`db.changeUserPassword`, then the variable)
  is adopted live. A node with no pin that finds a live set adopts that set's
  keyfile from a peer over `POST /rs/keyfile`, which hands it out only to
  the root account: username and password verified on the peer's own mongod,
  and the `root` role confirmed on that session.
- **Pooled connection after initial sync.** The wrapper's admin connection
  authenticates once per pooled socket. On a member that joined by initial
  sync, the root user it logged in as is the one the entrypoint created on the
  fresh volume; the sync replaces `admin` with the set's copy (a different
  userId) and mongod logs the session out on the next user-cache refresh
  (server log id 20245), after which every pooled command fails with code 13
  "requires authentication" while fresh connections still work. The wrapper
  treats that code as a lost session: it rebuilds the pool with the active
  password (once per pool generation, however many callers saw the failure)
  and retries the command once. Without it an initial-synced member's
  `/rs/state` and `/role` stay 503 for the life of the process, so an
  election that promotes it never reaches HAProxy.
- **Feature-compatibility-version completion.** MongoDB does not finish a
  version move on its own: after the binary moves from 8.2 to 8.3 the data
  files stay at `featureCompatibilityVersion` 8.2 until somebody runs
  `setFeatureCompatibilityVersion`, and mongod N boots only on FCV N or N-1 —
  a service left half-upgraded crashes on the NEXT move. On every boot, once
  mongod answers, the wrapper raises FCV to the running series (`confirm:
  true`) and reads it back; in a set only the primary does, and only once
  every member is healthy and reports the same binary series (a raise would
  strand a member still on the old binary mid rolling-upgrade). It keeps
  re-checking for the life of the process (`FCV_RECHECK_SECONDS`, default
  600), so a set whose primary moved last is completed without a restart.
  Nothing lowers FCV and nothing fails the boot: a failed step is logged, sent
  as a component error, and retried. This is what makes a floating major tag
  (`:8`) safe for a standalone — the image completes whatever the tag
  resolves to, the way MySQL converts its data directory on first start.
- **Start command written for the official image.** Railway's standalone
  template starts `mongo:8.0` with `docker-entrypoint.sh mongod --ipv6
  --bind_ip ::,0.0.0.0 --setParameter diagnosticDataCollectionEnabled=false`.
  A start command replaces ENTRYPOINT, so on this image that command would run
  mongod as pid 1 with no wrapper. The image keeps upstream's entrypoint as
  `docker-entrypoint-upstream.sh` and ships a shim in its place: `mongod …`
  is routed into `mongo-wrapper …`, which spawns the upstream entrypoint
  itself; the command's mongod flags are merged with the wrapper's own (an
  option the command sets is not repeated — mongod refuses duplicates — and a
  `--port` / `--dbpath` in the command is what the wrapper supervises).
- **Standalone mode.** Without `RS_SEEDS` (or with `RS_ENABLED=false`, which
  the revert flow sets) mongod runs with no `--replSet`, exactly as the
  upstream image would. A volume that ran as a replica set member (every HA
  boot records it on the volume before mongod spawns; a volume from an older
  image is recognised by the keyfile in its credential pin) first replays its
  oplog: a member's
  collections are not journaled — durability is the journaled oplog plus
  stable checkpoints, replayed on every `--replSet` boot — and a boot without
  `--replSet` performs no replay, so after a crash before the redeploy (or
  with writes past the majority commit point after a clean stop) mongod drops
  every collection created after the last checkpoint as an unknown ident.
  The wrapper runs a loopback-only recovery mongod with
  `recoverFromOplogAsStandalone=true` and `takeUnstableCheckpointOnShutdown=true`,
  stops it cleanly so the replayed state is checkpointed, and only then starts
  the standalone mongod; a recovery mongod that fails for any reason other
  than "no oplog" stops the node (exit 78) with the fix in its log instead of
  booting over the data. A replica set config left in the `local` database by
  a previous HA life is then dropped — the documented way back to a
  standalone — together with the change-stream pre-images collection
  (`config.system.preimages`: unusable without a replica set, re-created by
  the next set, and a `--replSet` boot after an unclean standalone stop
  segfaults in startup recovery when it finds it without an oplog), so a
  later re-conversion starts from a clean initiate.
- **Volume runtime lock.** An exclusive `flock` at the data dir root for the
  supervisor's whole life, so an overlapping redeploy waits for the previous
  container instead of racing it on WiredTiger's own lock.

## Monitoring / observability

The `replication_monitor` module (`mongo-wrapper/src/replication_monitor.rs`)
watches for the most common way a MongoDB replica set silently loses
redundancy: a member
whose replication has fallen behind far enough that it can no longer catch up
incrementally and needs a full resync. **This is observation and reporting
only — no self-heal, no auto-resync, no remediation** (see Status below).

On the primary, every `member_duties` poll (the existing 3s supervisor
cadence — no separate timer) samples:

- **Replication lag vs the primary** — each member's last-applied optime
  against the primary's, from the same `replSetGetStatus` view the
  membership-prune round already reads.
- **The oplog window** — the wall-clock span, oldest to newest entry, that
  `local.oplog.rs` currently holds on the node being sampled (any node can
  compute its own; the primary's is what a lagging secondary is actually
  racing against, since it is the entries the primary has already overwritten
  that make a secondary un-recoverable).
- **Member state and how long it has been held** — `stateStr`
  (RECOVERING/STARTUP2/...) plus a per-host dwell clock, so a member stuck for
  20 minutes is distinguishable from a normal few-second transition (mongod's
  own status never reports how long a state has been held; the wrapper tracks
  it).

A telemetry event (`mongo_ha.component_error`, the same `ComponentError`
shape every other mongo-specific event already reports through) fires once
per incident — not once per poll — when:

| Signal | Threshold | Why |
|---|---|---|
| Member stuck in RECOVERING/STARTUP2 | `STUCK_STATE_DWELL` = 900s (15m) | Matches mysql-ha's own stuck-member dwell; comfortably above any transient transition, hours short of letting a real stale-secondary incident go unnoticed |
| Lag eating the oplog window ("about to fall off / fallen off" — the condition that matters most) | lag ≥ 75% of the primary's oplog window (`LAG_VS_OPLOG_WINDOW_WARN_RATIO`) | Fires with lead time before the member is actually unable to catch up (100% of the window), rather than only after |
| Oplog window itself shrinking | below `OPLOG_WINDOW_FLOOR` = 1h | Comfortably above every planned disruption the wrapper introduces (demote-on-shutdown, a supervised respawn, the initiate/join dwells), so it flags a shrinking oplog long before it becomes a real risk |

This node's own oplog window is also exposed on `GET /rs/state` as
`oplog_window_seconds` (additive/optional field; older peers mid-rollout
ignore it).

## Environment contract

Data node (`mongo-wrapper`):

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `MONGO_INITDB_ROOT_USERNAME` / `MONGO_INITDB_ROOT_PASSWORD` | yes | — | Root account (upstream entrypoint creates it on a fresh volume; the wrapper authenticates with it) |
| `RS_SEEDS` | HA mode | — | Comma-separated `host:port` of every member, template order |
| `RS_KEY` | HA mode | — | Shared secret the keyfile is derived from |
| `RS_ENABLED` | no | `true` | Literal `false` boots standalone even with `RS_SEEDS` present |
| `RS_NAME` | no | `rs0` | Replica set name (`--replSet`) |
| `MONGO_PORT` | no | `27017` | Client/replication port |
| `HEALTH_PORT` | no | `8080` | Wrapper HTTP server |
| `HEALTH_API_PASSWORD` | no | — | Set → `POST /switchover` requires HTTP Basic auth with it (leading/trailing whitespace ignored); unset → the route is open; present but blank → treated as unset, with a warning in the boot log |
| `HEALTH_API_USERNAME` | no | `railway` | Username of that credential (leading/trailing whitespace ignored; blank → `railway`, the same resolution the platform applies) |
| `RAILWAY_VOLUME_MOUNT_PATH` / `DATA_DIR` | no | `/data/db` | dbpath |
| `BOOTSTRAP_DWELL_SECONDS` | no | `15` | How long an initiate verdict must hold |
| `PEER_GONE_DWELL_SECONDS` | no | `1800` | NXDOMAIN proof length before the initiate guard stops waiting on a peer |
| `MEMBER_PRUNE_DWELL_SECONDS` | no | `300` | NXDOMAIN proof length before the primary removes a departed member |
| `DEMOTE_TIMEOUT_MS` | no | `20000` | Bound on the pre-shutdown step-down |

Extra `mongod` flags may be passed as the container command (CMD); the image
defaults to `--setParameter diagnosticDataCollectionEnabled=false`, matching
Railway's standalone template.

Edge (`haproxy`): `MONGO_NODES` (comma-separated `host:port`), `MONGO_PORT`
(default `27017`), `HEALTH_CHECK_PORT` (default `8080`), plus the
`HAPROXY_*` tunables shared with the other HA edges.

The same port answers `GET /primary` with 200 while the write backend has a
server up and 503 while it has none: whether the cluster has a primary, as a
client connecting through the edge sees it. It needs no credential and carries
a status and nothing else.

The edge's stats page (`:8404/stats`) is open on loopback — the in-container
monitor and the healthcheck read it there — and behind HTTP Basic auth for
every other client: `HAPROXY_STATS_USER` / `HAPROXY_STATS_PASSWORD`, defaulting
to the `MONGOUSER` / `MONGOPASSWORD` the edge already carries (the root
account). With no password available at all, remote access is denied. The
credential reaches haproxy through its environment, so the rendered config the
entrypoint logs at startup never contains it.

```bash
curl -u "$MONGOUSER:$MONGOPASSWORD" http://<edge>.railway.internal:8404/stats
```

## Kernel compatibility

On Linux 6.19.0 through 7.0.13, the wrapper sets `glibc.pthread.rseq=1`
in the MongoDB child process's `GLIBC_TUNABLES` to avoid
[SERVER-121912](https://www.mongodb.com/docs/manual/release-notes/8.0/).
This disables TCMalloc's per-CPU cache optimization and can affect performance
on those kernels. Other tunables are preserved. On kernels below 6.19.0 or
at least 7.0.14, the wrapper leaves the inherited environment unchanged.
The same policy covers initialization, HA, standalone recovery, and restarts;
it emits one startup log when active. Unknown kernel versions retain the
inherited settings and MongoDB's own compatibility check.

## Images

Published to GHCR by [`build-and-push.yml`](.github/workflows/build-and-push.yml):

- `ghcr.io/railwayapp-templates/mongo-ha/mongo:<X.Y>` — one continuously
  rebuilt line per MongoDB `X.Y` series Docker Hub publishes for the
  supported majors (7, 8), discovered every run; a bundled-version guard
  refuses to publish a tag whose base bundles a different series.
- `ghcr.io/railwayapp-templates/mongo-ha/mongo:<X>` — the floating major
  (`:8`): the highest published series of that major, the resolution Docker
  Hub gives `mongo:8`, minted after every series line built and never moved
  backwards. For a STANDALONE service only — the platform's vuln lane re-pins
  a service whose `X.Y` line died upstream to it, which is safe because the
  wrapper completes the version move on boot (see FCV above). Cluster
  members stay minor-pinned.
- `ghcr.io/railwayapp-templates/mongo-ha/haproxy:3.2` — the edge.

## Testing

- `cargo test` — unit tests (initiate decision, config editing, keyfile,
  HAProxy rendering, replication-monitor threshold derivation against
  synthetic `replSetGetStatus` shapes: healthy, lagging-but-recoverable,
  fallen-off-the-oplog, stuck-RECOVERING/STARTUP2).
- `./test/kernel-compat.sh` — boots MongoDB with kernel-release fixtures to
  verify conditional allocator settings and write/read health; the fixtures
  test policy selection, not a different physical kernel.
- `./test/e2e.sh` — docker-based end-to-end suite: set formation and
  replication, failover on primary pause, cold restart, switchover, demote
  on SIGTERM, wiped-volume rejoin, standalone-volume conversion, scale-up
  to 5, minority-partition write fence, paused-vs-deleted member pruning,
  revert-and-reconvert after a clean stop and after a SIGKILL (the crash
  variant is the one a boot without the oplog replay fails: the canary's
  collection is dropped as an unknown ident), a root-password edit without
  rotation (pin keeps the set together) plus a proper rotation (pin follows),
  a fresh member joining with a drifted RS_KEY (with the keyfile exchange
  refusing a non-root `admin` user and a wrong password, and handing the
  root account the live keyfile), the RS_KEY boot guard, the health server's
  Basic auth on `POST /switchover` (401 without or with a wrong credential,
  200 with it, reads and `/rs/keyfile` open, unset = open), and the real
  edge image in front of the set (writes reach the primary; the stats page
  is open on loopback, 401 to a remote client without or with a wrong
  credential, 200 with `MONGOUSER:MONGOPASSWORD`, 403 when the edge has no
  password). Runs on every pull request.

## Status

Functional: formation, failover, conversion of a standalone volume, scale
up/down, partition fencing, switchover, revert, oplog-window / stuck-member
monitoring (telemetry only — see Monitoring above). Scoped out of v1: a read
port over the secondaries; self-heal of a member mongod reports as too stale
to catch up (it stays RECOVERING for an operator — the monitoring above
reports this so an operator can act, but nothing in the wrapper acts on it
automatically); continuous backup / PITR.
