#!/usr/bin/env bash
# End-to-end tests for the mongo-ha images. Pure docker CLI, one host, no
# compose — same harness style as redis-ha/mysql-ha/postgres-ha. Every
# resource is labeled mongo-ha-e2e=1 and cleaned up on exit.
#
# Usage: ./test/e2e.sh [t_name ...]      (default: all tests)
#   MONGO_VERSION=8.0 ./test/e2e.sh      (default 8.0)
#   KEEP=1 ./test/e2e.sh t_set_forms     (skip cleanup for debugging)

set -u

cd "$(dirname "$0")/.."

MONGO_VERSION="${MONGO_VERSION:-8.0}"
IMAGE="${MONGO_HA_E2E_IMAGE:-mongo-ha-e2e:${MONGO_VERSION}}"
NET="mongo-ha-e2e-net"
LABEL="mongo-ha-e2e=1"
ROOT_USER="mongo"
ROOT_PW="e2e-root-pw"
RS_KEY="e2e-shared-key"
RS_NAME="rs0"
SEEDS="mongo-1:27017,mongo-2:27017,mongo-3:27017"
# The health server's HTTP Basic credential (HEALTH_API_USERNAME defaults to
# `railway`), for the scenario that boots the set with HEALTH_API_PASSWORD.
HEALTH_API_PW="e2e-health-api-pw"
HEALTH_API_AUTH="Authorization: Basic $(printf 'railway:%s' "$HEALTH_API_PW" | base64 | tr -d '\n')"
HEALTH_API_WRONG_AUTH="Authorization: Basic $(printf 'railway:not-the-password' | base64 | tr -d '\n')"
# The edge scenario runs the REAL HAProxy image. CI pre-builds it under this
# tag (cache-warmed); a local run without it builds it on first use — inside
# the scenario, so subset runs of other scenarios never pay the cargo build.
EDGE_IMAGE="${EDGE_IMAGE:-mongo-ha-e2e-haproxy:3.2}"

PASS=0
FAIL=0
FAILED_TESTS=()

log()  { printf '\033[1;34m[e2e]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ ok ]\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '\033[1;31m[fail]\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); FAILED_TESTS+=("$*"); dump_logs_once; }

# On the first failure of a scenario, print the tail of every live e2e
# container's log — the only way a CI run's autopsy can name the wrapper's
# reason (the harness's own lines never can). Once per scenario, bounded, so
# a cascade of `bad` lines cannot flood the job log.
DUMPED_THIS_SCENARIO=0
dump_logs_once() {
  [ "$DUMPED_THIS_SCENARIO" = "1" ] && return
  DUMPED_THIS_SCENARIO=1
  local c
  for c in $(docker ps -a --filter "label=$LABEL" --format '{{.Names}}' 2>/dev/null); do
    # The wrapper's own lines (JSON with "level") plus mongod's replication,
    # election and control components — the auth/connection chatter the
    # health probes generate every few seconds would otherwise fill the tail.
    # Log id 20245 ("Removed deleted user from session cache") is the server
    # logging a pooled connection out, the line that explains a code 13 storm.
    printf '\033[1;33m[logs]\033[0m ---- %s (wrapper + REPL/ELECTION/CONTROL, last 60) ----\n' "$c"
    docker logs "$c" 2>&1 | grep -E '"level":|"c":"(REPL|ELECTION|CONTROL|STORAGE|-)"|"id":20245' | grep -vE '"id":(20436|6788604|5286306|22943|22944|51800|20883)' | tail -60 | cut -c1-360
    if docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; then
      printf '\033[1;33m[state]\033[0m %s rs.status: ' "$c"
      docker exec "$c" mongosh --quiet "mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true" \
        --eval 'try { const s = rs.status(); print(JSON.stringify({set: s.set, myState: s.myState, voting: s.votingMembersCount, members: s.members.map(m => ({n: m.name, st: m.stateStr, h: m.health, votes: m.votes}))})) } catch (e) { print("ERR " + e.message) }' 2>&1 | tail -1 | cut -c1-500
      printf '\033[1;33m[state]\033[0m %s /rs/state: ' "$c"
      docker exec "$c" wget -q -O - "http://127.0.0.1:8080/rs/state" 2>&1 | tail -1 | cut -c1-400; echo
      printf '\033[1;33m[state]\033[0m %s /role: ' "$c"
      docker exec "$c" wget -q -S -O - "http://127.0.0.1:8080/role" 2>&1 | grep -E "HTTP/|^[a-z]" | head -2 | tr '\n' ' '; echo
    fi
  done
}

cleanup() {
  rm -f "${HTTP_TRANSCRIPT:-}"
  [ "${KEEP:-0}" = "1" ] && { log "KEEP=1 — leaving resources up"; return; }
  docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "label=$LABEL" | xargs -r docker volume rm >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT

ensure_image() {
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    log "building $IMAGE"
    docker build -t "$IMAGE" -f mongo-wrapper/Dockerfile \
      --build-arg MONGO_VERSION="$MONGO_VERSION" . || { echo "image build failed"; exit 1; }
  fi
}

ensure_network() {
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
}

# start_node <n> [extra docker args...] — boots mongo-N with the same env
# shape the Railway template stamps. NODE_SUFFIX appends to every
# hostname/alias/container name — the deletion scenarios park their nodes
# under the reserved `.invalid` TLD so a removed container's name resolves as
# authoritative NXDOMAIN on any resolver (bare names get environment-dependent
# answers once the container is gone). E2E_DOCKER_DNS, when set, is handed to
# `docker run --dns`: some Docker hosts (Colima's VM resolver, for one) fold
# an upstream NXDOMAIN for an AAAA query into NOERROR, and the wrapper's probe
# asks AAAA — the deletion scenarios then never arm. A public resolver
# (1.1.1.1) answers NXDOMAIN for `.invalid`, and container aliases still
# resolve through Docker's embedded DNS in front of it.
start_node() {
  local n="$1"; shift
  local host="mongo-$n${NODE_SUFFIX:-}"
  local seeds="${SEEDS_OVERRIDE:-$SEEDS}"
  docker volume create --label "$LABEL" "mongo-ha-e2e-vol-$n" >/dev/null
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name "$host" --hostname "$host" \
    ${E2E_DOCKER_DNS:+--dns "$E2E_DOCKER_DNS"} \
    --network "$NET" --network-alias "$host" \
    -v "mongo-ha-e2e-vol-$n:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RS_KEY="$RS_KEY" \
    -e RS_NAME="$RS_NAME" \
    -e RS_SEEDS="$seeds" \
    -e RAILWAY_PRIVATE_DOMAIN="$host" \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    -e BOOTSTRAP_DWELL_SECONDS=5 \
    -e FCV_RECHECK_SECONDS=5 \
    "$@" \
    "$IMAGE" >/dev/null
}

start_trio() { start_node 1; start_node 2; start_node 3; }

# A scenario that "reuses the running trio" but finds it unhealthy must start
# over from nothing: re-running start_node against existing container names
# only produces docker name conflicts on top of the original failure.
ensure_trio() { teardown_trio; start_trio; }

# Reaps the trio AND any node the scale-up chain added beside it.
teardown_trio() {
  local s="${NODE_SUFFIX:-}" n
  for n in 1 2 3 4 5; do
    docker rm -f "mongo-$n$s" "mongo-$n" >/dev/null 2>&1
    docker volume rm "mongo-ha-e2e-vol-$n" >/dev/null 2>&1
  done
}

# start_standalone <name> [extra docker args...] — boots a standalone (no
# RS_SEEDS) wrapper node under the given name/hostname, the shape a reverted
# service runs in.
start_standalone() {
  local name="$1"; shift
  docker volume create --label "$LABEL" "mongo-ha-e2e-vol-$name" >/dev/null
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name "$name" --hostname "$name" \
    --network "$NET" --network-alias "$name" \
    -v "mongo-ha-e2e-vol-$name:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RAILWAY_PRIVATE_DOMAIN="$name" \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    "$@" \
    "$IMAGE" >/dev/null
}

# start_upstream_standalone <name> [extra docker args...] — the OFFICIAL mongo
# image, the way Railway's standalone template runs it (custom start command
# with --ipv6 --bind_ip). This is the volume a conversion adopts.
start_upstream_standalone() {
  local name="$1"; shift
  docker volume create --label "$LABEL" "mongo-ha-e2e-vol-$name" >/dev/null
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name "$name" --hostname "$name" \
    --network "$NET" --network-alias "$name" \
    -v "mongo-ha-e2e-vol-$name:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    "$@" \
    "mongo:${MONGO_VERSION}" \
    docker-entrypoint.sh mongod --ipv6 --bind_ip ::,0.0.0.0 --setParameter diagnosticDataCollectionEnabled=false >/dev/null
}

# mongo <node> <js> — root mongosh eval against the node's local mongod,
# through a direct connection (never topology discovery: a secondary must
# answer for itself).
mongo() {
  local node="$1"; shift
  docker exec "$node" mongosh --quiet \
    "mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true&authSource=admin" \
    --eval "$1" 2>/dev/null
}

# mongo_diag <node> <js> — like mongo(), but stderr comes along (for a read
# whose empty answer needs the driver's own reason to be diagnosable).
mongo_diag() {
  local node="$1"; shift
  docker exec "$node" mongosh --quiet \
    "mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true&authSource=admin" \
    --eval "$1" 2>&1
}

# role_code <from-node> <target-node> — HTTP status class of /role (200|503).
role_code() {
  if docker exec "$1" wget -q -O /dev/null "http://$2:8080/role" 2>/dev/null; then
    echo 200
  else
    echo 503
  fi
}

rs_state_json() {
  docker exec "$1" wget -q -O - "http://$2:8080/rs/state" 2>/dev/null
}

# http_code <from-node> <url> [wget args...] — the HTTP status one request
# got (000 when nothing answered), for the assertions that must tell a 401
# from a 503. The raw `wget -S` transcript is left in the HTTP_TRANSCRIPT file
# for header checks — a file rather than a variable because callers capture
# the code with `$(http_code ...)`, and a variable set inside that subshell
# never reaches them. A POST is `--post-data ''` in the extra args, like
# switchover_code.
HTTP_TRANSCRIPT="${TMPDIR:-/tmp}/mongo-ha-e2e-http.$$"
http_code() {
  local from="$1" url="$2"; shift 2
  docker exec "$from" wget -S -O /dev/null "$@" "$url" > "$HTTP_TRANSCRIPT" 2>&1 || true
  awk '/^  HTTP\/[0-9.]+ [0-9][0-9][0-9]/{code=$2} END{print (code ? code : "000")}' "$HTTP_TRANSCRIPT"
}

# rs_state_settled <probe> <node> — the node's /rs/state answers 200 AND names
# it PRIMARY or SECONDARY: its wrapper's pooled connection is authenticated
# against the mongod it supervises, past initial sync. mongosh can say a set is
# healthy while the wrapper on an initial-synced member is locked out of its own
# node (code 13 on every pooled command): /rs/state is the wrapper's answer.
rs_state_settled() {
  rs_state_json "$1" "$2" | grep -qE '"my_state":"(PRIMARY|SECONDARY)"'
}

# all_rs_state_settled <probe> <nodes...>
all_rs_state_settled() {
  local probe="$1"; shift
  local n
  for n in "$@"; do rs_state_settled "$probe" "$n" || return 1; done
}

# healthy_members <node> — how many members the node's own view reports
# healthy (states PRIMARY or SECONDARY).
healthy_members() {
  mongo "$1" 'try { const s = rs.status(); print(s.members.filter(m => m.state === 1 || m.state === 2).length) } catch (e) { print(0) }' | tr -d '[:space:]'
}

# voting_members <node> — `votingMembersCount`: a member that just joined is
# `newlyAdded` (non-voting) until its initial sync completes and the primary's
# automatic reconfig commits. In that window the set reads fully healthy yet a
# primary loss finds no electable majority ("Not standing for election because
# I cannot see a majority") — exactly what the first CI run hit by pausing the
# primary 1.5s after formation. Readiness therefore means healthy AND voting.
voting_members() {
  mongo "$1" 'try { print(rs.status().votingMembersCount) } catch (e) { print(0) }' | tr -d '[:space:]'
}

has_n_healthy() { [ "$(healthy_members "$1")" = "$2" ] && [ "$(voting_members "$1")" = "$2" ]; }
set_is_fully_online() { has_n_healthy "$1" 3; }

my_state() { mongo "$1" 'try { print(rs.status().myState) } catch (e) { print(-1) }' | tr -d '[:space:]'; }

# wait_until <timeout-s> <description> <command...>
wait_until() {
  local timeout="$1" desc="$2"; shift 2
  local waited=0
  until "$@"; do
    sleep 3
    waited=$((waited+3))
    if [ "$waited" -ge "$timeout" ]; then
      log "TIMEOUT ($timeout s) waiting for: $desc"
      return 1
    fi
  done
}

resources() {
  [ -r /proc/meminfo ] || return 0
  local avail total live
  avail="$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo)"
  total="$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)"
  live="$(docker ps -q --filter "label=$LABEL" | wc -l | tr -d ' ')"
  log "resources: ${avail}/${total} MiB available, $live container(s) up"
}

# any_role_200 <probe> <nodes...> — exit 0 when any listed node's /role
# answers 200.
any_role_200() {
  local probe="$1"; shift
  local n
  for n in "$@"; do
    docker exec "$probe" wget -q -O /dev/null "http://$n:8080/role" 2>/dev/null && return 0
  done
  return 1
}

# current_primary <probe> <nodes...> — prints the node whose /role is 200.
current_primary() {
  local probe="$1"; shift
  local n
  for n in "$@"; do
    if [ "$(role_code "$probe" "$n")" = "200" ]; then
      echo "$n"
      return 0
    fi
  done
  return 1
}

# exactly_one_primary <probe> <nodes...> — the /role fence: exactly one 200.
exactly_one_primary() {
  local probe="$1"; shift
  local n count=0
  for n in "$@"; do
    [ "$(role_code "$probe" "$n")" = "200" ] && count=$((count+1))
  done
  [ "$count" = "1" ]
}

node_logged() { docker logs "$1" 2>&1 | grep -F "$2" >/dev/null; }

# fcv_of <node> — the data files' featureCompatibilityVersion ("8.0").
fcv_of() {
  mongo "$1" 'print(db.adminCommand({getParameter: 1, featureCompatibilityVersion: 1}).featureCompatibilityVersion.version)' | tail -1 | tr -d '[:space:]'
}
fcv_is() { [ "$(fcv_of "$1")" = "$2" ]; }

# previous_series <X.Y> — the FCV one step below a series (8.0 → 7.0, 8.3 →
# 8.2): what a data dir carries after the binary moved and nothing completed
# the move. mongod N accepts FCV N-1, so lowering to it is how a scenario
# manufactures that state on a single image version.
previous_series() {
  local major="${1%%.*}" minor="${1##*.}"
  if [ "$minor" = "0" ]; then echo "$((major - 1)).0"; else echo "$major.$((minor - 1))"; fi
}

# lower_fcv <node> — setFeatureCompatibilityVersion to the previous series,
# through the given node (the primary, in a set). Prints mongod's ok field.
lower_fcv() {
  mongo "$1" "print(db.adminCommand({setFeatureCompatibilityVersion: '$(previous_series "$MONGO_VERSION")', confirm: true}).ok)" | tail -1 | tr -d '[:space:]'
}

# ---------------------------------------------------------------------------

t_set_forms_and_replicates() {
  log "t_set_forms_and_replicates"
  start_trio

  wait_until 300 "3 healthy members" set_is_fully_online mongo-1 || { bad "set never formed"; return; }
  ok "set formed with 3 healthy members"

  # The WRAPPER on every member must be in too. On the two initial-synced
  # members mongod logs the pooled connection out once the cloned admin
  # database replaces the local root (server log id 20245); until the pool is
  # rebuilt, /rs/state, /role and the orchestrator all fail with code 13, so a
  # later election can never surface a /role 200 on them.
  wait_until 60 "every member's /rs/state settled" all_rs_state_settled mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "every member's /rs/state answers 200 (wrapper pool authenticated after initial sync)" \
    || bad "a member's wrapper never reached a settled /rs/state (pooled session lost?)"
  local n
  for n in 1 2 3; do
    wait_until 30 "mongo-$n wrapper logged membership" node_logged "mongo-$n" "member of the replica set" \
      && ok "mongo-$n wrapper reached member duties" || bad "mongo-$n wrapper never logged membership"
  done
  for n in 1 2 3; do
    log "mongo-$n: $(docker logs "mongo-$n" 2>&1 | grep -c '"id":20245') session drop(s) logged by mongod, $(docker logs "mongo-$n" 2>&1 | grep -c 'rebuilt the pool') pool rebuild(s) by the wrapper"
  done

  # Exactly the seed-order winner (mongo-1) answers /role 200 on a fresh deploy.
  local codes
  codes="$(role_code mongo-2 mongo-1)/$(role_code mongo-2 mongo-2)/$(role_code mongo-2 mongo-3)"
  if [ "$codes" = "200/503/503" ]; then
    ok "/role fence: only the primary answers 200 ($codes)"
  else
    bad "/role fence wrong: $codes (want 200/503/503)"
  fi

  mongo mongo-1 'db.getSiblingDB("t").kv.replaceOne({_id: 1}, {_id: 1, v: "from-primary"}, {upsert: true})' >/dev/null
  wait_until 60 "document replicated to a secondary" \
    bash -c '[ "$(docker exec mongo-3 mongosh --quiet "mongodb://'"$ROOT_USER:$ROOT_PW"'@127.0.0.1:27017/admin?directConnection=true" --eval "db.getSiblingDB(\"t\").kv.findOne({_id: 1}).v" 2>/dev/null)" = "from-primary" ]' \
    || { bad "write did not replicate to mongo-3"; return; }
  ok "write on primary visible on secondary"

  if mongo mongo-2 'db.getSiblingDB("t").kv.insertOne({_id: 99, v: "rogue"})' 2>/dev/null | grep -q acknowledged; then
    bad "secondary accepted a direct write"
  else
    ok "secondary refuses direct writes"
  fi

  # A young set's oplog holds seconds of history and nothing has been
  # truncated from it: neither oplog alarm may fire.
  if node_logged mongo-1 'oplog-window-low' || node_logged mongo-1 'replication-lag-vs-oplog-window'; then
    bad "replication monitor alarmed on a young oplog"
  else
    ok "no oplog alarm on a young set"
  fi
}

ensure_edge_image() {
  docker image inspect "$EDGE_IMAGE" >/dev/null 2>&1 && return 0
  log "building $EDGE_IMAGE"
  docker build -q -t "$EDGE_IMAGE" -f haproxy/Dockerfile . >/dev/null
}

# edge_http_code <from-node> <url> [wget args...] — the HTTP status one GET
# got (000 when nothing answered): the stats-page assertions must tell a 401
# from a 403 from a 200, which wget's exit code alone cannot.
edge_http_code() {
  local from="$1" url="$2"; shift 2
  docker exec "$from" wget -S -O /dev/null --tries=1 "$@" "$url" 2>&1 \
    | awk '/^  HTTP\/[0-9.]+ [0-9][0-9][0-9]/{code=$2} END{print (code ? code : "000")}'
}

basic_auth_header() {
  printf 'Authorization: Basic %s' "$(printf '%s:%s' "$1" "$2" | base64 | tr -d '\n')"
}

# The real edge in front of the running trio. Writes through it land on the
# primary, and its stats page is open on loopback (the in-container monitor
# and the healthcheck read it there), HTTP Basic for anyone else with the
# root account the edge carries as MONGOUSER/MONGOPASSWORD, and denied
# outright on an edge with no password to check against.
t_edge_routes_writes_and_authenticates_stats() {
  log "t_edge_routes_writes_and_authenticates_stats (reuses the running trio + the real edge image)"
  set_is_fully_online mongo-1 || { ensure_trio; wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }; }
  ensure_edge_image || { bad "edge image build failed"; return; }
  docker rm -f mongo-edge mongo-edge-open >/dev/null 2>&1
  docker run -d --label "$LABEL" --name mongo-edge --hostname mongo-edge --network "$NET" --network-alias mongo-edge \
    -e MONGO_NODES="$SEEDS" -e MONGOUSER="$ROOT_USER" -e MONGOPASSWORD="$ROOT_PW" "$EDGE_IMAGE" >/dev/null
  docker run -d --label "$LABEL" --name mongo-edge-open --hostname mongo-edge-open --network "$NET" --network-alias mongo-edge-open \
    -e MONGO_NODES="$SEEDS" "$EDGE_IMAGE" >/dev/null

  wait_until 60 "edge answers /stats on loopback" bash -c 'docker exec mongo-edge wget -q -O /dev/null --tries=1 http://127.0.0.1:8404/stats' \
    || { bad "the edge never answered /stats on loopback"; docker rm -f mongo-edge mongo-edge-open >/dev/null 2>&1; return; }
  ok "loopback GET /stats is open on the edge (password configured)"
  wait_until 60 "a client through the edge reaches the primary" \
    bash -c "docker exec mongo-2 mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@mongo-edge:27017/admin?directConnection=true' --eval 'db.hello().isWritablePrimary' 2>/dev/null | grep -q true" \
    && ok "a client through the edge reaches the primary" || bad "the edge did not route to the primary"

  local code
  code="$(edge_http_code mongo-2 http://mongo-edge:8404/stats)"
  [ "$code" = 401 ] && ok "remote GET /stats without a credential answers 401" || bad "remote GET /stats without a credential answered $code, want 401"
  code="$(edge_http_code mongo-2 http://mongo-edge:8404/stats --header "$(basic_auth_header "$ROOT_USER" not-the-password)")"
  [ "$code" = 401 ] && ok "remote GET /stats with a wrong password answers 401" || bad "remote GET /stats with a wrong password answered $code, want 401"
  code="$(edge_http_code mongo-2 http://mongo-edge:8404/stats --header "$(basic_auth_header "$ROOT_USER" "$ROOT_PW")")"
  [ "$code" = 200 ] && ok "remote GET /stats with MONGOUSER:MONGOPASSWORD answers 200" || bad "remote GET /stats with MONGOUSER:MONGOPASSWORD answered $code, want 200"
  if docker logs mongo-edge 2>&1 | grep -qF "$ROOT_PW"; then
    bad "the edge logged the stats password"
  else
    ok "the edge's startup log (rendered config included) carries no stats password"
  fi

  wait_until 60 "open edge answers /stats on loopback" bash -c 'docker exec mongo-edge-open wget -q -O /dev/null --tries=1 http://127.0.0.1:8404/stats' \
    && ok "loopback GET /stats is open on an edge with no password" || bad "the edge with no password never answered /stats on loopback"
  code="$(edge_http_code mongo-2 http://mongo-edge-open:8404/stats)"
  [ "$code" = 403 ] && ok "remote GET /stats is denied (403) on an edge with no password to check" || bad "remote GET /stats on the edge with no password answered $code, want 403"
  docker rm -f mongo-edge mongo-edge-open >/dev/null 2>&1
}

t_failover_on_primary_pause() {
  log "t_failover_on_primary_pause (reuses the running trio)"
  set_is_fully_online mongo-1 || { ensure_trio; wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set to fail over"; return; }; }

  docker pause mongo-1 >/dev/null
  log "primary paused; waiting for election"

  wait_until 120 "a new primary among mongo-2/3" any_role_200 mongo-2 mongo-2 mongo-3 \
    || { bad "no new primary elected after pause"; docker unpause mongo-1 >/dev/null; return; }

  local new_primary
  new_primary="$(current_primary mongo-2 mongo-2 mongo-3)"
  ok "new primary elected: $new_primary"

  if mongo "$new_primary" 'db.getSiblingDB("t").kv.replaceOne({_id: 2}, {_id: 2, v: "post-failover"}, {upsert: true})' | grep -q acknowledged; then
    ok "write accepted by new primary"
  else
    bad "new primary refused a write"
  fi

  # The paused ex-primary is unreachable from here on: mongod reports a
  # placeholder optime for it, which is not replication lag.
  sleep 7
  if node_logged "$new_primary" 'replication-lag-vs-oplog-window'; then
    bad "unreachable ex-primary reported as lagging"
  else
    ok "unreachable ex-primary not reported as lagging"
  fi

  # Bring the old primary back the way Railway would: the container restarts
  # and mongod rejoins from its persisted config.
  docker unpause mongo-1 >/dev/null
  docker restart mongo-1 >/dev/null
  wait_until 300 "old primary rejoined (3 healthy)" set_is_fully_online mongo-2 \
    || { bad "old primary did not rejoin"; return; }
  ok "old primary rejoined the set"

  wait_until 60 "post-failover document visible on rejoined node" \
    bash -c '[ "$(docker exec mongo-1 mongosh --quiet "mongodb://'"$ROOT_USER:$ROOT_PW"'@127.0.0.1:27017/admin?directConnection=true" --eval "db.getSiblingDB(\"t\").kv.findOne({_id: 2}).v" 2>/dev/null)" = "post-failover" ]' \
    || { bad "rejoined node missing post-failover write"; return; }
  ok "rejoined node caught up"

  if [ "$(role_code mongo-2 mongo-1)" = "503" ]; then
    ok "rejoined ex-primary is a secondary (/role 503)"
  else
    bad "rejoined ex-primary still answers /role 200"
  fi
}

t_cold_restart_preserves_set() {
  log "t_cold_restart_preserves_set (reuses the running trio)"
  set_is_fully_online mongo-2 || { bad "no set to cold-restart"; return; }

  # Own canary, written on the current primary: the scenario must not depend
  # on an earlier one having written anything.
  local primary
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" || { bad "no primary before the cold restart"; return; }
  mongo "$primary" 'db.getSiblingDB("t").kv.replaceOne({_id: 3}, {_id: 3, v: "pre-cold-restart"}, {upsert: true, writeConcern: {w: "majority"}})' | grep -q acknowledged \
    || { bad "pre-cold-restart write was not acknowledged"; return; }

  docker stop -t 60 mongo-1 mongo-2 mongo-3 >/dev/null
  log "all nodes stopped; starting them back up"
  docker start mongo-1 mongo-2 mongo-3 >/dev/null

  wait_until 300 "set reformed after cold restart" set_is_fully_online mongo-1 \
    || { bad "set did not reform after cold restart"; return; }
  ok "set reformed after full outage"

  # Wait for the canary rather than a single-shot read: right after the set
  # reforms the elected primary may still be catching up secondaries, and a
  # findOne against mongo-1 mid-election can return null even though majority
  # acknowledged the write before the stop.
  wait_until 60 "pre-cold-restart data visible" \
    bash -c '[ "$(docker exec mongo-1 mongosh --quiet "mongodb://'"$ROOT_USER:$ROOT_PW"'@127.0.0.1:27017/admin?directConnection=true" --eval "db.getSiblingDB(\"t\").kv.findOne({_id: 3}).v" 2>/dev/null)" = "pre-cold-restart" ]' \
    && ok "data survived the cold restart" \
    || bad "data lost after cold restart"

  wait_until 60 "exactly one primary after cold restart" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "exactly one primary after cold restart" \
    || bad "expected exactly one /role 200 after cold restart"

  if ! node_logged mongo-1 "initiating a new replica set" || [ "$(docker logs mongo-1 2>&1 | grep -c 'initiating a new replica set')" = "1" ]; then
    ok "no second initiate after the cold restart (mongod re-formed the set from its config)"
  else
    bad "a node initiated a NEW set after the cold restart"
  fi
}

t_conversion_adopts_standalone_volume() {
  log "t_conversion_adopts_standalone_volume (fresh environment)"
  teardown_trio

  # Seed a standalone the way Railway's mongo template runs it: the official
  # image, custom start command, data written before any HA wrapper exists.
  start_upstream_standalone mongo-1
  wait_until 120 "upstream standalone answering" \
    bash -c 'docker exec mongo-1 mongosh --quiet "mongodb://'"$ROOT_USER:$ROOT_PW"'@127.0.0.1:27017/admin" --eval "db.runCommand({ping:1}).ok" 2>/dev/null | grep -q 1' \
    || { bad "upstream standalone never came up"; return; }
  docker exec mongo-1 mongosh --quiet "mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin" \
    --eval 'const r = db.getSiblingDB("app").docs.insertMany([{_id: 1, v: "pre-conversion"}, {_id: 2, v: "keep-me"}], {writeConcern: {w: 1, j: true}}); if (!r.acknowledged) quit(1)' \
    || { bad "pre-conversion seed write was not acknowledged"; return; }
  docker rm -f mongo-1 >/dev/null

  # Conversion: the root reboots on the wrapper image with RS_SEEDS, keeping
  # its volume; two fresh replicas come up beside it. Start the replicas
  # FIRST so the adopted root is the slow one — the race the data-first
  # tie-break exists for.
  start_node 2; start_node 3
  sleep 5
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name mongo-1 --hostname mongo-1 --network "$NET" --network-alias mongo-1 \
    -v "mongo-ha-e2e-vol-mongo-1:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RS_KEY="$RS_KEY" -e RS_NAME="$RS_NAME" -e RS_SEEDS="$SEEDS" \
    -e RAILWAY_PRIVATE_DOMAIN=mongo-1 -e RAILWAY_ENVIRONMENT_ID=e2e-env \
    -e RAILWAY_VOLUME_MOUNT_PATH=/data/db -e BOOTSTRAP_DWELL_SECONDS=5 \
    "$IMAGE" >/dev/null

  wait_until 300 "3 healthy members after conversion" set_is_fully_online mongo-1 \
    || { bad "converted set never formed"; return; }
  ok "standalone volume adopted; set formed"

  if [ "$(role_code mongo-2 mongo-1)" = "200" ]; then
    ok "the adopted node initiated (it is the primary)"
  else
    bad "a fresh node became primary over the adopted volume"
  fi

  local v
  v="$(mongo mongo-1 'db.getSiblingDB("app").docs.findOne({_id: 1}).v')"
  [ "$v" = "pre-conversion" ] && ok "pre-conversion data intact on the root" || bad "pre-conversion data missing on root (got '$v')"
  wait_until 120 "pre-conversion data on a replica" \
    bash -c '[ "$(docker exec mongo-3 mongosh --quiet "mongodb://'"$ROOT_USER:$ROOT_PW"'@127.0.0.1:27017/admin?directConnection=true" --eval "db.getSiblingDB(\"app\").docs.findOne({_id: 2}).v" 2>/dev/null)" = "keep-me" ]' \
    && ok "pre-conversion data initial-synced to a replica" \
    || bad "pre-conversion data did not reach mongo-3"

  if mongo mongo-1 'db.getSiblingDB("app").docs.insertOne({_id: 3, v: "post-conversion"})' | grep -q acknowledged; then
    ok "writes accepted after conversion"
  else
    bad "primary refused a write after conversion"
  fi

  # Cleanup for the chain: this scenario's volume for mongo-1 has a
  # different name than start_node's.
  docker rm -f mongo-1 mongo-2 mongo-3 >/dev/null 2>&1
  docker volume rm mongo-ha-e2e-vol-mongo-1 mongo-ha-e2e-vol-2 mongo-ha-e2e-vol-3 >/dev/null 2>&1
}

t_scale_up_to_five() {
  log "t_scale_up_to_five"
  teardown_trio
  start_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set to scale"; return; }

  # New nodes carry the full membership; the survivors' RS_SEEDS are NOT
  # restamped (the joiner adds itself through the primary).
  SEEDS_OVERRIDE="$SEEDS,mongo-4:27017,mongo-5:27017" start_node 4
  SEEDS_OVERRIDE="$SEEDS,mongo-4:27017,mongo-5:27017" start_node 5

  wait_until 300 "5 healthy members" has_n_healthy mongo-1 5 || { bad "set did not grow to 5"; return; }
  ok "scaled up to 5 members without restamping the survivors"

  if mongo mongo-1 'db.getSiblingDB("t").kv.replaceOne({_id: 5}, {_id: 5, v: "five"}, {upsert: true})' | grep -q acknowledged; then
    ok "primary still writable at 5 members"
  else
    bad "primary refused a write at 5 members"
  fi
  wait_until 60 "exactly one primary at 5 members" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 mongo-4 mongo-5 \
    && ok "exactly one primary at 5 members" || bad "not exactly one primary at 5 members"

  docker rm -f mongo-4 mongo-5 >/dev/null 2>&1
  docker volume rm mongo-ha-e2e-vol-4 mongo-ha-e2e-vol-5 >/dev/null 2>&1
  # The trio keeps two ghosts in its config until the prune dwell passes —
  # t_deleted_member_is_pruned covers that path; here just make sure the
  # remaining 3 keep a majority-capable primary (3 of 5 is a majority).
  wait_until 120 "a primary among the remaining trio" any_role_200 mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "trio keeps a primary after the scaled-up pair is removed (3 of 5 is still a majority)" \
    || bad "trio lost its primary after the pair was removed"
}

t_minority_partition_write_fence() {
  log "t_minority_partition_write_fence (fresh trio)"
  teardown_trio
  start_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set to partition"; return; }

  # Isolate the primary from the other two: it must stop answering /role 200
  # and stop accepting writes; the majority side must elect.
  local primary
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  docker network disconnect "$NET" "$primary" >/dev/null
  log "$primary isolated from the network"

  local others
  others="$(printf 'mongo-1 mongo-2 mongo-3' | tr ' ' '\n' | grep -v "^$primary$" | tr '\n' ' ')"
  # shellcheck disable=SC2086
  wait_until 120 "majority side elects a new primary" any_role_200 $(echo $others | cut -d' ' -f1) $others \
    || { bad "majority side did not elect"; docker network connect --alias "$primary" "$NET" "$primary"; return; }
  ok "majority side elected a new primary"

  # The isolated node: mongod itself steps down once it loses the majority,
  # and /role must fence it. Probe from inside the isolated container (it has
  # no network but loopback still works).
  wait_until 60 "isolated ex-primary fenced (/role 503 on loopback)" \
    bash -c "! docker exec $primary wget -q -O /dev/null http://127.0.0.1:8080/role 2>/dev/null" \
    && ok "isolated ex-primary answers /role 503" \
    || bad "isolated ex-primary still answers /role 200"

  if mongo "$primary" 'db.getSiblingDB("t").kv.insertOne({_id: 77, v: "split"})' 2>/dev/null | grep -q acknowledged; then
    bad "isolated node accepted a write"
  else
    ok "isolated node refuses writes"
  fi

  docker network connect --alias "$primary" "$NET" "$primary" >/dev/null
  wait_until 300 "partition healed: 3 healthy" set_is_fully_online mongo-2 \
    && ok "ex-primary rejoined after the partition healed" \
    || bad "ex-primary did not rejoin after the partition healed"
  wait_until 60 "exactly one primary after heal" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "exactly one primary after heal" || bad "not exactly one primary after heal"
}

switchover_code() {
  docker exec "$1" wget -q -O /dev/null --post-data '' "http://$2:8080/switchover" 2>/dev/null && echo 200 || echo 503
}

t_switchover_promotes_requested_node() {
  log "t_switchover_promotes_requested_node (reuses the running trio)"
  set_is_fully_online mongo-1 || { ensure_trio; wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }; }

  local primary target
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  target="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | tail -1)"
  log "primary=$primary target=$target"

  local code
  code="$(switchover_code mongo-2 "$target")"
  if [ "$code" != "200" ]; then
    bad "POST /switchover on $target returned $code"
    return
  fi
  ok "POST /switchover on $target answered 200"

  wait_until 60 "$target answers /role 200" bash -c "[ \"\$(docker exec mongo-2 wget -q -O /dev/null http://$target:8080/role 2>/dev/null && echo 200 || echo 503)\" = 200 ]" \
    && ok "requested node is the primary" || bad "requested node did not become primary"
  wait_until 60 "exactly one primary after switchover" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "exactly one primary after switchover" || bad "not exactly one primary after switchover"

  # Idempotent on the primary.
  code="$(switchover_code mongo-2 "$target")"
  [ "$code" = "200" ] && ok "switchover on the current primary is a 200 no-op" || bad "switchover on the primary returned $code"
}

# The one mutating route behind HTTP Basic auth: with HEALTH_API_PASSWORD on
# the data nodes, POST /switchover refuses a missing or wrong credential
# (401 + challenge) and honors the right one, while every read and the
# root-password keyfile exchange stay open. Ends by rebuilding the plain trio
# the following scenarios reuse — which is also the compat half of the
# contract: with the variable unset the route is open as before.
t_health_api_auth_gates_switchover() {
  log "t_health_api_auth_gates_switchover (fresh trio with HEALTH_API_PASSWORD)"
  teardown_trio
  start_node 1 -e HEALTH_API_PASSWORD="$HEALTH_API_PW"
  start_node 2 -e HEALTH_API_PASSWORD="$HEALTH_API_PW"
  start_node 3 -e HEALTH_API_PASSWORD="$HEALTH_API_PW"
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }

  local primary target code path
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  target="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | tail -1)"
  log "primary=$primary target=$target"

  code="$(http_code mongo-2 "http://$target:8080/switchover" --post-data '')"
  if [ "$code" = 401 ]; then
    ok "unauthenticated POST /switchover answers 401"
    grep -qi 'WWW-Authenticate: Basic realm="railway-ha"' "$HTTP_TRANSCRIPT" \
      && ok "401 carries the Basic challenge" || bad "401 without a WWW-Authenticate: Basic challenge"
  else
    bad "unauthenticated POST /switchover answered $code, want 401"
  fi
  code="$(http_code mongo-2 "http://$target:8080/switchover" --post-data '' --header "$HEALTH_API_WRONG_AUTH")"
  [ "$code" = 401 ] && ok "wrong credential on POST /switchover answers 401" || bad "wrong credential on POST /switchover answered $code, want 401"
  [ "$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" = "$primary" ] \
    && ok "refused switchovers left the primary in place" || bad "primary moved after refused switchovers"

  for path in /health /role /rs/state; do
    code="$(http_code mongo-2 "http://$primary:8080$path")"
    [ "$code" = 200 ] && ok "GET $path stays open without a credential" || bad "GET $path answered $code without a credential"
  done
  code="$(http_code mongo-2 "http://$primary:8080/rs/keyfile" --header 'Content-Type: application/json' \
    --post-data "{\"username\":\"$ROOT_USER\",\"password\":\"$ROOT_PW\"}")"
  [ "$code" = 200 ] && ok "POST /rs/keyfile still answers the root password without a Basic header" \
    || bad "POST /rs/keyfile with the root password answered $code"

  code="$(http_code mongo-2 "http://$target:8080/switchover" --post-data '' --header "$HEALTH_API_AUTH")"
  [ "$code" = 200 ] && ok "authenticated POST /switchover answers 200" || bad "authenticated POST /switchover answered $code"
  wait_until 60 "$target answers /role 200" bash -c "[ \"\$(docker exec mongo-2 wget -q -O /dev/null http://$target:8080/role 2>/dev/null && echo 200 || echo 503)\" = 200 ]" \
    && ok "requested node is the primary" || bad "requested node did not become primary"
  wait_until 60 "exactly one primary after switchover" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "exactly one primary after switchover" || bad "not exactly one primary after switchover"

  teardown_trio
  start_trio
  wait_until 300 "3 healthy (no HEALTH_API_PASSWORD)" set_is_fully_online mongo-1 || { bad "no set after the rebuild"; return; }
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  target="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | tail -1)"
  code="$(http_code mongo-2 "http://$target:8080/switchover" --post-data '')"
  [ "$code" = 200 ] && ok "without HEALTH_API_PASSWORD, POST /switchover stays open" || bad "without HEALTH_API_PASSWORD, POST /switchover answered $code"
  wait_until 60 "exactly one primary after the open switchover" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "exactly one primary after the open switchover" || bad "not exactly one primary after the open switchover"
}

t_sigterm_primary_demotes_before_exit() {
  log "t_sigterm_primary_demotes_before_exit (reuses the running trio)"
  set_is_fully_online mongo-1 || { ensure_trio; wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }; }

  local primary
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  # -t 60: docker's default 10s grace would SIGKILL the wrapper mid-step-down
  # (catch-up window 10s + mongod's own shutdown).
  docker stop -t 60 "$primary" >/dev/null
  if node_logged "$primary" "stepping down before shutdown"; then
    ok "primary stepped down on SIGTERM"
  else
    bad "no step-down logged on SIGTERM"
  fi
  local others
  others="$(printf 'mongo-1 mongo-2 mongo-3' | tr ' ' '\n' | grep -v "^$primary$" | tr '\n' ' ')"
  # shellcheck disable=SC2086
  wait_until 60 "a new primary among the survivors" any_role_200 $(echo $others | cut -d' ' -f1) $others \
    && ok "survivors have a primary" || bad "survivors have no primary"
  docker start "$primary" >/dev/null
  wait_until 300 "stopped node rejoined" set_is_fully_online mongo-2 \
    && ok "stopped node rejoined as a member" || bad "stopped node did not rejoin"
}

t_wiped_member_volume_rejoins_fresh() {
  log "t_wiped_member_volume_rejoins_fresh (reuses the running trio)"
  set_is_fully_online mongo-1 || { ensure_trio; wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }; }

  # A member whose volume is lost comes back under the same name with an
  # empty data dir: it is still in the set's config, so the primary delivers
  # the config over heartbeats and initial sync rebuilds it — no reconfig.
  local primary victim
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" || { bad "no primary before wiping a member"; return; }
  mongo "$primary" 'db.getSiblingDB("t").kv.replaceOne({_id: 4}, {_id: 4, v: "pre-wipe"}, {upsert: true, writeConcern: {w: "majority"}})' | grep -q acknowledged \
    || { bad "pre-wipe write was not acknowledged"; return; }
  victim="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | head -1)"
  local n="${victim#mongo-}"
  docker rm -f "$victim" >/dev/null
  docker volume rm "mongo-ha-e2e-vol-$n" >/dev/null
  start_node "$n"
  wait_until 300 "wiped member back (3 healthy)" set_is_fully_online mongo-1 \
    || { bad "wiped member did not rejoin"; return; }
  ok "wiped member rejoined via initial sync"
  # Prefer "did not reconfig" over "logged already named": heartbeats can
  # deliver the config before the orchestrator's first poll, so the
  # already-named line is never written even though no reconfig happened
  # (PR #6 CI notes). Assert the reconfig log is absent.
  if node_logged "$victim" "added to the replica set"; then
    bad "wiped member was reconfig'd into the set (expected heartbeat-delivered config)"
  else
    ok "wiped member rejoined without a reconfig"
  fi
  wait_until 60 "data on the rebuilt member" \
    bash -c "[ \"\$(docker exec $victim mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true' --eval 'db.getSiblingDB(\"t\").kv.findOne({_id: 4}).v' 2>/dev/null)\" = pre-wipe ]" \
    && ok "rebuilt member holds the set's data" || bad "rebuilt member is missing data"
}

# start_invalid_trio [extra docker args...] — a fresh trio parked under the
# reserved .invalid TLD, where a removed container's name resolves NXDOMAIN
# on any resolver: the deletion proof the prune needs. Only the PRUNE dwell
# is shortened; the initiate waiver keeps its 30-minute default, so a prune
# that lands inside a scenario's wait proves it runs on its own clock.
start_invalid_node() {
  local n="$1"; shift
  NODE_SUFFIX=".invalid" SEEDS_OVERRIDE="mongo-1.invalid:27017,mongo-2.invalid:27017,mongo-3.invalid:27017" \
    start_node "$n" -e MEMBER_PRUNE_DWELL_SECONDS=20 "$@"
}
start_invalid_trio() { start_invalid_node 1; start_invalid_node 2; start_invalid_node 3; }

t_deleted_member_is_pruned() {
  log "t_deleted_member_is_pruned (fresh trio under .invalid, short prune dwell)"
  teardown_trio
  start_invalid_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1.invalid || { bad "no set"; NODE_SUFFIX=".invalid" teardown_trio; return; }

  # Delete a secondary for good (container AND volume).
  local primary victim
  primary="$(current_primary mongo-2.invalid mongo-1.invalid mongo-2.invalid mongo-3.invalid)"
  victim="$(printf 'mongo-1.invalid\nmongo-2.invalid\nmongo-3.invalid\n' | grep -v "^$primary$" | head -1)"
  docker rm -f "$victim" >/dev/null
  docker volume rm "mongo-ha-e2e-vol-${victim#mongo-}" >/dev/null 2>&1
  docker volume rm "mongo-ha-e2e-vol-$(echo "$victim" | sed -E 's/^mongo-([0-9]+).*/\1/')" >/dev/null 2>&1
  log "$victim deleted; waiting for the primary to prune it"

  wait_until 180 "member count drops to 2" \
    bash -c "[ \"\$(docker exec $primary mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true' --eval 'rs.conf().members.length' 2>/dev/null | tr -d '[:space:]')\" = 2 ]" \
    && ok "deleted member pruned from the config after the dwell" \
    || bad "deleted member was not pruned"
  if node_logged "$primary" "removed a member whose name has been gone"; then
    ok "prune logged with the NXDOMAIN proof"
  else
    bad "no prune log line"
  fi
  if node_logged "$primary" '"dwell_secs":20'; then
    ok "prune served MEMBER_PRUNE_DWELL_SECONDS, not the initiate waiver's dwell"
  else
    bad "prune did not report the 20 s prune dwell"
  fi
  NODE_SUFFIX=".invalid" teardown_trio
}

# A member away longer than the prune dwell but not deleted (a slow redeploy,
# a volume migration) is pruned, and must undo that itself when it comes back
# on its own volume: it boots REMOVED, re-adds itself through the primary and
# catches up from the data it already holds — no alarm about foreign data,
# since the data is this set's own.
t_pruned_member_redeploy_rejoins_with_data() {
  log "t_pruned_member_redeploy_rejoins_with_data (fresh trio under .invalid, short prune dwell)"
  teardown_trio
  start_invalid_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1.invalid || { bad "no set"; NODE_SUFFIX=".invalid" teardown_trio; return; }

  local primary victim n
  primary="$(current_primary mongo-2.invalid mongo-1.invalid mongo-2.invalid mongo-3.invalid)"
  victim="$(printf 'mongo-1.invalid\nmongo-2.invalid\nmongo-3.invalid\n' | grep -v "^$primary$" | head -1)"
  n="$(echo "$victim" | sed -E 's/^mongo-([0-9]+).*/\1/')"
  mongo "$primary" 'db.getSiblingDB("t").kv.insertOne({_id: 7, v: "pre-prune"}, {writeConcern: {w: "majority"}})' >/dev/null
  # The container goes (NXDOMAIN under .invalid); the volume stays.
  docker rm -f "$victim" >/dev/null
  log "$victim stopped, volume kept; waiting for the primary to prune it"
  wait_until 180 "member count drops to 2" \
    bash -c "[ \"\$(docker exec $primary mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true' --eval 'rs.conf().members.length' 2>/dev/null | tr -d '[:space:]')\" = 2 ]" \
    || { bad "member away past the prune dwell was not pruned"; NODE_SUFFIX=".invalid" teardown_trio; return; }
  mongo "$primary" 'db.getSiblingDB("t").kv.insertOne({_id: 8, v: "while-pruned"}, {writeConcern: {w: "majority"}})' >/dev/null

  # The "redeploy" lands: same name, same volume.
  start_invalid_node "$n"
  wait_until 300 "pruned member back (3 healthy and voting)" set_is_fully_online "$primary" \
    && ok "pruned member re-added itself after its redeploy" \
    || { bad "pruned member did not rejoin"; NODE_SUFFIX=".invalid" teardown_trio; return; }
  if node_logged "$victim" "seeking to be re-added" && node_logged "$victim" "added to the replica set"; then
    ok "rejoin went through the REMOVED path and a self-add reconfig"
  else
    bad "rejoin did not go through the REMOVED self-add path"
  fi
  if node_logged "$victim" "initial sync will replace the local data"; then
    bad "rejoin raised the foreign-data alarm for this set's own data"
  else
    ok "no foreign-data alarm on the rejoin"
  fi
  wait_until 120 "set's writes on the rejoined member" \
    bash -c "[ \"\$(docker exec $victim mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true' --eval 'db.getSiblingDB(\"t\").kv.find({_id: {\$in: [7, 8]}}).toArray().map(d => d.v).join(\",\")' 2>/dev/null | tr -d '[:space:]')\" = pre-prune,while-pruned ]" \
    && ok "rejoined member holds the writes from before and during the prune" \
    || bad "rejoined member is missing writes"
  NODE_SUFFIX=".invalid" teardown_trio
}

# ----- a member that was away while the set rotated its password ------------
#
# The control plane rotates credentials on the members that are running:
# `POST /credentials/rotate` on each, in order (preflight, prepare, the user
# change on the primary, the member step, two rolling keyfile passes with the
# primary last, then the verification). A member whose container was not
# running takes part in no step. Its volume still pins the previous password
# and keyfile, and it comes back with MONGO_INITDB_ROOT_PASSWORD and RS_KEY
# (a reference to it, on the template) already on the new password. It has to
# rejoin on its own, without anyone redeploying it again.

# rotate_call <container> <operation> <new> <current> <request password>
rotate_call() {
  docker exec "$1" wget -q -S -O /dev/null -T 60 \
    --header "Authorization: Basic $(printf 'railway:%s' "$5" | base64 | tr -d '\n')" \
    --header 'Content-Type: application/json' \
    --post-data "{\"operation\":\"$2\",\"newPassword\":\"$3\",\"currentPassword\":\"$4\"}" \
    http://127.0.0.1:8080/credentials/rotate 2>&1 | awk '/^  HTTP\//{code=$2} END{print code+0}'
}

# rotate_step <operation> <new> <current> <member>... — the members in order,
# each asked for three minutes with the previous password and then the new
# one: a keyfile pass restarts mongod, and the set re-elects meanwhile.
rotate_step() {
  local op="$1" new="$2" current="$3"; shift 3
  local m code auth deadline
  for m in "$@"; do
    deadline=$(($(date +%s) + 180)); code=""
    while [ "$(date +%s)" -lt "$deadline" ]; do
      for auth in "$current" "$new"; do
        code="$(rotate_call "$m" "$op" "$new" "$current" "$auth")"
        [ "$code" = "200" ] && break 2
      done
      sleep 3
    done
    [ "$code" = "200" ] || { echo "$op on $m answered $code"; return 1; }
  done
}

# secondaries_then_primary <probe> <member>... — the members with the current
# primary last, the order every keyfile pass restarts them in.
secondaries_then_primary() {
  local probe="$1"; shift
  local primary n ordered=()
  primary="$(current_primary "$probe" "$@")" || return 1
  for n in "$@"; do [ "$n" != "$primary" ] && ordered+=("$n"); done
  echo "${ordered[*]} $primary"
}

# rotate_set_password <current> <new> <member>...
rotate_set_password() {
  local current="$1" new="$2"; shift 2
  local primary pass order
  rotate_step preflight "$current" "$current" "$@" || return 1
  rotate_step prepare "$new" "$current" "$@" || return 1
  primary="$(current_primary "$1" "$@")" || { echo "no primary"; return 1; }
  rotate_step database "$new" "$current" "$primary" || return 1
  rotate_step member "$new" "$current" "$@" || return 1
  for pass in key_prepare key_commit; do
    wait_until 120 "a primary before $pass" exactly_one_primary "$1" "$@" || { echo "no primary before $pass"; return 1; }
    order="$(secondaries_then_primary "$1" "$@")" || { echo "no primary before $pass"; return 1; }
    # shellcheck disable=SC2086
    rotate_step "$pass" "$new" "$current" $order || return 1
  done
  rotate_step verify "$new" "$current" "$@" || return 1
}

# root_login_ok <probe> <target> <password> — a root login to <target> over
# the network, from another member.
root_login_ok() {
  docker exec "$1" mongosh --quiet \
    "mongodb://$ROOT_USER:$3@$2:27017/admin?directConnection=true&authSource=admin" \
    --eval 'print(db.runCommand({ping: 1}).ok)' 2>/dev/null | tr -d '[:space:]' | grep -qx 1
}

# signal_mongod <container> <STOP|CONT> — freezes or thaws mongod under its
# wrapper: a mongod that is up and answers nothing (startup recovery).
signal_mongod() {
  docker exec "$1" sh -c 'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = mongod ] && kill -'"$2"' "${p#/proc/}"; done; true'
}

keyfile_digest() { docker exec "$1" sha256sum /run/mongo-ha/keyfile 2>/dev/null | cut -d' ' -f1; }

# rotated_member_gap <member> <keyfile digest before> <via> <old> <new> —
# why the member is not fully on the rotated credentials; nothing when it is.
# The preflight holds a member to the keyfile coupled with the password.
rotated_member_gap() {
  local n="$1" code
  [ "$(keyfile_digest "$n")" != "$2" ] || { echo "$n (retired keyfile)"; return; }
  ! root_login_ok "$3" "$n" "$4" || { echo "$n (accepts the previous password)"; return; }
  code="$(rotate_call "$n" preflight "$5" "$5" "$5")"
  [ "$code" = "200" ] || echo "$n (preflight answered $code)"
}

# run_returning_member_case <pruned|kept|peers-paused|peers-restart|mongod-frozen>
#   pruned:        away past the prune dwell; the primary removes it from the
#                  config, and it has to re-add itself.
#   kept:          still in the config when it comes back.
#   peers-paused:  still in the config, and no peer answers when it boots;
#                  they come back a minute later.
#   peers-restart: as peers-paused, and the members that rotated restart in
#                  place when they come back. They boot with the previous
#                  password still in their variables while the returned
#                  member still runs on the previous credentials: nobody may
#                  take the keyfile the rotation retired.
#   mongod-frozen: as peers-paused, and the returned member's mongod answers
#                  nothing while the set proves the new password to it. The
#                  restart onto the set's keyfile has to happen once mongod
#                  answers again.
run_returning_member_case() {
  local mode="$1"
  local real_root="$ROOT_PW" old="$ROOT_PW" new="rotated-while-away"
  local dwell=20
  [ "$mode" = "pruned" ] || dwell=3600
  NODE_SUFFIX=".invalid" teardown_trio
  local n
  for n in 1 2 3; do
    start_invalid_node "$n" -e RS_KEY="$old" -e MEMBER_PRUNE_DWELL_SECONDS="$dwell"
  done
  wait_until 300 "3 healthy" set_is_fully_online mongo-1.invalid \
    || { bad "no set"; NODE_SUFFIX=".invalid" teardown_trio; return; }
  # The member that goes away must leave the previous credentials pinned on
  # its volume, and the pin is written up to half a minute after the boot.
  wait_until 120 "every member pinned its credentials" \
    bash -c 'for n in 1 2 3; do docker exec mongo-$n.invalid grep -q "\"keyfile\":\"" /data/db/.railway-mongo-auth-pin || exit 1; done' \
    || { bad "a member never pinned its credentials"; NODE_SUFFIX=".invalid" teardown_trio; return; }

  local all=(mongo-1.invalid mongo-2.invalid mongo-3.invalid) primary away stay reachable=()
  primary="$(current_primary mongo-2.invalid "${all[@]}")"
  for away in "${all[@]}"; do [ "$away" != "$primary" ] && break; done
  for n in "${all[@]}"; do [ "$n" != "$away" ] && reachable+=("$n"); done
  stay="${reachable[0]}"
  mongo "$primary" 'db.getSiblingDB("t").kv.insertOne({_id: 30, v: "before"}, {writeConcern: {w: "majority"}})' >/dev/null

  local keyfile_before
  keyfile_before="$(keyfile_digest "$stay")"
  log "removing $away's container (its volume stays); rotating on ${reachable[*]}"
  docker rm -f "$away" >/dev/null
  if [ "$mode" = "pruned" ]; then
    wait_until 180 "the primary prunes $away" \
      bash -c "[ \"\$(docker exec $primary mongosh --quiet 'mongodb://$ROOT_USER:$old@127.0.0.1:27017/admin?directConnection=true' --eval 'rs.conf().members.length' 2>/dev/null | tr -d '[:space:]')\" = 2 ]" \
      || { bad "$away was not pruned"; NODE_SUFFIX=".invalid" teardown_trio; return; }
  fi
  local refusal
  if ! refusal="$(rotate_set_password "$old" "$new" "${reachable[@]}")"; then
    bad "the rotation on the running members did not complete: $refusal"
    NODE_SUFFIX=".invalid" teardown_trio; return
  fi
  ROOT_PW="$new"
  # The keyfile passes restart mongod member by member: an election may
  # still be running when the last step answers.
  wait_until 120 "a primary after the rotation" exactly_one_primary "$stay" "${reachable[@]}" \
    || { bad "no primary after the rotation"; ROOT_PW="$real_root"; NODE_SUFFIX=".invalid" teardown_trio; return; }
  primary="$(current_primary "$stay" "${reachable[@]}")"
  if root_login_ok "$stay" "$primary" "$old" || ! root_login_ok "$stay" "$primary" "$new"; then
    bad "after the rotation $primary does not accept exactly the new password"
    ROOT_PW="$real_root"; NODE_SUFFIX=".invalid" teardown_trio; return
  fi
  ok "rotated on ${reachable[*]} while $away was away"
  mongo "$primary" 'db.getSiblingDB("t").kv.insertOne({_id: 31, v: "while-away"}, {writeConcern: {w: "majority"}})' >/dev/null

  local peers_away=0
  case "$mode" in peers-paused|peers-restart|mongod-frozen) peers_away=1 ;; esac
  [ "$peers_away" = 1 ] && docker pause "${reachable[@]}" >/dev/null
  log "starting $away with the new password variables"
  start_invalid_node "$(echo "$away" | sed -E 's/^mongo-([0-9]+).*/\1/')" -e MONGO_INITDB_ROOT_PASSWORD="$new" -e RS_KEY="$new" -e MEMBER_PRUNE_DWELL_SECONDS="$dwell"
  if [ "$peers_away" = 1 ]; then
    sleep 60
    [ "$mode" = "mongod-frozen" ] && signal_mongod "$away" STOP
    docker unpause "${reachable[@]}" >/dev/null
    log "peers back"
    if [ "$mode" = "peers-restart" ]; then
      docker restart "${reachable[@]}" >/dev/null
      log "${reachable[*]} restarted in place (previous password still in their variables)"
    fi
    if [ "$mode" = "mongod-frozen" ]; then
      wait_until 120 "the set proves the new password to $away" \
        node_logged "$away" "restarting mongod on the set's keyfile" \
        || { bad "$away never asked for the restart"; ROOT_PW="$real_root"; NODE_SUFFIX=".invalid" teardown_trio; return; }
      sleep 30
      signal_mongod "$away" CONT
      log "$away's mongod answers again"
    fi
  fi

  if ! wait_until 300 "$away back (3 healthy and voting)" set_is_fully_online "$stay"; then
    bad "$away never rejoined the set after missing the rotation ($mode)"
    ROOT_PW="$real_root"; NODE_SUFFIX=".invalid" teardown_trio; return
  fi
  ok "$away rejoined without a second redeploy ($mode)"
  wait_until 120 "the write made while it was away reached $away" \
    bash -c "[ \"\$(docker exec $away mongosh --quiet 'mongodb://$ROOT_USER:$new@127.0.0.1:27017/admin?directConnection=true' --eval 'db.getSiblingDB(\"t\").kv.findOne({_id: 31}).v' 2>/dev/null | tr -d '[:space:]')\" = while-away ]" \
    && ok "the write made while $away was away arrived" \
    || bad "the write made while $away was away never arrived"
  if root_login_ok "$stay" "$away" "$new" && ! root_login_ok "$stay" "$away" "$old"; then
    ok "$away accepts exactly the new password"
  else
    bad "$away does not accept exactly the new password"
  fi
  wait_until 90 "$away's pin follows the new password" \
    bash -c "[ \"\$(docker exec $away cat /data/db/.railway-mongo-auth-pin 2>/dev/null | grep -o '\"password\":\"[^\"]*\"')\" = '\"password\":\"$new\"' ]" \
    && ok "$away pins the new password" \
    || bad "$away's pin is not the new password"
  # Nobody may be left on the retired keyfile or the previous password. The
  # returned member restarted mongod, so an election may still be running.
  local behind gap deadline=$((SECONDS + 120))
  while :; do
    behind=""
    for n in "${all[@]}"; do
      gap="$(rotated_member_gap "$n" "$keyfile_before" "$stay" "$old" "$new")"
      behind+="${gap:+$gap }"
    done
    if [ -z "$behind" ] || [ "$SECONDS" -ge "$deadline" ]; then break; fi
    sleep 5
  done
  [ -z "$behind" ] \
    && ok "every member is on the rotated keyfile and answers a later rotation's preflight" \
    || bad "not on the rotated credentials: $behind"
  ROOT_PW="$real_root"
  NODE_SUFFIX=".invalid" teardown_trio
}

t_returning_member_adopts_rotated_password() {
  log "t_returning_member_adopts_rotated_password (still in the config)"
  run_returning_member_case kept
}

t_pruned_member_adopts_rotated_password() {
  log "t_pruned_member_adopts_rotated_password (pruned while away)"
  run_returning_member_case pruned
}

t_returning_member_adopts_rotated_password_after_peers_return() {
  log "t_returning_member_adopts_rotated_password_after_peers_return (no peer answers at boot)"
  run_returning_member_case peers-paused
}

t_returning_member_does_not_bring_back_the_retired_keyfile() {
  log "t_returning_member_does_not_bring_back_the_retired_keyfile (rotated members restart in place)"
  run_returning_member_case peers-restart
}

t_returning_member_restarts_once_mongod_answers() {
  log "t_returning_member_restarts_once_mongod_answers (mongod silent while the set proves the password)"
  run_returning_member_case mongod-frozen
}

t_paused_member_is_not_pruned() {
  log "t_paused_member_is_not_pruned (fresh trio, short prune dwell)"
  teardown_trio
  start_node 1 -e MEMBER_PRUNE_DWELL_SECONDS=20
  start_node 2 -e MEMBER_PRUNE_DWELL_SECONDS=20
  start_node 3 -e MEMBER_PRUNE_DWELL_SECONDS=20
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }

  # A paused container still has its name registered: unreachable, but NOT
  # gone. The primary must keep it in the config however long it stays down.
  local primary victim
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  victim="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | head -1)"
  docker pause "$victim" >/dev/null
  sleep 60
  local n
  n="$(mongo "$primary" 'rs.conf().members.length' | tr -d '[:space:]')"
  if [ "$n" = "3" ]; then
    ok "paused (unreachable, not gone) member kept in the config"
  else
    bad "paused member was pruned (members=$n)"
  fi
  docker unpause "$victim" >/dev/null
  wait_until 120 "3 healthy after unpause" set_is_fully_online mongo-1 \
    && ok "paused member rejoined" || bad "paused member did not rejoin"
}

# revert_and_reconvert <clean|crash> — the revert flow on a fresh trio, then a
# re-conversion from the reverted volume. The canary is written on the root
# (w: majority) right before the root goes down; the platform deletes the
# replicas and re-creates the root on its volume WITHOUT RS_SEEDS/RS_ENABLED,
# same image. `clean` stops the root the way the platform does (SIGTERM, 60 s
# grace: mongod's shutdown checkpoint runs); `crash` kills it (SIGKILL — a
# crash or OOM before the redeploy) the moment the canary is acknowledged, so
# the write sits in the oplog and in no checkpoint: only the oplog replay the
# wrapper runs before the standalone mongod can bring it back (a boot that
# skips it logs mongod id 22251 for the canary's collection and drops it).
revert_and_reconvert() {
  local mode="$1"
  teardown_trio
  start_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return 1; }
  local primary
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" || { bad "no primary before the revert"; return 1; }
  # The revert keeps the ROOT; make sure it is the primary (it usually is — a
  # fresh trio's mongo-1 initiates — but never assume).
  if [ "$primary" != "mongo-1" ]; then
    switchover_code mongo-2 mongo-1 >/dev/null
    wait_until 60 "root is primary before the revert" bash -c '[ "$(docker exec mongo-2 wget -q -O /dev/null http://mongo-1:8080/role 2>/dev/null && echo 200 || echo 503)" = 200 ]' \
      || { bad "root could not reclaim primary before the revert"; return 1; }
  fi

  # The revert of a set member that proved its password: its pin carries the
  # keyfile. A root stopped before that leaves no pin at all, and the
  # standalone boot's write-back then has no keyfile to retire.
  wait_until 90 "root pinned its keyfile before the revert" \
    bash -c 'docker exec mongo-1 grep -q "\"keyfile\":\"" /data/db/.railway-mongo-auth-pin' \
    || { bad "the root never pinned a keyfile as a set member"; return 1; }

  # A collection created for the occasion, so it postdates the last checkpoint.
  mongo mongo-1 'db.getSiblingDB("t").revert.insertOne({_id: 9, v: "before-revert"}, {writeConcern: {w: "majority"}})' | grep -q acknowledged \
    || { bad "pre-revert write was not acknowledged"; return 1; }
  case "$mode" in
    crash)
      # Kill, then remove at once: the container's restart policy must not
      # get a chance to boot mongod again before the volume is reused.
      docker kill mongo-1 >/dev/null
      docker rm -f mongo-1 >/dev/null 2>&1
      log "root SIGKILLed right after the acknowledged write (no shutdown checkpoint)"
      ;;
    clean)
      docker rm -f mongo-2 mongo-3 >/dev/null
      docker stop -t 60 mongo-1 >/dev/null
      log "replicas deleted; root stopped with SIGTERM (shutdown checkpoint taken)"
      ;;
  esac
  docker rm -f mongo-1 mongo-2 mongo-3 >/dev/null 2>&1
  docker volume rm mongo-ha-e2e-vol-2 mongo-ha-e2e-vol-3 >/dev/null 2>&1
  # The reverted root: the HA volume, no RS_SEEDS. A fresh container each
  # time (not `docker restart`), so each boot's log stands on its own.
  start_reverted_root() {
    docker run -d --label "$LABEL" --restart unless-stopped \
      --name mongo-1 --hostname mongo-1 --network "$NET" --network-alias mongo-1 \
      -v "mongo-ha-e2e-vol-1:/data/db" \
      -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
      -e RAILWAY_PRIVATE_DOMAIN=mongo-1 -e RAILWAY_ENVIRONMENT_ID=e2e-env \
      -e RAILWAY_VOLUME_MOUNT_PATH=/data/db \
      "$IMAGE" >/dev/null
  }
  start_reverted_root

  wait_until 180 "reverted root answers /role 200 standalone" bash -c '[ "$(docker exec mongo-1 wget -q -O /dev/null http://127.0.0.1:8080/role 2>/dev/null && echo 200 || echo 503)" = 200 ]' \
    || { bad "reverted root never became writable ($mode stop)"; return 1; }
  ok "reverted root serves standalone ($mode stop)"
  # The volume ran as a set member (its pin carries a keyfile): the wrapper
  # must have replayed the oplog through the recovery mongod BEFORE the
  # standalone one, whichever way the root went down.
  node_logged mongo-1 "replaying the oplog first" \
    && ok "reverted root ran the recovery boot before the standalone mongod" || bad "reverted root skipped the recovery boot"
  node_logged mongo-1 "recovery boot finished" \
    && ok "recovery boot checkpointed and handed over" || bad "recovery boot did not finish"
  docker exec mongo-1 test ! -e /data/db/.railway-mongo-replset \
    && ok "replica set boot record cleared once the replay was checkpointed" || bad "replica set boot record still on the volume after the replay"
  wait_until 60 "stale replica set config dropped" bash -c 'docker logs mongo-1 2>&1 | grep -F "dropped the replica set config" >/dev/null' \
    && ok "stale replica set config dropped on revert" || bad "stale replica set config not dropped"
  [ "$(mongo mongo-1 'db.getSiblingDB("local").system.replset.countDocuments({})' | tr -d '[:space:]')" = "0" ] \
    && ok "local.system.replset is empty on the reverted root" || bad "local.system.replset still holds a config on the reverted root"
  # Left behind, config.system.preimages makes the re-conversion boot below
  # (--replSet, after an unclean standalone stop) segfault in mongod's startup
  # recovery: it reads the earliest oplog timestamp through a null oplog once
  # local is gone. The revert must drop it with local.
  [ "$(mongo mongo-1 'db.getSiblingDB("config").getCollectionNames().includes("system.preimages")' | tr -d '[:space:]')" = "false" ] \
    && ok "change-stream pre-images collection dropped on revert" || bad "config.system.preimages still on the reverted root"
  [ "$(mongo mongo-1 'db.getSiblingDB("admin").system.roles.countDocuments({role: "railwayLocalMaintenance"})' | tr -d '[:space:]')" = "0" ] \
    && ok "the maintenance role left no artifact" || bad "the maintenance role was left behind in admin.system.roles"
  local v
  v="$(mongo mongo-1 'db.getSiblingDB("t").revert.findOne({_id: 9}).v')"
  if [ "$v" = "before-revert" ]; then
    ok "data intact after revert ($mode stop)"
  else
    log "revert read diagnostics: $(mongo_diag mongo-1 'JSON.stringify({doc: db.getSiblingDB("t").revert.findOne({_id: 9}), count: db.getSiblingDB("t").revert.countDocuments({}), dbs: db.adminCommand({listDatabases: 1, nameOnly: true}).databases.map(d => d.name)})' | tail -3)"
    log "idents dropped by the standalone boot: $(docker logs mongo-1 2>&1 | grep -c '"id":22251')"
    bad "data lost on revert after a $mode stop (got '$v')"
  fi
  if mongo mongo-1 'db.getSiblingDB("t").revert.insertOne({_id: 10, v: "standalone-write"})' | grep -q acknowledged; then
    ok "reverted root accepts writes"
  else
    bad "reverted root refused a write"
  fi

  # The replay runs ONCE per revert. The standalone resolver re-pins without a
  # keyfile once the password is proven; with the boot record already cleared,
  # the volume then carries no record of set-member life, and a second
  # standalone boot must go straight to mongod. (Without the re-pin the
  # recovery mongod would run on every boot of this volume, forever.)
  wait_until 90 "standalone resolver re-pinned without a keyfile" \
    bash -c 'docker exec mongo-1 grep -q "\"keyfile\":null" /data/db/.railway-mongo-auth-pin' \
    && ok "standalone boot retired the pinned keyfile (the once-per-revert latch)" \
    || { bad "the reverted root's pin still carries a keyfile: $(docker exec mongo-1 sed 's/"password":"[^"]*"/"password":"***"/' /data/db/.railway-mongo-auth-pin 2>&1)"; }
  docker stop -t 60 mongo-1 >/dev/null
  docker rm -f mongo-1 >/dev/null 2>&1
  start_reverted_root
  wait_until 180 "reverted root serves again after a second standalone boot" bash -c '[ "$(docker exec mongo-1 wget -q -O /dev/null http://127.0.0.1:8080/role 2>/dev/null && echo 200 || echo 503)" = 200 ]' \
    || { bad "reverted root did not come back on its second standalone boot"; return 1; }
  if node_logged mongo-1 "replaying the oplog first"; then
    bad "second standalone boot ran the recovery mongod again (the replay must run once per revert)"
  else
    ok "second standalone boot skipped the recovery mongod (replay ran once per revert)"
  fi
  docker exec mongo-1 test ! -e /data/db/.railway-mongo-replset \
    && ok "no replica set boot record after the second standalone boot" || bad "a replica set boot record reappeared on a standalone boot"
  v="$(mongo mongo-1 'db.getSiblingDB("t").revert.findOne({_id: 9}).v')"
  [ "$v" = "before-revert" ] && ok "pre-revert data intact after the second standalone boot" || bad "pre-revert data missing after the second standalone boot (got '$v')"
  v="$(mongo mongo-1 'db.getSiblingDB("t").revert.findOne({_id: 10}).v')"
  [ "$v" = "standalone-write" ] && ok "standalone-era write intact after the second standalone boot" || bad "standalone-era write missing after the second standalone boot (got '$v')"

  # Re-convert: RS_SEEDS back on the root, two fresh replicas. The root is
  # removed with SIGKILL on purpose: the --replSet boot then starts from an
  # UNCLEAN standalone shutdown, the shape that trips mongod's pre-images
  # cleanup when the collection was left behind. A distinct phase with its
  # own containers: a failure here gets its own log dump.
  DUMPED_THIS_SCENARIO=0
  docker rm -f mongo-1 >/dev/null
  start_node 1; start_node 2; start_node 3
  wait_until 300 "3 healthy after re-conversion" set_is_fully_online mongo-1 \
    || { bad "re-conversion did not form a set"; return 1; }
  ok "re-converted from the reverted volume"
  [ "$(role_code mongo-2 mongo-1)" = "200" ] && ok "adopted root is the primary again (its data won the initiate tie-break)" || bad "the reverted root is not the primary after re-conversion"
  docker exec mongo-1 test -e /data/db/.railway-mongo-replset \
    && ok "re-converted root records its replica set boot on the volume again" || bad "re-converted root left no replica set boot record"
  v="$(mongo mongo-3 'db.getSiblingDB("t").revert.findOne({_id: 10}).v')"
  [ "$v" = "standalone-write" ] && ok "standalone-era write reached a fresh replica" || bad "standalone-era write missing on replica (got '$v')"
  # A member's boot with --replSet replays natively: the standalone recovery
  # is not part of an HA boot (the second-standalone-boot case is asserted
  # above, before the re-conversion).
  [ "$(docker logs mongo-1 2>&1 | grep -c 'replaying the oplog first')" = "0" ] \
    && ok "re-converted root did not run the standalone recovery (HA boot recovers natively)" \
    || bad "re-converted root ran the standalone recovery boot"
}

t_revert_to_standalone_and_reconvert() {
  log "t_revert_to_standalone_and_reconvert (fresh trio; root stopped with SIGTERM, as the platform does)"
  revert_and_reconvert clean
}

t_revert_after_crash_preserves_unflushed_writes() {
  log "t_revert_after_crash_preserves_unflushed_writes (fresh trio; root SIGKILLed right after the write)"
  revert_and_reconvert crash
}

# restart_node_with_env <n> <extra docker args...> — re-creates mongo-N on its
# EXISTING volume with a different environment (the shape of a variable edit
# followed by a redeploy). Uses the same defaults as start_node, overridden by
# whatever the caller passes (later -e wins in docker run).
restart_node_with_env() {
  local n="$1"; shift
  docker rm -f "mongo-$n" >/dev/null 2>&1
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name "mongo-$n" --hostname "mongo-$n" \
    --network "$NET" --network-alias "mongo-$n" \
    -v "mongo-ha-e2e-vol-$n:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RS_KEY="$RS_KEY" \
    -e RS_NAME="$RS_NAME" \
    -e RS_SEEDS="$SEEDS" \
    -e RAILWAY_PRIVATE_DOMAIN="mongo-$n" \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    -e BOOTSTRAP_DWELL_SECONDS=5 \
    "$@" \
    "$IMAGE" >/dev/null
}

t_password_variable_edit_does_not_rotate() {
  log "t_password_variable_edit_does_not_rotate (fresh trio)"
  teardown_trio
  start_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }
  wait_until 60 "credential pin written on every node" \
    bash -c 'for n in 1 2 3; do docker exec mongo-$n test -s /data/db/.railway-mongo-auth-pin || exit 1; done' \
    || { bad "credential pin never written"; return; }
  ok "credential pin written on every node once the password was proven"
  mongo mongo-1 'db.getSiblingDB("t").kv.replaceOne({_id: 20}, {_id: 20, v: "before-edit"}, {upsert: true})' >/dev/null

  # The edit: MONGO_INITDB_ROOT_PASSWORD (and RS_KEY, which the template
  # derives from it) change in the environment; the stored user does not.
  # Roll every node onto the new environment, secondaries first.
  local primary others n
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)"
  others="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | tr '\n' ' ')"
  for n in $others $primary; do
    restart_node_with_env "${n#mongo-}" -e MONGO_INITDB_ROOT_PASSWORD="edited-pw" -e RS_KEY="edited-pw"
    wait_until 300 "$n back in the set" set_is_fully_online "$n" || { bad "$n did not come back after the env edit"; return; }
  done
  ok "every member rejoined after the environment edit (pinned keyfile still shared)"

  # The OLD password is the one mongod enforces — and the one the wrapper uses.
  local v
  v="$(mongo mongo-1 'db.getSiblingDB("t").kv.findOne({_id: 20}).v')"
  [ "$v" = "before-edit" ] && ok "old root password still authenticates; data intact" || bad "old password lost or data missing (got '$v')"
  wait_until 60 "exactly one primary after the roll" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "/role fence intact after the roll (wrapper still authenticated)" || bad "no single /role 200 after the roll"
  if node_logged mongo-1 "keeps using the database's current credentials"; then
    ok "drift between environment and pin logged at boot"
  else
    bad "no credential-drift warning logged"
  fi
  wait_until 90 "drift verdict logged by the resolver" bash -c 'docker logs mongo-1 2>&1 | grep -F "current password. Regenerate" >/dev/null' \
    && ok "resolver reported the unrotated edit" || bad "resolver never reported the drift"

  # A proper rotation: change the stored user to the environment's value; the
  # resolver adopts it and re-pins, no restart.
  mongo "$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" 'db.getSiblingDB("admin").changeUserPassword("'"$ROOT_USER"'", "edited-pw")' >/dev/null
  wait_until 120 "resolver adopts the rotated password" \
    bash -c 'for n in 1 2 3; do docker exec mongo-$n grep -q "\"password\":\"edited-pw\"" /data/db/.railway-mongo-auth-pin || exit 1; done' \
    && ok "pin adopted the properly rotated password on every node" || bad "pin did not follow the proper rotation"
  wait_until 60 "exactly one primary after rotation" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "/role fence intact after the rotation" || bad "fence lost after rotation"
  # Restore the harness password for later scenarios.
  ROOT_PW="edited-pw" mongo "$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" 'db.getSiblingDB("admin").changeUserPassword("'"$ROOT_USER"'", "e2e-root-pw")' >/dev/null
  teardown_trio
}

# keyfile_http_code <from-node> <target-node> <username> <password> — the
# HTTP status POST /rs/keyfile answers those credentials (000 when nothing
# answered). wget's exit code alone cannot tell a 401 from a 503, and the
# scenario below must.
keyfile_http_code() {
  docker exec "$1" wget -S -O /dev/null --tries=1 --header 'Content-Type: application/json' \
    --post-data "{\"username\":\"$3\",\"password\":\"$4\"}" "http://$2:8080/rs/keyfile" 2>&1 \
    | awk '/^  HTTP\/[0-9.]+ [0-9][0-9][0-9]/{code=$2} END{print (code ? code : "000")}'
}

# The mongosh shell of a NON-root admin user, against a node's own mongod.
reader_mongo() {
  local node="$1"; shift
  docker exec "$node" mongosh --quiet \
    "mongodb://e2e-reader:e2e-reader-pw@127.0.0.1:27017/admin?directConnection=true&authSource=admin" \
    --eval "$1" 2>/dev/null
}

t_fresh_member_adopts_live_keyfile() {
  log "t_fresh_member_adopts_live_keyfile (fresh trio)"
  teardown_trio
  start_trio
  wait_until 300 "3 healthy" set_is_fully_online mongo-1 || { bad "no set"; return; }

  # A scale-up node whose RS_KEY does NOT match the set's (the variable was
  # edited after the set formed): it must fetch the live keyfile from a peer
  # (proving the root account) instead of deriving a mismatching one.
  SEEDS_OVERRIDE="$SEEDS,mongo-4:27017" start_node 4 -e RS_KEY="some-other-key"
  wait_until 300 "4 healthy members" has_n_healthy mongo-1 4 \
    && ok "fresh member with a drifted RS_KEY joined the set" || bad "fresh member with a drifted RS_KEY did not join"
  if node_logged mongo-4 "adopted the live set's keyfile from a peer"; then
    ok "joiner adopted the live set's keyfile over /rs/keyfile"
  else
    bad "joiner did not log the keyfile adoption"
  fi

  # The exchange is for the root account only. The keyfile is the __system
  # credential — above every role — so a user mongod authenticates on admin
  # without `root` must get nothing, while the root account gets exactly the
  # keyfile the peer runs with.
  local primary code handed live
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3 mongo-4)" || { bad "no primary to create the reader user on"; return; }
  mongo "$primary" 'db.getSiblingDB("admin").createUser({user: "e2e-reader", pwd: "e2e-reader-pw", roles: [{role: "readAnyDatabase", db: "admin"}]})' >/dev/null
  wait_until 60 "non-root admin user authenticates on mongo-1" \
    bash -c "[ \"\$(docker exec mongo-1 mongosh --quiet 'mongodb://e2e-reader:e2e-reader-pw@127.0.0.1:27017/admin?directConnection=true&authSource=admin' --eval 'db.runCommand({connectionStatus: 1}).authInfo.authenticatedUsers[0].user' 2>/dev/null)\" = e2e-reader ]" \
    || { bad "the non-root admin user never authenticated against mongo-1's mongod"; return; }
  ok "non-root admin user authenticates against mongod (the exchange must still refuse it)"
  code="$(keyfile_http_code mongo-4 mongo-1 e2e-reader e2e-reader-pw)"
  [ "$code" = 401 ] && ok "/rs/keyfile refuses a non-root admin user mongod authenticates (401)" \
    || bad "/rs/keyfile answered $code to a non-root admin user, want 401"
  code="$(keyfile_http_code mongo-4 mongo-1 "$ROOT_USER" wrong)"
  [ "$code" = 401 ] && ok "/rs/keyfile refuses a wrong root password (401)" \
    || bad "/rs/keyfile answered $code to a wrong root password, want 401"
  handed="$(docker exec mongo-4 wget -q -O - --tries=1 --header 'Content-Type: application/json' \
    --post-data "{\"username\":\"$ROOT_USER\",\"password\":\"$ROOT_PW\"}" http://mongo-1:8080/rs/keyfile 2>/dev/null)"
  live="$(docker exec mongo-1 cat /run/mongo-ha/keyfile 2>/dev/null)"
  if [ -n "$live" ] && [ "$handed" = "$live" ]; then
    ok "/rs/keyfile hands the root account the keyfile mongo-1 runs with"
  else
    bad "/rs/keyfile gave the root account '${handed:0:12}' (mongo-1 runs with '${live:0:12}')"
  fi
  mongo "$primary" 'db.getSiblingDB("admin").dropUser("e2e-reader")' >/dev/null

  docker rm -f mongo-4 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-4 >/dev/null 2>&1
  teardown_trio
}

t_missing_rs_key_refuses_boot() {
  log "t_missing_rs_key_refuses_boot"
  docker rm -f mongo-nokey >/dev/null 2>&1
  docker run -d --label "$LABEL" --name mongo-nokey --network "$NET" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RS_SEEDS="$SEEDS" -e RAILWAY_PRIVATE_DOMAIN=mongo-nokey \
    "$IMAGE" >/dev/null
  wait_until 30 "container exits" bash -c '[ "$(docker inspect -f "{{.State.Running}}" mongo-nokey)" = false ]' \
    || { bad "container without RS_KEY kept running"; docker rm -f mongo-nokey >/dev/null; return; }
  if docker logs mongo-nokey 2>&1 | grep -F "RS_KEY must be set" >/dev/null; then
    ok "HA mode without RS_KEY refuses to boot with a clear error"
  else
    bad "no RS_KEY error in logs"
  fi
  docker rm -f mongo-nokey >/dev/null
}

# A cold dataset must not be opened before its restored private name points
# at the returning container. Docker names deliberately differ from RS hosts
# until the aliases are registered, reproducing restore-time DNS publication.
t_cold_restart_waits_for_own_dns() {
  log "t_cold_restart_waits_for_own_dns"
  ensure_trio
  wait_until 300 "initial set" set_is_fully_online mongo-1 || { bad "initial set never formed"; return; }
  mongo mongo-1 'db.getSiblingDB("t").kv.insertOne({_id:"dns-restore",v:"preserved"},{writeConcern:{w:"majority",j:true}})' >/dev/null
  local before n
  before="$(mongo mongo-1 'print(rs.conf().settings.replicaSetId.toString())' | tail -1)"
  docker stop mongo-1 mongo-2 mongo-3 >/dev/null
  docker rm mongo-1 mongo-2 mongo-3 >/dev/null
  for n in 1 2 3; do
    docker run -d --label "$LABEL" --name "returning-$n" --hostname "returning-$n" \
      --network "$NET" -v "mongo-ha-e2e-vol-$n:/data/db" \
      -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
      -e RS_KEY="$RS_KEY" -e RS_NAME="$RS_NAME" -e RS_SEEDS="$SEEDS" \
      -e RAILWAY_PRIVATE_DOMAIN="mongo-$n" -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
      -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" -e BOOTSTRAP_DWELL_SECONDS=5 \
      "$IMAGE" >/dev/null
  done
  for n in 1 2 3; do
    wait_until 30 "returning-$n waits for its own DNS" node_logged "returning-$n" "waiting for this node's DNS" \
      || { bad "missing startup DNS gate on returning-$n"; return; }
    if docker exec "returning-$n" pgrep -x mongod >/dev/null; then
      bad "mongod opened the dataset before its private name was registered"; return
    fi
  done
  ok "all restored nodes defer mongod startup while their names are absent"
  for n in 1 2 3; do
    docker network disconnect "$NET" "returning-$n"
    docker network connect --alias "mongo-$n" "$NET" "returning-$n"
  done
  wait_until 180 "restored set after DNS registration" set_is_fully_online returning-1 \
    || { bad "set did not recover after DNS registration"; return; }
  [ "$(mongo returning-1 'print(rs.conf().settings.replicaSetId.toString())' | tail -1)" = "$before" ] \
    && ok "existing replica-set identity preserved" || bad "replica-set identity changed"
  [ "$(mongo returning-1 'print(db.getSiblingDB("t").kv.findOne({_id:"dns-restore"}).v)' | tail -1)" = "preserved" ] \
    && ok "acknowledged data preserved after delayed DNS" || bad "acknowledged data missing"
  docker rm -f returning-1 returning-2 returning-3 >/dev/null
}

# A standalone whose data files lag the binary — the state a service is in
# right after any deploy moved its image across a minor — is completed on the
# next boot: the wrapper raises featureCompatibilityVersion to the running
# series and verifies it (see mongo-wrapper/src/fcv.rs).
t_standalone_boot_completes_fcv() {
  log "t_standalone_boot_completes_fcv"
  local prev; prev="$(previous_series "$MONGO_VERSION")"
  docker rm -f fcv-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-fcv-1 >/dev/null 2>&1
  start_standalone fcv-1
  wait_until 120 "standalone up at FCV $MONGO_VERSION" fcv_is fcv-1 "$MONGO_VERSION" \
    || { bad "standalone did not come up at FCV $MONGO_VERSION"; return; }
  mongo fcv-1 'db.getSiblingDB("t").kv.insertOne({_id: "fcv", v: "before"})' | grep -q acknowledged \
    || { bad "canary write not acknowledged"; return; }
  [ "$(lower_fcv fcv-1)" = "1" ] && fcv_is fcv-1 "$prev" \
    || { bad "could not lower FCV to $prev to stage the half-upgraded state"; return; }
  log "FCV lowered to $prev; restarting the container"
  docker restart -t 60 fcv-1 >/dev/null
  wait_until 180 "FCV raised back to $MONGO_VERSION on boot" fcv_is fcv-1 "$MONGO_VERSION" \
    && ok "standalone boot raised FCV $prev → $MONGO_VERSION" \
    || bad "FCV still $(fcv_of fcv-1) after the restart"
  node_logged fcv-1 "featureCompatibilityVersion raised and verified" \
    && ok "wrapper logged the verified raise" || bad "no verified-raise log line"
  [ "$(mongo fcv-1 'print(db.getSiblingDB("t").kv.findOne({_id: "fcv"}).v)' | tail -1)" = "before" ] \
    && ok "data intact across the completion" || bad "canary missing after the completion"
  docker rm -f fcv-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-fcv-1 >/dev/null 2>&1
}

# Railway's standalone template starts the OFFICIAL image with a start
# command; a start command replaces ENTRYPOINT. A service moved onto this
# image with that command kept must still boot through the wrapper (the
# entrypoint shim), with the command's mongod flags merged into the wrapper's
# own — and the FCV completion covers this boot path too.
t_stock_start_command_runs_through_wrapper() {
  log "t_stock_start_command_runs_through_wrapper"
  local prev; prev="$(previous_series "$MONGO_VERSION")"
  docker rm -f stock-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-stock-1 >/dev/null 2>&1
  docker volume create --label "$LABEL" mongo-ha-e2e-vol-stock-1 >/dev/null
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name stock-1 --hostname stock-1 \
    --network "$NET" --network-alias stock-1 \
    -v "mongo-ha-e2e-vol-stock-1:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RAILWAY_PRIVATE_DOMAIN=stock-1 \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    --entrypoint docker-entrypoint.sh \
    "$IMAGE" mongod --ipv6 --bind_ip ::,0.0.0.0 --setParameter diagnosticDataCollectionEnabled=false >/dev/null
  wait_until 120 "mongod up behind the stock start command" fcv_is stock-1 "$MONGO_VERSION" \
    || { bad "mongod did not come up behind the stock start command"; return; }
  [ "$(docker exec stock-1 cat /proc/1/comm 2>/dev/null)" = "mongo-wrapper" ] \
    && ok "pid 1 is the wrapper, not mongod" || bad "pid 1 is $(docker exec stock-1 cat /proc/1/comm 2>/dev/null), not mongo-wrapper"
  docker exec stock-1 wget -q -O /dev/null http://127.0.0.1:8080/health \
    && ok "health server answers behind the stock start command" || bad "no health server on 8080"
  local cmdline
  cmdline="$(docker exec stock-1 bash -c 'tr "\0" " " < /proc/$(pgrep -x mongod | head -1)/cmdline')"
  if [ "$(printf '%s' "$cmdline" | grep -o -- '--ipv6' | wc -l | tr -d ' ')" = "1" ] \
     && printf '%s' "$cmdline" | grep -q -- '--bind_ip ::,0.0.0.0' \
     && ! printf '%s' "$cmdline" | grep -q -- '--bind_ip_all' \
     && printf '%s' "$cmdline" | grep -q 'diagnosticDataCollectionEnabled=false'; then
    ok "mongod flags merged: one --ipv6, the command's --bind_ip, its setParameter"
  else
    bad "unexpected mongod command line: $cmdline"
  fi
  [ "$(lower_fcv stock-1)" = "1" ] && fcv_is stock-1 "$prev" \
    || { bad "could not lower FCV to $prev"; return; }
  docker restart -t 60 stock-1 >/dev/null
  wait_until 180 "FCV raised on the stock-command boot" fcv_is stock-1 "$MONGO_VERSION" \
    && ok "stock-command boot raised FCV $prev → $MONGO_VERSION" \
    || bad "FCV still $(fcv_of stock-1) after the restart"
  docker rm -f stock-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-stock-1 >/dev/null 2>&1
}

# "No known root password works" is a verdict, so the wrapper says it only
# once the final server refused every password it holds. Two boots used to
# say it about a healthy database: the first one (the probe waits for a
# server and is answered by docker-entrypoint's init server, which has no
# user yet) and the one after a regenerated password (the platform changes
# the user over TCP and redeploys with the new variable, while the pin still
# holds the previous password). Standalone, the stock start command: the
# shape Railway's `mongo` template runs.
alarm_node_run() {
  # Stopped the way a redeploy stops it: a kill could lose the password
  # change the scenario made a moment earlier.
  docker stop -t 60 alarm-1 >/dev/null 2>&1
  docker rm -f alarm-1 >/dev/null 2>&1
  docker run -d --label "$LABEL" --restart unless-stopped \
    --name alarm-1 --hostname alarm-1 \
    --network "$NET" --network-alias alarm-1 \
    -v "mongo-ha-e2e-vol-alarm-1:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$1" \
    -e RAILWAY_PRIVATE_DOMAIN=alarm-1 \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    --entrypoint docker-entrypoint.sh \
    "$IMAGE" mongod --ipv6 --bind_ip ::,0.0.0.0 --setParameter diagnosticDataCollectionEnabled=false >/dev/null
}
alarm_node_pin_is() {
  docker exec alarm-1 cat /data/db/.railway-mongo-auth-pin 2>/dev/null | grep -qF "\"password\":\"$1\""
}
alarm_node_login() {
  docker exec alarm-1 mongosh --quiet \
    "mongodb://$ROOT_USER:$1@127.0.0.1:27017/admin?directConnection=true&authSource=admin" \
    --eval 'db.runCommand({ ping: 1 }).ok' 2>/dev/null | grep -qx 1
}
# alarm_node_set_password <current> <new> — what a regeneration does to the user.
alarm_node_set_password() {
  docker exec alarm-1 mongosh --quiet \
    "mongodb://$ROOT_USER:$1@127.0.0.1:27017/admin?directConnection=true&authSource=admin" \
    --eval "db.getSiblingDB('admin').updateUser('$ROOT_USER', { pwd: '$2' }, { w: 1, j: true }).ok" 2>/dev/null | grep -qx 1
}
t_credential_alarm_waits_for_a_verdict() {
  log "t_credential_alarm_waits_for_a_verdict"
  local alarm="No known root password works" drift="doesn't match the database's"
  docker rm -f alarm-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-alarm-1 >/dev/null 2>&1
  docker volume create --label "$LABEL" mongo-ha-e2e-vol-alarm-1 >/dev/null

  # First boot of a fresh volume.
  alarm_node_run "$ROOT_PW"
  wait_until 120 "pin written on the first boot" alarm_node_pin_is "$ROOT_PW" \
    || { bad "credential pin never written on the first boot"; return; }
  node_logged alarm-1 "$alarm" \
    && bad "first boot reported '$alarm' about a database it had just created" \
    || ok "first boot: pin written, no credential alarm"

  # A regenerated password: the user changes, then the service redeploys
  # with the new variable. The pin on the volume still holds the old one.
  alarm_node_set_password "$ROOT_PW" "regenerated-pw" || { bad "could not change the root password"; return; }
  alarm_node_run "regenerated-pw"
  wait_until 120 "pin follows the regenerated password" alarm_node_pin_is "regenerated-pw" \
    || { bad "pin did not adopt the regenerated password"; return; }
  if node_logged alarm-1 "$alarm" || node_logged alarm-1 "$drift"; then
    bad "the boot after a regenerated password reported a credential problem"
  else
    ok "after a regenerated password: adopted, no credential alarm"
  fi

  # A hand edit of the variable is still the ordinary drift, said once, and
  # the database's password stays in force.
  alarm_node_run "edited-pw"
  wait_until 120 "drift reported for an edited variable" node_logged alarm-1 "$drift" \
    || { bad "an edited variable was not reported as drift"; return; }
  wait_until 120 "the database's password still opens it" alarm_node_login "regenerated-pw" \
    || { bad "the database's password stopped working after a variable edit"; return; }
  if ! node_logged alarm-1 "$alarm" && alarm_node_pin_is "regenerated-pw"; then
    ok "edited variable: reported as drift, pin unchanged, no 'no known password' alarm"
  else
    bad "edited variable: wrong report or the pin moved"
  fi

  # The real case: the user's password changes where the wrapper cannot see
  # it. The pin and the variable are both refused, and now it must say so.
  alarm_node_set_password "regenerated-pw" "set-elsewhere-pw" || { bad "could not change the root password out of band"; return; }
  docker restart -t 60 alarm-1 >/dev/null
  wait_until 120 "alarm once nothing the wrapper holds works" node_logged alarm-1 "$alarm" \
    && ok "pin and variable both refused: '$alarm' reported" \
    || bad "no alarm although every password the wrapper holds is refused"

  docker rm -f alarm-1 >/dev/null 2>&1; docker volume rm mongo-ha-e2e-vol-alarm-1 >/dev/null 2>&1
}

# In a set the primary raises FCV — and keeps doing so for the life of the
# process, so a set that ends up lagging (its primary redeployed last, or an
# operator lowered it) is completed by the running primary without a
# restart. Secondaries only ever wait.
t_replica_set_raises_fcv_on_the_primary() {
  log "t_replica_set_raises_fcv_on_the_primary (reuses the running trio)"
  set_is_fully_online mongo-2 || ensure_trio
  wait_until 300 "set online" set_is_fully_online mongo-1 || { bad "no set"; return; }
  local prev primary n
  prev="$(previous_series "$MONGO_VERSION")"
  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" || { bad "no primary"; return; }
  [ "$(lower_fcv "$primary")" = "1" ] && fcv_is "$primary" "$prev" \
    || { bad "could not lower the set's FCV to $prev"; return; }
  log "set FCV lowered to $prev through $primary; waiting for the primary's re-check"
  wait_until 120 "primary raised FCV back to $MONGO_VERSION" fcv_is "$primary" "$MONGO_VERSION" \
    && ok "running primary $primary raised the set's FCV $prev → $MONGO_VERSION" \
    || bad "set FCV still $(fcv_of "$primary")"
  node_logged "$primary" "featureCompatibilityVersion raised and verified" \
    && ok "primary logged the verified raise" || bad "primary has no verified-raise log line"
  for n in mongo-1 mongo-2 mongo-3; do
    [ "$n" = "$primary" ] && continue
    if node_logged "$n" "featureCompatibilityVersion raised and verified"; then
      bad "secondary $n raised FCV itself"; return
    fi
  done
  ok "no secondary raised FCV"
}

# ---------------------------------------------------------------------------
# Fresh-deploy start order. A first deploy brings the three data nodes up in
# whatever order the platform schedules them; the set must form exactly once,
# initiated by the seed-order winner (mongo-1), whichever node comes up first.
# These scenarios run nodes in the TEMPLATE's shape (backboard
# scripts/seed-mongo-ha-template.ts), not start_node's: no dwell override
# (BOOTSTRAP_DWELL_SECONDS is unset there, so the image default of 15 s
# applies), RS_KEY and HEALTH_API_PASSWORD referencing the root password,
# RS_ENABLED stamped, restart policy ALWAYS.

# start_template_node <n> [extra docker args...] — mongo-N as the template
# stamps it, on the same volume name start_node uses (teardown_trio reaps it).
start_template_node() {
  local n="$1"; shift
  local host="mongo-$n"
  docker volume create --label "$LABEL" "mongo-ha-e2e-vol-$n" >/dev/null
  docker run -d --label "$LABEL" --restart always \
    --name "$host" --hostname "$host" \
    ${E2E_DOCKER_DNS:+--dns "$E2E_DOCKER_DNS"} \
    --network "$NET" --network-alias "$host" \
    -v "mongo-ha-e2e-vol-$n:/data/db" \
    -e MONGO_INITDB_ROOT_USERNAME="$ROOT_USER" \
    -e MONGO_INITDB_ROOT_PASSWORD="$ROOT_PW" \
    -e RS_KEY="$ROOT_PW" \
    -e RS_ENABLED=true \
    -e RS_SEEDS="$SEEDS" \
    -e RS_NAME="$RS_NAME" \
    -e MONGO_PORT=27017 \
    -e HEALTH_PORT=8080 \
    -e HEALTH_API_PASSWORD="$ROOT_PW" \
    -e MONGOHOST="$host" \
    -e MONGOPORT=27017 \
    -e MONGOUSER="$ROOT_USER" \
    -e MONGOPASSWORD="$ROOT_PW" \
    -e MONGO_URL="mongodb://$ROOT_USER:$ROOT_PW@$host:27017" \
    -e RAILWAY_PRIVATE_DOMAIN="$host" \
    -e RAILWAY_ENVIRONMENT_ID="e2e-env" \
    -e RAILWAY_VOLUME_MOUNT_PATH="/data/db" \
    "$@" \
    "$IMAGE" >/dev/null
}

# hold_name <host> — a container that owns <host>'s network alias and runs
# nothing: the name resolves, every port refuses. The shape of a service whose
# container is registered but whose wrapper is not serving yet (image pull,
# slow boot, a hung entrypoint). The wrapper image itself with `sleep` as the
# entrypoint, so no other image has to be pulled.
hold_name() {
  docker rm -f "$1-placeholder" >/dev/null 2>&1
  docker run -d --label "$LABEL" --name "$1-placeholder" --hostname "$1" \
    --network "$NET" --network-alias "$1" \
    --entrypoint sleep "$IMAGE" infinity >/dev/null
}
release_name() { docker rm -f "$1-placeholder" >/dev/null 2>&1; }

teardown_start_order() { release_name mongo-1; teardown_trio; }

# name_resolves_from <probe> <host> — the probe container's resolver answers
# for <host>.
name_resolves_from() { docker exec "$1" getent hosts "$2" >/dev/null 2>&1; }

# answers_no_set <probe> <node> — the node's FINAL mongod is up (its
# /rs/state answers 200 at all) and it holds no replica set.
answers_no_set() { rs_state_json "$1" "$2" | grep -qF '"set_active":false'; }

# all_answer_no_set <nodes...> — answers_no_set for each node, probed from itself.
all_answer_no_set() {
  local n
  for n in "$@"; do answers_no_set "$n" "$n" || return 1; done
}

# no_set_anywhere <nodes...> — no listed node logged an initiate, reports a
# set on /rs/state, or answers /role 200 (each probed from itself).
no_set_anywhere() {
  local n
  for n in "$@"; do
    if node_logged "$n" "initiating a new replica set"; then log "$n logged an initiate"; return 1; fi
    if rs_state_json "$n" "$n" | grep -qF '"set_active":true'; then log "$n reports a set on /rs/state"; return 1; fi
    if [ "$(role_code "$n" "$n")" = 200 ]; then log "$n answers /role 200"; return 1; fi
  done
  return 0
}

# hold_no_set <seconds> <nodes...> — no_set_anywhere sampled every 3 s for
# the whole window; fails on the first sample that sees a set.
hold_no_set() {
  local secs="$1"; shift
  local waited=0
  while [ "$waited" -lt "$secs" ]; do
    no_set_anywhere "$@" || return 1
    sleep 3
    waited=$((waited+3))
  done
  no_set_anywhere "$@"
}

# set_identity <node> — "set|configVersion|replicaSetId" as the node's own
# mongod reports it (ERR before it holds a config).
set_identity() {
  mongo "$1" 'try { const s = rs.status(), c = rs.conf(); print(s.set + "|" + c.version + "|" + c.settings.replicaSetId.toString()) } catch (e) { print("ERR") }' | tail -1 | tr -d '[:space:]'
}

# same_set_identity <nodes...> — every node reports the same set name, config
# version and replicaSetId, and the set is RS_NAME.
same_set_identity() {
  local first n id
  first="$(set_identity "$1")"
  case "$first" in "$RS_NAME|"*) ;; *) return 1 ;; esac
  for n in "$@"; do
    id="$(set_identity "$n")"
    [ "$id" = "$first" ] || return 1
  done
}

# one_primary_two_secondaries — mongod's own myState on each node: exactly one
# PRIMARY (1) and two SECONDARY (2).
one_primary_two_secondaries() {
  local n s p=0 sec=0
  for n in mongo-1 mongo-2 mongo-3; do
    s="$(my_state "$n")"
    [ "$s" = 1 ] && p=$((p+1))
    [ "$s" = 2 ] && sec=$((sec+1))
  done
  [ "$p" = 1 ] && [ "$sec" = 2 ]
}

# assert_fresh_set_formed <initiator> <canary-id> — the end state every
# start order must reach: one set, initiated by <initiator> and nobody else,
# 3 healthy voting members (1 PRIMARY + 2 SECONDARY) sharing one config, and a
# majority write on the primary readable on both secondaries. Returns 1 when
# a later assertion has nothing to stand on.
assert_fresh_set_formed() {
  local initiator="$1" canary="$2"
  local n primary secondaries

  wait_until 360 "3 healthy voting members" set_is_fully_online "$initiator" \
    || { bad "set never formed with 3 healthy voting members"; return 1; }
  ok "set formed: 3 healthy voting members"
  wait_until 90 "every member's /rs/state settled" all_rs_state_settled mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "every member's wrapper answers /rs/state as PRIMARY or SECONDARY" \
    || bad "a member's wrapper never reached a settled /rs/state"

  if node_logged "$initiator" "initiating a new replica set"; then
    ok "$initiator initiated the set"
  else
    bad "$initiator never logged 'initiating a new replica set'"
  fi
  local initiators=""
  for n in mongo-1 mongo-2 mongo-3; do
    node_logged "$n" "initiating a new replica set" && initiators="$initiators $n"
  done
  if [ "$initiators" = " $initiator" ]; then
    ok "exactly one initiator ($initiator)"
  else
    bad "initiators were:${initiators:- none} (want exactly $initiator)"
  fi

  wait_until 90 "1 PRIMARY + 2 SECONDARY" one_primary_two_secondaries \
    && ok "1 PRIMARY + 2 SECONDARY (states $(my_state mongo-1)/$(my_state mongo-2)/$(my_state mongo-3))" \
    || bad "states are $(my_state mongo-1)/$(my_state mongo-2)/$(my_state mongo-3), want one 1 and two 2"
  wait_until 60 "exactly one /role 200" exactly_one_primary mongo-2 mongo-1 mongo-2 mongo-3 \
    && ok "/role fence: exactly one primary" || bad "not exactly one /role 200"
  wait_until 90 "one set name, config version and replicaSetId everywhere" same_set_identity mongo-1 mongo-2 mongo-3 \
    && ok "one set everywhere: $(set_identity mongo-1)" \
    || bad "set identity differs: mongo-1=$(set_identity mongo-1) mongo-2=$(set_identity mongo-2) mongo-3=$(set_identity mongo-3)"

  primary="$(current_primary mongo-2 mongo-1 mongo-2 mongo-3)" || { bad "no primary to write on"; return 1; }
  mongo "$primary" "db.getSiblingDB(\"t\").kv.replaceOne({_id: \"$canary\"}, {_id: \"$canary\", v: \"fresh-start\"}, {upsert: true, writeConcern: {w: \"majority\"}})" | grep -q acknowledged \
    || { bad "majority write on $primary was not acknowledged"; return 1; }
  secondaries="$(printf 'mongo-1\nmongo-2\nmongo-3\n' | grep -v "^$primary$" | tr '\n' ' ')"
  for n in $secondaries; do
    wait_until 60 "canary readable on $n" \
      bash -c "[ \"\$(docker exec $n mongosh --quiet 'mongodb://$ROOT_USER:$ROOT_PW@127.0.0.1:27017/admin?directConnection=true' --eval 'db.getSiblingDB(\"t\").kv.findOne({_id: \"$canary\"}).v' 2>/dev/null)\" = fresh-start ]" \
      && ok "write on $primary readable on secondary $n" || bad "write on $primary not readable on $n"
  done
}

# The seed-order winner is the LAST node to come up, and its name already
# resolves while the other two run (the platform registered the container,
# its wrapper is not serving yet). The two early nodes must not form anything
# past the bootstrap dwell — mongo-1 may hold the set or the data — and the
# set forms once mongo-1 serves, initiated by mongo-1.
t_fresh_deploy_seed_started_last_initiates() {
  log "t_fresh_deploy_seed_started_last_initiates (template env, empty volumes)"
  teardown_start_order
  _fresh_deploy_seed_started_last_initiates
  teardown_start_order
}
_fresh_deploy_seed_started_last_initiates() {
  hold_name mongo-1
  start_template_node 2
  start_template_node 3
  wait_until 180 "mongo-2 and mongo-3 serve /rs/state with no set" \
    all_answer_no_set mongo-2 mongo-3 \
    || { bad "mongo-2/mongo-3 never reached their final mongod"; return; }
  name_resolves_from mongo-2 mongo-1 \
    && ok "mongo-1's name resolves while its wrapper is not serving" \
    || bad "the placeholder did not make mongo-1 resolve from mongo-2"

  # Longer than the template's 15 s bootstrap dwell, counted from the moment
  # both early nodes already answer.
  if hold_no_set 30 mongo-2 mongo-3; then
    ok "no set, no initiate, no primary on mongo-2/mongo-3 for 30 s past readiness (dwell is 15 s)"
  else
    bad "a replica set formed while the seed winner mongo-1 was not serving"
    return
  fi

  release_name mongo-1
  start_template_node 1
  assert_fresh_set_formed mongo-1 seed-last
}

# All three data nodes start at once, the shape of a template deploy.
t_fresh_deploy_simultaneous_start_one_initiator() {
  log "t_fresh_deploy_simultaneous_start_one_initiator (template env, empty volumes)"
  teardown_start_order
  start_template_node 1 &
  start_template_node 2 &
  start_template_node 3 &
  wait
  assert_fresh_set_formed mongo-1 simultaneous
  teardown_start_order
}

# Contract: a declared peer whose name RESOLVES but whose wrapper never
# answers /rs/state blocks initiation indefinitely — it may hold the set or
# the data, and only an authoritative NXDOMAIN for PEER_GONE_DWELL_SECONDS
# (30 min default) waives it. Bounded here to 90 s at the template's dwell:
# nobody initiates, nobody is primary, and the waiting nodes say who they are
# waiting on. Once the real seed serves, the set forms as on any deploy.
t_initiate_waits_on_a_resolving_unready_peer() {
  log "t_initiate_waits_on_a_resolving_unready_peer (template env, empty volumes)"
  teardown_start_order
  _initiate_waits_on_a_resolving_unready_peer
  teardown_start_order
}
_initiate_waits_on_a_resolving_unready_peer() {
  hold_name mongo-1
  start_template_node 2
  start_template_node 3
  wait_until 180 "mongo-2 and mongo-3 serve /rs/state with no set" \
    all_answer_no_set mongo-2 mongo-3 \
    || { bad "mongo-2/mongo-3 never reached their final mongod"; return; }
  name_resolves_from mongo-3 mongo-1 \
    && ok "mongo-1's name resolves" || bad "the placeholder did not make mongo-1 resolve from mongo-3"
  local code
  code="$(http_code mongo-2 http://mongo-1:8080/rs/state --tries=1 --timeout=3)"
  [ "$code" = 000 ] && ok "mongo-1's /rs/state answers nothing (the unready peer)" \
    || bad "the placeholder answered /rs/state with $code"

  if hold_no_set 90 mongo-2 mongo-3; then
    ok "no set, no initiate, no primary for 90 s while mongo-1 resolves but does not answer"
  else
    bad "a set formed past a declared peer that resolves but never answered"
    return
  fi
  local n
  for n in mongo-2 mongo-3; do
    if docker logs "$n" 2>&1 | grep -F "no initiate decision until they do" | grep -qF "mongo-1"; then
      ok "$n logged that it waits on mongo-1 ('peers not answering yet')"
    else
      bad "$n never logged which peer it waits on"
    fi
  done

  release_name mongo-1
  start_template_node 1
  assert_fresh_set_formed mongo-1 unready-peer
}

# A fresh replica that restarts before any set exists (a crash, an OOM, a
# platform restart while the seed is still pulling its image) comes back to
# a data dir the upstream entrypoint already initialized. It is still a fresh
# node holding no user data: it must not outrank the seed-order winner, which
# initiates as on any fresh deploy; the restarted node joins as a SECONDARY.
t_restarted_fresh_replica_does_not_outrank_seed() {
  log "t_restarted_fresh_replica_does_not_outrank_seed (template env, empty volumes)"
  teardown_start_order
  _restarted_fresh_replica_does_not_outrank_seed
  teardown_start_order
}
_restarted_fresh_replica_does_not_outrank_seed() {
  start_template_node 3
  wait_until 180 "mongo-3 serves /rs/state with no set" answers_no_set mongo-3 mongo-3 \
    || { bad "mongo-3 never reached its final mongod"; return; }
  log "mongo-3 first boot: $(rs_state_json mongo-3 mongo-3 | grep -oE '"has_data":(true|false)')"

  docker restart -t 60 mongo-3 >/dev/null
  wait_until 180 "mongo-3 serves /rs/state again after the restart" answers_no_set mongo-3 mongo-3 \
    || { bad "mongo-3 did not come back after the restart"; return; }
  ok "mongo-3 restarted before any set existed and serves again with no set"
  log "mongo-3 second boot: $(rs_state_json mongo-3 mongo-3 | grep -oE '"has_data":(true|false)')"

  start_template_node 1
  start_template_node 2
  assert_fresh_set_formed mongo-1 restarted-replica
  if [ "$(my_state mongo-3)" = 2 ]; then
    ok "the restarted fresh replica joined as SECONDARY"
  else
    bad "the restarted fresh replica is in state $(my_state mongo-3), want 2 (SECONDARY)"
  fi
}

ALL_TESTS=(
  t_set_forms_and_replicates
  t_edge_routes_writes_and_authenticates_stats
  t_failover_on_primary_pause
  t_cold_restart_preserves_set
  t_replica_set_raises_fcv_on_the_primary
  t_cold_restart_waits_for_own_dns
  t_switchover_promotes_requested_node
  t_health_api_auth_gates_switchover
  t_sigterm_primary_demotes_before_exit
  t_wiped_member_volume_rejoins_fresh
  t_conversion_adopts_standalone_volume
  t_scale_up_to_five
  t_minority_partition_write_fence
  t_paused_member_is_not_pruned
  t_deleted_member_is_pruned
  t_pruned_member_redeploy_rejoins_with_data
  t_returning_member_adopts_rotated_password
  t_pruned_member_adopts_rotated_password
  t_returning_member_adopts_rotated_password_after_peers_return
  t_returning_member_does_not_bring_back_the_retired_keyfile
  t_returning_member_restarts_once_mongod_answers
  t_revert_to_standalone_and_reconvert
  t_revert_after_crash_preserves_unflushed_writes
  t_standalone_boot_completes_fcv
  t_stock_start_command_runs_through_wrapper
  t_credential_alarm_waits_for_a_verdict
  t_password_variable_edit_does_not_rotate
  t_fresh_member_adopts_live_keyfile
  t_missing_rs_key_refuses_boot
  t_fresh_deploy_seed_started_last_initiates
  t_fresh_deploy_simultaneous_start_one_initiator
  t_initiate_waits_on_a_resolving_unready_peer
  t_restarted_fresh_replica_does_not_outrank_seed
)

main() {
  ensure_image
  ensure_network

  local tests=("$@")
  [ ${#tests[@]} -eq 0 ] && tests=("${ALL_TESTS[@]}")

  for t in "${tests[@]}"; do
    resources
    DUMPED_THIS_SCENARIO=0
    "$t"
  done

  echo
  log "PASS=$PASS FAIL=$FAIL"
  if [ "$FAIL" -gt 0 ]; then
    for f in "${FAILED_TESTS[@]}"; do log "  failed: $f"; done
  fi
  exit "$FAIL"
}

main "$@"
