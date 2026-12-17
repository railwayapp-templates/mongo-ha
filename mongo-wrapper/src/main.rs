//! Entrypoint for the MongoDB replica set node container.
//!
//! Boot sequence (HA mode, RS_SEEDS set):
//!   1. Parse config; take the volume runtime lock.
//!   2. Derive the keyfile from RS_KEY and write it (keyfile.rs) — BEFORE
//!      mongod spawns, since `--keyFile` points at it.
//!   3. Start the health server (/health, /role, /rs/state, /switchover; the
//!      last one behind HTTP Basic auth once HEALTH_API_PASSWORD is set) —
//!      fail-closed until mongod answers.
//!   4. For an existing HA dataset, wait for our DNS name to resolve locally.
//!      Spawn `docker-entrypoint.sh mongod --replSet ... --keyFile ...` (args
//!      passed through) and supervise it: the container lives and dies with
//!      mongod.
//!   5. In the background, run the orchestrator: wait for the final mongod,
//!      then join the existing set if any peer holds one, else — only with
//!      every peer answering, only when this node holds the data (or wins
//!      the seed-order tie), and only after a dwell — initiate a new set.
//!
//! Standalone mode (RS_SEEDS unset or RS_ENABLED=false): mongod boots with no
//! `--replSet` — exactly as the upstream image would — with /health as a real
//! liveness probe and /role answering 200 while mongod is alive. A volume that
//! ran as a replica set member first replays its oplog through a loopback-only
//! recovery mongod (standalone_recovery.rs): without `--replSet` mongod does
//! no startup recovery, and a plain boot would drop every collection created
//! after the last checkpoint. A replica set config left on the volume by a
//! previous HA life is dropped, the documented way, so a later re-conversion
//! starts from a clean initiate. This is the state a reverted (HA →
//! standalone) service runs in while it still uses this image.

mod auth_pin;
mod config;
mod credentials;
mod demote_on_shutdown;
mod dns_probe;
mod fcv;
mod health_auth;
mod health_server;
mod kernel_compat;
mod keyfile;
mod mongo;
mod passthrough;
mod peers;
mod process_manager;
mod replication_monitor;
mod rotated_password;
mod rs;
mod standalone_recovery;
mod startup_dns;
mod volume_lock;

use anyhow::Result;
use common::{init_logging, Telemetry, TelemetryEvent};
use config::Config;
use health_server::AppState;
use std::sync::Arc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    let _guard = init_logging("mongo-wrapper");

    // mongod flags handed to this process: the image's CMD, or a start
    // command written for the official image that the entrypoint shim routed
    // here (see passthrough.rs). Read before Config is frozen: a `--port` or
    // `--dbpath` in there is the mongod the wrapper must supervise.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config = Config::from_env()?;
    if let Some(port) = passthrough::passthrough_port(&args) {
        info!(port, "mongod port taken from the passthrough args");
        config.mongo_port = port;
    }
    if let Some(dbpath) = passthrough::passthrough_dbpath(&args) {
        info!(%dbpath, "mongod dbpath taken from the passthrough args");
        config.data_dir = dbpath;
    }
    let config = Arc::new(config);
    let telemetry =
        Arc::new(tokio::task::spawn_blocking(|| Telemetry::from_env("mongo-ha")).await?);

    // At most one container runs against this dataset at a time: wait for a
    // previous container's supervisor to release the volume before anything
    // below touches the data directory (see volume_lock). Fail-stop on
    // timeout — the restart policy retries the boot. A lock file that cannot
    // be opened keeps the documented fail-open boot, but the lost overlap
    // protection is reported, not just warned.
    match volume_lock::acquire_volume_runtime_lock(&config.data_dir)? {
        volume_lock::VolumeLockOutcome::Held => {}
        volume_lock::VolumeLockOutcome::FailedOpen => {
            let error = format!(
                "could not open the runtime lock file under {}; booting WITHOUT the volume \
                 lock — if a previous container is still alive on this volume, two mongod \
                 engines may now touch the same dbpath",
                config.data_dir
            );
            tracing::error!("{error}");
            telemetry.send_once(TelemetryEvent::ComponentError {
                component: "volume-lock".to_string(),
                error,
                context: "startup".to_string(),
            });
        }
    }

    info!(
        mongo_port = config.mongo_port,
        health_port = config.health_port,
        rs_enabled = config.rs_enabled(),
        rs_name = %config.rs_name,
        node = %config.node_id(),
        "starting mongo-wrapper"
    );

    // Decided before anything spawns: a data dir that already holds a mongod
    // dataset is an adopted volume (or a returning member) and outranks fresh
    // nodes in the initiate tie-break — unless this wrapper recorded that the
    // volume started empty under HA and has joined no set since (see
    // rs::has_data_at_boot). Asking the running server instead is impossible
    // on a not-yet-initiated replica set member (reads refused).
    let datadir_initialized = config.datadir_is_initialized();
    let has_data = rs::has_data_at_boot(&config.data_dir, datadir_initialized, config.rs_enabled());
    info!(datadir_initialized, has_data, "data directory inspected");

    // Credentials for this boot: the volume's pin outranks the environment
    // (see auth_pin.rs). A node with no pin that finds a live set among its
    // peers adopts that set's keyfile instead of deriving its own.
    if config.rs_enabled() {
        credentials::reconcile_keyfile_at_boot(&config).await?;
    }
    let pin = auth_pin::read_pin(&config.data_dir);
    if pin.is_none()
        && std::path::Path::new(&config.data_dir)
            .join(auth_pin::PIN_FILE)
            .exists()
    {
        warn!("credential pin exists but does not parse; running on the environment's values");
    }
    let live_set_keyfile =
        if config.rs_enabled() && pin.as_ref().is_none_or(|p| p.keyfile.is_none()) {
            rs::discover_live_set_keyfile(&config).await
        } else {
            None
        };
    let creds = auth_pin::resolve_boot_credentials(
        pin.as_ref(),
        &config.mongo_root_password,
        config
            .rs_enabled()
            .then_some(config.rs_key.as_deref())
            .flatten(),
        live_set_keyfile.as_deref(),
    );
    if creds.keyfile_drifted {
        // Nothing judges a keyfile again after boot, so this is the notice.
        warn!(
            "The current password in MONGO_INITDB_ROOT_PASSWORD or RS_KEY doesn't match the \
             database's. This node keeps using the database's current credentials. Regenerate \
             the password from the database's Credentials tab."
        );
    } else if creds.env_drifted {
        // Not a finding yet: a regenerated password arrives exactly like
        // this. The resolver probes both against mongod and reports only a
        // refusal (see auth_pin::resolver).
        info!(
            "MONGO_INITDB_ROOT_PASSWORD differs from the password this volume last ran with; \
             checking both against the database"
        );
    }

    let mongo = mongo::Mongo::connect_local(
        config.mongo_port,
        &config.mongo_root_username,
        &creds.password,
    );

    // Flags this wrapper owns, ahead of any CLI args passed through. The
    // upstream entrypoint strips --replSet/--keyFile/--auth for its one-time
    // init server and restores them for the real one.
    let mut flags: Vec<String> = vec![
        "--bind_ip_all".to_string(),
        // Railway's private network is IPv6-only; without this mongod binds
        // IPv4 only and no peer can reach it.
        "--ipv6".to_string(),
        "--port".to_string(),
        config.mongo_port.to_string(),
    ];
    if config.data_dir != "/data/db" {
        flags.push("--dbpath".to_string());
        flags.push(config.data_dir.clone());
    }
    // MONGO_INITDB_ROOT_USERNAME/PASSWORD reach docker-entrypoint.sh through
    // the inherited process environment, not as CLI args. Own flags the args
    // already set are dropped here — mongod refuses a repeated option.
    let mut flags = passthrough::merge_own_flags(&flags, &args);

    // Shared by both modes: the health server's mutating route is gated the
    // same way whether or not a set is running.
    let health_api_guard: health_auth::Guard = Arc::new(config.health_api_credential());
    if health_api_guard.is_some() {
        info!("HEALTH_API_PASSWORD set: POST /switchover requires HTTP Basic auth");
    }

    if config.rs_enabled() {
        let keyfile = creds
            .keyfile
            .clone()
            .expect("HA mode always resolves a keyfile (RS_KEY is validated in Config::from_env)");
        keyfile::write_keyfile_content(&config.keyfile_path, &keyfile)?;
        credentials::set_loaded_keyfile(keyfile.clone());
        // The wrapper's record that this data dir runs as a set member — what
        // a later standalone boot (a revert) keys its oplog replay on (see
        // standalone_recovery.rs). Before mongod spawns, so it is there
        // however that mongod ends.
        if let Err(e) = standalone_recovery::mark_replset_boot(&config.data_dir, &config.rs_name) {
            warn!(
                error = %format!("{e:#}"),
                "could not record the replica set boot on the volume; a later standalone boot \
                 falls back to the credential pin to decide the oplog replay"
            );
        }
        flags.extend([
            "--replSet".to_string(),
            config.rs_name.clone(),
            "--keyFile".to_string(),
            config.keyfile_path.clone(),
        ]);

        tokio::spawn(health_server::run_health_server_supervised(
            config.health_port,
            Arc::new(AppState {
                mongo: mongo.clone(),
                config: config.clone(),
                standalone: false,
                keyfile: Some(Arc::new(keyfile)),
                has_data,
            }),
            health_api_guard.clone(),
            telemetry.clone(),
        ));
        tokio::spawn(rs::orchestrate(
            config.clone(),
            mongo.clone(),
            telemetry.clone(),
            has_data,
        ));
    } else {
        info!("RS_SEEDS not set (or RS_ENABLED=false) — standalone passthrough mode");
        // A volume that ran as a set member replays its oplog first (see
        // standalone_recovery.rs); the real standalone mongod below then
        // opens a data dir that already holds every write the set took.
        let marker = standalone_recovery::replset_marker_present(&config.data_dir);
        if !has_data {
            // Nothing was ever written under --replSet: a record left by an
            // HA boot that died before initializing the data dir is void.
            standalone_recovery::clear_replset_marker(&config.data_dir);
        } else if standalone_recovery::replay_needed(has_data, marker, pin.as_ref()) {
            match standalone_recovery::replay_oplog_as_standalone(&config, &args).await {
                Ok(outcome) => {
                    info!(?outcome, "starting the standalone mongod");
                    standalone_recovery::clear_replset_marker(&config.data_dir);
                }
                Err(e) => {
                    // Fail-stop with the data dir untouched: the log carries
                    // the fix, the restart policy retries the boot.
                    let error = format!("{e:#}");
                    tracing::error!("{error}");
                    telemetry.send_once(TelemetryEvent::ComponentError {
                        component: "mongo-wrapper".to_string(),
                        error,
                        context: "standalone-recovery".to_string(),
                    });
                    std::process::exit(standalone_recovery::RECOVERY_FAIL_EXIT_CODE);
                }
            }
        }
        tokio::spawn(health_server::run_health_server_supervised(
            config.health_port,
            Arc::new(AppState {
                mongo: mongo.clone(),
                config: config.clone(),
                standalone: true,
                keyfile: None,
                has_data,
            }),
            health_api_guard.clone(),
            telemetry.clone(),
        ));
        tokio::spawn(rs::standalone_duties(
            config.clone(),
            mongo.clone(),
            telemetry.clone(),
        ));
    }

    // Keeps featureCompatibilityVersion at the running release, both modes
    // (see fcv.rs): the image finishes the version move a deploy started.
    tokio::spawn(fcv::reconcile(
        config.clone(),
        mongo.clone(),
        telemetry.clone(),
    ));

    // A member that missed a rotation asks the set until it rejoins on the
    // new credentials (see rotated_password).
    if config.rs_enabled() {
        tokio::spawn(rotated_password::adopt_rotated_password(
            config.clone(),
            mongo.clone(),
        ));
    }

    // Proves the boot credentials against the live server, writes the pin,
    // and follows a properly rotated password (see auth_pin::resolver).
    tokio::spawn(auth_pin::resolver(
        config.data_dir.clone(),
        config.mongo_root_password.clone(),
        creds.clone(),
        mongo.clone(),
        telemetry.clone(),
    ));

    // A restored local replica-set config is validated only once at startup.
    // If our private name still resolves to an old container (or NXDOMAIN),
    // mongod rejects its own member identity and cannot elect a primary.
    // Keep the health server available while registration catches up.
    if config.rs_enabled() && datadir_initialized {
        startup_dns::wait_for_local_address(&config.private_domain).await?;
    }
    let child = process_manager::spawn_mongod(&flags, &args).await?;

    // HA mode: hand the primary role off before mongod is signaled, so a
    // planned shutdown is a step-down with catch-up, not a detection-timeout
    // failover.
    let demote = config.rs_enabled().then(|| demote_on_shutdown::DemoteCtx {
        mongo: mongo.clone(),
        deadline_ms: config.demote_timeout_ms,
    });

    process_manager::supervise(child, demote, config, flags, args).await
}
