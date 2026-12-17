//! Credential pin: the root password and the keyfile this volume actually
//! runs with, persisted on the volume, so an edit of the environment can
//! never silently lock the wrapper out of its own mongod or split the set.
//!
//! ## The two couplings this breaks
//! - The wrapper authenticates its own admin commands with
//!   `MONGO_INITDB_ROOT_PASSWORD`. That variable only ever *initializes* the
//!   root user (on an empty data dir); editing it later changes nothing in
//!   mongod, so from the next boot on the wrapper would be knocking with the
//!   wrong password — `/role` 503 everywhere, no orchestration — while mongod
//!   is perfectly healthy. mysql-ha closed the same hole with its password
//!   pin; this is the MongoDB port.
//! - The keyfile is derived from `RS_KEY`, which the template stamps as a
//!   reference to that same password. A re-derived keyfile on one member and
//!   not the others means members refuse each other's heartbeats: a redeploy
//!   after a password edit would take the set apart one node at a time.
//!
//! ## Rules
//! - The pin is written once the environment's password has been PROVEN
//!   against the live mongod (fresh volume: the entrypoint just created the
//!   root user with it; adopted volume: it is the account the standalone ran
//!   with). Never pinned unproven.
//! - On boot, a pin outranks the environment for BOTH values. Disagreement is
//!   logged loudly and reported, once per boot.
//! - The resolver keeps probing the environment's password while it
//!   disagrees with the pin. The moment it authenticates — the user rotated
//!   the stored user properly, then updated the variable — the pin adopts it.
//!   The keyfile changes only through the coordinated two-pass rotation
//!   protocol, or after proving a disjoint live peer key during recovery.
//! - A node with no pin (fresh volume, first HA boot) that finds a live set
//!   among its peers adopts THAT set's keyfile over `/rs/keyfile` (proving
//!   the root password to the peer) instead of deriving its own — so a
//!   scale-up or a wiped-volume rejoin after a password edit still joins.

use crate::keyfile::derive_keyfile_content;
use crate::mongo::{Mongo, PasswordProbe};
use anyhow::{Context, Result};
use common::{Telemetry, TelemetryEvent};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, warn};

pub const PIN_FILE: &str = ".railway-mongo-auth-pin";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthPin {
    /// The root password mongod actually enforces.
    pub password: String,
    /// The keyfile content every member of this node's set shares. None on a
    /// volume that has only ever run standalone, or that was reverted to
    /// standalone: a standalone boot retires the pinned keyfile once its
    /// password is proven (see `resolve_boot_credentials`), so a keyfile in
    /// the pin always means "the last proven boot ran as a set member".
    #[serde(default)]
    pub keyfile: Option<String>,
}

fn pin_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(PIN_FILE)
}

/// The pin on this volume, if it holds one that parses. A torn or garbage
/// file reads as absent (warned by the caller): the environment then applies,
/// which is exactly the pre-pin behavior, and the next proof rewrites it.
pub fn read_pin(data_dir: &str) -> Option<AuthPin> {
    let raw = fs::read_to_string(pin_path(data_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Persist the pin atomically (temp file + rename), owner-only readable from
/// its first byte: the temp file is born 0600 (see open_private), the body is
/// written and synced, then the file is renamed into place. Serialized so a
/// password reconciliation cannot clobber a concurrent keyfile pin write.
static PIN_WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn write_pin(data_dir: &str, pin: &AuthPin) -> Result<()> {
    let _guard = PIN_WRITE.lock().unwrap();
    write_pin_unlocked(data_dir, pin)
}

/// Password reconciliation must never overwrite a coordinated keyfile change
/// with the credentials captured when this process booted.
pub fn write_password_pin(
    data_dir: &str,
    password: &str,
    fallback_key: Option<String>,
) -> Result<()> {
    let _guard = PIN_WRITE.lock().unwrap();
    let keyfile = read_pin(data_dir)
        .and_then(|pin| pin.keyfile)
        .or(fallback_key);
    write_pin_unlocked(
        data_dir,
        &AuthPin {
            password: password.into(),
            keyfile,
        },
    )
}

/// The resolver's write-back of the credentials this boot proved. A set
/// member's goes through `write_password_pin`, so a keyfile a coordinated
/// rotation pinned meanwhile survives it. A standalone boot resolved no
/// keyfile (`resolve_boot_credentials`) and no rotation can pin one under
/// it: the pin is written as resolved, which drops the keyfile left by the
/// volume's set-member life. Keeping it there would send every later boot of
/// a reverted volume through the oplog replay again
/// (standalone_recovery::replay_needed).
fn write_proven_pin(data_dir: &str, password: &str, boot_keyfile: &Option<String>) -> Result<()> {
    match boot_keyfile {
        Some(_) => write_password_pin(data_dir, password, boot_keyfile.clone()),
        None => write_pin(
            data_dir,
            &AuthPin {
                password: password.into(),
                keyfile: None,
            },
        ),
    }
}

fn write_pin_unlocked(data_dir: &str, pin: &AuthPin) -> Result<()> {
    let body = serde_json::to_string(pin).context("serializing the auth pin")?;
    write_private(data_dir, PIN_FILE, &body)
}

/// A file on the volume, replaced atomically and owner-only readable.
pub(crate) fn write_private(data_dir: &str, name: &str, body: &str) -> Result<()> {
    use std::io::Write;

    let path = Path::new(data_dir).join(name);
    let tmp = path.with_extension("tmp");
    let mut file = open_private(&tmp)?;
    file.write_all(body.as_bytes())
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, &path).with_context(|| format!("renaming into {}", path.display()))?;
    fs::File::open(data_dir)?.sync_all()?;
    Ok(())
}

/// Create (or truncate) `path` for writing, mode 0600 from the moment it
/// exists. `fs::write` would create it with the umask's default — 0644 under
/// the usual 022 — and a chmod afterwards leaves a window in which the root
/// password sits world-readable on the volume. `mode` applies only on
/// creation, so a temp file left behind by an interrupted earlier attempt has
/// its bits reset explicitly while it is still empty.
fn open_private(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod {}", path.display()))?;
    Ok(file)
}

/// What this boot should run with, resolved from the pin and the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootCredentials {
    pub password: String,
    /// None in standalone mode (no RS_KEY, nothing to derive from).
    pub keyfile: Option<String>,
    /// True when the environment disagrees with the pin on either value.
    pub env_drifted: bool,
    /// True when it is the keyfile that disagrees. Nothing re-judges a
    /// keyfile after boot, so the caller warns about this one itself; a
    /// password that disagrees is judged by the resolver against the live
    /// server before anything is said (it may simply have been regenerated).
    pub keyfile_drifted: bool,
}

/// Resolve the credentials for this boot.
///
/// `pin` — what the volume remembers (None on a fresh volume or first HA
/// boot). `env_password` / `env_rs_key` — the environment; `env_rs_key` is
/// None on a standalone boot (no `--keyFile`), and a standalone boot resolves
/// NO keyfile even from a pin: the pinned keyfile is a record of the volume's
/// HA life, and the resolver writing this boot's credentials back retires it.
/// That is what keeps the oplog replay of a revert (standalone_recovery.rs)
/// to once per revert on a volume from an image without the boot marker, and
/// on re-conversion the node resolves its keyfile like a fresh one — from the
/// live set if a peer holds one, else from `RS_KEY`. `live_set_keyfile` — a
/// keyfile fetched from a peer that already holds a set, when this node has
/// no pinned keyfile (see the module doc); ignored when a pin carries one,
/// because a pinned member IS one of the set's holders.
pub fn resolve_boot_credentials(
    pin: Option<&AuthPin>,
    env_password: &str,
    env_rs_key: Option<&str>,
    live_set_keyfile: Option<&str>,
) -> BootCredentials {
    let env_keyfile = env_rs_key.map(derive_keyfile_content);
    match pin {
        Some(pin) => {
            // A pinned keyfile outranks the environment; a pin with no
            // keyfile (standalone history) resolves the keyfile like a fresh
            // node would. A standalone boot (no RS_KEY) carries no keyfile at
            // all, whatever the pin says: re-pinning without it is how the
            // volume records that its set-member life is over.
            let keyfile = if env_rs_key.is_none() {
                None
            } else {
                pin.keyfile
                    .clone()
                    .or_else(|| live_set_keyfile.map(str::to_string))
                    .or_else(|| env_keyfile.clone())
            };
            let keyfile_drifted = matches!(
                (&pin.keyfile, &env_keyfile),
                (Some(pinned), Some(env)) if pinned != env
            );
            BootCredentials {
                env_drifted: pin.password != env_password || keyfile_drifted,
                keyfile_drifted,
                password: pin.password.clone(),
                keyfile,
            }
        }
        None => BootCredentials {
            password: env_password.to_string(),
            keyfile: live_set_keyfile.map(str::to_string).or(env_keyfile),
            env_drifted: false,
            keyfile_drifted: false,
        },
    }
}

/// How often the resolver re-probes while something is still unproven or
/// the environment still disagrees with the pin.
const RESOLVE_INTERVAL: Duration = Duration::from_secs(30);

/// Prove the boot credentials against the live mongod and keep the pin
/// truthful for the rest of the process:
///
/// 1. The active password (the pin's, or the environment's on a fresh
///    volume) is probed until mongod answers; on `Works` the pin is written
///    (password + this boot's keyfile) if it does not already say so.
/// 2. While the environment's password differs from the active one, it is
///    probed too. `Works` means the user rotated the stored user and then
///    updated the variable: the pool swaps to it and the pin adopts it.
///    `AccessDenied` is the ordinary "variable edited, user not rotated"
///    drift: warned once, and the pinned password stays in force.
/// 3. Nothing is reported before both answers are in (see `alarm_for`): a
///    regenerated password reaches this node as a new variable while the pin
///    still holds the previous one, so a refused pin alone is not a finding.
///    A refusal that came from the init server is not an answer at all (see
///    `verdict_of`).
///
/// Returns once the pin is proven and nothing disagrees — an edit made after
/// that reaches a NEW process (the redeploy), which starts its own resolver.
/// docker-entrypoint.sh's first-boot init server: it runs without `--auth`
/// and before the root user exists, so every credential probe against it
/// answers AccessDenied — a verdict about nothing. Its pid file lives exactly
/// as long as it does (`rm -f "$pidfile"` follows the `--shutdown`), so the
/// resolver waits it out instead of reporting a drift that never happened.
const INIT_SERVER_PID_FILE: &str = "docker-entrypoint-temp-mongod.pid";

fn init_server_running_in(tmp: &std::path::Path) -> bool {
    tmp.join(INIT_SERVER_PID_FILE).exists()
}

fn init_server_running() -> bool {
    let tmp = std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into());
    init_server_running_in(std::path::Path::new(&tmp))
}

/// How often the resolver looks again while the init server is still up.
const INIT_SERVER_POLL: Duration = Duration::from_secs(2);

/// What one probe says about one password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Works,
    Refused,
    /// mongod could not judge it: not up yet, or the answer came from the
    /// init server.
    Unknown,
}

/// Read a probe's answer, given whether the init server is up once the
/// answer is in. The check at the top of the resolver's loop is not enough
/// on its own: a probe started before the init server exists waits for a
/// server to appear (server selection) and is answered by the init server
/// when it does, which refuses every password because the root user is not
/// created yet. The init server outlives that answer (it still has the user
/// to create and its shutdown to run), so its pid file is still there.
fn verdict_of(probe: PasswordProbe, init_server_running: bool) -> Verdict {
    match probe {
        PasswordProbe::Works => Verdict::Works,
        PasswordProbe::AccessDenied if init_server_running => {
            debug!("the refusal came from docker-entrypoint's init server; not a verdict");
            Verdict::Unknown
        }
        PasswordProbe::AccessDenied => Verdict::Refused,
        PasswordProbe::NotReady(reason) => {
            debug!(%reason, "mongod cannot judge the password yet");
            Verdict::Unknown
        }
    }
}

/// What a round of probing gives the operator to act on.
#[derive(Debug, PartialEq, Eq)]
enum Alarm {
    None,
    /// The password this node runs on is refused and the environment holds
    /// no other that works.
    NoKnownPassword,
    /// The environment's password is refused; the active one stays in force.
    EnvironmentDrift,
}

/// `active` is the verdict on the password this node runs on (the pin's, or
/// the environment's on a fresh volume); `env` the verdict on the
/// environment's password when it is a different string.
fn alarm_for(active: Verdict, env: Option<Verdict>) -> Alarm {
    match (active, env) {
        (Verdict::Refused, None | Some(Verdict::Refused)) => Alarm::NoKnownPassword,
        // Refused, but the environment's password works (it is adopted) or
        // is still to be judged: no finding yet.
        (Verdict::Refused, Some(_)) => Alarm::None,
        (_, Some(Verdict::Refused)) => Alarm::EnvironmentDrift,
        _ => Alarm::None,
    }
}

pub async fn resolver(
    data_dir: String,
    env_password: String,
    boot: BootCredentials,
    mongo: Mongo,
    telemetry: Arc<Telemetry>,
) {
    let mut active = boot.password.clone();
    let mut proven = false;
    let mut drift_reported = false;
    loop {
        if init_server_running() {
            debug!(
                "docker-entrypoint's init server is still up; not judging credentials against it"
            );
            tokio::time::sleep(INIT_SERVER_POLL).await;
            continue;
        }
        if let Some(pending) = crate::credentials::pending_password(&data_dir) {
            if pending != active
                && matches!(
                    mongo.probe_local_password(&pending).await,
                    PasswordProbe::Works
                )
            {
                mongo.swap_password(&pending).await;
                active = pending;
                proven = false;
            }
        }
        let active_verdict = if proven {
            Verdict::Works
        } else {
            verdict_of(
                mongo.probe_local_password(&active).await,
                init_server_running(),
            )
        };
        if !proven && active_verdict == Verdict::Works {
            proven = true;
            let pin = AuthPin {
                password: active.clone(),
                keyfile: boot.keyfile.clone(),
            };
            if read_pin(&data_dir).as_ref() != Some(&pin) {
                match write_proven_pin(&data_dir, &pin.password, &pin.keyfile) {
                    Ok(()) => info!("credential pin written"),
                    Err(e) => {
                        error!(error = %format!("{e:#}"), "could not write the credential pin")
                    }
                }
            }
        }

        let env_verdict = if env_password != active {
            Some(verdict_of(
                mongo.probe_local_password(&env_password).await,
                init_server_running(),
            ))
        } else {
            None
        };
        if env_verdict == Some(Verdict::Works) {
            info!("MONGO_INITDB_ROOT_PASSWORD authenticates: the stored user was rotated; adopting it");
            mongo.swap_password(&env_password).await;
            active = env_password.clone();
            proven = true;
            drift_reported = false;
            let pin = AuthPin {
                password: active.clone(),
                keyfile: boot.keyfile.clone(),
            };
            if let Err(e) = write_proven_pin(&data_dir, &pin.password, &pin.keyfile) {
                error!(error = %format!("{e:#}"), "could not update the credential pin");
            }
        } else if !drift_reported {
            // Loud once, and keep probing: a proper rotation shows up as the
            // environment's password authenticating on a later round.
            match alarm_for(active_verdict, env_verdict) {
                Alarm::NoKnownPassword => {
                    drift_reported = true;
                    let error = "No known root password works. Regenerate the password from the database's Credentials tab."
                        .to_string();
                    error!("{error}");
                    telemetry.send(TelemetryEvent::ComponentError {
                        component: "mongo-wrapper".to_string(),
                        error,
                        context: "credential-pin".to_string(),
                    });
                }
                Alarm::EnvironmentDrift => {
                    drift_reported = true;
                    let error = "The current password in MONGO_INITDB_ROOT_PASSWORD doesn't match the database's. This node keeps using the database's current password. Regenerate the password from the database's Credentials tab."
                        .to_string();
                    warn!("{error}");
                    telemetry.send(TelemetryEvent::ComponentError {
                        component: "mongo-wrapper".to_string(),
                        error,
                        context: "credential-drift".to_string(),
                    });
                }
                Alarm::None => {}
            }
        }

        if proven && env_password == active {
            return;
        }
        // A round that ran into the init server learned nothing: look again
        // as soon as it is gone, not a whole interval later.
        if init_server_running() {
            continue;
        }

        tokio::time::sleep(RESOLVE_INTERVAL).await;
    }
}

/// Peer operations must use the same live credential as the local pool.
/// A member that missed a rotation presents the password the set proved it
/// runs with (see rotated_password).
pub fn active_password(config: &crate::config::Config) -> String {
    let pin = read_pin(&config.data_dir).map(|p| p.password);
    crate::rotated_password::adopted_over_pin(pin.as_deref())
        .or(pin)
        .unwrap_or_else(|| config.mongo_root_password.clone())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_init_servers_pid_file_is_the_wait_signal() {
        let dir = std::env::temp_dir().join(format!(
            "mongo-ha-auth-pin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!super::init_server_running_in(&dir));
        std::fs::write(dir.join(super::INIT_SERVER_PID_FILE), "42\n").unwrap();
        assert!(super::init_server_running_in(&dir));
        std::fs::remove_file(dir.join(super::INIT_SERVER_PID_FILE)).unwrap();
        assert!(!super::init_server_running_in(&dir));
        let _ = std::fs::remove_dir(&dir);
    }

    use super::*;

    #[test]
    fn a_refusal_from_the_init_server_is_not_a_verdict() {
        // The probe that waited for a server and got the init server: the
        // pid file is there when the refusal comes back.
        assert_eq!(
            verdict_of(PasswordProbe::AccessDenied, true),
            Verdict::Unknown
        );
        // The same refusal from the final server counts.
        assert_eq!(
            verdict_of(PasswordProbe::AccessDenied, false),
            Verdict::Refused
        );
        // The init server accepts the password once the entrypoint created
        // the user with it; that proof is as good as the final server's.
        assert_eq!(verdict_of(PasswordProbe::Works, true), Verdict::Works);
        assert_eq!(verdict_of(PasswordProbe::Works, false), Verdict::Works);
        assert_eq!(
            verdict_of(PasswordProbe::NotReady("connection refused".into()), false),
            Verdict::Unknown
        );
    }

    #[test]
    fn nothing_is_reported_until_both_passwords_were_judged() {
        use Verdict::*;
        // A regenerated password: the pin still holds the previous one and
        // is refused, the environment's works and is adopted. No finding.
        assert_eq!(alarm_for(Refused, Some(Works)), Alarm::None);
        // The pin is refused and mongod has not judged the environment's
        // password yet: wait for the next round instead of guessing.
        assert_eq!(alarm_for(Refused, Some(Unknown)), Alarm::None);
        // Refused, and the environment holds the same string: nothing left.
        assert_eq!(alarm_for(Refused, None), Alarm::NoKnownPassword);
        // Refused, and the environment's password is refused too.
        assert_eq!(alarm_for(Refused, Some(Refused)), Alarm::NoKnownPassword);
        // The ordinary drift: the variable was edited, the user was not.
        assert_eq!(alarm_for(Works, Some(Refused)), Alarm::EnvironmentDrift);
        assert_eq!(alarm_for(Unknown, Some(Refused)), Alarm::EnvironmentDrift);
        // Nothing judged yet, or everything fine.
        assert_eq!(alarm_for(Unknown, None), Alarm::None);
        assert_eq!(alarm_for(Unknown, Some(Unknown)), Alarm::None);
        assert_eq!(alarm_for(Works, None), Alarm::None);
        assert_eq!(alarm_for(Works, Some(Unknown)), Alarm::None);
    }

    #[test]
    fn no_pin_derives_from_the_environment() {
        let c = resolve_boot_credentials(None, "pw", Some("key"), None);
        assert_eq!(c.password, "pw");
        assert_eq!(
            c.keyfile.as_deref(),
            Some(derive_keyfile_content("key").as_str())
        );
        assert!(!c.env_drifted);
        let standalone = resolve_boot_credentials(None, "pw", None, None);
        assert_eq!(standalone.keyfile, None);
    }

    #[test]
    fn no_pin_prefers_the_live_sets_keyfile() {
        let c = resolve_boot_credentials(None, "pw", Some("key"), Some("LIVEKEYFILE=="));
        assert_eq!(c.keyfile.as_deref(), Some("LIVEKEYFILE=="));
        assert_eq!(c.password, "pw");
    }

    #[test]
    fn a_pin_outranks_the_environment_and_flags_drift() {
        let pin = AuthPin {
            password: "old".into(),
            keyfile: Some(derive_keyfile_content("old")),
        };
        let same = resolve_boot_credentials(Some(&pin), "old", Some("old"), Some("ignored"));
        assert_eq!(same.password, "old");
        assert_eq!(same.keyfile, pin.keyfile);
        assert!(!same.env_drifted);

        let drifted = resolve_boot_credentials(Some(&pin), "new", Some("new"), None);
        assert_eq!(
            drifted.password, "old",
            "the pinned password keeps the wrapper in"
        );
        assert_eq!(
            drifted.keyfile, pin.keyfile,
            "the keyfile never follows the environment"
        );
        assert!(drifted.env_drifted);
        assert!(drifted.keyfile_drifted);
    }

    #[test]
    fn a_regenerated_standalone_password_is_drift_the_resolver_judges() {
        // Standalone: no keyfile, so the boot has nothing to warn about on
        // its own; whether "new" is a regenerated password or a hand edit is
        // for the resolver to find out against the server.
        let pin = AuthPin {
            password: "old".into(),
            keyfile: None,
        };
        let c = resolve_boot_credentials(Some(&pin), "new", None, None);
        assert_eq!(c.password, "old");
        assert!(c.env_drifted);
        assert!(!c.keyfile_drifted);
    }

    #[test]
    fn a_standalone_pin_resolves_the_keyfile_like_a_fresh_node() {
        // A volume that only ever ran standalone pins its password but no
        // keyfile; on its first HA boot (a conversion) the keyfile comes from
        // a live set if one exists, else from the environment — and that is
        // not drift.
        let pin = AuthPin {
            password: "pw".into(),
            keyfile: None,
        };
        let c = resolve_boot_credentials(Some(&pin), "pw", Some("key"), None);
        assert_eq!(
            c.keyfile.as_deref(),
            Some(derive_keyfile_content("key").as_str())
        );
        assert!(!c.env_drifted);
        let c = resolve_boot_credentials(Some(&pin), "pw", Some("key"), Some("LIVE=="));
        assert_eq!(c.keyfile.as_deref(), Some("LIVE=="));
    }

    #[test]
    fn a_standalone_boot_retires_the_pinned_keyfile() {
        // A reverted member boots without RS_KEY. The password stays pinned;
        // the keyfile is not carried into this boot's credentials, so the
        // resolver's write-back leaves a pin without one — the once-per-revert
        // latch for the oplog replay (standalone_recovery::replay_needed).
        let member = AuthPin {
            password: "pw".into(),
            keyfile: Some(derive_keyfile_content("key")),
        };
        let c = resolve_boot_credentials(Some(&member), "pw", None, None);
        assert_eq!(c.password, "pw");
        assert_eq!(c.keyfile, None, "a standalone boot pins no keyfile");
        assert!(!c.env_drifted, "retiring the keyfile is not drift");
        // An edited password on the same standalone boot is still drift.
        let drifted = resolve_boot_credentials(Some(&member), "new", None, None);
        assert_eq!(drifted.password, "pw");
        assert_eq!(drifted.keyfile, None);
        assert!(drifted.env_drifted);
        // The HA boot after that (a re-conversion) resolves like a fresh node.
        let retired = AuthPin {
            password: "pw".into(),
            keyfile: None,
        };
        let reconverted = resolve_boot_credentials(Some(&retired), "pw", Some("key"), None);
        assert_eq!(
            reconverted.keyfile.as_deref(),
            Some(derive_keyfile_content("key").as_str())
        );
    }

    #[test]
    fn the_write_back_drops_a_pinned_keyfile_only_on_a_standalone_boot() {
        let dir =
            std::env::temp_dir().join(format!("mongo-auth-pin-proven-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let member = AuthPin {
            password: "pw".into(),
            keyfile: Some("K==".into()),
        };

        // A reverted volume: the standalone boot resolved no keyfile, and the
        // pin on disk must end without one.
        write_pin(d, &member).unwrap();
        write_proven_pin(d, "pw", &None).unwrap();
        assert_eq!(
            read_pin(d),
            Some(AuthPin {
                password: "pw".into(),
                keyfile: None,
            })
        );

        // A set member: a keyfile pinned by a rotation after this process
        // booted outlives the write-back of the boot's own.
        write_pin(d, &member).unwrap();
        write_proven_pin(d, "new", &Some("BOOT==".into())).unwrap();
        assert_eq!(
            read_pin(d),
            Some(AuthPin {
                password: "new".into(),
                keyfile: Some("K==".into()),
            })
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pin_round_trips_through_the_volume_and_tolerates_garbage() {
        let dir = std::env::temp_dir().join(format!("mongo-auth-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        assert!(read_pin(d).is_none());
        let pin = AuthPin {
            password: "pw".into(),
            keyfile: Some("K==".into()),
        };
        write_pin(d, &pin).unwrap();
        assert_eq!(read_pin(d), Some(pin));
        let mode = fs::metadata(pin_path(d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::write(pin_path(d), "not json").unwrap();
        assert!(read_pin(d).is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_pin_is_private_from_its_first_byte_even_over_a_leftover_temp_file() {
        let dir = std::env::temp_dir().join(format!("mongo-auth-pin-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();

        // A fresh temp file is born owner-only, before a byte is written.
        let fresh = dir.join("fresh.tmp");
        let file = open_private(&fresh).unwrap();
        let mode = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "created with mode 0600, not the umask default");
        drop(file);

        // A torn earlier attempt left a world-readable temp file behind: it is
        // truncated and made private before the body goes in.
        let tmp = pin_path(d).with_extension("tmp");
        fs::write(&tmp, "stale").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
        let pin = AuthPin {
            password: "pw".into(),
            keyfile: None,
        };
        write_pin(d, &pin).unwrap();
        assert!(!tmp.exists(), "the temp file was renamed into place");
        let mode = fs::metadata(pin_path(d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(read_pin(d), Some(pin));
        fs::remove_dir_all(&dir).ok();
    }
}
