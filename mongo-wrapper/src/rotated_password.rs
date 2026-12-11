//! A member that was not running while the set rotated its password.
//!
//! The control plane rotates credentials on the members that are running. A
//! member whose container was down takes part in no step: its volume pins the
//! previous root password and keyfile, and it comes back with
//! MONGO_INITDB_ROOT_PASSWORD (and RS_KEY, a reference to it on the template)
//! already on the new password. The pin keeps it on the previous credentials,
//! which is right for an edited variable and wrong here: the set runs on the
//! new keyfile only and refuses the previous password.
//!
//! The set says which case it is. A live peer hands its keyfile only to a
//! caller that proves the root password against the peer's own mongod
//! (`/rs/keyfile`). When it accepts the variable's password, the set rotated
//! while this member was away: the member presents that password to the set
//! from then on (re-adding itself if it was pruned meanwhile) and restarts
//! mongod on the set's keyfile when it booted on another one. The new
//! password reaches the member's own users through replication; the
//! resolver in auth_pin then moves the pool and the pin to it. An edited
//! variable is refused by the set and changes nothing.
//!
//! The reverse case looks the same from inside: a member that took part in a
//! rotation keeps the previous password in its variable until its next
//! deploy, and its pin holds the new one. The only peer that still accepts
//! that variable is one that missed the rotation, and its keyfile is the one
//! the rotation retired. So the member records, when it rotates, that its
//! variable is the password the set left (`note_rotation`), and never offers
//! it as proof again.

use crate::auth_pin::{read_pin, write_pin, write_private};
use crate::config::Config;
use crate::credentials::{keys_overlap, loaded_keyfile, RESTART_MONGO};
use crate::mongo::{states, Mongo, RsStatus};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

/// The variable's password, once a live peer proved the set runs with it.
static ADOPTED: Mutex<Option<String>> = Mutex::new(None);
const SECONDARY: i32 = 2;
const ASK_INTERVAL: Duration = Duration::from_secs(10);
/// After no peer handed its keyfile out (none answered, or each refused the
/// variable's password). Only a member cut off from the set asks at all, so
/// an edited variable on a working member costs the set nothing.
const ASK_AGAIN: Duration = Duration::from_secs(30);

/// Holds the SHA-256 of the variable's password once this member took part
/// in a rotation away from it.
const RETIRED_VARIABLE_FILE: &str = ".railway-mongo-retired-variable";

fn digest(password: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(password.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Called by the rotation step that moves this member's pin to
/// `new_password`, with the password in this deployment's variable.
pub fn note_rotation(data_dir: &str, variable: &str, new_password: &str) -> anyhow::Result<()> {
    if variable == new_password {
        // Rotated back onto the variable: it speaks for the set again.
        return match std::fs::remove_file(Path::new(data_dir).join(RETIRED_VARIABLE_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    write_private(data_dir, RETIRED_VARIABLE_FILE, &digest(variable))
}

/// Whether this member itself rotated away from the variable's password.
pub fn variable_is_retired(data_dir: &str, variable: &str) -> bool {
    std::fs::read_to_string(Path::new(data_dir).join(RETIRED_VARIABLE_FILE))
        .is_ok_and(|recorded| recorded.trim() == digest(variable))
}

/// Whether mongod still has to restart to run on the keyfile recorded for
/// it. The supervisor drops a restart request when mongod cannot hand off
/// (it answers nothing yet), so the request is repeated until this is false.
fn restart_owed(pinned: Option<&str>, loaded: Option<&str>) -> bool {
    match (pinned, loaded) {
        (Some(pinned), Some(loaded)) => !keys_overlap(loaded, pinned),
        _ => false,
    }
}

/// The password this member presents to the set when the set proved it
/// rotated while the member was away; `None` otherwise.
pub fn adopted() -> Option<String> {
    ADOPTED.lock().unwrap().clone()
}

/// The adopted password while the pin still holds another one. Once the pin
/// reaches it (the resolver followed the replicated users), the pin speaks
/// for the member again, so a later rotation that moves the pin is followed.
pub fn adopted_over_pin(pin_password: Option<&str>) -> Option<String> {
    let mut adopted = ADOPTED.lock().unwrap();
    if adopted.is_some() && adopted.as_deref() == pin_password {
        *adopted = None;
    }
    adopted.clone()
}

/// Record that a live peer accepted the variable's password (the boot's
/// keyfile reconciliation found it so).
pub fn note_adopted(password: &str) {
    let mut adopted = ADOPTED.lock().unwrap();
    if adopted.as_deref() != Some(password) {
        info!(
            "a live member accepts the password in MONGO_INITDB_ROOT_PASSWORD: the set rotated \
             while this member was away. Presenting the new password to the set"
        );
        *adopted = Some(password.to_string());
    }
}

/// Whether this member works with the set as it is: it is a healthy
/// PRIMARY or SECONDARY and sees a healthy primary.
fn in_a_working_set(status: &RsStatus) -> bool {
    let RsStatus::Active {
        my_state, members, ..
    } = status
    else {
        return false;
    };
    matches!(*my_state, states::PRIMARY | SECONDARY)
        && members
            .iter()
            .any(|m| m.state == states::PRIMARY && m.healthy)
}

/// Keeps asking the set while this member's pin differs from the variable,
/// no rotation is staged on it and it is cut off from the set. Started once
/// per boot in replica set mode.
pub async fn adopt_rotated_password(config: Arc<Config>, mongo: Mongo) {
    let variable = config.mongo_root_password.clone();
    let mut wait = ASK_INTERVAL;
    loop {
        tokio::time::sleep(wait).await;
        wait = ASK_INTERVAL;
        let Some(mut pin) = read_pin(&config.data_dir) else {
            continue;
        };
        if pin.password == variable {
            return;
        }
        if std::path::Path::new(&format!("{}/.railway_rotation", config.data_dir)).exists() {
            continue;
        }
        if variable_is_retired(&config.data_dir, &variable) {
            return;
        }
        if adopted().as_deref() == Some(variable.as_str()) {
            if restart_owed(pin.keyfile.as_deref(), loaded_keyfile().as_deref()) {
                RESTART_MONGO.notify_one();
                continue;
            }
            return;
        }
        if mongo
            .rs_status()
            .await
            .is_ok_and(|status| in_a_working_set(&status))
        {
            continue;
        }
        let Some(keyfile) =
            crate::rs::discover_live_set_keyfile_with_password(&config, &variable).await
        else {
            wait = ASK_AGAIN;
            continue;
        };
        note_adopted(&variable);
        if loaded_keyfile().is_some_and(|loaded| keys_overlap(&loaded, &keyfile)) {
            return;
        }
        pin.keyfile = Some(keyfile);
        if let Err(e) = write_pin(&config.data_dir, &pin) {
            warn!(error = %format!("{e:#}"), "could not record the set's keyfile; retrying");
            continue;
        }
        info!("restarting mongod on the set's keyfile");
        RESTART_MONGO.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mongo::RsMember;

    fn member(state: i32, healthy: bool, is_self: bool) -> RsMember {
        RsMember {
            id: 0,
            host: "h:27017".into(),
            state,
            state_str: String::new(),
            healthy,
            is_self,
            optime_secs: None,
        }
    }
    fn status(my_state: i32, members: Vec<RsMember>) -> RsStatus {
        RsStatus::Active {
            set_name: "rs0".into(),
            my_state,
            my_state_str: String::new(),
            members,
            voting_members: None,
        }
    }

    #[test]
    fn the_pin_speaks_again_once_it_reaches_the_adopted_password() {
        *ADOPTED.lock().unwrap() = Some("new".into());
        assert_eq!(adopted_over_pin(Some("old")).as_deref(), Some("new"));
        assert_eq!(adopted_over_pin(Some("new")), None);
        // A later rotation moves the pin; nothing stale outranks it.
        assert_eq!(adopted_over_pin(Some("newer")), None);
    }

    #[test]
    fn a_member_that_rotated_never_offers_its_variable_as_proof() {
        let dir = std::env::temp_dir().join(format!("mongo-retired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        // Away during the rotation: nothing recorded, the variable is proof.
        assert!(!variable_is_retired(d, "old"));
        // Took part in old -> new with "old" still in its variable.
        note_rotation(d, "old", "new").unwrap();
        assert!(variable_is_retired(d, "old"));
        // Its next deploy carries the new password; a later rotation it
        // misses (new -> newer) is adopted from the variable as before.
        assert!(!variable_is_retired(d, "new"));
        assert!(!variable_is_retired(d, "newer"));
        // The password itself is not on the volume a second time.
        let recorded = std::fs::read_to_string(dir.join(RETIRED_VARIABLE_FILE)).unwrap();
        assert!(!recorded.contains("old"));
        // A rotation back onto the variable makes it speak for the set again.
        note_rotation(d, "old", "old").unwrap();
        assert!(!variable_is_retired(d, "old"));
        note_rotation(d, "old", "old").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_restart_is_owed_until_mongod_runs_on_the_recorded_keyfile() {
        assert!(restart_owed(Some("K-set"), Some("K-previous")));
        assert!(!restart_owed(Some("K-set"), Some("K-set")));
        // A rolling pass in flight: the loaded file still carries the key.
        assert!(!restart_owed(
            Some("K-set"),
            Some(r#"["K-previous","K-set"]"#)
        ));
        assert!(!restart_owed(None, Some("K-previous")));
        assert!(!restart_owed(Some("K-set"), None));
    }

    #[test]
    fn only_a_member_cut_off_from_the_set_asks_about_its_credentials() {
        // A secondary that sees its primary works with what it holds: an
        // edited variable there is an edit.
        assert!(in_a_working_set(&status(
            SECONDARY,
            vec![
                member(SECONDARY, true, true),
                member(states::PRIMARY, true, false)
            ]
        )));
        // The member that came back on a keyfile the set no longer runs:
        // nothing it can reach is a primary.
        assert!(!in_a_working_set(&status(
            SECONDARY,
            vec![
                member(SECONDARY, true, true),
                member(states::PRIMARY, false, false)
            ]
        )));
        // REMOVED: pruned from the config while away.
        assert!(!in_a_working_set(&status(10, vec![])));
        assert!(!in_a_working_set(&RsStatus::NotAMember));
        assert!(!in_a_working_set(&RsStatus::NotInitialized));
    }
}
