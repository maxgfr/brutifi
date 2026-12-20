/*!
 * Application state and JSON storage.
 */

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{fchown, MetadataExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::screens::{CrackEngine, CrackMethod};
use brutifi::WifiNetwork;

fn state_dir() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".brutifi"))
}

pub fn load_persisted_state() -> io::Result<Option<PersistedState>> {
    read_state(&state_dir()?)
}

fn read_state(dir: &Path) -> io::Result<Option<PersistedState>> {
    match fs::read(dir.join("state.json")) {
        Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn save_persisted_state(state: &PersistedState) -> io::Result<()> {
    write_state(&state_dir()?, state)
}

fn write_state(dir: &Path, state: &impl Serialize) -> io::Result<()> {
    let data = serde_json::to_vec_pretty(state)?;
    fs::create_dir_all(dir)?;
    let path = dir.join("state.json");
    // Keep the previous file intact until a complete replacement is ready.
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&data)?;
    if crate::is_root() {
        // An elevated launch can share the user's preferences directory.
        let owner = fs::metadata(dir)?.uid();
        fchown(tmp.as_file(), Some(owner), None)?;
    }
    tmp.persist(path)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedState {
    pub version: u32,
    pub scan: PersistedScanState,
    pub capture: PersistedCaptureState,
    pub crack: PersistedCrackState,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedScanState {
    pub networks: Vec<WifiNetwork>,
    pub selected_network: Option<usize>,
    pub selected_interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedCaptureState {
    pub target_network: Option<WifiNetwork>,
    pub output_file: String,
    pub handshake_complete: bool,
    pub packets_captured: u64,
    pub last_saved_capture_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedCrackState {
    pub handshake_path: String,
    pub ssid: String,
    pub engine: CrackEngine,
    pub method: CrackMethod,
    pub min_digits: String,
    pub max_digits: String,
    pub wordlist_path: String,
    pub threads: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_load_is_read_only_and_invalid_json_is_reported() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".brutifi");
        assert!(read_state(&dir).unwrap().is_none());
        assert!(!dir.exists());
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("state.json"), b"{").unwrap();
        assert!(read_state(&dir).is_err());
    }

    #[test]
    fn saving_replaces_the_file_without_truncating_existing_readers() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".brutifi");
        let mut state = PersistedState::default();
        write_state(&dir, &state).unwrap();
        let path = dir.join("state.json");
        let previous = fs::File::open(&path).unwrap();

        state.scan.selected_interface = "Café-東京".into();
        write_state(&dir, &state).unwrap();
        let old: PersistedState = serde_json::from_reader(previous).unwrap();
        assert!(old.scan.selected_interface.is_empty());
        let current = read_state(&dir).unwrap().unwrap();
        assert_eq!(current.scan.selected_interface, "Café-東京");
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o077, 0);
    }

    #[test]
    fn failed_serialization_preserves_previous_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, "original").unwrap();
        // JSON object keys cannot be tuples.
        let invalid = std::collections::BTreeMap::from([((1, 2), 3)]);
        assert!(write_state(dir.path(), &invalid).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "original");
    }

    #[test]
    fn invalid_directory_is_reported_on_save() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".brutifi");
        fs::write(&dir, "existing file").unwrap();
        assert!(write_state(&dir, &PersistedState::default()).is_err());
        assert_eq!(fs::read_to_string(dir).unwrap(), "existing file");
    }
}
