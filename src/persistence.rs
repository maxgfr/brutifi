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

pub const STATE_VERSION: u32 = 1;

/// Only allow autosaves after loading a compatible file or on first launch.
pub struct StateStore {
    dir: PathBuf,
    pub save_failed: bool,
}

impl StateStore {
    pub fn open() -> io::Result<(Self, Option<PersistedState>)> {
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
        Self::open_in(PathBuf::from(home).join(".brutifi"))
    }

    fn open_in(dir: PathBuf) -> io::Result<(Self, Option<PersistedState>)> {
        let state = read_state(&dir)?;
        let store = Self {
            dir,
            save_failed: false,
        };
        Ok((store, state))
    }

    pub fn save(&mut self, state: &PersistedState) -> io::Result<()> {
        let result = write_state(&self.dir, state);
        self.save_failed = result.is_err();
        result
    }
}

fn read_state(dir: &Path) -> io::Result<Option<PersistedState>> {
    let data = match fs::read(dir.join("state.json")) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let state: PersistedState = serde_json::from_slice(&data)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid preferences file"))?;
    if state.version != STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("Unsupported preferences version {}", state.version),
        ));
    }
    Ok(Some(state))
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedState {
    pub version: u32,
    pub scan: PersistedScanState,
    pub capture: PersistedCaptureState,
    pub crack: PersistedCrackState,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            scan: PersistedScanState::default(),
            capture: PersistedCaptureState::default(),
            crack: PersistedCrackState::default(),
        }
    }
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
        assert!(StateStore::open_in(dir.clone()).is_err());
        assert_eq!(fs::read(dir.join("state.json")).unwrap(), b"{");
    }

    #[test]
    fn unsupported_version_does_not_open_for_autosave() {
        let dir = tempfile::tempdir().unwrap();
        let state = PersistedState {
            version: STATE_VERSION + 1,
            ..Default::default()
        };
        let data = serde_json::to_vec(&state).unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, &data).unwrap();
        let result = StateStore::open_in(dir.path().to_owned());
        assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::Unsupported));
        assert_eq!(fs::read(path).unwrap(), data);
    }

    #[test]
    fn successful_retry_clears_save_warning() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".brutifi");
        let (mut store, _) = StateStore::open_in(dir.clone()).unwrap();
        let state = PersistedState::default();
        fs::write(&dir, "existing file").unwrap();
        assert!(store.save(&state).is_err());
        assert!(store.save_failed);
        fs::remove_file(&dir).unwrap();
        store.save(&state).unwrap();
        assert!(!store.save_failed);
        assert!(read_state(&dir).unwrap().is_some());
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
