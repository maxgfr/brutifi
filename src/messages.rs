/*!
 * Application messages
 *
 * Defines all messages that can be sent in the application.
 */

use std::path::PathBuf;

use crate::screens::{CrackEngine, CrackMethod};
use crate::workers::{CaptureProgress, CrackProgress, ScanResult};

/// Application messages
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum Message {
    // Navigation
    GoToScanCapture,
    GoToCrack,

    // Scan & Capture screen
    StartScan,
    StopScan,
    ResetScanState,
    ScanComplete(ScanResult),
    SelectNetwork(usize),
    SelectChannel(String),
    InterfaceSelected(String),
    BrowseCaptureFile,
    CaptureFileSelected(Option<PathBuf>),
    DownloadCapturedPcap,
    SaveCapturedPcap(Option<PathBuf>),
    DisconnectWifi,
    WifiDisconnectResult(Result<(), String>),
    StartCapture,
    StopCapture,
    CaptureProgress(CaptureProgress),
    #[allow(dead_code)]
    EnableAdminMode,

    // Crack screen
    HandshakePathChanged(String),
    EngineChanged(CrackEngine),
    MethodChanged(CrackMethod),
    MinDigitsChanged(String),
    MaxDigitsChanged(String),
    WordlistPathChanged(String),
    BrowseHandshake,
    BrowseWordlist,
    HandshakeSelected(Option<PathBuf>),
    WordlistSelected(Option<PathBuf>),
    StartCrack,
    StopCrack,
    CrackProgress(CrackProgress),
    CopyPassword,

    // General
    Tick,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_diagnostics_exclude_private_data() {
        let secret = "private-test-value";
        for progress in [
            CrackProgress::Found(secret.into()),
            CrackProgress::Log(secret.into()),
            CrackProgress::Error(secret.into()),
        ] {
            let message = Message::CrackProgress(progress);
            assert!(!format!("{message:?}").contains(secret));
        }
    }
}
