/*!
 * Application messages
 *
 * Defines all messages that can be sent in the application.
 */

use std::path::PathBuf;

use crate::screens::{CrackEngine, CrackMethod};
use crate::workers::{CaptureProgress, CrackProgress, ScanResult};

/// Application messages
#[derive(Clone)]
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

// Diagnostics must never include file paths, network identifiers or result payloads.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::GoToScanCapture => "GoToScanCapture",
            Self::GoToCrack => "GoToCrack",
            Self::StartScan => "StartScan",
            Self::StopScan => "StopScan",
            Self::ResetScanState => "ResetScanState",
            Self::ScanComplete(_) => "ScanComplete",
            Self::SelectNetwork(_) => "SelectNetwork",
            Self::SelectChannel(_) => "SelectChannel",
            Self::InterfaceSelected(_) => "InterfaceSelected",
            Self::BrowseCaptureFile => "BrowseCaptureFile",
            Self::CaptureFileSelected(_) => "CaptureFileSelected",
            Self::DownloadCapturedPcap => "DownloadCapturedPcap",
            Self::SaveCapturedPcap(_) => "SaveCapturedPcap",
            Self::DisconnectWifi => "DisconnectWifi",
            Self::WifiDisconnectResult(_) => "WifiDisconnectResult",
            Self::StartCapture => "StartCapture",
            Self::StopCapture => "StopCapture",
            Self::CaptureProgress(_) => "CaptureProgress",
            Self::EnableAdminMode => "EnableAdminMode",
            Self::HandshakePathChanged(_) => "HandshakePathChanged",
            Self::EngineChanged(_) => "EngineChanged",
            Self::MethodChanged(_) => "MethodChanged",
            Self::MinDigitsChanged(_) => "MinDigitsChanged",
            Self::MaxDigitsChanged(_) => "MaxDigitsChanged",
            Self::WordlistPathChanged(_) => "WordlistPathChanged",
            Self::BrowseHandshake => "BrowseHandshake",
            Self::BrowseWordlist => "BrowseWordlist",
            Self::HandshakeSelected(_) => "HandshakeSelected",
            Self::WordlistSelected(_) => "WordlistSelected",
            Self::StartCrack => "StartCrack",
            Self::StopCrack => "StopCrack",
            Self::CrackProgress(_) => "CrackProgress",
            Self::CopyPassword => "CopyPassword",
            Self::Tick => "Tick",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_only_include_event_names() {
        let private = "/private/test-document";
        for event in [
            Message::CaptureFileSelected(Some(private.into())),
            Message::SaveCapturedPcap(Some(private.into())),
            Message::HandshakeSelected(Some(private.into())),
            Message::WordlistSelected(Some(private.into())),
            Message::HandshakePathChanged(private.into()),
            Message::WordlistPathChanged(private.into()),
            Message::CaptureProgress(CaptureProgress::Error(private.into())),
            Message::ScanComplete(ScanResult::Error(private.into())),
        ] {
            assert!(!format!("{event:#?}").contains(private));
        }
        assert_eq!(
            format!("{:?}", Message::HandshakeSelected(None)),
            "HandshakeSelected"
        );
    }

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
