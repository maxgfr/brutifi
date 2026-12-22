/*!
 * Main application state and logic
 *
 * Manages the application state machine and handles all messages.
 */

use std::sync::Arc;

use iced::time;
use iced::widget::{button, column, container, horizontal_rule, row};
use iced::{Element, Length, Subscription, Task, Theme};
use pcap::Device;

use crate::messages::Message;
use crate::persistence::{
    PersistedCaptureState, PersistedCrackState, PersistedScanState, PersistedState, StateStore,
    STATE_VERSION,
};
use crate::screens::{CrackScreen, ScanCaptureScreen};
use crate::theme::{colors, text};
use crate::workers::{self, CaptureState, CrackState};

/// Application screens
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    #[default]
    ScanCapture,
    Crack,
}

/// Main application state
pub struct BruteforceApp {
    state_store: Option<StateStore>,
    pub(crate) screen: Screen,
    pub(crate) scan_capture_screen: ScanCaptureScreen,
    pub(crate) crack_screen: CrackScreen,
    pub(crate) is_root: bool,
    pub(crate) capture_state: Option<Arc<CaptureState>>,
    pub(crate) capture_progress_rx:
        Option<tokio::sync::mpsc::UnboundedReceiver<workers::CaptureProgress>>,
    pub(crate) crack_state: Option<Arc<CrackState>>,
    pub(crate) crack_progress_rx:
        Option<tokio::sync::mpsc::UnboundedReceiver<workers::CrackProgress>>,
}

impl BruteforceApp {
    pub fn new(is_root: bool) -> (Self, Task<Message>) {
        let interface_list = list_interfaces();
        let selected_interface = choose_default_interface(&interface_list);

        let mut app = Self {
            state_store: None,
            screen: Screen::ScanCapture,
            scan_capture_screen: ScanCaptureScreen {
                interface_list,
                selected_interface,
                ..ScanCaptureScreen::default()
            },
            crack_screen: CrackScreen::default(),
            is_root,
            capture_state: None,
            capture_progress_rx: None,
            crack_state: None,
            crack_progress_rx: None,
        };

        match StateStore::open() {
            Ok((store, state)) => {
                app.state_store = Some(store);
                if let Some(persisted) = state {
                    app.apply_persisted_state(persisted);
                }
            }
            Err(err) => eprintln!("[WARN] Failed to load state: {}", err),
        }

        if let Ok(screen) = std::env::var("BRUTIFI_START_SCREEN") {
            if screen.eq_ignore_ascii_case("crack") {
                app.screen = Screen::Crack;
            } else if screen.eq_ignore_ascii_case("scan") || screen.eq_ignore_ascii_case("capture")
            {
                app.screen = Screen::ScanCapture;
            }
        }

        if let Ok(path) = std::env::var("BRUTIFI_HANDSHAKE_PATH") {
            if !path.is_empty() {
                app.crack_screen.handshake_path = path;
            }
        }

        if let Ok(ssid) = std::env::var("BRUTIFI_SSID") {
            if !ssid.is_empty() {
                app.crack_screen.ssid = ssid;
            }
        }

        if let Ok(path) = std::env::var("BRUTIFI_WORDLIST_PATH") {
            if !path.is_empty() {
                app.crack_screen.wordlist_path = path;
            }
        }

        let auto_capture = std::env::var("BRUTIFI_AUTO_CAPTURE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        // Optional auto-capture
        if auto_capture
            && is_root
            && app.screen == Screen::ScanCapture
            && app.scan_capture_screen.target_network.is_some()
        {
            (app, Task::done(Message::StartCapture))
        } else {
            (app, Task::none())
        }
    }

    pub fn theme(&self) -> Theme {
        Theme::Dark
    }

    pub fn subscription(&self) -> Subscription<Message> {
        // Poll for capture and crack progress updates
        // Reduced from 100ms to 50ms for more responsive UI while maintaining performance
        if self.capture_progress_rx.is_some() || self.crack_progress_rx.is_some() {
            time::every(std::time::Duration::from_millis(50)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            // Navigation
            Message::GoToScanCapture => self.handle_go_to_scan_capture(),
            Message::GoToCrack => self.handle_go_to_crack(),

            // Scan
            Message::StartScan => self.handle_start_scan(),
            Message::StopScan => self.handle_stop_scan(),
            Message::ResetScanState => self.handle_reset_scan_state(),
            Message::ScanComplete(result) => self.handle_scan_complete(result),
            Message::SelectNetwork(idx) => self.handle_select_network(idx),
            Message::SelectChannel(channel) => self.handle_select_channel(channel),
            Message::InterfaceSelected(interface) => self.handle_interface_selected(interface),

            // Capture
            Message::BrowseCaptureFile => self.handle_browse_capture_file(),
            Message::CaptureFileSelected(path) => self.handle_capture_file_selected(path),
            Message::DownloadCapturedPcap => self.handle_download_captured_pcap(),
            Message::SaveCapturedPcap(path) => self.handle_save_captured_pcap(path),
            Message::DisconnectWifi => self.handle_disconnect_wifi(),
            Message::WifiDisconnectResult(result) => self.handle_wifi_disconnect_result(result),
            Message::StartCapture => self.handle_start_capture(),
            Message::StopCapture => self.handle_stop_capture(),
            Message::CaptureProgress(progress) => self.handle_capture_progress(progress),
            Message::EnableAdminMode => self.handle_enable_admin_mode(),

            // Crack
            Message::HandshakePathChanged(path) => self.handle_handshake_path_changed(path),
            Message::EngineChanged(engine) => self.handle_engine_changed(engine),
            Message::MethodChanged(method) => self.handle_method_changed(method),
            Message::MinDigitsChanged(val) => self.handle_min_digits_changed(val),
            Message::MaxDigitsChanged(val) => self.handle_max_digits_changed(val),
            Message::WordlistPathChanged(path) => self.handle_wordlist_path_changed(path),
            Message::BrowseHandshake => self.handle_browse_handshake(),
            Message::BrowseWordlist => self.handle_browse_wordlist(),
            Message::HandshakeSelected(path) => self.handle_handshake_selected(path),
            Message::WordlistSelected(path) => self.handle_wordlist_selected(path),
            Message::StartCrack => self.handle_start_crack(),
            Message::StopCrack => self.handle_stop_crack(),
            Message::CrackProgress(progress) => self.handle_crack_progress(progress),
            Message::CopyPassword => self.handle_copy_password(),

            // General
            Message::Tick => self.handle_tick(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        // Root warning banner
        let root_warning = if !self.is_root {
            Some(
                container(
                    row![
                        text("ℹ ").size(14).color(colors::TEXT_DIM),
                        text("Capture requires root. Crack works without permissions.")
                            .size(12)
                            .color(colors::TEXT_DIM),
                    ]
                    .align_y(iced::Alignment::Center)
                    .padding([6, 15]),
                )
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(iced::Background::Color(iced::Color::from_rgba(
                        0.5, 0.5, 0.5, 0.1,
                    ))),
                    border: iced::Border {
                        color: colors::TEXT_DIM,
                        width: 1.0,
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            )
        } else {
            None
        };

        // Navigation header - 2 tabs
        let nav = container(
            row![
                nav_button("1. Scan & Capture", Screen::ScanCapture, self.screen),
                text("→").size(16).color(colors::TEXT_DIM),
                nav_button("2. Crack", Screen::Crack, self.screen),
            ]
            .spacing(15)
            .align_y(iced::Alignment::Center)
            .padding([10, 20]),
        )
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(iced::Background::Color(colors::SURFACE)),
            ..Default::default()
        });

        // Current screen content
        let content = match self.screen {
            Screen::ScanCapture => self.scan_capture_screen.view(self.is_root),
            Screen::Crack => self.crack_screen.view(self.is_root),
        };

        let mut main_col = column![nav, horizontal_rule(1)];
        if let Some(warning) = root_warning {
            main_col = main_col.push(warning);
        }
        let storage_warning = match &self.state_store {
            None => {
                Some("Could not load preferences. Autosave is off to protect the existing file.")
            }
            Some(store) if store.save_failed => {
                Some("Could not save preferences. Changes may be lost on exit.")
            }
            Some(_) => None,
        };
        if let Some(warning) = storage_warning {
            main_col = main_col
                .push(container(text(warning).size(12).color(colors::WARNING)).padding([6, 15]));
        }
        main_col = main_col.push(content);

        main_col.into()
    }

    fn apply_persisted_state(&mut self, state: PersistedState) {
        if !state.scan.selected_interface.is_empty() {
            self.scan_capture_screen.selected_interface = state.scan.selected_interface;
        }
        self.scan_capture_screen.networks = state.scan.networks;
        self.scan_capture_screen.selected_network = state
            .scan
            .selected_network
            .filter(|idx| *idx < self.scan_capture_screen.networks.len());
        self.scan_capture_screen.target_network = state.capture.target_network;
        if self.scan_capture_screen.target_network.is_none() {
            if let Some(idx) = self.scan_capture_screen.selected_network {
                if let Some(net) = self.scan_capture_screen.networks.get(idx) {
                    self.scan_capture_screen.target_network = Some(net.clone());
                }
            }
        }
        if !state.capture.output_file.is_empty() {
            self.scan_capture_screen.output_file = state.capture.output_file;
        }
        self.scan_capture_screen.handshake_complete = state.capture.handshake_complete;
        if self.scan_capture_screen.handshake_complete {
            self.scan_capture_screen.handshake_progress.m1_received = true;
            self.scan_capture_screen.handshake_progress.m2_received = true;
        }
        self.scan_capture_screen.packets_captured = state.capture.packets_captured;
        self.scan_capture_screen.last_saved_capture_path = state.capture.last_saved_capture_path;

        if !state.crack.handshake_path.is_empty() {
            self.crack_screen.handshake_path = state.crack.handshake_path;
        }
        self.crack_screen.ssid = state.crack.ssid;
        self.crack_screen.engine = state.crack.engine;
        self.crack_screen.method = state.crack.method;
        if !state.crack.min_digits.is_empty() {
            self.crack_screen.min_digits = state.crack.min_digits;
        }
        if !state.crack.max_digits.is_empty() {
            self.crack_screen.max_digits = state.crack.max_digits;
        }
        if !state.crack.wordlist_path.is_empty() {
            self.crack_screen.wordlist_path = state.crack.wordlist_path;
        }
        if state.crack.threads > 0 {
            self.crack_screen.threads = state.crack.threads;
        }
    }

    pub(crate) fn persist_state(&mut self) {
        let Some(store) = &mut self.state_store else {
            return;
        };
        let state = PersistedState {
            version: STATE_VERSION,
            scan: PersistedScanState {
                networks: self.scan_capture_screen.networks.clone(),
                selected_network: self.scan_capture_screen.selected_network,
                selected_interface: self.scan_capture_screen.selected_interface.clone(),
            },
            capture: PersistedCaptureState {
                target_network: self.scan_capture_screen.target_network.clone(),
                output_file: self.scan_capture_screen.output_file.clone(),
                handshake_complete: self.scan_capture_screen.handshake_complete,
                packets_captured: self.scan_capture_screen.packets_captured,
                last_saved_capture_path: self.scan_capture_screen.last_saved_capture_path.clone(),
            },
            crack: PersistedCrackState {
                handshake_path: self.crack_screen.handshake_path.clone(),
                ssid: self.crack_screen.ssid.clone(),
                engine: self.crack_screen.engine,
                method: self.crack_screen.method,
                min_digits: self.crack_screen.min_digits.clone(),
                max_digits: self.crack_screen.max_digits.clone(),
                wordlist_path: self.crack_screen.wordlist_path.clone(),
                threads: self.crack_screen.threads,
            },
        };

        if let Err(err) = store.save(&state) {
            eprintln!("[WARN] Failed to save state: {}", err);
        }
    }

    pub(crate) fn build_relaunch_envs_for_capture(
        &self,
        auto_capture: bool,
    ) -> Vec<(&'static str, String)> {
        let mut envs = Vec::new();
        envs.push(("BRUTIFI_START_SCREEN", "scan".to_string()));
        if auto_capture {
            envs.push(("BRUTIFI_AUTO_CAPTURE", "1".to_string()));
        }
        envs
    }
}

fn list_interfaces() -> Vec<String> {
    let mut interfaces: Vec<String> = Device::list()
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.name)
        .collect();
    interfaces.sort();
    interfaces.dedup();
    if interfaces.is_empty() {
        interfaces.push("en0".to_string());
    }
    interfaces
}

fn choose_default_interface(interfaces: &[String]) -> String {
    if interfaces.iter().any(|name| name.as_str() == "en0") {
        return "en0".to_string();
    }
    if let Some(name) = interfaces.iter().find(|name| name.as_str() == "wlan0") {
        return name.clone();
    }
    if let Some(name) = interfaces
        .iter()
        .find(|name| name.as_str().starts_with("wl"))
    {
        return name.clone();
    }
    interfaces
        .first()
        .cloned()
        .unwrap_or_else(|| "en0".to_string())
}

/// Navigation button helper
fn nav_button(label: &str, target: Screen, current: Screen) -> Element<'_, Message> {
    let is_active = target == current;
    let color = if is_active {
        colors::PRIMARY
    } else {
        colors::TEXT_DIM
    };

    let msg = match target {
        Screen::ScanCapture => Message::GoToScanCapture,
        Screen::Crack => Message::GoToCrack,
    };

    button(text(label).size(14).color(color))
        .padding([8, 12])
        .style(move |_, status| {
            let bg = match status {
                iced::widget::button::Status::Hovered => {
                    Some(iced::Background::Color(colors::SURFACE_HOVER))
                }
                _ if is_active => Some(iced::Background::Color(iced::Color::from_rgba(
                    0.18, 0.55, 0.34, 0.2,
                ))),
                _ => None,
            };
            iced::widget::button::Style {
                background: bg,
                text_color: color,
                border: iced::Border {
                    radius: 4.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            }
        })
        .on_press(msg)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_app() -> BruteforceApp {
        BruteforceApp {
            state_store: None,
            screen: Screen::ScanCapture,
            scan_capture_screen: ScanCaptureScreen::default(),
            crack_screen: CrackScreen::default(),
            is_root: false,
            capture_state: None,
            capture_progress_rx: None,
            crack_state: None,
            crack_progress_rx: None,
        }
    }

    #[test]
    fn navigating_does_not_replace_a_restored_document() {
        let mut app = offline_app();
        let mut state = PersistedState::default();
        state.crack.handshake_path = "my-selection".into();
        state.capture.output_file = "other-output".into();
        app.apply_persisted_state(state);
        let _ = app.update(Message::GoToCrack);
        assert_eq!(app.crack_screen.handshake_path, "my-selection");
    }

    #[test]
    fn leaving_the_view_or_editing_the_path_dismisses_the_secret() {
        let mut app = offline_app();
        let _ = app.update(Message::GoToCrack);
        app.crack_screen.found_password = Some("private-test-value".into());
        let _ = app.update(Message::GoToScanCapture);
        assert!(app.crack_screen.found_password.is_none());
        app.scan_capture_screen.last_saved_capture_path = Some("unrelated-file".into());
        let _ = app.update(Message::GoToCrack);
        assert!(app.crack_screen.found_password.is_none());
        app.crack_screen.found_password = Some("private-test-value".into());
        let _ = app.update(Message::HandshakePathChanged("new-selection".into()));
        assert!(app.crack_screen.found_password.is_none());
    }

    #[test]
    fn navigating_selects_a_capture_when_no_document_is_selected() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("new-capture.pcap");
        std::fs::write(&capture, b"capture").unwrap();
        let mut app = offline_app();
        app.scan_capture_screen.output_file = capture.display().to_string();
        let _ = app.update(Message::GoToCrack);
        assert_eq!(
            app.crack_screen.handshake_path,
            capture.display().to_string()
        );
    }

    #[test]
    fn completed_capture_selects_the_new_document() {
        let mut app = offline_app();
        app.scan_capture_screen.output_file = "new-capture".into();
        app.crack_screen.handshake_path = "old-capture".into();
        app.crack_screen.ssid = "old-ssid".into();

        let _ = app.update(Message::CaptureProgress(
            crate::workers::CaptureProgress::HandshakeComplete {
                ssid: "new-ssid".into(),
            },
        ));
        assert_eq!(app.crack_screen.handshake_path, "new-capture");
        assert_eq!(app.crack_screen.ssid, "new-ssid");
    }

    #[test]
    fn late_crack_results_are_ignored_after_leaving() {
        let mut app = offline_app();
        let _ = app.update(Message::GoToCrack);
        let _ = app.update(Message::GoToScanCapture);
        let _ = app.update(Message::CrackProgress(
            crate::workers::CrackProgress::Found("private-test-value".into()),
        ));
        assert!(app.crack_screen.found_password.is_none());
    }

    #[test]
    fn late_crack_results_are_ignored_after_cancelling_on_the_same_screen() {
        let mut app = offline_app();
        let _ = app.update(Message::GoToCrack);
        app.crack_screen.is_cracking = true;
        let _ = app.update(Message::HandshakePathChanged("new-selection".into()));
        let _ = app.update(Message::CrackProgress(
            crate::workers::CrackProgress::Found("private-test-value".into()),
        ));
        assert!(app.crack_screen.found_password.is_none());
    }

    #[test]
    fn active_crack_results_are_accepted() {
        let mut app = offline_app();
        let _ = app.update(Message::GoToCrack);
        app.crack_screen.is_cracking = true;
        let _ = app.update(Message::CrackProgress(
            crate::workers::CrackProgress::Found("private-test-value".into()),
        ));
        assert_eq!(
            app.crack_screen.found_password.as_deref(),
            Some("private-test-value")
        );
    }

    #[test]
    fn automatic_capture_rotation_preserves_the_previous_file() {
        let mut screen = ScanCaptureScreen::default();
        let previous = screen.output_file.clone();
        std::fs::write(&previous, b"keep").unwrap();

        assert!(screen.rotate_automatic_output_file());
        assert_eq!(
            screen.last_saved_capture_path.as_deref(),
            Some(previous.as_str())
        );
        assert_ne!(screen.output_file, previous);
        assert_eq!(std::fs::read(&previous).unwrap(), b"keep");
        std::fs::remove_file(previous).unwrap();
    }

    #[test]
    fn explicit_capture_destinations_are_not_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("chosen.pcap");
        std::fs::write(&destination, b"keep").unwrap();
        let mut screen = ScanCaptureScreen {
            output_file: destination.display().to_string(),
            ..Default::default()
        };

        assert!(!screen.rotate_automatic_output_file());
        assert_eq!(screen.output_file, destination.display().to_string());
        assert_eq!(std::fs::read(destination).unwrap(), b"keep");
    }

    #[test]
    fn default_capture_paths_are_unique() {
        let first = ScanCaptureScreen::default().output_file;
        let second = ScanCaptureScreen::default().output_file;
        assert_ne!(first, second);
    }
}
