use crate::consent::{render_consent_modal, ConsentModalState};
use crate::ipc::HostIpcHandle;
use crate::toolbar::{FloatingToolbar, ToolbarAction};
use crate::tray::{TrayAction, TrayController};
use crate::viewer::{egui_key_to_vk, ViewerCommand, ViewerHandle, ViewerUiEvent};
use aegis_core::config::HostConfig;
use aegis_core::identity::{format_device_id, DeviceIdentity};
use aegis_core::ipc_proto::{HostStatusSnapshot, IpcRequest};
use aegis_core::protocol::frame::InputEvent;
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDeviceEntry {
    pub device_id: u32,
    pub fingerprint_hex: String,
    pub name: String,
}

enum ScreenState {
    Home,
    Session {
        transport_label: String,
        peer_name: String,
    },
}

struct PinAuthPrompt {
    peer_device_id: u32,
    peer_name: String,
    peer_fp_hex: String,
    sas_code: String,
    waiting_consent: bool,
    key_warning: Option<String>,
    pin_input: String,
    totp_input: String,
    error: Option<String>,
}

pub struct AegisDesktopApp {
    rt: tokio::runtime::Runtime,
    config: HostConfig,
    identity: DeviceIdentity,
    ipc: HostIpcHandle,
    tray: Option<TrayController>,
    screen: ScreenState,
    remote_input: String,
    status_line: String,
    error_banner: Option<String>,
    trusted_devices: Vec<TrustedDeviceEntry>,
    trusted_path: PathBuf,

    consent_modal: Option<ConsentModalState>,
    pin_modal: Option<PinAuthPrompt>,

    settings_open: bool,
    settings_signaling: String,
    settings_allow_consent: bool,
    settings_low_spec: bool,
    settings_error: Option<String>,

    viewer_handle: Option<ViewerHandle>,
    viewer_rx: Option<mpsc::UnboundedReceiver<ViewerUiEvent>>,
    remote_texture: Option<egui::TextureHandle>,
    remote_size: [usize; 2],
    toolbar: FloatingToolbar,
    toast: Option<String>,
    allow_close: bool,
}

impl AegisDesktopApp {
    pub fn new(
        rt: tokio::runtime::Runtime,
        config: HostConfig,
        identity: DeviceIdentity,
        ipc: HostIpcHandle,
        tray: Option<TrayController>,
    ) -> Self {
        let trusted_path = config.data_dir.join("trusted_devices.json");
        let trusted_devices = load_trusted(&trusted_path);
        let settings_signaling = config.signaling_url.clone();
        let settings_allow_consent = config.allow_interactive_consent;
        let settings_low_spec = config.low_spec_mode;
        Self {
            rt,
            config,
            identity,
            ipc,
            tray,
            screen: ScreenState::Home,
            remote_input: String::new(),
            status_line: "Ready".to_string(),
            error_banner: None,
            trusted_devices,
            trusted_path,
            consent_modal: None,
            pin_modal: None,
            settings_open: false,
            settings_signaling,
            settings_allow_consent,
            settings_low_spec,
            settings_error: None,
            viewer_handle: None,
            viewer_rx: None,
            remote_texture: None,
            remote_size: [0, 0],
            toolbar: FloatingToolbar::new(),
            toast: None,
            allow_close: false,
        }
    }

    fn start_viewer_connection(&mut self, ctx: &egui::Context, target: String) {
        self.error_banner = None;
        self.status_line = "Connecting...".to_string();
        let (ui_tx, ui_rx) = mpsc::unbounded_channel();
        let trusted_pins = self
            .trusted_devices
            .iter()
            .map(|d| (d.device_id, d.fingerprint_hex.clone()))
            .collect();
        let handle = ViewerHandle::connect(
            &self.rt,
            target,
            self.config.signaling_url.clone(),
            self.config.lan_discovery_port,
            trusted_pins,
            self.identity.clone(),
            ui_tx,
            ctx.clone(),
        );
        self.viewer_handle = Some(handle);
        self.viewer_rx = Some(ui_rx);
    }

    fn poll_viewer_events(&mut self, ctx: &egui::Context) {
        let Some(ref mut rx) = self.viewer_rx else { return; };
        let mut disconnected_msg = None;
        let mut new_trusted: Option<TrustedDeviceEntry> = None;

        while let Ok(ev) = rx.try_recv() {
            match ev {
                ViewerUiEvent::Connecting(msg) => {
                    self.status_line = msg;
                }
                ViewerUiEvent::WaitingForConsent {
                    peer_device_id,
                    peer_name,
                    peer_fp_hex,
                    sas_code,
                    key_warning,
                } => {
                    self.pin_modal = Some(PinAuthPrompt {
                        peer_device_id,
                        peer_name,
                        peer_fp_hex,
                        sas_code,
                        waiting_consent: true,
                        key_warning,
                        pin_input: String::new(),
                        totp_input: String::new(),
                        error: None,
                    });
                }
                ViewerUiEvent::NeedPinAuth {
                    peer_device_id,
                    peer_name,
                    peer_fp_hex,
                    sas_code,
                    key_warning,
                } => {
                    let err_msg = if key_warning.is_some() {
                        Some("Key fingerprint changed! Verify SAS out-of-band before authorizing, or Cancel.".into())
                    } else {
                        Some("Host requires One-Time PIN or Unattended Password.".into())
                    };
                    self.pin_modal = Some(PinAuthPrompt {
                        peer_device_id,
                        peer_name,
                        peer_fp_hex,
                        sas_code,
                        waiting_consent: false,
                        key_warning,
                        pin_input: String::new(),
                        totp_input: String::new(),
                        error: err_msg,
                    });
                }
                ViewerUiEvent::AuthFailed(err) => {
                    if let Some(ref mut pm) = self.pin_modal {
                        pm.error = Some(err);
                    }
                }
                ViewerUiEvent::SessionStarted {
                    transport_label,
                    monitor_count,
                    width,
                    height,
                    peer_device_id,
                    peer_fp_hex,
                    peer_name,
                } => {
                    self.pin_modal = None;
                    self.toolbar = FloatingToolbar::new();
                    self.toolbar.monitor_count = monitor_count;
                    self.status_line = transport_label.clone();
                    self.screen = ScreenState::Session {
                        transport_label,
                        peer_name: peer_name.clone(),
                    };
                    self.remote_size = [width as usize, height as usize];
                    let img = egui::ColorImage::new(
                        [width.max(1) as usize, height.max(1) as usize],
                        egui::Color32::from_rgb(11, 15, 23),
                    );
                    self.remote_texture = Some(ctx.load_texture(
                        "remote_desktop_fb",
                        img,
                        egui::TextureOptions::NEAREST,
                    ));
                    new_trusted = Some(TrustedDeviceEntry {
                        device_id: peer_device_id,
                        fingerprint_hex: peer_fp_hex,
                        name: peer_name,
                    });
                }
                ViewerUiEvent::TileBatch(patches) => {
                    for p in patches {
                        let need_realloc = self.remote_texture.is_none()
                            || self.remote_size != [p.screen_w, p.screen_h];
                        if need_realloc {
                            self.remote_size = [p.screen_w, p.screen_h];
                            let img = egui::ColorImage::new(
                                [p.screen_w.max(1), p.screen_h.max(1)],
                                egui::Color32::from_rgb(11, 15, 23),
                            );
                            self.remote_texture = Some(ctx.load_texture(
                                "remote_desktop_fb",
                                img,
                                egui::TextureOptions::NEAREST,
                            ));
                        }
                        if let Some(ref mut tex) = self.remote_texture {
                            // Direct 64x64 dirty-tile partial GPU texture update (zero full-frame re-upload)
                            let patch_img =
                                egui::ColorImage::from_rgba_unmultiplied([p.w, p.h], &p.rgba);
                            tex.set_partial([p.x, p.y], patch_img, egui::TextureOptions::NEAREST);
                        }
                    }
                }
                ViewerUiEvent::ClipboardFromHost(txt) => {
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(txt);
                    }
                    self.toast = Some("Clipboard synced from host".into());
                }
                ViewerUiEvent::StatusToast(msg) => {
                    self.toast = Some(msg);
                }
                ViewerUiEvent::Disconnected(reason) => {
                    disconnected_msg = Some(reason);
                }
            }
        }

        if let Some(entry) = new_trusted {
            self.upsert_trusted(entry);
        }

        if let Some(reason) = disconnected_msg {
            self.screen = ScreenState::Home;
            self.viewer_handle = None;
            self.viewer_rx = None;
            self.pin_modal = None;
            self.remote_texture = None;
            if reason == "Session closed" {
                self.status_line = "Ready".to_string();
                self.error_banner = None;
            } else {
                self.status_line = "Connection Failed".to_string();
                self.error_banner = Some(reason);
            }
        }
    }

    fn upsert_trusted(&mut self, entry: TrustedDeviceEntry) {
        self.trusted_devices.retain(|d| d.device_id != entry.device_id);
        self.trusted_devices.insert(0, entry);
        self.trusted_devices.truncate(8);
        save_trusted(&self.trusted_path, &self.trusted_devices);
    }

    fn handle_tray(&mut self, ctx: &egui::Context, snap: Option<&HostStatusSnapshot>) {
        let Some(ref tray) = self.tray else { return; };
        while let Some(action) = tray.poll_action() {
            match action {
                TrayAction::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::CopyDeviceId => {
                    let id_str = snap
                        .map(|s| s.formatted_id.clone())
                        .unwrap_or_else(|| self.identity.formatted_device_id());
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(id_str);
                    }
                }
                TrayAction::RegeneratePin => self.ipc.send(IpcRequest::RegeneratePin),
                TrayAction::EmergencyKill => self.ipc.send(IpcRequest::EmergencyKill),
                TrayAction::Quit => {
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }
}

impl eframe::App for AegisDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Hide to System Tray on close unless Quit was chosen from tray
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        let snap = self.ipc.status.lock().unwrap().clone();
        self.handle_tray(ctx, snap.as_ref());
        self.poll_viewer_events(ctx);

        // Poll incoming host consent requests over IPC
        let pending_ev = self.ipc.pending_consent.lock().unwrap().clone();
        if let Some(ref ev) = pending_ev {
            let needs_init = self
                .consent_modal
                .as_ref()
                .map_or(true, |st| st.active_request_id != ev.request_id);
            if needs_init {
                self.consent_modal = Some(ConsentModalState::from_event(ev));
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if let Some(ref mut modal_st) = self.consent_modal {
                if let Some((accepted, granted_perms)) = render_consent_modal(ctx, ev, modal_st) {
                    self.ipc.send(IpcRequest::ConsentReply {
                        request_id: ev.request_id,
                        accepted,
                        granted_perms,
                    });
                    *self.ipc.pending_consent.lock().unwrap() = None;
                    self.consent_modal = None;
                }
            }
        }

        // Waiting for remote consent / PIN authentication modal (when connecting as viewer)
        let mut submit_auth: Option<(String, String)> = None;
        let mut cancel_auth = false;
        if let Some(ref mut pm) = self.pin_modal {
            let title = if pm.waiting_consent {
                "Waiting for Remote Permission"
            } else {
                "Verify Host & Authenticate"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(370.0);
                    ui.label(format!("Peer: {} ({})", pm.peer_name, format_device_id(pm.peer_device_id)));
                    ui.monospace(format!("Ed25519 FP: {}...", &pm.peer_fp_hex[..24.min(pm.peer_fp_hex.len())]));
                    ui.label(
                        egui::RichText::new(format!("Verification Code (SAS): {}", pm.sas_code))
                            .color(egui::Color32::from_rgb(56, 189, 248))
                            .strong(),
                    );
                    ui.separator();

                    if let Some(ref warn_txt) = pm.key_warning {
                        egui::Frame::none()
                            .fill(egui::Color32::from_rgb(127, 29, 29))
                            .rounding(6.0)
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.colored_label(egui::Color32::from_rgb(254, 202, 202), warn_txt);
                            });
                        ui.add_space(6.0);
                    }
                    if pm.waiting_consent {
                        ui.label(
                            egui::RichText::new("Waiting for the remote user to click Accept...")
                                .color(egui::Color32::from_rgb(134, 239, 172)),
                        );
                        ui.add_space(6.0);
                        ui.collapsing("Enter PIN / Unattended Password instead", |ui| {
                            ui.label("One-Time PIN (or Password):");
                            ui.add(egui::TextEdit::singleline(&mut pm.pin_input).password(true));
                            ui.label("TOTP 2FA (Unattended Only):");
                            ui.text_edit_singleline(&mut pm.totp_input);
                            if ui.button("Send PIN / Password").clicked() {
                                submit_auth = Some((pm.pin_input.clone(), pm.totp_input.clone()));
                            }
                        });
                    } else {
                        ui.label("One-Time PIN (or Password):");
                        ui.add(egui::TextEdit::singleline(&mut pm.pin_input).password(true));
                        ui.label("TOTP 2FA (Unattended Only):");
                        ui.text_edit_singleline(&mut pm.totp_input);
                    }

                    if let Some(ref err) = pm.error {
                        ui.colored_label(egui::Color32::LIGHT_RED, err);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel_auth = true;
                        }
                        if !pm.waiting_consent && ui.button("Authorize Session").clicked() {
                            submit_auth = Some((pm.pin_input.clone(), pm.totp_input.clone()));
                        }
                    });
                });
        }

        // Settings Modal (Relay Server URL & Host Policy)
        if self.settings_open {
            let mut close_settings = false;
            let mut save_settings = false;
            egui::Window::new("Network & Relay Settings")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(400.0);
                    ui.label("Signaling / Relay Server URL (for connecting across the internet):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_signaling)
                            .desired_width(380.0)
                            .hint_text("wss://relay.yourdomain.com/ws or ws://127.0.0.1:8080/ws"),
                    );
                    ui.small("On the same Wi-Fi/LAN, 9-digit Device IDs connect directly via UDP discovery without a relay.");
                    let lower_sig = self.settings_signaling.to_ascii_lowercase();
                    if lower_sig.contains("://127.0.0.1")
                        || lower_sig.contains("://localhost")
                        || lower_sig.contains("://[::1]")
                    {
                        ui.colored_label(
                            egui::Color32::from_rgb(251, 191, 36),
                            "⚠ localhost only reaches a relay on THIS PC. For different Wi-Fi networks, deploy server-go and enter wss://your-domain/ws.",
                        );
                    }
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.settings_allow_consent,
                        "Allow interactive Accept/Reject requests (no upfront PIN)",
                    );
                    ui.checkbox(&mut self.settings_low_spec, "Enable Low-Spec / Office Mode by default");
                    ui.add_space(4.0);
                    ui.small(format!("Config file: {}", self.config.data_dir.join("config.json").display()));
                    if let Some(ref err) = self.settings_error {
                        ui.colored_label(egui::Color32::LIGHT_RED, err);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close_settings = true;
                        }
                        if ui.button("Save Settings").clicked() {
                            save_settings = true;
                        }
                    });
                });
            if close_settings {
                self.settings_open = false;
                self.settings_error = None;
            } else if save_settings {
                let url = self.settings_signaling.trim().to_string();
                if !(url.starts_with("ws://") || url.starts_with("wss://")) {
                    self.settings_error = Some("Relay URL must start with ws:// or wss://".into());
                } else {
                    self.config.signaling_url = url.clone();
                    self.config.allow_interactive_consent = self.settings_allow_consent;
                    self.config.low_spec_mode = self.settings_low_spec;
                    match self.config.save() {
                        Ok(()) => {
                            self.ipc.send(IpcRequest::SetLowSpec {
                                enabled: self.settings_low_spec,
                            });
                            self.ipc.send(IpcRequest::SetSignalingUrl { url });
                            self.settings_open = false;
                            self.settings_error = None;
                            self.error_banner = None;
                            self.toast = Some("Settings saved & applied live!".into());
                        }
                        Err(e) => {
                            self.settings_error = Some(format!("Failed to save config.json: {e}"));
                        }
                    }
                }
            }
        }
        if cancel_auth {
            if let Some(ref h) = self.viewer_handle {
                h.send(ViewerCommand::Disconnect);
            }
            self.pin_modal = None;
        } else if let Some((secret, totp)) = submit_auth {
            if let Some(ref h) = self.viewer_handle {
                h.send(ViewerCommand::SubmitAuth { secret, totp });
            }
        }

        match &self.screen {
            ScreenState::Home => self.render_home(ctx, snap.as_ref()),
            ScreenState::Session { .. } => self.render_session(ctx),
        }

        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }
}

impl AegisDesktopApp {
    fn render_home(&mut self, ctx: &egui::Context, snap: Option<&HostStatusSnapshot>) {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).fill(egui::Color32::from_rgb(11, 15, 23)))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(19, 26, 38))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(36, 48, 68)))
                        .rounding(14.0)
                        .inner_margin(24.0)
                        .show(ui, |ui| {
                            ui.set_width(470.0);

                            // Header + Compact Status Badge + Settings (prevents horizontal overflow)
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("AegisDesk").size(20.0).strong());
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Settings").clicked() {
                                        self.settings_signaling = self.config.signaling_url.clone();
                                        self.settings_allow_consent = self.config.allow_interactive_consent;
                                        self.settings_low_spec = self.config.low_spec_mode;
                                        self.settings_error = None;
                                        self.settings_open = true;
                                    }
                                    let (badge, badge_color) = if self.error_banner.is_some() {
                                        ("Connection Failed", egui::Color32::from_rgb(248, 113, 113))
                                    } else if let Some(s) = snap {
                                        if s.active_sessions > 0 {
                                            ("Session Active", egui::Color32::from_rgb(56, 189, 248))
                                        } else if s.signaling_connected {
                                            ("Relay Online", egui::Color32::from_rgb(134, 239, 172))
                                        } else {
                                            ("LAN Ready", egui::Color32::from_rgb(251, 191, 36))
                                        }
                                    } else {
                                        ("Starting...", egui::Color32::GRAY)
                                    };
                                    ui.label(
                                        egui::RichText::new(badge)
                                            .size(12.0)
                                            .color(badge_color),
                                    );
                                });
                            });

                            ui.add_space(16.0);

                            // Element 1: Your 9-Digit Device ID + Copy + One-Time PIN + Regenerate
                            ui.label(egui::RichText::new("YOUR DEVICE ID").size(11.0).color(egui::Color32::GRAY));
                            let my_id = snap
                                .map(|s| s.formatted_id.clone())
                                .unwrap_or_else(|| self.identity.formatted_device_id());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&my_id)
                                        .monospace()
                                        .size(22.0)
                                        .color(egui::Color32::from_rgb(56, 189, 248)),
                                );
                                if ui.button("Copy").clicked() {
                                    if let Ok(mut cb) = arboard::Clipboard::new() {
                                        let _ = cb.set_text(&my_id);
                                    }
                                    self.toast = Some("Device ID copied".into());
                                }
                            });

                            if let Some(s) = snap {
                                ui.horizontal(|ui| {
                                    let pin_txt = s.one_time_pin.as_deref().unwrap_or("Expired");
                                    ui.monospace(format!("PIN: {pin_txt} ({}s)", s.pin_ttl_secs));
                                    if ui.small_button("New PIN").clicked() {
                                        self.ipc.send(IpcRequest::RegeneratePin);
                                    }
                                    let mut low_spec = s.low_spec_mode;
                                    if ui.checkbox(&mut low_spec, "Low-Spec Mode").changed() {
                                        self.ipc.send(IpcRequest::SetLowSpec { enabled: low_spec });
                                    }
                                });
                                let lan_ip = detect_local_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
                                ui.small(format!(
                                    "LAN: ws://{lan_ip}:9001 | QUIC :{}",
                                    s.quic_port
                                ));
                                let relay_txt = if s.signaling_connected {
                                    format!("Relay: Connected ({})", self.config.signaling_url)
                                } else {
                                    format!("Relay: Offline ({}) — same Wi-Fi only", self.config.signaling_url)
                                };
                                let relay_col = if s.signaling_connected {
                                    egui::Color32::from_rgb(134, 239, 172)
                                } else {
                                    egui::Color32::from_rgb(251, 191, 36)
                                };
                                ui.add(egui::Label::new(egui::RichText::new(relay_txt).size(11.0).color(relay_col)).wrap());
                            }

                            ui.add_space(18.0);

                            // Element 2: Remote ID Input + Connect Button
                            ui.label(egui::RichText::new("REMOTE ID / ADDRESS").size(11.0).color(egui::Color32::GRAY));
                            let mut trigger_connect = false;
                            ui.horizontal(|ui| {
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.remote_input)
                                        .desired_width(310.0)
                                        .hint_text("9-digit ID, quic://ip:port, or ws://127.0.0.1:9001"),
                                );
                                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    trigger_connect = true;
                                }
                                if ui
                                    .add(
                                        egui::Button::new("Connect")
                                            .fill(egui::Color32::from_rgb(56, 189, 248)),
                                    )
                                    .clicked()
                                {
                                    trigger_connect = true;
                                }
                            });
                            if trigger_connect && !self.remote_input.trim().is_empty() {
                                let t = self.remote_input.trim().to_string();
                                self.start_viewer_connection(ctx, t);
                            }

                            if self.status_line == "Connecting..." {
                                ui.add_space(8.0);
                                ui.colored_label(
                                    egui::Color32::from_rgb(56, 189, 248),
                                    "Connecting to remote peer...",
                                );
                            }

                            if let Some(err_txt) = self.error_banner.clone() {
                                ui.add_space(10.0);
                                egui::Frame::none()
                                    .fill(egui::Color32::from_rgb(69, 10, 10))
                                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(239, 68, 68)))
                                    .rounding(8.0)
                                    .inner_margin(10.0)
                                    .show(ui, |ui| {
                                        ui.set_max_width(450.0);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(err_txt)
                                                    .size(12.0)
                                                    .color(egui::Color32::from_rgb(254, 202, 202)),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(4.0);
                                        if ui.small_button("Dismiss").clicked() {
                                            self.error_banner = None;
                                        }
                                    });
                            }

                            ui.add_space(18.0);

                            // Element 3: Recent Trusted Devices List
                            ui.label(egui::RichText::new("RECENT TRUSTED DEVICES").size(11.0).color(egui::Color32::GRAY));
                            if self.trusted_devices.is_empty() {
                                ui.label(
                                    egui::RichText::new("No trusted devices yet. Verified fingerprints appear after connection.")
                                        .size(12.0)
                                        .color(egui::Color32::GRAY),
                                );
                            } else {
                                let entries = self.trusted_devices.clone();
                                for d in entries {
                                    ui.horizontal(|ui| {
                                        let label = format!(
                                            "{} · {} ({}…)",
                                            format_device_id(d.device_id),
                                            d.name,
                                            &d.fingerprint_hex[..10.min(d.fingerprint_hex.len())]
                                        );
                                        if ui.selectable_label(false, label).clicked() {
                                            self.remote_input = format_device_id(d.device_id);
                                        }
                                    });
                                }
                            }

                            if let Some(ref t) = self.toast {
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(t).color(egui::Color32::LIGHT_BLUE));
                            }
                        });
                });
            });
    }

    fn render_session(&mut self, ctx: &egui::Context) {
        if let Some(action) = self.toolbar.render(ctx) {
            if let Some(ref h) = self.viewer_handle {
                match action {
                    ToolbarAction::SwitchMonitor => {
                        self.toolbar.monitor_index =
                            (self.toolbar.monitor_index + 1) % self.toolbar.monitor_count.max(1);
                        h.send(ViewerCommand::SwitchMonitor(self.toolbar.monitor_index));
                    }
                    ToolbarAction::ToggleLowSpec => {
                        self.toolbar.low_spec = !self.toolbar.low_spec;
                        h.send(ViewerCommand::SetLowSpec(self.toolbar.low_spec));
                    }
                    ToolbarAction::ToggleViewOnly => {
                        self.toolbar.view_only = !self.toolbar.view_only;
                    }
                    ToolbarAction::SyncClipboard => {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            if let Ok(txt) = cb.get_text() {
                                h.send(ViewerCommand::SendClipboard(txt));
                                self.toast = Some("Clipboard sent".into());
                            }
                        }
                    }
                    ToolbarAction::SendFile => {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            h.send(ViewerCommand::SendFile(path));
                        }
                    }
                    ToolbarAction::Disconnect => {
                        h.send(ViewerCommand::Disconnect);
                    }
                }
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(5, 7, 11)))
            .show(ctx, |ui| {
                if let Some(ref tex) = self.remote_texture {
                    let avail = ui.available_size();
                    let tex_size = tex.size_vec2();
                    let scale = (avail.x / tex_size.x.max(1.0))
                        .min(avail.y / tex_size.y.max(1.0))
                        .min(1.0);
                    let draw_size = tex_size * scale;
                    let (rect, resp) = ui.allocate_exact_size(avail, egui::Sense::click_and_drag());
                    let img_rect = egui::Rect::from_center_size(rect.center(), draw_size);
                    ui.painter().image(
                        tex.id(),
                        img_rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        egui::Color32::WHITE,
                    );

                    if !self.toolbar.view_only {
                        if let Some(ref h) = self.viewer_handle {
                            if let Some(pos) = resp.hover_pos() {
                                if img_rect.contains(pos) {
                                    let nx = (((pos.x - img_rect.left()) / img_rect.width()) * 65535.0)
                                        .clamp(0.0, 65535.0) as u16;
                                    let ny = (((pos.y - img_rect.top()) / img_rect.height()) * 65535.0)
                                        .clamp(0.0, 65535.0) as u16;
                                    h.send(ViewerCommand::SendInput(InputEvent::MouseMoveAbs {
                                        x_norm: nx,
                                        y_norm: ny,
                                    }));
                                }
                            }
                            ctx.input(|i| {
                                for ev in &i.events {
                                    match ev {
                                        egui::Event::PointerButton {
                                            button, pressed, ..
                                        } => {
                                            let btn = match button {
                                                egui::PointerButton::Primary => 1,
                                                egui::PointerButton::Middle => 2,
                                                egui::PointerButton::Secondary => 3,
                                                _ => continue,
                                            };
                                            h.send(ViewerCommand::SendInput(
                                                InputEvent::MouseButton {
                                                    button: btn,
                                                    pressed: *pressed,
                                                },
                                            ));
                                        }
                                        egui::Event::MouseWheel { delta, .. } => {
                                            h.send(ViewerCommand::SendInput(
                                                InputEvent::MouseWheel {
                                                    dx: delta.x as i16,
                                                    dy: delta.y as i16,
                                                },
                                            ));
                                        }
                                        egui::Event::Key { key, pressed, .. } => {
                                            if let Some(vk) = egui_key_to_vk(*key) {
                                                h.send(ViewerCommand::SendInput(InputEvent::Key {
                                                    keycode: vk,
                                                    pressed: *pressed,
                                                    modifiers: 0,
                                                }));
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            });
                        }
                    }
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.label("Waiting for encrypted keyframe...");
                    });
                }
            });
    }
}

fn detect_local_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()? {
        std::net::SocketAddr::V4(v4) => Some(v4.ip().to_string()),
        _ => None,
    }
}

fn load_trusted(path: &Path) -> Vec<TrustedDeviceEntry> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_trusted(path: &Path, list: &[TrustedDeviceEntry]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = fs::write(path, json);
    }
}
