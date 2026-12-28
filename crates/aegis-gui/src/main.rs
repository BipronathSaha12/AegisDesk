#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod consent;
mod ipc;
mod toolbar;
mod tray;
mod viewer;

use aegis_core::config::{default_data_dir, HostConfig};
use aegis_core::identity::DeviceIdentity;
use app::AegisDesktopApp;
use eframe::egui;
use ipc::HostIpcHandle;
use tray::TrayController;

fn main() -> eframe::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = HostConfig::load_or_default(&default_data_dir());
    let identity = DeviceIdentity::load_or_generate(&cfg.data_dir.join("identity.key"))
        .expect("failed to load or generate Ed25519 identity");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let ipc = HostIpcHandle::spawn(&rt, &cfg.data_dir);
    let tray = TrayController::init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([520.0, 480.0])
            .with_title("AegisDesk - Remote Control"),
        ..Default::default()
    };

    eframe::run_native(
        "AegisDesk",
        options,
        Box::new(move |_cc| Ok(Box::new(AegisDesktopApp::new(rt, cfg, identity, ipc, tray)))),
    )
}
