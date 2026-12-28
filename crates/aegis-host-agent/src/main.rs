use aegis_core::audit::AuditLog;
use aegis_core::config::{default_data_dir, HostConfig};
use aegis_core::crypto::auth::{SessionPinManager, UnattendedVerifier};
use aegis_core::identity::DeviceIdentity;
use aegis_host_agent::ipc_server::serve_ipc;
use aegis_host_agent::net::quic::{
    build_quic_server, run_lan_discovery_responder, run_quic_accept_loop,
};
use aegis_host_agent::net::relay_client::{run_signaling_client, serve_direct_ws};
use aegis_host_agent::net::session::HostRuntimeState;
use aegis_host_agent::safety::consent::{
    ConsentPromptBridge, InteractiveConsentPrompter, IpcConsentPrompter,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();

    #[cfg(windows)]
    if args.iter().any(|a| a == "--service") {
        if let Err(e) = aegis_host_agent::platform::win_service::run_windows_service() {
            error!("Windows service exit: {}", e);
        }
        return Ok(());
    }

    let is_helper = args.iter().any(|a| a == "--helper");
    let helper_session_id = args
        .iter()
        .position(|a| a == "--session-id")
        .and_then(|p| args.get(p + 1))
        .and_then(|s| s.parse::<u32>().ok());
    if is_helper {
        info!(
            "Starting AegisDesk user-session helper (Windows session_id={:?})",
            helper_session_id
        );
    }

    let mut cfg = HostConfig::load_or_default(&default_data_dir());
    if args.iter().any(|a| a == "--low-spec") {
        cfg.low_spec_mode = true;
    }
    let headless = args.iter().any(|a| a == "--headless");
    let synthetic = args.iter().any(|a| a == "--synthetic");

    if let Some(pos) = args.iter().position(|a| a == "--signaling") {
        if let Some(url) = args.get(pos + 1) {
            cfg.signaling_url = url.clone();
        }
    }

    let id_path = cfg.data_dir.join("identity.key");
    let identity = DeviceIdentity::load_or_generate(&id_path)?;

    let audit_path = cfg.data_dir.join("audit.jsonl");
    match AuditLog::verify_chain(&audit_path) {
        Ok(true) => {}
        Ok(false) => {
            error!(
                "SECURITY ALERT: Audit log hash chain verification FAILED at {:?}!",
                audit_path
            );
            return Err("audit log integrity check failed".into());
        }
        Err(e) => {
            error!("Failed to inspect audit log {:?}: {}", audit_path, e);
        }
    }
    let audit = Arc::new(AuditLog::open(&audit_path)?);

    let mut pin_mgr = SessionPinManager::new();
    let initial_pin = pin_mgr.generate_pin(Duration::from_secs(300));

    let unattended = UnattendedVerifier::from_config(
        cfg.unattended_enabled,
        cfg.unattended_password_hash.as_deref(),
        cfg.unattended_totp_secret_b32.as_deref(),
    );

    println!("=========================================================");
    println!("  AegisDesk Host Agent (CPU-First, End-to-End Encrypted)");
    println!("  Your Device ID : {}", identity.formatted_device_id());
    println!("  Ed25519 FP     : {}", &identity.fingerprint_hex()[..32]);
    println!(
        "  One-Time PIN   : {} (valid 5 min, Argon2id hashed)",
        *initial_pin
    );
    println!("  Low-Spec Mode  : {}", cfg.low_spec_mode);
    println!(
        "  Unattended     : {} (opt-in disabled by default)",
        cfg.unattended_enabled
    );
    println!("  Emergency Kill : Ctrl + Alt + Pause");
    println!("=========================================================");

    let state = Arc::new(HostRuntimeState::new(
        identity,
        cfg.clone(),
        pin_mgr,
        Some((*initial_pin).clone()),
        unattended,
        audit,
        synthetic,
        headless,
    ));

    let consent_bridge = Arc::new(ConsentPromptBridge::new());
    let prompter = Arc::new(IpcConsentPrompter {
        bridge: consent_bridge.clone(),
        fallback: InteractiveConsentPrompter,
    });

    // Local authenticated IPC server for aegis-gui
    {
        let st_ipc = state.clone();
        let br_ipc = consent_bridge.clone();
        tokio::spawn(async move {
            serve_ipc(st_ipc, br_ipc).await;
        });
    }

    let quic_bind_addr: std::net::SocketAddr = cfg
        .quic_bind
        .parse()
        .unwrap_or_else(|_| "0.0.0.0:3481".parse().unwrap());
    let quic_ep_res = build_quic_server(quic_bind_addr)
        .or_else(|_| build_quic_server("0.0.0.0:0".parse().unwrap()));
    if let Ok(quic_ep) = quic_ep_res {
        if let Ok(addr) = quic_ep.local_addr() {
            state.quic_port.store(addr.port(), Ordering::SeqCst);
            info!("QUIC P2P endpoint listening at {}", addr);
        }
        let st_q = state.clone();
        let pr_q = prompter.clone();
        tokio::spawn(async move {
            run_quic_accept_loop(quic_ep, st_q, pr_q).await;
        });
    }

    if let Some(ws_bind) = cfg.direct_ws_bind.clone() {
        let st = state.clone();
        let pr = prompter.clone();
        tokio::spawn(async move {
            serve_direct_ws(ws_bind, st, pr).await;
        });
    }

    let st_sig = state.clone();
    let pr_sig = prompter.clone();
    let sig_url_rx = state.signaling_url_tx.subscribe();
    tokio::spawn(async move {
        run_signaling_client(sig_url_rx, st_sig, pr_sig).await;
    });

    let ws_port = cfg
        .direct_ws_bind
        .as_deref()
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .map(|a| a.port())
        .unwrap_or(9001);
    let st_lan = state.clone();
    let lan_port = cfg.lan_discovery_port;
    tokio::spawn(async move {
        run_lan_discovery_responder(st_lan, ws_port, lan_port).await;
    });

    tokio::signal::ctrl_c().await?;
    info!("Shutting down AegisDesk host agent.");
    Ok(())
}
