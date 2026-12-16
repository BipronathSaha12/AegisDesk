use aegisdesk_host::audit::AuditLog;
use aegisdesk_host::config::HostConfig;
use aegisdesk_host::crypto::auth::{SessionPinManager, UnattendedVerifier};
use aegisdesk_host::identity::DeviceIdentity;
use aegisdesk_host::net::quic::{build_quic_server, run_quic_accept_loop};
use aegisdesk_host::net::relay_client::{run_signaling_client, serve_direct_ws};
use aegisdesk_host::net::session::HostRuntimeState;
use aegisdesk_host::safety::consent::InteractiveConsentPrompter;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();

    #[cfg(windows)]
    if args.iter().any(|a| a == "--service") {
        if let Err(e) = aegisdesk_host::platform::win_service::run_windows_service() {
            error!("Windows service exit: {}", e);
        }
        return Ok(());
    }

    let mut cfg = HostConfig::default();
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
            error!("SECURITY ALERT: Audit log hash chain verification FAILED at {:?}!", audit_path);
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
    println!("  AegisDesk Host Agent (CPU-First, Zero-Knowledge E2EE)");
    println!("  Your Device ID : {}", identity.formatted_device_id());
    println!("  Ed25519 FP     : {}", &identity.fingerprint_hex()[..32]);
    println!("  One-Time PIN   : {} (valid 5 min, Argon2id hashed)", *initial_pin);
    println!("  Low-Spec Mode  : {}", cfg.low_spec_mode);
    println!("  Unattended     : {} (opt-in disabled by default)", cfg.unattended_enabled);
    println!("  Emergency Kill : Ctrl + Alt + Pause");
    println!("=========================================================");

    let state = Arc::new(HostRuntimeState {
        identity,
        config: cfg.clone(),
        pin_manager: Mutex::new(pin_mgr),
        unattended: Mutex::new(unattended),
        backoff: Mutex::new(Default::default()),
        audit,
        prefer_synthetic_capture: synthetic,
        headless,
    });
    let prompter = Arc::new(InteractiveConsentPrompter);

    if let Ok(quic_ep) = build_quic_server(cfg.quic_bind.parse()?) {
        info!("QUIC P2P endpoint listening at {}", quic_ep.local_addr()?);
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
    tokio::spawn(async move {
        run_signaling_client(cfg.signaling_url, st_sig, pr_sig).await;
    });

    tokio::signal::ctrl_c().await?;
    info!("Shutting down AegisDesk host agent.");
    Ok(())
}
