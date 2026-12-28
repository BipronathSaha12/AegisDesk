use aegis_core::crypto::auth::PERM_ALL;
use aegis_core::crypto::noise::{NoiseHandshake, NoiseTransport, Role};
use aegis_core::engine::decoder::TileDecoder;
use aegis_core::identity::{pubkey_fingerprint_hex, short_auth_code, DeviceIdentity};
use aegis_core::lan_discovery::{build_lan_query, verify_lan_reply, LanBeaconReply};
use aegis_core::protocol::frame::{
    ControlOp, InnerMessage, InputEvent, OuterEnvelope, OuterType, CODEC_CAP_LZ4, CODEC_CAP_RAW,
    CODEC_CAP_RGB565, CODEC_CAP_YUV420_LZ4, CODEC_CAP_ZSTD, MAX_OUTER_PAYLOAD,
};
use aegis_core::protocol::replay::ReplayWindow;
use aegis_core::transfer::OutboundFileTransfer;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::BytesMut;
use eframe::egui;
use futures_util::{SinkExt, StreamExt};
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[derive(Debug, Clone)]
pub struct DecodedTilePatch {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub screen_w: usize,
    pub screen_h: usize,
    pub rgba: Vec<u8>,
}

#[derive(Debug)]
pub enum ViewerUiEvent {
    Connecting(String),
    WaitingForConsent {
        peer_device_id: u32,
        peer_name: String,
        peer_fp_hex: String,
        sas_code: String,
        key_warning: Option<String>,
    },
    NeedPinAuth {
        peer_device_id: u32,
        peer_name: String,
        peer_fp_hex: String,
        sas_code: String,
        key_warning: Option<String>,
    },
    AuthFailed(String),
    SessionStarted {
        transport_label: String,
        monitor_count: u16,
        width: u16,
        height: u16,
        peer_device_id: u32,
        peer_fp_hex: String,
        peer_name: String,
    },
    TileBatch(Vec<DecodedTilePatch>),
    ClipboardFromHost(String),
    StatusToast(String),
    Disconnected(String),
}

#[derive(Debug)]
pub enum ViewerCommand {
    SubmitAuth { secret: String, totp: String },
    SendInput(InputEvent),
    SwitchMonitor(u16),
    SetLowSpec(bool),
    SendClipboard(String),
    SendFile(PathBuf),
    Disconnect,
}

#[derive(Clone)]
pub struct ViewerHandle {
    pub cmd_tx: mpsc::Sender<ViewerCommand>,
}

impl ViewerHandle {
    pub fn connect(
        rt: &tokio::runtime::Runtime,
        target: String,
        signaling_url: String,
        lan_discovery_port: u16,
        trusted_pins: Vec<(u32, String)>,
        identity: DeviceIdentity,
        ui_tx: mpsc::UnboundedSender<ViewerUiEvent>,
        egui_ctx: egui::Context,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<ViewerCommand>(256);
        rt.spawn(async move {
            if let Err(e) = run_viewer_session(
                target,
                signaling_url,
                lan_discovery_port,
                trusted_pins,
                identity,
                cmd_rx,
                ui_tx.clone(),
                egui_ctx.clone(),
            )
            .await
            {
                let _ = ui_tx.send(ViewerUiEvent::Disconnected(format!("{e}")));
                egui_ctx.request_repaint();
            }
        });
        Self { cmd_tx }
    }

    pub fn send(&self, cmd: ViewerCommand) {
        let _ = self.cmd_tx.try_send(cmd);
    }
}

#[derive(Debug, Deserialize)]
struct SignalResp {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    session_id: u32,
    #[serde(default)]
    relay_token: String,
    #[serde(default)]
    pubkey_b64: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug)]
struct SkipTlsVerify;
impl ServerCertVerifier for SkipTlsVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Transport TLS cert is ephemeral; real authentication & E2EE occur in Noise_XX + Ed25519 binding.
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

async fn open_quic_bi(
    addr: SocketAddr,
) -> Result<(Endpoint, quinn::SendStream, quinn::RecvStream), Box<dyn std::error::Error + Send + Sync>> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(SkipTlsVerify))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"aegis-wp/1".to_vec()];

    let mut ep = Endpoint::client("0.0.0.0:0".parse()?)?;
    ep.set_default_client_config(ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    )));

    let conn = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        ep.connect(addr, "aegisdesk.local")?,
    )
    .await??;
    let (send_s, recv_s) = conn.open_bi().await?;
    Ok((ep, send_s, recv_s))
}

fn spawn_quic_bridge(
    ep: Endpoint,
    mut send_s: quinn::SendStream,
    mut recv_s: quinn::RecvStream,
    mut net_out_rx: mpsc::Receiver<Vec<u8>>,
    net_in_tx: mpsc::Sender<Vec<u8>>,
) {
    tokio::spawn(async move {
        let _ep = ep;
        while let Some(pkt) = net_out_rx.recv().await {
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            let l = (pkt.len() as u16).to_be_bytes();
            if send_s.write_all(&l).await.is_err() || send_s.write_all(&pkt).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let mut l = [0u8; 2];
            if recv_s.read_exact(&mut l).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(l) as usize;
            if len == 0 || len > 65520 {
                break;
            }
            let mut buf = vec![0u8; len];
            if recv_s.read_exact(&mut buf).await.is_err() {
                break;
            }
            if net_in_tx.send(buf).await.is_err() {
                break;
            }
        }
    });
}

fn local_broadcast_targets(discovery_port: u16) -> Vec<SocketAddr> {
    let mut addrs = vec![
        SocketAddr::from(([255, 255, 255, 255], discovery_port)),
        SocketAddr::from(([127, 0, 0, 1], discovery_port)),
    ];
    for probe in ["8.8.8.8:80", "192.168.1.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
        if let Ok(udp) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if udp.connect(probe).is_ok() {
                if let Ok(SocketAddr::V4(local_v4)) = udp.local_addr() {
                    let o = local_v4.ip().octets();
                    if !local_v4.ip().is_loopback() && o[0] != 0 {
                        let subnet_bcast = SocketAddr::from(([o[0], o[1], o[2], 255], discovery_port));
                        if !addrs.contains(&subnet_bcast) {
                            addrs.push(subnet_bcast);
                        }
                    }
                }
            }
        }
    }
    addrs
}

fn is_localhost_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("://127.0.0.1") || lower.contains("://localhost") || lower.contains("://[::1]")
}

async fn discover_lan_peer(
    target_id: u32,
    discovery_port: u16,
) -> Option<(SocketAddr, u16, [u8; 32])> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let _ = sock.set_broadcast(true);
    let nonce: u64 = rand::random();
    let query = build_lan_query(target_id, nonce);
    let targets = local_broadcast_targets(discovery_port);
    for t in &targets {
        let _ = sock.send_to(&query, t).await;
    }

    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1200);
    let mut resent = false;

    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(
            rem.min(std::time::Duration::from_millis(350)),
            sock.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, from))) => {
                if let Ok(reply) = serde_json::from_slice::<LanBeaconReply>(&buf[..n]) {
                    if verify_lan_reply(&reply, target_id, nonce) {
                        if let Ok(pk_bytes) = hex::decode(&reply.pubkey_hex) {
                            if let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes) {
                                return Some((
                                    SocketAddr::new(from.ip(), reply.quic_port),
                                    reply.ws_port,
                                    pk_arr,
                                ));
                            }
                        }
                    }
                }
            }
            Err(_) if !resent => {
                resent = true;
                for t in &targets {
                    let _ = sock.send_to(&query, t).await;
                }
            }
            _ => break,
        }
    }
    None
}

async fn run_viewer_session(
    target: String,
    signaling_url: String,
    lan_discovery_port: u16,
    trusted_pins: Vec<(u32, String)>,
    identity: DeviceIdentity,
    mut cmd_rx: mpsc::Receiver<ViewerCommand>,
    ui_tx: mpsc::UnboundedSender<ViewerUiEvent>,
    egui_ctx: egui::Context,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let trimmed = target.trim().to_string();
    let (net_out_tx, mut net_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (net_in_tx, mut net_in_rx) = mpsc::channel::<Vec<u8>>(128);
    let mut session_id = 1u32;
    let mut expected_target_id: Option<u32> = None;
    let mut expected_host_pk: Option<[u8; 32]> = None;
    let transport_label: String;

    if let Some(quic_target) = trimmed.strip_prefix("quic://") {
        let _ = ui_tx.send(ViewerUiEvent::Connecting(format!("Connecting QUIC P2P to {quic_target}...")));
        egui_ctx.request_repaint();
        let addr: SocketAddr = quic_target.parse()?;
        let (ep, send_s, recv_s) = open_quic_bi(addr).await?;
        spawn_quic_bridge(ep, send_s, recv_s, net_out_rx, net_in_tx);
        transport_label = "P2P QUIC (Noise_XX)".to_string();
    } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        let _ = ui_tx.send(ViewerUiEvent::Connecting(format!("Connecting Direct WS to {trimmed}...")));
        egui_ctx.request_repaint();

        let (ws, _) = connect_async(&trimmed).await?;
        let (mut ws_tx, mut ws_rx) = ws.split();
        transport_label = "Direct WS (Noise_XX)".to_string();

        tokio::spawn(async move {
            while let Some(pkt) = net_out_rx.recv().await {
                if ws_tx.send(Message::Binary(pkt)).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_rx.next().await {
                if let Message::Binary(bin) = msg {
                    if net_in_tx.send(bin).await.is_err() {
                        break;
                    }
                } else if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        });
    } else {
        // 9-digit Device ID: try zero-config LAN discovery first, then fallback to Go Signaling & Relay
        let target_id: u32 = trimmed
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .map_err(|_| "Invalid 9-digit Device ID or ws:// / quic:// URL")?;
        if target_id == identity.device_id {
            return Err("Cannot connect to your own Device ID".into());
        }
        expected_target_id = Some(target_id);

        let _ = ui_tx.send(ViewerUiEvent::Connecting(format!(
            "Searching LAN & relay for {target_id:09}..."
        )));
        egui_ctx.request_repaint();

        if let Some((lan_quic_addr, lan_ws_port, lan_pk)) =
            discover_lan_peer(target_id, lan_discovery_port).await
        {
            expected_host_pk = Some(lan_pk);
            let _ = ui_tx.send(ViewerUiEvent::Connecting(format!(
                "Found {target_id:09} on LAN..."
            )));
            egui_ctx.request_repaint();
            let quic_ok = if lan_quic_addr.port() > 0 {
                open_quic_bi(lan_quic_addr).await.ok()
            } else {
                None
            };
            if let Some((ep, send_s, recv_s)) = quic_ok {
                spawn_quic_bridge(ep, send_s, recv_s, net_out_rx, net_in_tx);
                transport_label = "LAN P2P QUIC (Noise_XX)".to_string();
            } else {
                let lan_ws_url = format!("ws://{}:{lan_ws_port}", lan_quic_addr.ip());
                let (ws, _) = connect_async(&lan_ws_url).await.map_err(|e| {
                    format!(
                        "Found {target_id:09} on LAN ({}), but direct QUIC and WS ({lan_ws_url}) were blocked ({e}). Allow aegisdesk-host.exe through Windows Firewall.",
                        lan_quic_addr.ip()
                    )
                })?;
                let (mut ws_tx, mut ws_rx) = ws.split();
                tokio::spawn(async move {
                    while let Some(pkt) = net_out_rx.recv().await {
                        if ws_tx.send(Message::Binary(pkt)).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some(Ok(msg)) = ws_rx.next().await {
                        if let Message::Binary(bin) = msg {
                            if net_in_tx.send(bin).await.is_err() {
                                break;
                            }
                        } else if matches!(msg, Message::Close(_)) {
                            break;
                        }
                    }
                });
                transport_label = "LAN Direct WS (Noise_XX)".to_string();
            }
        } else {
            let _ = ui_tx.send(ViewerUiEvent::Connecting(format!(
                "Contacting relay..."
            )));
            egui_ctx.request_repaint();

            let (ws, _) = connect_async(&signaling_url).await.map_err(|e| {
                if is_localhost_url(&signaling_url) {
                    format!(
                        "Peer {target_id:09} not found on this Wi-Fi/LAN. For different Wi-Fi networks, deploy server-go and set your wss:// Relay URL in Settings (localhost only works on this PC)."
                    )
                } else {
                    format!(
                        "Peer {target_id:09} not found on LAN, and Relay ({signaling_url}) is unreachable ({e})."
                    )
                }
            })?;
            let (mut ws_tx, mut ws_rx) = ws.split();
            transport_label = "Encrypted Relay (Noise_XX)".to_string();

            // Use a separate ephemeral Ed25519 identity for the viewer relay socket so it never
            // evicts our own background host daemon's persistent Device ID in signaling `hub.go`.
            let relay_identity = DeviceIdentity::generate_ephemeral();
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let reg = serde_json::json!({
                "type": "register",
                "device_id": relay_identity.device_id,
                "pubkey_b64": B64.encode(relay_identity.public_key_bytes()),
                "sig_b64": B64.encode(relay_identity.sign_registration(ts)),
                "timestamp": ts,
                "display_name": "AegisGUI",
            });
            ws_tx.send(Message::Text(reg.to_string())).await?;

            let relay_token: Vec<u8>;
            loop {
                let Some(Ok(msg)) = ws_rx.next().await else {
                    return Err("signaling closed before session_ready".into());
                };
                if let Message::Text(txt) = msg {
                    let parsed: SignalResp = serde_json::from_str(&txt)?;
                    if parsed.kind == "registered" {
                        let req = serde_json::json!({
                            "type": "connect_request",
                            "target_id": target_id,
                            "timestamp": ts,
                            "display_name": "AegisGUI",
                        });
                        ws_tx.send(Message::Text(req.to_string())).await?;
                    } else if parsed.kind == "session_ready" {
                        session_id = parsed.session_id;
                        relay_token = parsed.relay_token.into_bytes();
                        if !parsed.pubkey_b64.is_empty() {
                            if let Ok(raw_pk) = B64.decode(&parsed.pubkey_b64) {
                                if let Ok(pk_arr) = <[u8; 32]>::try_from(raw_pk) {
                                    expected_host_pk = Some(pk_arr);
                                }
                            }
                        }
                        break;
                    } else if parsed.kind == "error" {
                        return Err(format!("signaling error: {}", parsed.reason).into());
                    }
                }
            }

            tokio::spawn(async move {
                let mut ping_tick = tokio::time::interval(std::time::Duration::from_secs(30));
                ping_tick.tick().await;
                loop {
                    tokio::select! {
                        maybe_pkt = net_out_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break; };
                            let mut wrapped = Vec::with_capacity(2 + relay_token.len() + 4 + pkt.len());
                            wrapped.extend_from_slice(&(relay_token.len() as u16).to_be_bytes());
                            wrapped.extend_from_slice(&relay_token);
                            wrapped.extend_from_slice(&target_id.to_be_bytes());
                            wrapped.extend_from_slice(&pkt);
                            if ws_tx.send(Message::Binary(wrapped)).await.is_err() {
                                break;
                            }
                        }
                        _ = ping_tick.tick() => {
                            if ws_tx.send(Message::Ping(Vec::new())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    if let Message::Binary(bin) = msg {
                        if net_in_tx.send(bin).await.is_err() {
                            break;
                        }
                    } else if matches!(msg, Message::Close(_)) {
                        break;
                    }
                }
            });
        }
    }

    // Execute Noise_XX_25519_ChaChaPoly_BLAKE2s Initiator Handshake
    let mut hs = NoiseHandshake::new(Role::Initiator)?;
    let mut replay = ReplayWindow::new();
    let mut seq_out = 1u64;
    let mut enc_buf = Vec::with_capacity(MAX_OUTER_PAYLOAD);
    let mut inner_buf = BytesMut::with_capacity(MAX_OUTER_PAYLOAD);
    let mut cipher_buf = Vec::with_capacity(MAX_OUTER_PAYLOAD);
    let mut plain_buf = Vec::with_capacity(MAX_OUTER_PAYLOAD);

    let send_outer = |otype: OuterType,
                      payload: Vec<u8>,
                      seq: &mut u64,
                      scratch: &mut Vec<u8>,
                      tx: &mpsc::Sender<Vec<u8>>|
     -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let env = OuterEnvelope {
            outer_type: otype,
            session_id,
            seq: *seq,
            flags: 0,
            payload,
        };
        *seq += 1;
        env.encode(scratch)?;
        tx.try_send(scratch.clone())
            .map_err(|_| "outbound channel closed")?;
        Ok(())
    };

    let m1 = hs.write_message(&[])?;
    send_outer(OuterType::NoiseHandshake, m1, &mut seq_out, &mut enc_buf, &net_out_tx)?;

    let pkt2 = net_in_rx.recv().await.ok_or("peer closed during handshake")?;
    let env2 = OuterEnvelope::decode(&pkt2)?;
    if env2.outer_type != OuterType::NoiseHandshake
        || env2.session_id != session_id
        || !replay.check_and_accept(env2.seq)
    {
        return Err("invalid handshake packet 2 envelope/replay".into());
    }
    hs.read_message(&env2.payload)?;

    let m3 = hs.write_message(&[])?;
    send_outer(OuterType::NoiseHandshake, m3, &mut seq_out, &mut enc_buf, &net_out_tx)?;

    let mut noise: NoiseTransport = hs.into_transport()?;

    // Send our Ed25519 identity binding proof & verify Host identity
    let my_id_msg = noise.build_identity_msg(&identity, "AegisGUI");
    noise.encrypt_inner(&my_id_msg, 0, &mut inner_buf, &mut cipher_buf)?;
    send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;

    let pkt_hid = net_in_rx.recv().await.ok_or("peer closed before identity")?;
    let env_hid = OuterEnvelope::decode(&pkt_hid)?;
    if env_hid.outer_type != OuterType::NoiseTransport
        || env_hid.session_id != session_id
        || !replay.check_and_accept(env_hid.seq)
    {
        return Err("invalid host identity envelope/replay".into());
    }
    noise.decrypt(&env_hid.payload, &mut plain_buf)?;
    let (_, hid_msg) = InnerMessage::decode(&plain_buf)?;
    let (peer_dev_id, peer_fp_hex, peer_name, sas_code) = match hid_msg {
        InnerMessage::HandshakeIdentity {
            ed25519_pk,
            device_id,
            sig,
            display_name,
        } => {
            noise.verify_peer_identity(&ed25519_pk, device_id, &sig)?;
            if let Some(exp_id) = expected_target_id {
                if device_id != exp_id {
                    return Err(format!(
                        "SECURITY ALERT: Target Device ID mismatch (expected {exp_id:09}, peer proved {device_id:09})"
                    )
                    .into());
                }
            }
            if let Some(exp_pk) = expected_host_pk {
                if ed25519_pk != exp_pk {
                    return Err("SECURITY ALERT: Host Ed25519 public key does not match discovery/signaling binding".into());
                }
            }
            let fp = pubkey_fingerprint_hex(&ed25519_pk);
            let sas = short_auth_code(
                &Sha256::digest(identity.public_key_bytes()).into(),
                &Sha256::digest(ed25519_pk).into(),
            );
            (device_id, fp, display_name, sas)
        }
        _ => return Err("expected HandshakeIdentity".into()),
    };

    // TOFU pinning check against trusted_devices
    let key_warning = trusted_pins.iter().find(|(id, _)| *id == peer_dev_id).and_then(|(_, saved_fp)| {
        if saved_fp != &peer_fp_hex {
            Some(format!(
                "WARNING: Host Key Changed (Possible MITM)! Saved FP: {}..., New FP: {}...",
                &saved_fp[..16.min(saved_fp.len())],
                &peer_fp_hex[..16.min(peer_fp_hex.len())]
            ))
        } else {
            None
        }
    });

    if key_warning.is_some() {
        // Hold authentication on TOFU key change until user reviews the MITM warning
        let _ = ui_tx.send(ViewerUiEvent::NeedPinAuth {
            peer_device_id: peer_dev_id,
            peer_name: peer_name.clone(),
            peer_fp_hex: peer_fp_hex.clone(),
            sas_code: sas_code.clone(),
            key_warning: key_warning.clone(),
        });
        egui_ctx.request_repaint();
    } else {
        // Immediately send AnyDesk/TeamViewer-style Interactive Permission Request (auth_mode = 0x00)
        // so the remote user sees Accept / Reject right away without requiring an upfront PIN.
        let interactive_req = InnerMessage::AuthChallengeResp {
            auth_mode: 0x00,
            requested_perms: PERM_ALL,
            secret: String::new(),
            totp_code: [0u8; 8],
        };
        noise.encrypt_inner(&interactive_req, 0, &mut inner_buf, &mut cipher_buf)?;
        send_outer(
            OuterType::NoiseTransport,
            cipher_buf.clone(),
            &mut seq_out,
            &mut enc_buf,
            &net_out_tx,
        )?;

        let _ = ui_tx.send(ViewerUiEvent::WaitingForConsent {
            peer_device_id: peer_dev_id,
            peer_name: peer_name.clone(),
            peer_fp_hex: peer_fp_hex.clone(),
            sas_code: sas_code.clone(),
            key_warning: None,
        });
        egui_ctx.request_repaint();
    }

    // Wait for remote host acceptance (or PIN / TOTP fallback if host requires it)
    let mut decoder = TileDecoder::new();
    let mut authenticated = false;

    loop {
        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    ViewerCommand::SubmitAuth { secret, totp } => {
                        let mut totp_arr = [0u8; 8];
                        let tbytes = totp.trim().as_bytes();
                        let len = tbytes.len().min(8);
                        totp_arr[..len].copy_from_slice(&tbytes[..len]);
                        let auth_mode = if len > 0 { 0x02 } else { 0x01 };
                        let msg = InnerMessage::AuthChallengeResp {
                            auth_mode,
                            requested_perms: PERM_ALL,
                            secret,
                            totp_code: totp_arr,
                        };
                        noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf)?;
                        send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                    }
                    ViewerCommand::SendInput(ev) if authenticated => {
                        let msg = InnerMessage::Input(ev);
                        noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf)?;
                        send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                    }
                    ViewerCommand::SwitchMonitor(idx) if authenticated => {
                        let msg = InnerMessage::Control(ControlOp::SwitchMonitor(idx));
                        noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf)?;
                        send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                    }
                    ViewerCommand::SetLowSpec(on) if authenticated => {
                        let msg = InnerMessage::Control(ControlOp::SetLowSpec(on));
                        noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf)?;
                        send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                    }
                    ViewerCommand::SendClipboard(text) if authenticated => {
                        let msg = InnerMessage::ClipboardSync { mime_type: 0x01, text };
                        noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf)?;
                        send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                    }
                    ViewerCommand::SendFile(path) if authenticated => {
                        let tid: u32 = rand::random();
                        if let Ok(mut tx_file) = OutboundFileTransfer::open(tid, &path, 128 * 1024 * 1024) {
                            let offer = tx_file.offer_msg();
                            noise.encrypt_inner(&offer, 0, &mut inner_buf, &mut cipher_buf)?;
                            send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                            while let Ok(Some(chunk_msg)) = tx_file.next_chunk_msg() {
                                noise.encrypt_inner(&chunk_msg, 0, &mut inner_buf, &mut cipher_buf)?;
                                send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                            }
                            let _ = ui_tx.send(ViewerUiEvent::StatusToast(format!("Sent file: {}", tx_file.filename)));
                            egui_ctx.request_repaint();
                        }
                    }
                    ViewerCommand::Disconnect => {
                        if authenticated {
                            let msg = InnerMessage::Control(ControlOp::Disconnect);
                            let _ = noise.encrypt_inner(&msg, 0, &mut inner_buf, &mut cipher_buf);
                            let _ = send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx);
                        }
                        break;
                    }
                    _ => {}
                }
            }
            maybe_pkt = net_in_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                let Ok(env) = OuterEnvelope::decode(&pkt) else { continue; };
                if env.outer_type == OuterType::RelayKeepalive {
                    continue;
                }
                if env.outer_type != OuterType::NoiseTransport
                    || env.session_id != session_id
                    || !replay.check_and_accept(env.seq)
                {
                    continue;
                }
                if noise.decrypt(&env.payload, &mut plain_buf).is_err() {
                    continue;
                }
                let Ok((_, inner)) = InnerMessage::decode(&plain_buf) else { continue; };
                match inner {
                    InnerMessage::AuthResult { status, monitor_count, width, height, .. } => {
                        if status == 0 {
                            authenticated = true;
                            let caps = InnerMessage::ViewerCaps {
                                supported_codecs: CODEC_CAP_RAW | CODEC_CAP_LZ4 | CODEC_CAP_ZSTD | CODEC_CAP_YUV420_LZ4 | CODEC_CAP_RGB565,
                                low_spec_mode: false,
                                preferred_max_fps: 30,
                            };
                            noise.encrypt_inner(&caps, 0, &mut inner_buf, &mut cipher_buf)?;
                            send_outer(OuterType::NoiseTransport, cipher_buf.clone(), &mut seq_out, &mut enc_buf, &net_out_tx)?;
                            let _ = ui_tx.send(ViewerUiEvent::SessionStarted {
                                transport_label: transport_label.clone(),
                                monitor_count: monitor_count.max(1),
                                width,
                                height,
                                peer_device_id: peer_dev_id,
                                peer_fp_hex: peer_fp_hex.clone(),
                                peer_name: peer_name.clone(),
                            });
                        } else if status == 0x04 {
                            let _ = ui_tx.send(ViewerUiEvent::NeedPinAuth {
                                peer_device_id: peer_dev_id,
                                peer_name: peer_name.clone(),
                                peer_fp_hex: peer_fp_hex.clone(),
                                sas_code: sas_code.clone(),
                                key_warning: key_warning.clone(),
                            });
                        } else if status == 0x02 {
                            return Err("Remote user declined the permission request.".into());
                        } else {
                            let _ = ui_tx.send(ViewerUiEvent::AuthFailed(format!("Authentication rejected (status {status})")));
                        }
                        egui_ctx.request_repaint();
                    }
                    InnerMessage::TileDelta { screen_width, screen_height, tiles, .. } if authenticated => {
                        let mut patches = Vec::with_capacity(tiles.len());
                        for t in &tiles {
                            if let Ok(rgba) = decoder.decode_tile_rgba(t) {
                                patches.push(DecodedTilePatch {
                                    x: t.x as usize,
                                    y: t.y as usize,
                                    w: t.w as usize,
                                    h: t.h as usize,
                                    screen_w: screen_width as usize,
                                    screen_h: screen_height as usize,
                                    rgba: rgba.to_vec(),
                                });
                            }
                        }
                        if !patches.is_empty() {
                            let _ = ui_tx.send(ViewerUiEvent::TileBatch(patches));
                            egui_ctx.request_repaint();
                        }
                    }
                    InnerMessage::ClipboardSync { text, .. } if authenticated => {
                        let _ = ui_tx.send(ViewerUiEvent::ClipboardFromHost(text));
                        egui_ctx.request_repaint();
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = ui_tx.send(ViewerUiEvent::Disconnected("Session closed".into()));
    egui_ctx.request_repaint();
    Ok(())
}

pub fn egui_key_to_vk(key: egui::Key) -> Option<u32> {
    use egui::Key;
    let vk: u32 = match key {
        Key::Enter => 0x0D,
        Key::Backspace => 0x08,
        Key::Tab => 0x09,
        Key::Escape => 0x1B,
        Key::Space => 0x20,
        Key::Delete => 0x2E,
        Key::ArrowLeft => 0x25,
        Key::ArrowUp => 0x26,
        Key::ArrowRight => 0x27,
        Key::ArrowDown => 0x28,
        Key::A => 0x41, Key::B => 0x42, Key::C => 0x43, Key::D => 0x44, Key::E => 0x45,
        Key::F => 0x46, Key::G => 0x47, Key::H => 0x48, Key::I => 0x49, Key::J => 0x4A,
        Key::K => 0x4B, Key::L => 0x4C, Key::M => 0x4D, Key::N => 0x4E, Key::O => 0x4F,
        Key::P => 0x50, Key::Q => 0x51, Key::R => 0x52, Key::S => 0x53, Key::T => 0x54,
        Key::U => 0x55, Key::V => 0x56, Key::W => 0x57, Key::X => 0x58, Key::Y => 0x59,
        Key::Z => 0x5A,
        Key::Num0 => 0x30, Key::Num1 => 0x31, Key::Num2 => 0x32, Key::Num3 => 0x33, Key::Num4 => 0x34,
        Key::Num5 => 0x35, Key::Num6 => 0x36, Key::Num7 => 0x37, Key::Num8 => 0x38, Key::Num9 => 0x39,
        _ => return None,
    };
    Some(vk)
}

#[allow(dead_code)]
#[derive(Serialize)]
struct UnusedPlaceholder;
