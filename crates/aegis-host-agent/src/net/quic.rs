use aegis_core::lan_discovery::{parse_lan_query, sign_lan_reply};
use crate::net::session::{run_host_session, HostRuntimeState};
use crate::safety::consent::ConsentPrompter;
use quinn::{Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};
use tracing::{info, warn};

/// Builds a lightweight QUIC server endpoint with an ephemeral cert;
/// true E2EE & device identity are enforced inside the Noise_XX layer.
pub fn build_quic_server(
    bind_addr: SocketAddr,
) -> Result<Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    let cert = rcgen::generate_simple_self_signed(vec!["aegisdesk.local".to_string()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut server_crypto = rustls::ServerConfig::builder_with_provider(
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)?;
    server_crypto.alpn_protocols = vec![b"aegis-wp/1".to_vec()];

    let server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)?,
    ));
    let endpoint = Endpoint::server(server_config, bind_addr)?;
    Ok(endpoint)
}

/// Accepts incoming direct P2P QUIC connections and bridges length-prefixed AEGIS-WP/1
/// frames directly into `run_host_session`.
pub async fn run_quic_accept_loop(
    endpoint: Endpoint,
    state: Arc<HostRuntimeState>,
    prompter: Arc<dyn ConsentPrompter>,
) {
    let mut next_sid: u32 = 10_000;
    let conn_limit = Arc::new(Semaphore::new(8));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            warn!("QUIC incoming connection limit reached; dropping incoming");
            continue;
        };
        let state = state.clone();
        let prompter = prompter.clone();
        next_sid = next_sid.wrapping_add(1).max(1);
        let sid = next_sid;

        tokio::spawn(async move {
            let _permit = permit;
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    warn!("QUIC incoming handshake failed: {}", e);
                    return;
                }
            };
            info!("Direct P2P QUIC peer connected from {}", conn.remote_address());

            let Ok((mut send_stream, mut recv_stream)) = conn.accept_bi().await else {
                warn!("QUIC peer failed to open bidirectional stream");
                return;
            };

            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);

            let sess_task = tokio::spawn(run_host_session(state, prompter, sid, in_rx, out_tx));

            let write_task = tokio::spawn(async move {
                while let Some(pkt) = out_rx.recv().await {
                    if pkt.len() > u16::MAX as usize {
                        continue;
                    }
                    let len_buf = (pkt.len() as u16).to_be_bytes();
                    if send_stream.write_all(&len_buf).await.is_err()
                        || send_stream.write_all(&pkt).await.is_err()
                    {
                        break;
                    }
                }
            });

            loop {
                let mut len_buf = [0u8; 2];
                if recv_stream.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let frame_len = u16::from_be_bytes(len_buf) as usize;
                if frame_len == 0 || frame_len > 65520 {
                    break;
                }
                let mut frame = vec![0u8; frame_len];
                if recv_stream.read_exact(&mut frame).await.is_err() {
                    break;
                }
                if in_tx.send(frame).await.is_err() {
                    break;
                }
            }
            drop(in_tx);
            let _ = sess_task.await;
            write_task.abort();
        });
    }
}

/// Queries the Go STUN UDP reflector to learn our public NAT-mapped IP:Port for UDP hole punching.
pub async fn probe_stun_reflexive_addr(
    stun_addr: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(stun_addr).await?;
    let mut req = Vec::with_capacity(14);
    req.extend_from_slice(b"AGSTUN");
    let nonce: [u8; 8] = rand::random();
    req.extend_from_slice(&nonce);
    sock.send(&req).await?;

    let mut resp = [0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut resp)).await??;
    if n > 15 && &resp[..7] == b"AGSTUNR" && resp[7..15] == nonce {
        Ok(String::from_utf8_lossy(&resp[15..n]).to_string())
    } else {
        Err("invalid STUN reflection response".into())
    }
}

/// Sends simultaneous UDP hole-punch probes to a peer's reflexive candidate address.
/// Returns `true` if a symmetric `"AEGISPUNCH"` probe/ack is exchanged before timeout.
pub async fn punch_udp_hole(
    peer_candidate: SocketAddr,
    timeout: std::time::Duration,
) -> Result<UdpSocket, Box<dyn std::error::Error + Send + Sync>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 64];

    while tokio::time::Instant::now() < deadline {
        let _ = sock.send_to(b"AEGISPUNCH", peer_candidate).await;
        match tokio::time::timeout(std::time::Duration::from_millis(200), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) if from == peer_candidate && n >= 10 && &buf[..10] == b"AEGISPUNCH" => {
                let _ = sock.send_to(b"AEGISPUNCH", peer_candidate).await;
                sock.connect(peer_candidate).await?;
                return Ok(sock);
            }
            _ => {}
        }
    }
    Err("UDP hole punch timed out (symmetric NAT); falling back to encrypted relay".into())
}

/// Responds to zero-config LAN UDP broadcast lookups (`AEGIS_WHOIS:<id>:<nonce>`)
/// with an Ed25519-signed `LanBeaconReply` advertising this host's local QUIC & WS ports.
pub async fn run_lan_discovery_responder(
    state: Arc<HostRuntimeState>,
    ws_port: u16,
    discovery_port: u16,
) {
    let bind_addr = format!("0.0.0.0:{discovery_port}");
    let sock = match UdpSocket::bind(&bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            warn!("LAN discovery responder unavailable on {}: {}", bind_addr, e);
            return;
        }
    };
    let _ = sock.set_broadcast(true);
    info!("LAN 9-digit peer discovery responder listening on UDP {}", bind_addr);

    let mut buf = [0u8; 512];
    let mut rate_map: HashMap<IpAddr, Instant> = HashMap::new();
    let min_interval = Duration::from_millis(150);
    loop {
        let Ok((n, peer_addr)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let now = Instant::now();
        if let Some(last) = rate_map.get(&peer_addr.ip()) {
            if now.duration_since(*last) < min_interval {
                continue;
            }
        }
        if rate_map.len() >= 512 {
            rate_map.retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
        }
        rate_map.insert(peer_addr.ip(), now);

        let Some((target_id, nonce)) = parse_lan_query(&buf[..n]) else {
            continue;
        };
        if target_id != state.identity.device_id {
            continue;
        }
        let quic_port = state.quic_port.load(Ordering::SeqCst);
        let reply = sign_lan_reply(&state.identity, quic_port, ws_port, nonce, |msg| {
            state.identity.sign_arbitrary(msg)
        });
        if let Ok(payload) = serde_json::to_vec(&reply) {
            let _ = sock.send_to(&payload, peer_addr).await;
        }
    }
}
