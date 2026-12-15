use quinn::{Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// Builds a lightweight QUIC server endpoint with an ephemeral cert;
/// true E2EE & device identity are enforced inside the Noise_XX layer.
pub fn build_quic_server(bind_addr: SocketAddr) -> Result<Endpoint, Box<dyn std::error::Error + Send + Sync>> {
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

/// Queries the Go STUN UDP reflector to learn our public NAT-mapped IP:Port for UDP hole punching.
pub async fn probe_stun_reflexive_addr(stun_addr: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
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
