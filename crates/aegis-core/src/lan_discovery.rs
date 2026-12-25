use crate::identity::{derive_device_id, DeviceIdentity};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBeaconReply {
    pub device_id: u32,
    pub quic_port: u16,
    pub ws_port: u16,
    pub pubkey_hex: String,
    pub sig_hex: String,
    pub nonce: u64,
}

pub fn build_lan_query(target_device_id: u32, nonce: u64) -> Vec<u8> {
    format!("AEGIS_WHOIS:{target_device_id}:{nonce}").into_bytes()
}

pub fn parse_lan_query(packet: &[u8]) -> Option<(u32, u64)> {
    let txt = std::str::from_utf8(packet).ok()?;
    let rest = txt.strip_prefix("AEGIS_WHOIS:")?;
    let mut parts = rest.split(':');
    let dev_id: u32 = parts.next()?.parse().ok()?;
    let nonce: u64 = parts.next()?.parse().ok()?;
    Some((dev_id, nonce))
}

pub fn sign_lan_reply(
    identity: &DeviceIdentity,
    quic_port: u16,
    ws_port: u16,
    nonce: u64,
    signing_fn: impl FnOnce(&[u8]) -> [u8; 64],
) -> LanBeaconReply {
    let msg = lan_sign_msg(identity.device_id, quic_port, ws_port, nonce);
    let sig = signing_fn(&msg);
    LanBeaconReply {
        device_id: identity.device_id,
        quic_port,
        ws_port,
        pubkey_hex: hex::encode(identity.public_key_bytes()),
        sig_hex: hex::encode(sig),
        nonce,
    }
}

pub fn sign_lan_reply_with_key(
    signing_key: &SigningKey,
    device_id: u32,
    quic_port: u16,
    ws_port: u16,
    nonce: u64,
) -> LanBeaconReply {
    let msg = lan_sign_msg(device_id, quic_port, ws_port, nonce);
    let sig = signing_key.sign(&msg).to_bytes();
    LanBeaconReply {
        device_id,
        quic_port,
        ws_port,
        pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        sig_hex: hex::encode(sig),
        nonce,
    }
}

pub fn verify_lan_reply(reply: &LanBeaconReply, expected_device_id: u32, expected_nonce: u64) -> bool {
    if reply.device_id != expected_device_id || reply.nonce != expected_nonce {
        return false;
    }
    let Ok(pk_vec) = hex::decode(&reply.pubkey_hex) else { return false; };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else { return false; };
    if derive_device_id(&pk_arr) != expected_device_id {
        return false;
    }
    let Ok(sig_vec) = hex::decode(&reply.sig_hex) else { return false; };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else { return false; };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else { return false; };
    let sig = Signature::from_bytes(&sig_arr);
    let msg = lan_sign_msg(reply.device_id, reply.quic_port, reply.ws_port, reply.nonce);
    vk.verify(&msg, &sig).is_ok()
}

fn lan_sign_msg(device_id: u32, quic_port: u16, ws_port: u16, nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 16);
    out.extend_from_slice(b"AEGIS_LAN_V1");
    out.extend_from_slice(&device_id.to_be_bytes());
    out.extend_from_slice(&quic_port.to_be_bytes());
    out.extend_from_slice(&ws_port.to_be_bytes());
    out.extend_from_slice(&nonce.to_be_bytes());
    out
}
