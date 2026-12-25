use crate::crypto::secrets::{seal_secret_bytes, unseal_secret_bytes};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid identity key file")]
    InvalidKeyFile,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("device ID mismatch with public key")]
    DeviceIdMismatch,
}

/// Persistent Ed25519 device identity and deterministic 9-digit Device ID locator.
#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
    pub device_id: u32,
}

impl DeviceIdentity {
    /// Loads existing Ed25519 keypair from `path` (DPAPI-sealed on Windows),
    /// or generates a new one on first launch.
    pub fn load_or_generate(path: &Path) -> Result<Self, IdentityError> {
        if path.exists() {
            let disk = fs::read(path)?;
            let (plain_vec, needs_reseal) = unseal_secret_bytes(&disk)?;
            let raw = Zeroizing::new(plain_vec);
            if raw.len() != 32 {
                return Err(IdentityError::InvalidKeyFile);
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            if needs_reseal {
                if let Ok(sealed) = seal_secret_bytes(&seed) {
                    let _ = fs::write(path, sealed);
                }
            }
            let signing_key = SigningKey::from_bytes(&seed);
            let device_id = derive_device_id(signing_key.verifying_key().as_bytes());
            return Ok(Self { signing_key, device_id });
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let signing_key = SigningKey::generate(&mut OsRng);
        let secret = Zeroizing::new(signing_key.to_bytes());
        let sealed = seal_secret_bytes(&*secret)?;
        fs::write(path, sealed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let device_id = derive_device_id(signing_key.verifying_key().as_bytes());
        Ok(Self { signing_key, device_id })
    }

    pub fn generate_ephemeral() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let device_id = derive_device_id(signing_key.verifying_key().as_bytes());
        Self { signing_key, device_id }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn formatted_device_id(&self) -> String {
        format_device_id(self.device_id)
    }

    pub fn fingerprint_hex(&self) -> String {
        pubkey_fingerprint_hex(&self.public_key_bytes())
    }

    /// Signs signaling server registration message: "AEGIS_REGISTER_V1" || device_id_be || ts_be
    pub fn sign_registration(&self, timestamp_unix: i64) -> [u8; 64] {
        let mut msg = Vec::with_capacity(17 + 4 + 8);
        msg.extend_from_slice(b"AEGIS_REGISTER_V1");
        msg.extend_from_slice(&self.device_id.to_be_bytes());
        msg.extend_from_slice(&(timestamp_unix as u64).to_be_bytes());
        self.signing_key.sign(&msg).to_bytes()
    }

    /// Signs Noise identity binding proof tying Ed25519 identity to X25519 static key & transcript hash.
    pub fn sign_noise_binding(&self, x25519_static_pk: &[u8; 32], noise_hash: &[u8; 32]) -> [u8; 64] {
        let msg = build_noise_bind_msg(self.device_id, x25519_static_pk, noise_hash);
        self.signing_key.sign(&msg).to_bytes()
    }

    pub fn sign_arbitrary(&self, msg: &[u8]) -> [u8; 64] {
        self.signing_key.sign(msg).to_bytes()
    }
}

pub fn derive_device_id(pubkey: &[u8; 32]) -> u32 {
    let mut h = Sha256::new();
    h.update(b"AEGIS_DEVICE_ID_V1");
    h.update(pubkey);
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    100_000_000 + (raw % 900_000_000) as u32
}

pub fn format_device_id(id: u32) -> String {
    let s = format!("{:09}", id);
    format!("{}-{}-{}", &s[0..3], &s[3..6], &s[6..9])
}

pub fn pubkey_fingerprint_hex(pubkey: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"AEGIS_FP_V1");
    h.update(pubkey);
    hex::encode(h.finalize())
}

pub fn short_auth_code(fp_a: &[u8; 32], fp_b: &[u8; 32]) -> String {
    let (first, second) = if fp_a <= fp_b { (fp_a, fp_b) } else { (fp_b, fp_a) };
    let mut h = Sha256::new();
    h.update(b"AEGIS_SAS_V1");
    h.update(first);
    h.update(second);
    let d = h.finalize();
    format!("{:02X}{:02X}-{:02X}{:02X}", d[0], d[1], d[2], d[3])
}

pub fn verify_noise_binding(
    ed25519_pk: &[u8; 32],
    claimed_device_id: u32,
    x25519_static_pk: &[u8; 32],
    noise_hash: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), IdentityError> {
    if derive_device_id(ed25519_pk) != claimed_device_id {
        return Err(IdentityError::DeviceIdMismatch);
    }
    let vk = VerifyingKey::from_bytes(ed25519_pk).map_err(|_| IdentityError::InvalidSignature)?;
    let sig = Signature::from_bytes(sig_bytes);
    let msg = build_noise_bind_msg(claimed_device_id, x25519_static_pk, noise_hash);
    vk.verify(&msg, &sig)
        .map_err(|_| IdentityError::InvalidSignature)
}

fn build_noise_bind_msg(device_id: u32, x25519_static_pk: &[u8; 32], noise_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(13 + 4 + 32 + 32);
    msg.extend_from_slice(b"AEGIS_BIND_V1");
    msg.extend_from_slice(&device_id.to_be_bytes());
    msg.extend_from_slice(x25519_static_pk);
    msg.extend_from_slice(noise_hash);
    msg
}
