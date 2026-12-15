use crate::identity::{verify_noise_binding, DeviceIdentity, IdentityError};
use crate::protocol::frame::{InnerMessage, MAX_OUTER_PAYLOAD};
use bytes::BytesMut;
use snow::{Builder, HandshakeState, TransportState};
use thiserror::Error;

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

#[derive(Debug, Error)]
pub enum NoiseError {
    #[error("snow noise error: {0}")]
    Snow(#[from] snow::Error),
    #[error("identity binding error: {0}")]
    Identity(#[from] IdentityError),
    #[error("missing remote static key after Noise_XX")]
    MissingRemoteStatic,
    #[error("unexpected handshake state")]
    InvalidState,
    #[error("ciphertext buffer oversized")]
    Oversized,
}

pub enum Role {
    Initiator,
    Responder,
}

/// Manages the Noise_XX_25519_ChaChaPoly_BLAKE2s handshake and Ed25519 identity binding.
pub struct NoiseHandshake {
    state: HandshakeState,
    local_static_pk: [u8; 32],
}

impl NoiseHandshake {
    pub fn new(role: Role) -> Result<Self, NoiseError> {
        let params: snow::params::NoiseParams = NOISE_PATTERN.parse()?;
        let builder = Builder::new(params);
        let kp = builder.generate_keypair()?;
        let mut local_static_pk = [0u8; 32];
        local_static_pk.copy_from_slice(&kp.public);

        let builder = Builder::new(NOISE_PATTERN.parse()?).local_private_key(&kp.private);
        let state = match role {
            Role::Initiator => builder.build_initiator()?,
            Role::Responder => builder.build_responder()?,
        };
        Ok(Self {
            state,
            local_static_pk,
        })
    }

    pub fn is_handshake_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut out = vec![0u8; 1024 + payload.len()];
        let len = self.state.write_message(payload, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn read_message(&mut self, incoming: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut out = vec![0u8; incoming.len() + 64];
        let len = self.state.read_message(incoming, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn into_transport(self) -> Result<NoiseTransport, NoiseError> {
        if !self.state.is_handshake_finished() {
            return Err(NoiseError::InvalidState);
        }
        let remote_static_slice = self
            .state
            .get_remote_static()
            .ok_or(NoiseError::MissingRemoteStatic)?;
        let mut remote_static_pk = [0u8; 32];
        remote_static_pk.copy_from_slice(remote_static_slice);

        let hash_slice = self.state.get_handshake_hash();
        let mut handshake_hash = [0u8; 32];
        handshake_hash.copy_from_slice(&hash_slice[..32]);

        let transport = self.state.into_transport_mode()?;
        Ok(NoiseTransport {
            transport,
            local_static_pk: self.local_static_pk,
            remote_static_pk,
            handshake_hash,
        })
    }
}

/// Authenticated AEAD transport state using ChaCha20-Poly1305.
pub struct NoiseTransport {
    transport: TransportState,
    pub local_static_pk: [u8; 32],
    pub remote_static_pk: [u8; 32],
    pub handshake_hash: [u8; 32],
}

impl NoiseTransport {
    /// Builds our signed Ed25519 identity-binding message anchored to this Noise session.
    pub fn build_identity_msg(&self, id: &DeviceIdentity, display_name: &str) -> InnerMessage {
        let sig = id.sign_noise_binding(&self.local_static_pk, &self.handshake_hash);
        InnerMessage::HandshakeIdentity {
            ed25519_pk: id.public_key_bytes(),
            device_id: id.device_id,
            sig,
            display_name: display_name.to_string(),
        }
    }

    /// Verifies the peer's Ed25519 identity binding proof against the Noise remote static key & transcript hash.
    pub fn verify_peer_identity(
        &self,
        ed25519_pk: &[u8; 32],
        claimed_device_id: u32,
        sig: &[u8; 64],
    ) -> Result<(), NoiseError> {
        verify_noise_binding(
            ed25519_pk,
            claimed_device_id,
            &self.remote_static_pk,
            &self.handshake_hash,
            sig,
        )?;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), NoiseError> {
        if plaintext.len() + 16 > MAX_OUTER_PAYLOAD {
            return Err(NoiseError::Oversized);
        }
        out.resize(plaintext.len() + 16, 0);
        let len = self.transport.write_message(plaintext, out)?;
        out.truncate(len);
        Ok(())
    }

    pub fn decrypt(&mut self, ciphertext: &[u8], out: &mut Vec<u8>) -> Result<(), NoiseError> {
        if ciphertext.len() > MAX_OUTER_PAYLOAD {
            return Err(NoiseError::Oversized);
        }
        out.resize(ciphertext.len(), 0);
        let len = self.transport.read_message(ciphertext, out)?;
        out.truncate(len);
        Ok(())
    }

    pub fn encrypt_inner(
        &mut self,
        msg: &InnerMessage,
        timestamp_ms: u32,
        scratch: &mut BytesMut,
        out: &mut Vec<u8>,
    ) -> Result<(), NoiseError> {
        msg.encode(timestamp_ms, scratch).map_err(|_| NoiseError::Oversized)?;
        self.encrypt(scratch, out)
    }
}
