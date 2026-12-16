use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PERM_VIEW: u8 = 0x01;
pub const PERM_INPUT: u8 = 0x02;
pub const PERM_CLIPBOARD: u8 = 0x04;
pub const PERM_FILE_TRANSFER: u8 = 0x08;
pub const PERM_ALL: u8 = PERM_VIEW | PERM_INPUT | PERM_CLIPBOARD | PERM_FILE_TRANSFER;

/// Host-owned granular permissions mask. Never trusted from client messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPermissions(pub u8);

impl SessionPermissions {
    pub fn view_only() -> Self {
        Self(PERM_VIEW)
    }
    pub fn full_control() -> Self {
        Self(PERM_ALL)
    }
    pub fn can_view(self) -> bool {
        (self.0 & PERM_VIEW) != 0
    }
    pub fn can_input(self) -> bool {
        (self.0 & PERM_INPUT) != 0
    }
    pub fn can_clipboard(self) -> bool {
        (self.0 & PERM_CLIPBOARD) != 0
    }
    pub fn can_file_transfer(self) -> bool {
        (self.0 & PERM_FILE_TRANSFER) != 0
    }
    pub fn describe(self) -> String {
        let mut parts = Vec::new();
        if self.can_view() {
            parts.push("View");
        }
        if self.can_input() {
            parts.push("Keyboard/Mouse");
        }
        if self.can_clipboard() {
            parts.push("Clipboard");
        }
        if self.can_file_transfer() {
            parts.push("FileTransfer");
        }
        if parts.is_empty() {
            "None".to_string()
        } else {
            parts.join(", ")
        }
    }
}

fn argon2id_instance() -> Argon2<'static> {
    // OWASP-aligned memory-hard Argon2id parameters tuned to fit within host <50MB budget.
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_secret_argon2id(secret: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Ok(argon2id_instance()
        .hash_password(secret.as_bytes(), &salt)?
        .to_string())
}

pub fn verify_secret_argon2id(secret: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2id_instance()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok()
}

/// Cryptographically random, single-use, short-lived session PIN (Argon2id hashed).
pub struct SessionPinManager {
    pin_hash: Option<Zeroizing<String>>,
    expires_at: Instant,
    failed_attempts: u8,
    max_attempts: u8,
}

impl SessionPinManager {
    pub fn new() -> Self {
        Self {
            pin_hash: None,
            expires_at: Instant::now(),
            failed_attempts: 0,
            max_attempts: 3,
        }
    }

    /// Generates a new single-use 8-character PIN, stores only its Argon2id hash,
    /// and returns the plaintext once for display to the host user.
    pub fn generate_pin(&mut self, ttl: Duration) -> Zeroizing<String> {
        const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        let mut rng = rand::rngs::OsRng;
        let mut raw = [0u8; 8];
        rng.fill_bytes(&mut raw);
        let mut pin = String::with_capacity(8);
        for b in raw {
            pin.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
        }
        let hash = hash_secret_argon2id(&pin).expect("Argon2id hash failure");
        self.pin_hash = Some(Zeroizing::new(hash));
        self.expires_at = Instant::now() + ttl;
        self.failed_attempts = 0;
        Zeroizing::new(pin)
    }

    pub fn remaining_ttl_secs(&self) -> u64 {
        if self.pin_hash.is_none() {
            return 0;
        }
        self.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    /// Verifies and immediately consumes a single-use PIN. Invalidates on expiry or 3 failures.
    pub fn verify_and_consume(&mut self, candidate: &str) -> bool {
        let Some(ref stored_hash) = self.pin_hash else {
            return false;
        };
        if Instant::now() > self.expires_at {
            self.pin_hash = None;
            return false;
        }
        let ok = verify_secret_argon2id(candidate.trim(), stored_hash);
        if ok {
            self.pin_hash = None; // single-use consumption
            self.failed_attempts = 0;
            true
        } else {
            self.failed_attempts += 1;
            if self.failed_attempts >= self.max_attempts {
                self.pin_hash = None; // wipe PIN after brute-force threshold
            }
            false
        }
    }
}

/// Unattended access verifier: disabled by default, requires Argon2id password + RFC 6238 TOTP.
pub struct UnattendedVerifier {
    pub enabled: bool,
    password_hash: Option<Zeroizing<String>>,
    totp_secret: Option<Zeroizing<Vec<u8>>>,
    last_accepted_step: Option<u64>,
}

impl UnattendedVerifier {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            password_hash: None,
            totp_secret: None,
            last_accepted_step: None,
        }
    }

    pub fn from_config(
        enabled: bool,
        password_hash: Option<&str>,
        totp_secret_b32: Option<&str>,
    ) -> Self {
        if !enabled {
            return Self::disabled();
        }
        let secret = totp_secret_b32.and_then(decode_base32);
        Self {
            enabled: password_hash.is_some() && secret.is_some(),
            password_hash: password_hash.map(|s| Zeroizing::new(s.to_string())),
            totp_secret: secret.map(Zeroizing::new),
            last_accepted_step: None,
        }
    }

    pub fn verify(&mut self, password: &str, totp_code: &str, unix_secs: u64) -> bool {
        if !self.enabled {
            return false;
        }
        let (Some(pw_hash), Some(secret)) = (&self.password_hash, &self.totp_secret) else {
            return false;
        };
        if !verify_secret_argon2id(password, pw_hash) {
            return false;
        }
        let step = unix_secs / 30;
        for delta in [0i64, -1, 1] {
            let candidate_step = (step as i64 + delta) as u64;
            if let Some(last) = self.last_accepted_step {
                if candidate_step <= last {
                    continue;
                }
            }
            let expected = compute_totp(secret, candidate_step);
            if expected.as_bytes().ct_eq(totp_code.trim().as_bytes()).into() {
                self.last_accepted_step = Some(candidate_step);
                return true;
            }
        }
        false
    }
}

pub fn compute_totp(secret: &[u8], time_step: u64) -> String {
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&time_step.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = (result[19] & 0x0f) as usize;
    let bin = ((result[offset] as u32 & 0x7f) << 24)
        | ((result[offset + 1] as u32) << 16)
        | ((result[offset + 2] as u32) << 8)
        | (result[offset + 3] as u32);
    format!("{:06}", bin % 1_000_000)
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| *b != b'=' && !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for c in clean {
        let val = B32.iter().position(|&x| x == c)? as u32;
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Host-side per-peer exponential backoff rate limiter against PIN/password brute-forcing.
#[derive(Default)]
pub struct PeerBackoffLimiter {
    attempts: HashMap<String, (u32, Instant)>,
}

impl PeerBackoffLimiter {
    pub fn check_allowed(&self, peer_fp: &str) -> Result<(), Duration> {
        if let Some((_, blocked_until)) = self.attempts.get(peer_fp) {
            let now = Instant::now();
            if now < *blocked_until {
                return Err(*blocked_until - now);
            }
        }
        Ok(())
    }

    pub fn record_failure(&mut self, peer_fp: &str) -> Duration {
        let entry = self
            .attempts
            .entry(peer_fp.to_string())
            .or_insert((0, Instant::now()));
        entry.0 = entry.0.saturating_add(1);
        let shift = entry.0.saturating_sub(1).min(8);
        let backoff = Duration::from_secs(2u64 << shift).min(Duration::from_secs(300));
        entry.1 = Instant::now() + backoff;
        backoff
    }

    pub fn reset(&mut self, peer_fp: &str) {
        self.attempts.remove(peer_fp);
    }
}
