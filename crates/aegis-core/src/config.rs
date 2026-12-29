use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Host agent & GUI shared configuration with strict resource ceilings and secure defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostConfig {
    pub display_name: String,
    pub signaling_url: String,
    pub direct_ws_bind: Option<String>,
    pub quic_bind: String,
    pub data_dir: PathBuf,
    pub lan_discovery_port: u16,

    /// AnyDesk-style interactive permission prompt: when true, incoming peers can request
    /// screen/control directly via the host Consent Modal without a pre-shared PIN.
    pub allow_interactive_consent: bool,

    /// Low-Spec / Office Mode: reduces FPS cap (15 FPS), lowers idle rate (2 FPS),
    /// prefers RGB565 + LZ4 for static tiles, and hides remote wallpaper during session.
    pub low_spec_mode: bool,

    /// Unattended access is DISABLED by default and requires explicit OS-level opt-in,
    /// an Argon2id password hash, and a TOTP 2FA secret.
    pub unattended_enabled: bool,
    pub unattended_password_hash: Option<String>,
    pub unattended_totp_secret_b32: Option<String>,

    /// Hard upper bound on reusable frame & tile buffer allocation (< 50 MB RAM budget).
    pub max_capture_buffer_bytes: usize,
    pub max_file_transfer_bytes: u64,
}

impl Default for HostConfig {
    fn default() -> Self {
        let data_dir = default_data_dir();
        Self {
            display_name: default_hostname(),
            signaling_url: "wss://aegisdesk-relay.onrender.com/ws".to_string(),
            direct_ws_bind: Some("0.0.0.0:9001".to_string()),
            quic_bind: "0.0.0.0:3481".to_string(),
            data_dir,
            lan_discovery_port: 3480,
            allow_interactive_consent: true,
            low_spec_mode: false,
            unattended_enabled: false,
            unattended_password_hash: None,
            unattended_totp_secret_b32: None,
            max_capture_buffer_bytes: 32 * 1024 * 1024,
            max_file_transfer_bytes: 256 * 1024 * 1024,
        }
    }
}

impl HostConfig {
    pub fn load_or_default(data_dir: &Path) -> Self {
        let cfg_path = data_dir.join("config.json");
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(mut parsed) = serde_json::from_str::<HostConfig>(&raw) {
                if parsed.data_dir.as_os_str().is_empty() {
                    parsed.data_dir = data_dir.to_path_buf();
                }
                if let Some(ref stored) = parsed.unattended_totp_secret_b32 {
                    if let Some(hex_part) = stored.strip_prefix("DPAPI_HEX:") {
                        if let Ok(cipher) = hex::decode(hex_part) {
                            if let Ok((plain, _)) = crate::crypto::secrets::unseal_secret_bytes(&cipher) {
                                if let Ok(s) = String::from_utf8(plain) {
                                    parsed.unattended_totp_secret_b32 = Some(s);
                                }
                            }
                        }
                    } else if cfg!(windows) {
                        // Migrate legacy plaintext TOTP secret into DPAPI_HEX on Windows
                        let _ = parsed.save();
                    }
                }
                return parsed;
            }
        }
        let mut def = Self::default();
        def.data_dir = data_dir.to_path_buf();
        def
    }

    pub fn save(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let mut to_write = self.clone();
        if let Some(ref secret) = to_write.unattended_totp_secret_b32 {
            if !secret.starts_with("DPAPI_HEX:") {
                if let Ok(sealed) = crate::crypto::secrets::seal_secret_bytes(secret.as_bytes()) {
                    if sealed.starts_with(b"DPAPI1") {
                        to_write.unattended_totp_secret_b32 =
                            Some(format!("DPAPI_HEX:{}", hex::encode(sealed)));
                    }
                }
            }
        }
        let cfg_path = self.data_dir.join("config.json");
        let json = serde_json::to_string_pretty(&to_write)?;
        fs::write(&cfg_path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

pub fn default_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let clean: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        format!(r"\\.\pipe\aegisdesk-ipc-{clean}")
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
        let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
        let clean: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        format!("{base}/aegisdesk-ipc-{clean}.sock")
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data).join("AegisDesk");
        }
    }
    #[cfg(not(windows))]
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            return PathBuf::from(xdg_data).join("aegisdesk");
        }
    } else if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".aegisdesk");
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".aegisdesk")
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "AegisHost".to_string())
}
