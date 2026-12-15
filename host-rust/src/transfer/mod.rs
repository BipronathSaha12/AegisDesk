use crate::audit::AuditLog;
use crate::crypto::auth::SessionPermissions;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tracing::warn;

pub const CHUNK_KIND_OFFER: u8 = 0x01;
pub const CHUNK_KIND_DATA: u8 = 0x02;
pub const CHUNK_KIND_COMPLETE: u8 = 0x04;

struct ActiveInboundFile {
    filename: String,
    dest_path: PathBuf,
    file: File,
    expected_size: u64,
    received_bytes: u64,
    expected_sha256: [u8; 32],
    hasher: Sha256,
}

/// Host-side permission-gated chunked file transfer manager with path sanitization & SHA-256 checks.
pub struct FileTransferManager {
    inbox_dir: PathBuf,
    max_file_bytes: u64,
    active: HashMap<u32, ActiveInboundFile>,
}

impl FileTransferManager {
    pub fn new(inbox_dir: PathBuf, max_file_bytes: u64) -> Self {
        Self {
            inbox_dir,
            max_file_bytes,
            active: HashMap::new(),
        }
    }

    pub fn handle_chunk(
        &mut self,
        perms: SessionPermissions,
        session_id: u32,
        audit: &AuditLog,
        transfer_id: u32,
        chunk_kind: u8,
        _chunk_index: u32,
        total_size: u64,
        sha256: [u8; 32],
        data: &[u8],
    ) -> Result<Option<PathBuf>, &'static str> {
        if !perms.can_file_transfer() {
            warn!("Rejected unauthorized FILE_CHUNK (PERM_FILE_TRANSFER not granted)");
            let _ = audit.record(
                "BLOCKED_FILE_TRANSFER",
                session_id,
                None,
                None,
                "Client attempted file transfer without PERM_FILE_TRANSFER",
            );
            return Err("permission denied");
        }

        match chunk_kind {
            CHUNK_KIND_OFFER => {
                if total_size > self.max_file_bytes {
                    return Err("file exceeds max allowed transfer size");
                }
                let raw_name = std::str::from_utf8(data).map_err(|_| "invalid filename")?;
                let safe_name = sanitize_filename(raw_name).ok_or("unsafe filename")?;
                fs::create_dir_all(&self.inbox_dir).map_err(|_| "failed to create inbox dir")?;
                let dest_path = self.inbox_dir.join(format!("{}_{}", transfer_id, safe_name));
                let file = File::create(&dest_path).map_err(|_| "failed to create file")?;
                self.active.insert(
                    transfer_id,
                    ActiveInboundFile {
                        filename: safe_name,
                        dest_path,
                        file,
                        expected_size: total_size,
                        received_bytes: 0,
                        expected_sha256: sha256,
                        hasher: Sha256::new(),
                    },
                );
                Ok(None)
            }
            CHUNK_KIND_DATA => {
                let entry = self.active.get_mut(&transfer_id).ok_or("unknown transfer_id")?;
                let next_total = entry.received_bytes.saturating_add(data.len() as u64);
                if next_total > entry.expected_size || next_total > self.max_file_bytes {
                    let path = entry.dest_path.clone();
                    self.active.remove(&transfer_id);
                    let _ = fs::remove_file(path);
                    return Err("chunk exceeds declared file size");
                }
                entry.file.write_all(data).map_err(|_| "write failed")?;
                entry.hasher.update(data);
                entry.received_bytes = next_total;
                Ok(None)
            }
            CHUNK_KIND_COMPLETE => {
                let mut entry = self.active.remove(&transfer_id).ok_or("unknown transfer_id")?;
                let _ = entry.file.flush();
                let digest: [u8; 32] = entry.hasher.finalize().into();
                if entry.received_bytes != entry.expected_size || digest != entry.expected_sha256 {
                    let _ = fs::remove_file(&entry.dest_path);
                    return Err("sha256 integrity mismatch");
                }
                let _ = audit.record(
                    "FILE_RECEIVED",
                    session_id,
                    None,
                    None,
                    format!(
                        "name={} bytes={} sha256={}",
                        entry.filename,
                        entry.received_bytes,
                        hex::encode(digest)
                    ),
                );
                Ok(Some(entry.dest_path))
            }
            _ => Err("unsupported chunk kind"),
        }
    }
}

pub fn sanitize_filename(name: &str) -> Option<String> {
    let base = Path::new(name).file_name()?.to_str()?;
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }
    Some(trimmed.chars().take(96).collect())
}
