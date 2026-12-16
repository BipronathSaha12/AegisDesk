use crate::audit::AuditLog;
use crate::crypto::auth::SessionPermissions;
use crate::protocol::frame::InnerMessage;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tracing::warn;

pub const CHUNK_KIND_OFFER: u8 = 0x01;
pub const CHUNK_KIND_DATA: u8 = 0x02;
pub const CHUNK_KIND_ACK: u8 = 0x03;
pub const CHUNK_KIND_COMPLETE: u8 = 0x04;
pub const OUTBOUND_CHUNK_SIZE: usize = 24 * 1024;

struct ActiveInboundFile {
    filename: String,
    dest_path: PathBuf,
    file: File,
    expected_size: u64,
    received_bytes: u64,
    last_chunk_index: Option<u32>,
    expected_sha256: [u8; 32],
    hasher: Sha256,
}

#[derive(Debug)]
pub struct ChunkOutcome {
    pub completed_path: Option<PathBuf>,
    pub ack_msg: Option<InnerMessage>,
}

/// Outbound chunked file sender (host -> viewer) with SHA-256 verification and ACK/resume tracking.
pub struct OutboundFileTransfer {
    pub transfer_id: u32,
    pub filename: String,
    pub total_size: u64,
    pub sha256: [u8; 32],
    file: File,
    next_chunk_index: u32,
    acked_chunk_index: Option<u32>,
    finished: bool,
}

impl OutboundFileTransfer {
    pub fn open(transfer_id: u32, path: &Path, max_file_bytes: u64) -> Result<Self, &'static str> {
        let mut f = File::open(path).map_err(|_| "failed to open outbound file")?;
        let meta = f.metadata().map_err(|_| "failed to stat outbound file")?;
        if meta.len() > max_file_bytes {
            return Err("outbound file exceeds max allowed size");
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = f.read(&mut buf).map_err(|_| "read error")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha256: [u8; 32] = hasher.finalize().into();
        drop(f);
        let file = File::open(path).map_err(|_| "reopen failed")?;
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(sanitize_filename)
            .ok_or("invalid filename")?;

        Ok(Self {
            transfer_id,
            filename,
            total_size: meta.len(),
            sha256,
            file,
            next_chunk_index: 0,
            acked_chunk_index: None,
            finished: false,
        })
    }

    pub fn offer_msg(&self) -> InnerMessage {
        InnerMessage::FileChunk {
            transfer_id: self.transfer_id,
            chunk_kind: CHUNK_KIND_OFFER,
            chunk_index: 0,
            total_size: self.total_size,
            sha256: self.sha256,
            data: self.filename.as_bytes().to_vec(),
        }
    }

    pub fn next_chunk_msg(&mut self) -> Result<Option<InnerMessage>, &'static str> {
        if self.finished {
            return Ok(None);
        }
        let mut buf = vec![0u8; OUTBOUND_CHUNK_SIZE];
        let n = self.file.read(&mut buf).map_err(|_| "chunk read error")?;
        if n == 0 {
            self.finished = true;
            return Ok(Some(InnerMessage::FileChunk {
                transfer_id: self.transfer_id,
                chunk_kind: CHUNK_KIND_COMPLETE,
                chunk_index: self.next_chunk_index,
                total_size: self.total_size,
                sha256: self.sha256,
                data: Vec::new(),
            }));
        }
        buf.truncate(n);
        let idx = self.next_chunk_index;
        self.next_chunk_index = self.next_chunk_index.saturating_add(1);
        Ok(Some(InnerMessage::FileChunk {
            transfer_id: self.transfer_id,
            chunk_kind: CHUNK_KIND_DATA,
            chunk_index: idx,
            total_size: self.total_size,
            sha256: self.sha256,
            data: buf,
        }))
    }

    pub fn record_ack(&mut self, chunk_index: u32) {
        self.acked_chunk_index = Some(chunk_index);
    }

    pub fn last_acked(&self) -> Option<u32> {
        self.acked_chunk_index
    }
}

/// Host-side permission-gated bidirectional chunked file transfer manager with ACKs,
/// path sanitization, size limits, and SHA-256 verification.
pub struct FileTransferManager {
    inbox_dir: PathBuf,
    max_file_bytes: u64,
    active_inbound: HashMap<u32, ActiveInboundFile>,
    pub active_outbound: HashMap<u32, OutboundFileTransfer>,
}

impl FileTransferManager {
    pub fn new(inbox_dir: PathBuf, max_file_bytes: u64) -> Self {
        Self {
            inbox_dir,
            max_file_bytes,
            active_inbound: HashMap::new(),
            active_outbound: HashMap::new(),
        }
    }

    pub fn handle_chunk(
        &mut self,
        perms: SessionPermissions,
        session_id: u32,
        audit: &AuditLog,
        transfer_id: u32,
        chunk_kind: u8,
        chunk_index: u32,
        total_size: u64,
        sha256: [u8; 32],
        data: &[u8],
    ) -> Result<Option<PathBuf>, &'static str> {
        let outcome = self.handle_chunk_with_ack(
            perms,
            session_id,
            audit,
            transfer_id,
            chunk_kind,
            chunk_index,
            total_size,
            sha256,
            data,
        )?;
        Ok(outcome.completed_path)
    }

    pub fn handle_chunk_with_ack(
        &mut self,
        perms: SessionPermissions,
        session_id: u32,
        audit: &AuditLog,
        transfer_id: u32,
        chunk_kind: u8,
        chunk_index: u32,
        total_size: u64,
        sha256: [u8; 32],
        data: &[u8],
    ) -> Result<ChunkOutcome, &'static str> {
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
                self.active_inbound.insert(
                    transfer_id,
                    ActiveInboundFile {
                        filename: safe_name,
                        dest_path,
                        file,
                        expected_size: total_size,
                        received_bytes: 0,
                        last_chunk_index: None,
                        expected_sha256: sha256,
                        hasher: Sha256::new(),
                    },
                );
                Ok(ChunkOutcome {
                    completed_path: None,
                    ack_msg: Some(InnerMessage::FileChunk {
                        transfer_id,
                        chunk_kind: CHUNK_KIND_ACK,
                        chunk_index: 0,
                        total_size,
                        sha256,
                        data: Vec::new(),
                    }),
                })
            }
            CHUNK_KIND_DATA => {
                let entry = self
                    .active_inbound
                    .get_mut(&transfer_id)
                    .ok_or("unknown transfer_id")?;
                // Idempotent duplicate-chunk guard for resume safety
                if let Some(last) = entry.last_chunk_index {
                    if chunk_index <= last {
                        return Ok(ChunkOutcome {
                            completed_path: None,
                            ack_msg: Some(InnerMessage::FileChunk {
                                transfer_id,
                                chunk_kind: CHUNK_KIND_ACK,
                                chunk_index,
                                total_size: entry.expected_size,
                                sha256: entry.expected_sha256,
                                data: Vec::new(),
                            }),
                        });
                    }
                }
                let next_total = entry.received_bytes.saturating_add(data.len() as u64);
                if next_total > entry.expected_size || next_total > self.max_file_bytes {
                    let path = entry.dest_path.clone();
                    self.active_inbound.remove(&transfer_id);
                    let _ = fs::remove_file(path);
                    return Err("chunk exceeds declared file size");
                }
                entry.file.write_all(data).map_err(|_| "write failed")?;
                entry.hasher.update(data);
                entry.received_bytes = next_total;
                entry.last_chunk_index = Some(chunk_index);
                Ok(ChunkOutcome {
                    completed_path: None,
                    ack_msg: Some(InnerMessage::FileChunk {
                        transfer_id,
                        chunk_kind: CHUNK_KIND_ACK,
                        chunk_index,
                        total_size: entry.expected_size,
                        sha256: entry.expected_sha256,
                        data: Vec::new(),
                    }),
                })
            }
            CHUNK_KIND_ACK => {
                if let Some(out) = self.active_outbound.get_mut(&transfer_id) {
                    out.record_ack(chunk_index);
                }
                Ok(ChunkOutcome {
                    completed_path: None,
                    ack_msg: None,
                })
            }
            CHUNK_KIND_COMPLETE => {
                let mut entry = self
                    .active_inbound
                    .remove(&transfer_id)
                    .ok_or("unknown transfer_id")?;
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
                Ok(ChunkOutcome {
                    completed_path: Some(entry.dest_path),
                    ack_msg: Some(InnerMessage::FileChunk {
                        transfer_id,
                        chunk_kind: CHUNK_KIND_ACK,
                        chunk_index,
                        total_size: entry.expected_size,
                        sha256: digest,
                        data: Vec::new(),
                    }),
                })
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
