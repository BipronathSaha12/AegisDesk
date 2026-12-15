use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_unix_ms: u128,
    pub event_type: String,
    pub session_id: u32,
    pub remote_device_id: Option<u32>,
    pub remote_fingerprint: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainedAuditRecord {
    prev_hash: String,
    event: AuditEvent,
    entry_hash: String,
}

/// Append-only, hash-chained tamper-evident local JSONL audit log.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<String>,
}

impl AuditLog {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut last_hash = "0".repeat(64);
        if path.exists() {
            let file = fs::File::open(path)?;
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<ChainedAuditRecord>(&line) {
                    last_hash = rec.entry_hash;
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            state: Mutex::new(last_hash),
        })
    }

    pub fn record(
        &self,
        event_type: &str,
        session_id: u32,
        remote_device_id: Option<u32>,
        remote_fingerprint: Option<String>,
        details: impl Into<String>,
    ) -> std::io::Result<()> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let event = AuditEvent {
            timestamp_unix_ms: now_ms,
            event_type: event_type.to_string(),
            session_id,
            remote_device_id,
            remote_fingerprint,
            details: details.into(),
        };

        let mut prev = self.state.lock().expect("audit mutex poisoned");
        let entry_hash = compute_entry_hash(&prev, &event);
        let rec = ChainedAuditRecord {
            prev_hash: prev.clone(),
            event,
            entry_hash: entry_hash.clone(),
        };
        let line = serde_json::to_string(&rec)?;
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", line)?;
        file.sync_data()?;
        *prev = entry_hash;
        Ok(())
    }

    /// Verifies the cryptographic hash chain from genesis to the tail of the audit log.
    pub fn verify_chain(path: &Path) -> std::io::Result<bool> {
        if !path.exists() {
            return Ok(true);
        }
        let file = fs::File::open(path)?;
        let reader = BufReader::new(file);
        let mut expected_prev = "0".repeat(64);
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: ChainedAuditRecord = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(_) => return Ok(false),
            };
            if rec.prev_hash != expected_prev {
                return Ok(false);
            }
            let recomputed = compute_entry_hash(&rec.prev_hash, &rec.event);
            if recomputed != rec.entry_hash {
                return Ok(false);
            }
            expected_prev = rec.entry_hash;
        }
        Ok(true)
    }
}

fn compute_entry_hash(prev_hash: &str, event: &AuditEvent) -> String {
    let canonical = serde_json::to_string(event).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(b"AEGIS_AUDIT_V1:");
    h.update(prev_hash.as_bytes());
    h.update(b":");
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}
