use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use cap_policy::{PolicyDecision, ReasonCode, TaintLabel};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntryInput {
    pub session_id: String,
    pub principal: String,
    pub tool: String,
    pub args_sha256: String,
    pub decision: PolicyDecision,
    pub reason_code: ReasonCode,
    pub grant_id: Option<String>,
    pub taint_labels: Vec<TaintLabel>,
    pub approval_id: Option<String>,
    pub sandbox_backend: String,
    pub latency_us: u64,
    pub outcome_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub timestamp_ms: i64,
    pub session_id: String,
    pub principal: String,
    pub tool: String,
    pub args_sha256: String,
    pub decision: PolicyDecision,
    pub reason_code: ReasonCode,
    pub grant_id: Option<String>,
    pub taint_labels: Vec<TaintLabel>,
    pub approval_id: Option<String>,
    pub sandbox_backend: String,
    pub latency_us: u64,
    pub outcome_status: String,
    pub entry_hash: String,
    pub signature_hex: String,
}

pub fn compute_entry_hash(entry: &AuditEntry) -> String {
    let payload = serde_json::json!({
        "approval_id": entry.approval_id,
        "args_sha256": entry.args_sha256,
        "decision": entry.decision,
        "grant_id": entry.grant_id,
        "latency_us": entry.latency_us,
        "outcome_status": entry.outcome_status,
        "prev_hash": entry.prev_hash,
        "principal": entry.principal,
        "reason_code": entry.reason_code,
        "sandbox_backend": entry.sandbox_backend,
        "seq": entry.seq,
        "session_id": entry.session_id,
        "taint_labels": entry.taint_labels,
        "timestamp_ms": entry.timestamp_ms,
        "tool": entry.tool,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub struct AuditLedger {
    path: PathBuf,
    signing_key: SigningKey,
    next_seq: u64,
    last_hash: String,
}

impl AuditLedger {
    pub fn open(path: impl AsRef<Path>, signing_key: SigningKey) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut next_seq = 0u64;
        let mut last_hash = GENESIS_PREV_HASH.to_string();

        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                    next_seq = entry.seq + 1;
                    last_hash = entry.entry_hash;
                }
            }
        } else {
            // Ensure file exists even for zero-entry sessions.
            OpenOptions::new().create(true).append(true).open(&path)?;
        }

        Ok(Self {
            path,
            signing_key,
            next_seq,
            last_hash,
        })
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn append(&mut self, input: AuditEntryInput) -> std::io::Result<AuditEntry> {
        let mut entry = AuditEntry {
            seq: self.next_seq,
            prev_hash: self.last_hash.clone(),
            timestamp_ms: Utc::now().timestamp_millis(),
            session_id: input.session_id,
            principal: input.principal,
            tool: input.tool,
            args_sha256: input.args_sha256,
            decision: input.decision,
            reason_code: input.reason_code,
            grant_id: input.grant_id,
            taint_labels: input.taint_labels,
            approval_id: input.approval_id,
            sandbox_backend: input.sandbox_backend,
            latency_us: input.latency_us,
            outcome_status: input.outcome_status,
            entry_hash: String::new(),
            signature_hex: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);
        let hash_bytes = hex::decode(&entry.entry_hash).unwrap_or_default();
        let sig: Signature = self.signing_key.sign(&hash_bytes);
        entry.signature_hex = hex::encode(sig.to_bytes());

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&entry).expect("AuditEntry serialization");
        writeln!(file, "{line}")?;
        file.flush()?;

        self.next_seq += 1;
        self.last_hash = entry.entry_hash.clone();
        Ok(entry)
    }
}
