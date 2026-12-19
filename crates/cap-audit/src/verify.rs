use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ledger::{compute_entry_hash, AuditEntry, GENESIS_PREV_HASH};

#[derive(Debug, Error)]
pub enum AuditTamperError {
    #[error("io error reading ledger: {0}")]
    Io(String),
    #[error("invalid public key hex")]
    InvalidPublicKey,
    #[error("malformed JSON at line {line}: {detail}")]
    MalformedJson { line: usize, detail: String },
    #[error("sequence gap at line {line}: expected {expected}, found {found}")]
    SequenceMismatch {
        line: usize,
        expected: u64,
        found: u64,
    },
    #[error("prev_hash chain broken at line {line}: expected {expected}, found {found}")]
    BrokenChain {
        line: usize,
        expected: String,
        found: String,
    },
    #[error("entry_hash mismatch at line {line}: payload tampered")]
    HashMismatch { line: usize },
    #[error("Ed25519 signature invalid at line {line}")]
    InvalidSignature { line: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub valid: bool,
    pub entries_checked: u64,
    pub head_hash: String,
}

pub fn verify_ledger(
    log_path: impl AsRef<Path>,
    pubkey_hex: &str,
) -> Result<VerifyReport, AuditTamperError> {
    let key_bytes = hex::decode(pubkey_hex.trim()).map_err(|_| AuditTamperError::InvalidPublicKey)?;
    let key_arr: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| AuditTamperError::InvalidPublicKey)?;
    let vk = VerifyingKey::from_bytes(&key_arr).map_err(|_| AuditTamperError::InvalidPublicKey)?;

    let file = File::open(log_path).map_err(|e| AuditTamperError::Io(e.to_string()))?;
    let mut expected_seq = 0u64;
    let mut expected_prev = GENESIS_PREV_HASH.to_string();

    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|e| AuditTamperError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
            AuditTamperError::MalformedJson {
                line: line_no,
                detail: e.to_string(),
            }
        })?;
        if entry.seq != expected_seq {
            return Err(AuditTamperError::SequenceMismatch {
                line: line_no,
                expected: expected_seq,
                found: entry.seq,
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(AuditTamperError::BrokenChain {
                line: line_no,
                expected: expected_prev,
                found: entry.prev_hash,
            });
        }
        let recomputed = compute_entry_hash(&entry);
        if recomputed != entry.entry_hash {
            return Err(AuditTamperError::HashMismatch { line: line_no });
        }
        let sig_bytes = hex::decode(&entry.signature_hex)
            .map_err(|_| AuditTamperError::InvalidSignature { line: line_no })?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuditTamperError::InvalidSignature { line: line_no })?;
        let sig = Signature::from_bytes(&sig_arr);
        let hash_bytes = hex::decode(&entry.entry_hash)
            .map_err(|_| AuditTamperError::InvalidSignature { line: line_no })?;
        vk.verify(&hash_bytes, &sig)
            .map_err(|_| AuditTamperError::InvalidSignature { line: line_no })?;

        expected_prev = entry.entry_hash;
        expected_seq += 1;
    }

    Ok(VerifyReport {
        valid: true,
        entries_checked: expected_seq,
        head_hash: expected_prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{AuditEntryInput, AuditLedger};
    use cap_policy::{PolicyDecision, ReasonCode};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use tempfile::tempdir;

    fn sample_input(tool: &str) -> AuditEntryInput {
        AuditEntryInput {
            session_id: "s1".into(),
            principal: "agent".into(),
            tool: tool.into(),
            args_sha256: "deadbeef".into(),
            decision: PolicyDecision::Allow,
            reason_code: ReasonCode::Allowed,
            grant_id: Some("g1".into()),
            taint_labels: vec![],
            approval_id: None,
            sandbox_backend: "none".into(),
            latency_us: 120,
            outcome_status: "ok".into(),
        }
    }

    #[test]
    fn valid_ledger_verifies_and_detects_all_tampers() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let sk = SigningKey::generate(&mut OsRng);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let mut ledger = AuditLedger::open(&path, sk).unwrap();
        ledger.append(sample_input("fs_read")).unwrap();
        ledger.append(sample_input("fs_list")).unwrap();
        ledger.append(sample_input("http_fetch")).unwrap();

        let report = verify_ledger(&path, &pk_hex).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 3);

        // 1. Wrong public key fails
        let other_sk = SigningKey::generate(&mut OsRng);
        let other_pk = hex::encode(other_sk.verifying_key().to_bytes());
        assert!(matches!(
            verify_ledger(&path, &other_pk),
            Err(AuditTamperError::InvalidSignature { .. })
        ));

        // 2. Single-field tamper fails
        let content = std::fs::read_to_string(&path).unwrap();
        let tampered = content.replace("fs_list", "fs_write");
        let tampered_path = tmp.path().join("tampered.jsonl");
        std::fs::write(&tampered_path, tampered).unwrap();
        assert!(matches!(
            verify_ledger(&tampered_path, &pk_hex),
            Err(AuditTamperError::HashMismatch { line: 2 })
        ));

        // 3. Line deletion fails
        let lines: Vec<&str> = content.lines().collect();
        let deleted_path = tmp.path().join("deleted.jsonl");
        std::fs::write(&deleted_path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(matches!(
            verify_ledger(&deleted_path, &pk_hex),
            Err(AuditTamperError::SequenceMismatch { line: 2, .. })
        ));

        // 4. Reordering fails
        let reordered_path = tmp.path().join("reordered.jsonl");
        std::fs::write(
            &reordered_path,
            format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]),
        )
        .unwrap();
        assert!(matches!(
            verify_ledger(&reordered_path, &pk_hex),
            Err(AuditTamperError::SequenceMismatch { line: 1, .. })
        ));
    }
}
