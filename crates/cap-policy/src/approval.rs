use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capability::ReasonCode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub token_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub canonical_args_sha256: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub approver: String,
    pub signature_hex: String,
}

/// Computes a deterministic SHA-256 hex digest over JSON arguments with sorted object keys.
pub fn canonical_args_sha256(args: &serde_json::Value) -> String {
    let canonical = canonicalize_json(args);
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(encoded);
    hex::encode(hasher.finalize())
}

fn canonicalize_json(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut ordered = serde_json::Map::new();
            for k in keys {
                // Exclude approval_token itself so the signature binds to the tool action arguments.
                if k == "approval_token" {
                    continue;
                }
                ordered.insert(k.clone(), canonicalize_json(&map[k]));
            }
            serde_json::Value::Object(ordered)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

pub fn token_signing_payload(
    token_id: &str,
    session_id: &str,
    tool_name: &str,
    canonical_args_sha256: &str,
    issued_at_ms: i64,
    expires_at_ms: i64,
    approver: &str,
) -> Vec<u8> {
    let payload = serde_json::json!({
        "approver": approver,
        "canonical_args_sha256": canonical_args_sha256,
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "session_id": session_id,
        "token_id": token_id,
        "tool_name": tool_name,
    });
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub fn mint_approval_token(
    signing_key: &SigningKey,
    token_id: String,
    session_id: String,
    tool_name: String,
    args: &serde_json::Value,
    issued_at_ms: i64,
    expires_at_ms: i64,
    approver: String,
) -> ApprovalToken {
    let args_sha = canonical_args_sha256(args);
    let bytes = token_signing_payload(
        &token_id,
        &session_id,
        &tool_name,
        &args_sha,
        issued_at_ms,
        expires_at_ms,
        &approver,
    );
    let sig: Signature = signing_key.sign(&bytes);
    ApprovalToken {
        token_id,
        session_id,
        tool_name,
        canonical_args_sha256: args_sha,
        issued_at_ms,
        expires_at_ms,
        approver,
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

#[derive(Debug, Default)]
pub struct ApprovalVerifier {
    verifying_key: Option<VerifyingKey>,
    consumed_ids: HashSet<String>,
}

impl ApprovalVerifier {
    pub fn new(verifying_key: Option<VerifyingKey>) -> Self {
        Self {
            verifying_key,
            consumed_ids: HashSet::new(),
        }
    }

    pub fn verify_and_consume(
        &mut self,
        token: &ApprovalToken,
        expected_session_id: &str,
        expected_tool: &str,
        args: &serde_json::Value,
        now_ms: i64,
    ) -> Result<(), ReasonCode> {
        let vk = self.verifying_key.as_ref().ok_or(ReasonCode::ApprovalInvalid)?;

        if self.consumed_ids.contains(&token.token_id) {
            return Err(ReasonCode::ApprovalReplayed);
        }
        if now_ms > token.expires_at_ms || now_ms < token.issued_at_ms - 5_000 {
            return Err(ReasonCode::ApprovalExpired);
        }
        if token.session_id != expected_session_id || token.tool_name != expected_tool {
            return Err(ReasonCode::ApprovalArgsMismatch);
        }
        let expected_sha = canonical_args_sha256(args);
        if token.canonical_args_sha256 != expected_sha {
            return Err(ReasonCode::ApprovalArgsMismatch);
        }

        let sig_bytes = hex::decode(&token.signature_hex).map_err(|_| ReasonCode::ApprovalInvalid)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ReasonCode::ApprovalInvalid)?;
        let sig = Signature::from_bytes(&sig_arr);
        let payload = token_signing_payload(
            &token.token_id,
            &token.session_id,
            &token.tool_name,
            &token.canonical_args_sha256,
            token.issued_at_ms,
            token.expires_at_ms,
            &token.approver,
        );
        vk.verify(&payload, &sig)
            .map_err(|_| ReasonCode::ApprovalInvalid)?;

        self.consumed_ids.insert(token.token_id.clone());
        Ok(())
    }
}
