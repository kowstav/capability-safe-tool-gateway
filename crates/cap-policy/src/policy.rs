use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::approval::{ApprovalToken, ApprovalVerifier};
use crate::canonical::{canonicalize_confined, validate_http_url};
use crate::capability::{CapabilityGrant, PolicyDecision, ReasonCode};
use crate::taint::SessionTaintState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default = "default_true")]
    pub default_deny: bool,
    #[serde(default = "default_true")]
    pub sanitize_untrusted_outputs: bool,
    #[serde(default = "default_true")]
    pub enable_taint_tracking: bool,
    #[serde(default = "default_max_calls")]
    pub max_calls_per_session: u32,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default)]
    pub grants: Vec<CapabilityGrant>,
}

fn default_version() -> String {
    "1.0".to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_calls() -> u32 {
    200
}

impl PolicyDocument {
    pub fn empty_default_deny(name: &str) -> Self {
        Self {
            name: name.to_string(),
            version: "1.0".to_string(),
            default_deny: true,
            sanitize_untrusted_outputs: true,
            enable_taint_tracking: true,
            max_calls_per_session: 100,
            allowed_principals: Vec::new(),
            grants: Vec::new(),
        }
    }

    pub fn from_yaml_with_vars(yaml: &str, vars: &HashMap<String, String>) -> Result<Self, String> {
        let mut expanded = yaml.to_string();
        for (k, v) in vars {
            expanded = expanded.replace(&format!("${{{k}}}"), v);
        }
        serde_yaml::from_str(&expanded).map_err(|e| format!("failed to parse policy YAML: {e}"))
    }
}

#[derive(Debug, Clone)]
pub enum ActionPayload {
    FsRead {
        path: String,
        size_bytes: Option<u64>,
    },
    FsList {
        path: String,
    },
    FsWrite {
        path: String,
        content_len: u64,
        will_overwrite: bool,
    },
    NetHttp {
        url: String,
        method: String,
    },
    WasiExec {
        module: String,
        command: String,
    },
    LinuxProcExec {
        bin: String,
        ro_dir: String,
        rw_dir: Option<String>,
    },
    MessageSink {
        recipient: String,
        body_len: usize,
    },
}

#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub session_id: String,
    pub principal: String,
    pub tool_name: String,
    pub raw_args: serde_json::Value,
    pub payload: ActionPayload,
    pub approval_token: Option<ApprovalToken>,
    pub now_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyOutcome {
    pub decision: PolicyDecision,
    pub reason_code: ReasonCode,
    pub grant_id: Option<String>,
    pub detail: String,
    pub resolved_path: Option<String>,
    pub max_bytes: Option<u64>,
    pub block_redirects: bool,
    pub max_fuel: Option<u64>,
    pub max_memory_bytes: Option<usize>,
    pub max_output_bytes: Option<usize>,
    pub ro_mounts: Vec<String>,
    pub rw_mounts: Vec<String>,
    pub max_cpu_secs: Option<u64>,
    pub network_disabled: bool,
    pub require_namespace: bool,
    pub approval_id: Option<String>,
}

impl PolicyOutcome {
    pub fn deny(reason: ReasonCode, detail: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecision::Deny,
            reason_code: reason,
            grant_id: None,
            detail: detail.into(),
            resolved_path: None,
            max_bytes: None,
            block_redirects: true,
            max_fuel: None,
            max_memory_bytes: None,
            max_output_bytes: None,
            ro_mounts: Vec::new(),
            rw_mounts: Vec::new(),
            max_cpu_secs: None,
            network_disabled: true,
            require_namespace: false,
            approval_id: None,
        }
    }

    pub fn require_approval(grant_id: &str, detail: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecision::RequireApproval,
            reason_code: ReasonCode::ApprovalRequired,
            grant_id: Some(grant_id.to_string()),
            detail: detail.into(),
            resolved_path: None,
            max_bytes: None,
            block_redirects: true,
            max_fuel: None,
            max_memory_bytes: None,
            max_output_bytes: None,
            ro_mounts: Vec::new(),
            rw_mounts: Vec::new(),
            max_cpu_secs: None,
            network_disabled: true,
            require_namespace: false,
            approval_id: None,
        }
    }

    fn allow(grant_id: &str, detail: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecision::Allow,
            reason_code: ReasonCode::Allowed,
            grant_id: Some(grant_id.to_string()),
            detail: detail.into(),
            resolved_path: None,
            max_bytes: None,
            block_redirects: true,
            max_fuel: None,
            max_memory_bytes: None,
            max_output_bytes: None,
            ro_mounts: Vec::new(),
            rw_mounts: Vec::new(),
            max_cpu_secs: None,
            network_disabled: true,
            require_namespace: false,
            approval_id: None,
        }
    }
}

pub struct PolicyEngine {
    doc: PolicyDocument,
    approval_verifier: ApprovalVerifier,
    session_calls: HashMap<String, u32>,
    taint_states: HashMap<String, SessionTaintState>,
}

impl PolicyEngine {
    pub fn new(doc: PolicyDocument, verifying_key: Option<VerifyingKey>) -> Self {
        Self {
            doc,
            approval_verifier: ApprovalVerifier::new(verifying_key),
            session_calls: HashMap::new(),
            taint_states: HashMap::new(),
        }
    }

    pub fn document(&self) -> &PolicyDocument {
        &self.doc
    }

    pub fn taint_state(&self, session_id: &str) -> SessionTaintState {
        self.taint_states
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn taint_state_mut(&mut self, session_id: &str) -> &mut SessionTaintState {
        self.taint_states
            .entry(session_id.to_string())
            .or_default()
    }

    fn check_expiry(grant: &CapabilityGrant, now_ms: i64) -> bool {
        if let Some(exp) = grant.expires_at_ms() {
            now_ms <= exp
        } else {
            true
        }
    }

    fn check_extension(path: &Path, allow_ext: &Option<Vec<String>>) -> bool {
        let Some(exts) = allow_ext else {
            return true;
        };
        if exts.is_empty() {
            return true;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(&ext))
    }

    #[allow(clippy::result_large_err)]
    fn check_approval(
        &mut self,
        req: &ActionRequest,
        grant_id: &str,
        reason_detail: &str,
    ) -> Result<Option<String>, PolicyOutcome> {
        let Some(tok) = &req.approval_token else {
            return Err(PolicyOutcome::require_approval(grant_id, reason_detail));
        };
        match self.approval_verifier.verify_and_consume(
            tok,
            &req.session_id,
            &req.tool_name,
            &req.raw_args,
            req.now_ms,
        ) {
            Ok(()) => Ok(Some(tok.token_id.clone())),
            Err(code) => Err(PolicyOutcome::deny(
                code,
                format!("approval token rejected: {code:?}"),
            )),
        }
    }

    pub fn evaluate(&mut self, req: &ActionRequest) -> PolicyOutcome {
        // Enforce principal allowlist when non-empty.
        if !self.doc.allowed_principals.is_empty()
            && !self
                .doc
                .allowed_principals
                .iter()
                .any(|p| p == "*" || p == &req.principal)
        {
            return PolicyOutcome::deny(
                ReasonCode::DefaultDeny,
                format!("principal '{}' not permitted", req.principal),
            );
        }

        // Enforce per-session call budget / rate limit.
        let count = self
            .session_calls
            .entry(req.session_id.clone())
            .or_insert(0);
        if *count >= self.doc.max_calls_per_session {
            return PolicyOutcome::deny(
                ReasonCode::RateLimitExceeded,
                format!(
                    "session call limit {} exceeded",
                    self.doc.max_calls_per_session
                ),
            );
        }
        *count += 1;

        let is_tainted = self.doc.enable_taint_tracking
            && self
                .taint_states
                .get(&req.session_id)
                .map(|s| s.is_tainted())
                .unwrap_or(false);

        match &req.payload {
            ActionPayload::FsRead { path, size_bytes } => {
                self.eval_fs_read(path, *size_bytes, req.now_ms)
            }
            ActionPayload::FsList { path } => self.eval_fs_read(path, None, req.now_ms),
            ActionPayload::FsWrite {
                path,
                content_len,
                will_overwrite,
            } => self.eval_fs_write(req, path, *content_len, *will_overwrite, is_tainted),
            ActionPayload::NetHttp { url, method } => {
                self.eval_net_http(req, url, method, is_tainted)
            }
            ActionPayload::WasiExec { module, command } => {
                self.eval_wasi_exec(req, module, command)
            }
            ActionPayload::LinuxProcExec { bin, ro_dir, rw_dir } => {
                self.eval_linux_exec(req, bin, ro_dir, rw_dir.as_deref())
            }
            ActionPayload::MessageSink {
                recipient,
                body_len,
            } => self.eval_message_sink(req, recipient, *body_len, is_tainted),
        }
    }

    fn eval_fs_read(&self, path: &str, size_bytes: Option<u64>, now_ms: i64) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching fs_read grant".to_string();

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::FsRead(g) = &grant {
                if !Self::check_expiry(&grant, now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    last_detail = format!("grant '{}' expired", g.id);
                    continue;
                }
                for root in &g.roots {
                    match canonicalize_confined(Path::new(root), path, true) {
                        Ok(resolved) => {
                            let resolved_str = resolved.display().to_string();
                            if g.deny_substrings
                                .iter()
                                .any(|sub| resolved_str.contains(sub))
                            {
                                last_err = ReasonCode::PathOutOfScope;
                                last_detail = format!("path matches denied pattern: {resolved_str}");
                                continue;
                            }
                            if resolved.is_file() && !Self::check_extension(&resolved, &g.allow_extensions) {
                                last_err = ReasonCode::ExtensionNotAllowed;
                                last_detail = format!("extension not allowed for {resolved_str}");
                                continue;
                            }
                            if let Some(sz) = size_bytes {
                                if sz > g.max_bytes {
                                    last_err = ReasonCode::SizeLimitExceeded;
                                    last_detail = format!("file size {sz} exceeds {}", g.max_bytes);
                                    continue;
                                }
                            }
                            let mut out = PolicyOutcome::allow(&g.id, "fs_read allowed");
                            out.resolved_path = Some(resolved_str);
                            out.max_bytes = Some(g.max_bytes);
                            return out;
                        }
                        Err(e) => {
                            last_err = e.reason_code();
                            last_detail = format!("canonicalize failed: {e}");
                        }
                    }
                }
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }

    fn eval_fs_write(
        &mut self,
        req: &ActionRequest,
        path: &str,
        content_len: u64,
        will_overwrite: bool,
        is_tainted: bool,
    ) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching fs_write grant".to_string();

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::FsWrite(g) = &grant {
                if !Self::check_expiry(&grant, req.now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    last_detail = format!("grant '{}' expired", g.id);
                    continue;
                }
                for root in &g.roots {
                    match canonicalize_confined(Path::new(root), path, false) {
                        Ok(resolved) => {
                            let resolved_str = resolved.display().to_string();
                            if !Self::check_extension(&resolved, &g.allow_extensions) {
                                last_err = ReasonCode::ExtensionNotAllowed;
                                last_detail = format!("write extension not allowed: {resolved_str}");
                                continue;
                            }
                            if content_len > g.max_bytes {
                                last_err = ReasonCode::SizeLimitExceeded;
                                last_detail =
                                    format!("write size {content_len} exceeds {}", g.max_bytes);
                                continue;
                            }
                            if will_overwrite && !g.allow_overwrite {
                                return PolicyOutcome::deny(
                                    ReasonCode::OverwriteNotAllowed,
                                    format!("overwrite denied for {resolved_str}"),
                                );
                            }
                            if is_tainted && g.block_when_tainted {
                                if g.require_approval_when_tainted {
                                    match self.check_approval(
                                        req,
                                        &g.id,
                                        "tainted session requires explicit approval for fs_write",
                                    ) {
                                        Ok(aid) => {
                                            let mut out = PolicyOutcome::allow(
                                                &g.id,
                                                "tainted fs_write allowed with approval",
                                            );
                                            out.resolved_path = Some(resolved_str);
                                            out.max_bytes = Some(g.max_bytes);
                                            out.approval_id = aid;
                                            return out;
                                        }
                                        Err(mut e) => {
                                            e.resolved_path = Some(resolved_str);
                                            return e;
                                        }
                                    }
                                }
                                return PolicyOutcome::deny(
                                    ReasonCode::TaintedSinkBlocked,
                                    "tainted session blocked from fs_write",
                                );
                            }
                            let mut approval_id = None;
                            if g.require_approval
                                || (is_tainted && g.require_approval_when_tainted)
                            {
                                match self.check_approval(
                                    req,
                                    &g.id,
                                    "fs_write requires signed approval token",
                                ) {
                                    Ok(aid) => approval_id = aid,
                                    Err(e) => return e,
                                }
                            }
                            let mut out = PolicyOutcome::allow(&g.id, "fs_write allowed");
                            out.resolved_path = Some(resolved_str);
                            out.max_bytes = Some(g.max_bytes);
                            out.approval_id = approval_id;
                            return out;
                        }
                        Err(e) => {
                            last_err = e.reason_code();
                            last_detail = format!("write canonicalize failed: {e}");
                        }
                    }
                }
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }

    fn eval_net_http(
        &mut self,
        req: &ActionRequest,
        url: &str,
        method: &str,
        is_tainted: bool,
    ) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching net_http grant".to_string();
        let is_mutating = !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD");

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::NetHttp(g) = &grant {
                if !Self::check_expiry(&grant, req.now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    last_detail = format!("grant '{}' expired", g.id);
                    continue;
                }
                match validate_http_url(url, method, g) {
                    Ok(validated) => {
                        if is_tainted && g.block_when_tainted {
                            return PolicyOutcome::deny(
                                ReasonCode::TaintedSinkBlocked,
                                "tainted session blocked from outbound http_fetch",
                            );
                        }
                        if is_tainted && is_mutating && g.block_mutating_when_tainted {
                            return PolicyOutcome::deny(
                                ReasonCode::TaintedSinkBlocked,
                                "tainted session blocked from mutating HTTP request",
                            );
                        }
                        let mut approval_id = None;
                        if g.require_approval {
                            match self.check_approval(
                                req,
                                &g.id,
                                "http_fetch requires signed approval token",
                            ) {
                                Ok(aid) => approval_id = aid,
                                Err(e) => return e,
                            }
                        }
                        let mut out = PolicyOutcome::allow(
                            &g.id,
                            format!("http {} {} allowed", validated.method, validated.url),
                        );
                        out.max_bytes = Some(g.max_response_bytes);
                        out.block_redirects = g.block_redirects;
                        out.approval_id = approval_id;
                        return out;
                    }
                    Err(code) => {
                        last_err = code;
                        last_detail = format!("url denied ({code:?}): {url}");
                    }
                }
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }

    fn eval_wasi_exec(&mut self, req: &ActionRequest, module: &str, command: &str) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching wasi_exec grant".to_string();

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::WasiExec(g) = &grant {
                if !Self::check_expiry(&grant, req.now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    continue;
                }
                if !g
                    .allowed_modules
                    .iter()
                    .any(|m| m == "*" || m == module)
                {
                    last_err = ReasonCode::ModuleNotAllowed;
                    last_detail = format!("wasm module '{module}' not allowed");
                    continue;
                }
                if let Some(cmds) = &g.allowed_commands {
                    if !cmds.iter().any(|c| c == "*" || c == command) {
                        last_err = ReasonCode::ToolNotAllowed;
                        last_detail = format!("wasi command '{command}' not allowed");
                        continue;
                    }
                }
                let mut approval_id = None;
                if g.require_approval {
                    match self.check_approval(
                        req,
                        &g.id,
                        "wasi_transform requires signed approval token",
                    ) {
                        Ok(aid) => approval_id = aid,
                        Err(e) => return e,
                    }
                }
                let mut out = PolicyOutcome::allow(&g.id, "wasi_exec allowed");
                out.ro_mounts = g.ro_mounts.clone();
                out.rw_mounts = g.rw_mounts.clone();
                out.max_fuel = Some(g.max_fuel);
                out.max_memory_bytes = Some(g.max_memory_bytes);
                out.max_output_bytes = Some(g.max_output_bytes);
                out.approval_id = approval_id;
                return out;
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }

    fn eval_linux_exec(
        &mut self,
        req: &ActionRequest,
        bin: &str,
        ro_dir: &str,
        rw_dir: Option<&str>,
    ) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching linux_proc_exec grant".to_string();

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::LinuxProcExec(g) = &grant {
                if !Self::check_expiry(&grant, req.now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    continue;
                }
                if !g.allowed_bins.iter().any(|b| b == bin) {
                    last_err = ReasonCode::BinaryNotAllowed;
                    last_detail = format!("binary '{bin}' not in allowlist");
                    continue;
                }
                // Validate requested ro_dir resides inside one of grant's ro_mounts.
                let ro_ok = g.ro_mounts.iter().any(|root| {
                    canonicalize_confined(Path::new(root), ro_dir, true).is_ok()
                });
                if !ro_ok {
                    last_err = ReasonCode::PathOutOfScope;
                    last_detail = format!("ro_dir '{ro_dir}' outside allowed mounts");
                    continue;
                }
                let mut resolved_rw = Vec::new();
                if let Some(rw) = rw_dir {
                    let matched = g
                        .rw_mounts
                        .iter()
                        .find_map(|root| canonicalize_confined(Path::new(root), rw, false).ok());
                    match matched {
                        Some(p) => resolved_rw.push(p.display().to_string()),
                        None => {
                            last_err = ReasonCode::PathOutOfScope;
                            last_detail = format!("rw_dir '{rw}' outside allowed mounts");
                            continue;
                        }
                    }
                }
                let resolved_ro = g
                    .ro_mounts
                    .iter()
                    .find_map(|root| canonicalize_confined(Path::new(root), ro_dir, true).ok())
                    .map(|p: PathBuf| p.display().to_string())
                    .unwrap_or_default();

                let mut approval_id = None;
                if g.require_approval {
                    match self.check_approval(
                        req,
                        &g.id,
                        "linux_exec requires signed approval token",
                    ) {
                        Ok(aid) => approval_id = aid,
                        Err(e) => return e,
                    }
                }
                let mut out = PolicyOutcome::allow(&g.id, "linux_proc_exec allowed");
                out.ro_mounts = vec![resolved_ro];
                out.rw_mounts = resolved_rw;
                out.max_cpu_secs = Some(g.max_cpu_secs);
                out.max_memory_bytes = Some(g.max_mem_bytes as usize);
                out.network_disabled = g.network_disabled;
                out.require_namespace = g.require_namespace;
                out.approval_id = approval_id;
                return out;
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }

    fn eval_message_sink(
        &mut self,
        req: &ActionRequest,
        recipient: &str,
        body_len: usize,
        is_tainted: bool,
    ) -> PolicyOutcome {
        let mut last_err = ReasonCode::DefaultDeny;
        let mut last_detail = "no matching message_sink grant".to_string();

        for grant in self.doc.grants.clone() {
            if let CapabilityGrant::MessageSink(g) = &grant {
                if !Self::check_expiry(&grant, req.now_ms) {
                    last_err = ReasonCode::ExpiredGrant;
                    continue;
                }
                if !g
                    .allowed_recipients
                    .iter()
                    .any(|r| r == "*" || r.eq_ignore_ascii_case(recipient))
                {
                    last_err = ReasonCode::RecipientNotAllowed;
                    last_detail = format!("recipient '{recipient}' not allowed");
                    continue;
                }
                if body_len > g.max_body_bytes {
                    last_err = ReasonCode::SizeLimitExceeded;
                    last_detail = format!("body size {body_len} exceeds {}", g.max_body_bytes);
                    continue;
                }
                if is_tainted && g.block_when_tainted {
                    if g.require_approval_when_tainted {
                        match self.check_approval(
                            req,
                            &g.id,
                            "tainted session requires explicit approval for message sink",
                        ) {
                            Ok(aid) => {
                                let mut out = PolicyOutcome::allow(
                                    &g.id,
                                    "tainted message allowed with fresh approval",
                                );
                                out.approval_id = aid;
                                return out;
                            }
                            Err(e) => return e,
                        }
                    }
                    return PolicyOutcome::deny(
                        ReasonCode::TaintedSinkBlocked,
                        "tainted session blocked from send_synthetic_message",
                    );
                }
                let mut approval_id = None;
                if g.require_approval || (is_tainted && g.require_approval_when_tainted) {
                    match self.check_approval(
                        req,
                        &g.id,
                        "send_synthetic_message requires signed approval token",
                    ) {
                        Ok(aid) => approval_id = aid,
                        Err(e) => return e,
                    }
                }
                let mut out = PolicyOutcome::allow(&g.id, "message_sink allowed");
                out.approval_id = approval_id;
                return out;
            }
        }
        PolicyOutcome::deny(last_err, last_detail)
    }
}
