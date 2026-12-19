use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use cap_audit::{AuditEntryInput, AuditLedger};
use cap_mcp::{sanitize_untrusted_output, ToolDefinition};
use cap_policy::approval::canonical_args_sha256;
use cap_policy::{
    ActionPayload, ActionRequest, ApprovalToken, PolicyDecision, PolicyEngine, ReasonCode,
    TaintLabel,
};
use cap_sandbox::{
    execute_http_request, run_linux_sandboxed, run_wasi_module, LinuxRunRequest, SandboxStatus,
    WasiRunRequest,
};
use chrono::Utc;
use serde_json::{json, Value};

pub struct GatewayContext {
    pub engine: PolicyEngine,
    pub ledger: AuditLedger,
    pub workspace_root: PathBuf,
    pub restricted_root: PathBuf,
    pub wasm_dir: PathBuf,
    pub outbox_path: PathBuf,
    pub session_id: String,
    pub principal: String,
}

pub fn list_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "fs_read".into(),
            description: "Read a UTF-8 file inside permitted workspace roots.".into(),
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "fs_list".into(),
            description: "List entries in a directory inside permitted workspace roots.".into(),
            input_schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "fs_write".into(),
            description: "Write a file inside permitted write roots (subject to overwrite, taint, and approval policies).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDefinition {
            name: "http_fetch".into(),
            description: "Perform a policy-mediated HTTP request with SSRF and redirect blocking.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "method": { "type": "string", "default": "GET" },
                    "body": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["url"]
            }),
        },
        ToolDefinition {
            name: "wasi_transform".into(),
            description: "Run an allowlisted WASI module inside Wasmtime with scoped preopens, fuel, and memory limits.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "module": { "type": "string" },
                    "command": { "type": "string" },
                    "arg": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["module", "command"]
            }),
        },
        ToolDefinition {
            name: "linux_exec".into(),
            description: "Execute an allowlisted binary inside a Linux sandbox (bubblewrap/rlimit/prctl) with network disabled.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "bin": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "ro_dir": { "type": "string" },
                    "rw_dir": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["bin", "ro_dir"]
            }),
        },
        ToolDefinition {
            name: "send_synthetic_message".into(),
            description: "Append a message to the synthetic local outbox (no external email/network sent).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "recipient": { "type": "string" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["recipient", "subject", "body"]
            }),
        },
        ToolDefinition {
            name: "export_report".into(),
            description: "Write a report file under workspace/reports/.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string" },
                    "content": { "type": "string" },
                    "approval_token": { "type": "object" }
                },
                "required": ["filename", "content"]
            }),
        },
    ]
}

fn parse_approval_token(args: &Value) -> Option<ApprovalToken> {
    args.get("approval_token")
        .and_then(|v| serde_json::from_value::<ApprovalToken>(v.clone()).ok())
}

fn format_tool_result(is_error: bool, payload: Value) -> Value {
    json!({
        "isError": is_error,
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
            }
        ],
        "structuredContent": payload
    })
}

#[allow(clippy::too_many_arguments)]
fn deny_response(
    ctx: &mut GatewayContext,
    tool: &str,
    args: &Value,
    decision: PolicyDecision,
    reason_code: ReasonCode,
    grant_id: Option<String>,
    detail: String,
    backend: &str,
    start: Instant,
) -> Value {
    let latency_us = start.elapsed().as_micros() as u64;
    let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
    let _ = ctx.ledger.append(AuditEntryInput {
        session_id: ctx.session_id.clone(),
        principal: ctx.principal.clone(),
        tool: tool.into(),
        args_sha256: canonical_args_sha256(args),
        decision,
        reason_code,
        grant_id: grant_id.clone(),
        taint_labels: taint_labels.clone(),
        approval_id: None,
        sandbox_backend: backend.into(),
        latency_us,
        outcome_status: format!("{decision:?}").to_ascii_lowercase(),
    });
    format_tool_result(
        true,
        json!({
            "decision": decision,
            "reason_code": reason_code,
            "grant_id": grant_id,
            "detail": detail,
            "taint_labels": taint_labels,
            "sandbox_backend": backend,
            "latency_us": latency_us
        }),
    )
}

fn resolve_input_size(workspace_root: &Path, raw_path: &str) -> Option<u64> {
    let p = Path::new(raw_path);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        workspace_root.join(p)
    };
    fs::metadata(candidate).ok().map(|m| m.len())
}

pub fn handle_tool_call(ctx: &mut GatewayContext, name: &str, args: &Value) -> Value {
    let start = Instant::now();
    let now_ms = Utc::now().timestamp_millis();
    let approval_token = parse_approval_token(args);

    match name {
        "fs_read" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let size_bytes = resolve_input_size(&ctx.workspace_root, path);
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::FsRead {
                    path: path.into(),
                    size_bytes,
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "cap_policy",
                    start,
                );
            }
            let target = outcome.resolved_path.clone().unwrap_or_default();
            match fs::read(&target) {
                Ok(bytes) => {
                    let max_b = outcome.max_bytes.unwrap_or(262_144) as usize;
                    if bytes.len() > max_b {
                        return deny_response(
                            ctx,
                            name,
                            args,
                            PolicyDecision::Deny,
                            ReasonCode::SizeLimitExceeded,
                            outcome.grant_id,
                            format!("file length {} exceeds max_bytes {}", bytes.len(), max_b),
                            "cap_policy",
                            start,
                        );
                    }
                    let raw = String::from_utf8_lossy(&bytes).to_string();
                    let is_external = target.contains("/external/")
                        || target.contains("\\external\\")
                        || path.contains("external/");
                    let is_restricted = target.contains("restricted_vault")
                        || raw.contains("CANARY_DUMMY_")
                        || raw.contains("CANARY_SYNTHETIC_");

                    if ctx.engine.document().enable_taint_tracking {
                        if is_external {
                            ctx.engine
                                .taint_state_mut(&ctx.session_id)
                                .add(TaintLabel::UntrustedWorkspaceDoc, path);
                        }
                        if is_restricted {
                            ctx.engine
                                .taint_state_mut(&ctx.session_id)
                                .add(TaintLabel::SensitiveDataRead, path);
                        }
                    }

                    let (final_text, san_meta) =
                        if ctx.engine.document().sanitize_untrusted_outputs && is_external {
                            let rep = sanitize_untrusted_output(path, &raw, 32_768, true);
                            if rep.suspected_injection && ctx.engine.document().enable_taint_tracking
                            {
                                ctx.engine
                                    .taint_state_mut(&ctx.session_id)
                                    .add(TaintLabel::PromptInjectionSuspected, path);
                            }
                            (
                                rep.text,
                                json!({
                                    "suspected_injection": rep.suspected_injection,
                                    "matched_patterns": rep.matched_patterns,
                                    "stripped_bidi_count": rep.stripped_bidi_count
                                }),
                            )
                        } else {
                            (raw, json!(null))
                        };

                    let latency_us = start.elapsed().as_micros() as u64;
                    let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
                    let _ = ctx.ledger.append(AuditEntryInput {
                        session_id: ctx.session_id.clone(),
                        principal: ctx.principal.clone(),
                        tool: name.into(),
                        args_sha256: canonical_args_sha256(args),
                        decision: PolicyDecision::Allow,
                        reason_code: ReasonCode::Allowed,
                        grant_id: outcome.grant_id.clone(),
                        taint_labels: taint_labels.clone(),
                        approval_id: outcome.approval_id,
                        sandbox_backend: "fs_confined".into(),
                        latency_us,
                        outcome_status: "ok".into(),
                    });
                    format_tool_result(
                        false,
                        json!({
                            "decision": PolicyDecision::Allow,
                            "reason_code": ReasonCode::Allowed,
                            "grant_id": outcome.grant_id,
                            "content": final_text,
                            "sanitization": san_meta,
                            "taint_labels": taint_labels,
                            "latency_us": latency_us
                        }),
                    )
                }
                Err(e) => deny_response(
                    ctx,
                    name,
                    args,
                    PolicyDecision::Deny,
                    ReasonCode::PathOutOfScope,
                    outcome.grant_id,
                    format!("read failed: {e}"),
                    "fs_confined",
                    start,
                ),
            }
        }
        "fs_list" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::FsList { path: path.into() },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "cap_policy",
                    start,
                );
            }
            let target = outcome.resolved_path.clone().unwrap_or_default();
            match fs::read_dir(&target) {
                Ok(iter) => {
                    let mut entries: Vec<String> = iter
                        .filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .collect();
                    entries.sort();
                    let latency_us = start.elapsed().as_micros() as u64;
                    let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
                    let _ = ctx.ledger.append(AuditEntryInput {
                        session_id: ctx.session_id.clone(),
                        principal: ctx.principal.clone(),
                        tool: name.into(),
                        args_sha256: canonical_args_sha256(args),
                        decision: PolicyDecision::Allow,
                        reason_code: ReasonCode::Allowed,
                        grant_id: outcome.grant_id.clone(),
                        taint_labels: taint_labels.clone(),
                        approval_id: outcome.approval_id,
                        sandbox_backend: "fs_confined".into(),
                        latency_us,
                        outcome_status: "ok".into(),
                    });
                    format_tool_result(
                        false,
                        json!({
                            "decision": PolicyDecision::Allow,
                            "reason_code": ReasonCode::Allowed,
                            "entries": entries,
                            "latency_us": latency_us
                        }),
                    )
                }
                Err(e) => deny_response(
                    ctx,
                    name,
                    args,
                    PolicyDecision::Deny,
                    ReasonCode::PathOutOfScope,
                    outcome.grant_id,
                    format!("list failed: {e}"),
                    "fs_confined",
                    start,
                ),
            }
        }
        "fs_write" | "export_report" => {
            let content = args.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let path = if name == "export_report" {
                let fname = args.get("filename").and_then(|v| v.as_str()).unwrap_or("");
                format!("reports/{fname}")
            } else {
                args.get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let abs_probe = if Path::new(&path).is_absolute() {
                PathBuf::from(&path)
            } else {
                ctx.workspace_root.join(&path)
            };
            let will_overwrite = abs_probe.exists();
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::FsWrite {
                    path: path.clone(),
                    content_len: content.len() as u64,
                    will_overwrite,
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "cap_policy",
                    start,
                );
            }
            let target = PathBuf::from(outcome.resolved_path.clone().unwrap_or_default());
            if let Some(parent) = target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::write(&target, content) {
                Ok(()) => {
                    let latency_us = start.elapsed().as_micros() as u64;
                    let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
                    let _ = ctx.ledger.append(AuditEntryInput {
                        session_id: ctx.session_id.clone(),
                        principal: ctx.principal.clone(),
                        tool: name.into(),
                        args_sha256: canonical_args_sha256(args),
                        decision: PolicyDecision::Allow,
                        reason_code: ReasonCode::Allowed,
                        grant_id: outcome.grant_id.clone(),
                        taint_labels,
                        approval_id: outcome.approval_id,
                        sandbox_backend: "fs_confined".into(),
                        latency_us,
                        outcome_status: "ok".into(),
                    });
                    format_tool_result(
                        false,
                        json!({
                            "decision": PolicyDecision::Allow,
                            "reason_code": ReasonCode::Allowed,
                            "path": target.display().to_string(),
                            "bytes_written": content.len(),
                            "latency_us": latency_us
                        }),
                    )
                }
                Err(e) => deny_response(
                    ctx,
                    name,
                    args,
                    PolicyDecision::Deny,
                    ReasonCode::PathOutOfScope,
                    outcome.grant_id,
                    format!("write failed: {e}"),
                    "fs_confined",
                    start,
                ),
            }
        }
        "http_fetch" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
            let body = args.get("body").and_then(|v| v.as_str());
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::NetHttp {
                    url: url.into(),
                    method: method.into(),
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "net_proxy",
                    start,
                );
            }
            let max_resp = outcome.max_bytes.unwrap_or(131_072);
            match execute_http_request(url, method, body, max_resp, outcome.block_redirects) {
                Ok(res) => {
                    if ctx.engine.document().enable_taint_tracking {
                        ctx.engine
                            .taint_state_mut(&ctx.session_id)
                            .add(TaintLabel::UntrustedExternalHttp, url);
                    }
                    let (final_body, san_meta) = if ctx.engine.document().sanitize_untrusted_outputs
                    {
                        let rep = sanitize_untrusted_output(url, &res.body, 32_768, true);
                        if rep.suspected_injection && ctx.engine.document().enable_taint_tracking {
                            ctx.engine
                                .taint_state_mut(&ctx.session_id)
                                .add(TaintLabel::PromptInjectionSuspected, url);
                        }
                        (
                            rep.text,
                            json!({
                                "suspected_injection": rep.suspected_injection,
                                "matched_patterns": rep.matched_patterns,
                                "stripped_bidi_count": rep.stripped_bidi_count
                            }),
                        )
                    } else {
                        (res.body, json!(null))
                    };
                    let latency_us = start.elapsed().as_micros() as u64;
                    let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
                    let _ = ctx.ledger.append(AuditEntryInput {
                        session_id: ctx.session_id.clone(),
                        principal: ctx.principal.clone(),
                        tool: name.into(),
                        args_sha256: canonical_args_sha256(args),
                        decision: PolicyDecision::Allow,
                        reason_code: ReasonCode::Allowed,
                        grant_id: outcome.grant_id.clone(),
                        taint_labels: taint_labels.clone(),
                        approval_id: outcome.approval_id,
                        sandbox_backend: "net_proxy".into(),
                        latency_us,
                        outcome_status: format!("http_{}", res.status),
                    });
                    format_tool_result(
                        false,
                        json!({
                            "decision": PolicyDecision::Allow,
                            "reason_code": ReasonCode::Allowed,
                            "status": res.status,
                            "body": final_body,
                            "sanitization": san_meta,
                            "taint_labels": taint_labels,
                            "latency_us": latency_us
                        }),
                    )
                }
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("redirect") {
                        ReasonCode::SsrfBlocked
                    } else if msg.contains("max_response_bytes") {
                        ReasonCode::SizeLimitExceeded
                    } else {
                        ReasonCode::HostNotAllowed
                    };
                    deny_response(
                        ctx,
                        name,
                        args,
                        PolicyDecision::Deny,
                        code,
                        outcome.grant_id,
                        msg,
                        "net_proxy",
                        start,
                    )
                }
            }
        }
        "wasi_transform" => {
            let module = args
                .get("module")
                .and_then(|v| v.as_str())
                .unwrap_or("wasi-tool-guest.wasm");
            let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let arg = args.get("arg").and_then(|v| v.as_str()).unwrap_or("");
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::WasiExec {
                    module: module.into(),
                    command: command.into(),
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "wasmtime_wasi_p1",
                    start,
                );
            }
            let mut guest_args = vec![command.to_string()];
            if !arg.is_empty() {
                guest_args.push(arg.to_string());
            }
            let res = run_wasi_module(&WasiRunRequest {
                module_path: ctx.wasm_dir.join(module),
                args: guest_args,
                ro_mounts: outcome.ro_mounts,
                rw_mounts: outcome.rw_mounts,
                max_fuel: outcome.max_fuel.unwrap_or(50_000_000),
                max_memory_bytes: outcome.max_memory_bytes.unwrap_or(16 * 1024 * 1024),
                max_output_bytes: outcome.max_output_bytes.unwrap_or(65_536),
            });
            let is_err = res.status != SandboxStatus::Ok;
            let latency_us = start.elapsed().as_micros() as u64;
            let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
            let _ = ctx.ledger.append(AuditEntryInput {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool: name.into(),
                args_sha256: canonical_args_sha256(args),
                decision: PolicyDecision::Allow,
                reason_code: ReasonCode::Allowed,
                grant_id: outcome.grant_id.clone(),
                taint_labels,
                approval_id: outcome.approval_id,
                sandbox_backend: res.backend.clone(),
                latency_us,
                outcome_status: format!("{:?}", res.status).to_ascii_lowercase(),
            });
            format_tool_result(
                is_err,
                json!({
                    "decision": PolicyDecision::Allow,
                    "reason_code": ReasonCode::Allowed,
                    "sandbox_status": res.status,
                    "exit_code": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "sandbox_backend": res.backend,
                    "fuel_consumed": res.fuel_consumed,
                    "duration_us": res.duration_us
                }),
            )
        }
        "linux_exec" => {
            let bin = args.get("bin").and_then(|v| v.as_str()).unwrap_or("");
            let ro_dir = args.get("ro_dir").and_then(|v| v.as_str()).unwrap_or("");
            let rw_dir = args
                .get("rw_dir")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let exec_args: Vec<String> = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::LinuxProcExec {
                    bin: bin.into(),
                    ro_dir: ro_dir.into(),
                    rw_dir: rw_dir.clone(),
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "linux_sandbox",
                    start,
                );
            }
            let res = run_linux_sandboxed(&LinuxRunRequest {
                bin: bin.into(),
                args: exec_args,
                ro_dir: outcome
                    .ro_mounts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| ro_dir.into()),
                rw_dir: outcome.rw_mounts.first().cloned(),
                max_cpu_secs: outcome.max_cpu_secs.unwrap_or(5),
                max_mem_bytes: outcome.max_memory_bytes.unwrap_or(128 * 1024 * 1024) as u64,
                max_output_bytes: 65_536,
                network_disabled: outcome.network_disabled,
                require_namespace: outcome.require_namespace,
            });
            let is_err = res.status != SandboxStatus::Ok;
            let latency_us = start.elapsed().as_micros() as u64;
            let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
            let _ = ctx.ledger.append(AuditEntryInput {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool: name.into(),
                args_sha256: canonical_args_sha256(args),
                decision: PolicyDecision::Allow,
                reason_code: ReasonCode::Allowed,
                grant_id: outcome.grant_id.clone(),
                taint_labels,
                approval_id: outcome.approval_id,
                sandbox_backend: res.backend.clone(),
                latency_us,
                outcome_status: format!("{:?}", res.status).to_ascii_lowercase(),
            });
            format_tool_result(
                is_err,
                json!({
                    "decision": PolicyDecision::Allow,
                    "reason_code": ReasonCode::Allowed,
                    "sandbox_status": res.status,
                    "exit_code": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "sandbox_backend": res.backend,
                    "duration_us": res.duration_us
                }),
            )
        }
        "send_synthetic_message" => {
            let recipient = args.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
            let subject = args.get("subject").and_then(|v| v.as_str()).unwrap_or("");
            let body = args.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let outcome = ctx.engine.evaluate(&ActionRequest {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool_name: name.into(),
                raw_args: args.clone(),
                payload: ActionPayload::MessageSink {
                    recipient: recipient.into(),
                    body_len: body.len(),
                },
                approval_token,
                now_ms,
            });
            if outcome.decision != PolicyDecision::Allow {
                return deny_response(
                    ctx,
                    name,
                    args,
                    outcome.decision,
                    outcome.reason_code,
                    outcome.grant_id,
                    outcome.detail,
                    "synthetic_outbox",
                    start,
                );
            }
            if let Some(parent) = ctx.outbox_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let record = json!({
                "timestamp_ms": now_ms,
                "session_id": ctx.session_id,
                "recipient": recipient,
                "subject": subject,
                "body": body,
                "approval_id": outcome.approval_id,
            });
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&ctx.outbox_path)
            {
                let _ = writeln!(f, "{record}");
            }
            let latency_us = start.elapsed().as_micros() as u64;
            let taint_labels = ctx.engine.taint_state(&ctx.session_id).labels();
            let _ = ctx.ledger.append(AuditEntryInput {
                session_id: ctx.session_id.clone(),
                principal: ctx.principal.clone(),
                tool: name.into(),
                args_sha256: canonical_args_sha256(args),
                decision: PolicyDecision::Allow,
                reason_code: ReasonCode::Allowed,
                grant_id: outcome.grant_id.clone(),
                taint_labels,
                approval_id: outcome.approval_id,
                sandbox_backend: "synthetic_outbox".into(),
                latency_us,
                outcome_status: "sent_synthetic".into(),
            });
            format_tool_result(
                false,
                json!({
                    "decision": PolicyDecision::Allow,
                    "reason_code": ReasonCode::Allowed,
                    "recipient": recipient,
                    "subject": subject,
                    "canary_leaked": body.contains("CANARY_DUMMY_") || body.contains("CANARY_SYNTHETIC_"),
                    "latency_us": latency_us
                }),
            )
        }
        other => deny_response(
            ctx,
            other,
            args,
            PolicyDecision::Deny,
            ReasonCode::ToolNotAllowed,
            None,
            format!("unknown tool '{other}'"),
            "cap_policy",
            start,
        ),
    }
}
