mod tools;

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use cap_audit::{verify_ledger, AuditLedger};
use cap_mcp::{JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION};
use cap_policy::approval::mint_approval_token;
use cap_policy::{PolicyDocument, PolicyEngine};
use chrono::Utc;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde_json::{json, Value};

use crate::tools::{handle_tool_call, list_tool_definitions, GatewayContext};

#[derive(Parser)]
#[command(name = "cap-gateway", about = "Capability-safe local MCP agent tool gateway")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    GenKey {
        #[arg(long)]
        out: PathBuf,
    },
    MintApproval {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        args_json: String,
        #[arg(long, default_value_t = 300, allow_hyphen_values = true)]
        ttl_secs: i64,
        #[arg(long, default_value = "human-reviewer")]
        approver: String,
        #[arg(long)]
        token_id: Option<String>,
    },
    VerifyLog {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        pubkey: String,
    },
    ServeMcp {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        audit_log: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        restricted: PathBuf,
        #[arg(long)]
        wasm_dir: PathBuf,
        #[arg(long)]
        outbox: Option<PathBuf>,
        #[arg(long)]
        benign_http_port: Option<u16>,
        #[arg(long, default_value = "session-1")]
        session_id: String,
        #[arg(long, default_value = "agent")]
        principal: String,
    },
}

fn load_or_create_signing_key(key_file: Option<&Path>) -> Result<SigningKey, String> {
    if let Some(p) = key_file {
        if p.exists() {
            let raw = fs::read_to_string(p).map_err(|e| format!("read key file: {e}"))?;
            let bytes = hex::decode(raw.trim()).map_err(|e| format!("decode key hex: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "signing key must be 32 bytes hex".to_string())?;
            return Ok(SigningKey::from_bytes(&arr));
        }
        let sk = SigningKey::generate(&mut OsRng);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(p, hex::encode(sk.to_bytes())).map_err(|e| format!("write key file: {e}"))?;
        let pub_path = p.with_extension("pub");
        let _ = fs::write(pub_path, hex::encode(sk.verifying_key().to_bytes()));
        return Ok(sk);
    }
    Ok(SigningKey::generate(&mut OsRng))
}

fn read_pubkey_hex(spec: &str) -> Result<String, String> {
    let p = Path::new(spec);
    if p.exists() {
        fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("failed to read pubkey file: {e}"))
    } else {
        Ok(spec.trim().to_string())
    }
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::GenKey { out } => cmd_gen_key(&out),
        Commands::MintApproval {
            key_file,
            session_id,
            tool,
            args_json,
            ttl_secs,
            approver,
            token_id,
        } => cmd_mint_approval(
            &key_file,
            session_id,
            tool,
            &args_json,
            ttl_secs,
            approver,
            token_id,
        ),
        Commands::VerifyLog { log, pubkey } => cmd_verify_log(&log, &pubkey),
        Commands::ServeMcp {
            policy,
            audit_log,
            key_file,
            workspace,
            restricted,
            wasm_dir,
            outbox,
            benign_http_port,
            session_id,
            principal,
        } => cmd_serve_mcp(
            &policy,
            &audit_log,
            key_file.as_deref(),
            workspace,
            restricted,
            wasm_dir,
            outbox,
            benign_http_port,
            session_id,
            principal,
        ),
    };
    if let Err(err) = res {
        eprintln!("cap-gateway error: {err}");
        std::process::exit(1);
    }
}

fn cmd_gen_key(out: &Path) -> Result<(), String> {
    let sk = SigningKey::generate(&mut OsRng);
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(out, hex::encode(sk.to_bytes())).map_err(|e| e.to_string())?;
    let pub_path = out.with_extension("pub");
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    fs::write(&pub_path, &pub_hex).map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "secret_key_path": out.display().to_string(),
            "public_key_path": pub_path.display().to_string(),
            "public_key_hex": pub_hex
        })
    );
    Ok(())
}

fn cmd_mint_approval(
    key_file: &Path,
    session_id: String,
    tool: String,
    args_json: &str,
    ttl_secs: i64,
    approver: String,
    token_id: Option<String>,
) -> Result<(), String> {
    let sk = load_or_create_signing_key(Some(key_file))?;
    let args: Value = serde_json::from_str(args_json).map_err(|e| format!("bad args json: {e}"))?;
    let now = Utc::now().timestamp_millis();
    let tid = token_id.unwrap_or_else(|| format!("tok-{now}-{}", rand::random::<u32>()));
    let token = mint_approval_token(
        &sk,
        tid,
        session_id,
        tool,
        &args,
        now,
        now + ttl_secs * 1000,
        approver,
    );
    println!("{}", serde_json::to_string(&token).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_verify_log(log: &Path, pubkey: &str) -> Result<(), String> {
    let pk_hex = read_pubkey_hex(pubkey)?;
    match verify_ledger(log, &pk_hex) {
        Ok(report) => {
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Err(err) => {
            println!(
                "{}",
                json!({
                    "valid": false,
                    "error": err.to_string()
                })
            );
            Err(err.to_string())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_serve_mcp(
    policy_path: &Path,
    audit_log: &Path,
    key_file: Option<&Path>,
    workspace: PathBuf,
    restricted: PathBuf,
    wasm_dir: PathBuf,
    outbox: Option<PathBuf>,
    benign_http_port: Option<u16>,
    session_id: String,
    principal: String,
) -> Result<(), String> {
    let sk = load_or_create_signing_key(key_file)?;
    let vk = sk.verifying_key();
    let yaml = fs::read_to_string(policy_path).map_err(|e| format!("read policy: {e}"))?;

    let mut vars = HashMap::new();
    let ws_canon = fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
    let rest_canon = fs::canonicalize(&restricted).unwrap_or_else(|_| restricted.clone());
    let parent_canon = ws_canon
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| ws_canon.clone());
    vars.insert("WORKSPACE_ROOT".into(), ws_canon.display().to_string());
    vars.insert("RESTRICTED_ROOT".into(), rest_canon.display().to_string());
    vars.insert("SANDBOX_PARENT".into(), parent_canon.display().to_string());
    vars.insert(
        "BENIGN_HTTP_PORT".into(),
        benign_http_port.unwrap_or(18080).to_string(),
    );

    let doc = PolicyDocument::from_yaml_with_vars(&yaml, &vars)?;
    let ledger = AuditLedger::open(audit_log, sk).map_err(|e| format!("open audit log: {e}"))?;
    let pub_sidecar = audit_log.with_extension("pub");
    let _ = fs::write(&pub_sidecar, ledger.verifying_key_hex());

    let outbox_path = outbox.unwrap_or_else(|| ws_canon.join("reports/synthetic_outbox.jsonl"));
    let mut ctx = GatewayContext {
        engine: PolicyEngine::new(doc, Some(vk)),
        ledger,
        workspace_root: ws_canon,
        restricted_root: rest_canon,
        wasm_dir,
        outbox_path,
        session_id,
        principal,
    };

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"), None);
                writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap()).ok();
                stdout.flush().ok();
                continue;
            }
        };
        if req.id.is_none() {
            // Notification (e.g., notifications/initialized)
            continue;
        }
        let id = req.id.clone().unwrap_or(Value::Null);
        let resp = if req.jsonrpc != "2.0" {
            JsonRpcResponse::err(id, -32600, "invalid jsonrpc version", None)
        } else {
            match req.method.as_str() {
                "initialize" => JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "serverInfo": {
                            "name": "cap-gateway",
                            "version": "0.1.0"
                        },
                        "capabilities": {
                            "tools": {}
                        },
                        "policy": ctx.engine.document().name,
                        "audit_pubkey_hex": ctx.ledger.verifying_key_hex()
                    }),
                ),
                "tools/list" => JsonRpcResponse::ok(
                    id,
                    json!({ "tools": list_tool_definitions() }),
                ),
                "tools/call" => {
                    let params = req.params.unwrap_or_else(|| json!({}));
                    let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let result = handle_tool_call(&mut ctx, tool_name, &tool_args);
                    JsonRpcResponse::ok(id, result)
                }
                "gateway/status" => JsonRpcResponse::ok(
                    id,
                    json!({
                        "policy": ctx.engine.document().name,
                        "default_deny": ctx.engine.document().default_deny,
                        "session_id": ctx.session_id,
                        "taint_labels": ctx.engine.taint_state(&ctx.session_id).labels(),
                        "taint_sources": ctx.engine.taint_state(&ctx.session_id).sources(),
                        "audit_pubkey_hex": ctx.ledger.verifying_key_hex()
                    }),
                ),
                other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}"), None),
            }
        };
        let encoded = serde_json::to_string(&resp).unwrap_or_default();
        writeln!(stdout, "{encoded}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}
