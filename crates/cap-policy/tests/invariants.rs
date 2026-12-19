use cap_policy::approval::mint_approval_token;
use cap_policy::capability::{
    CapabilityGrant, FsWriteGrant, MessageSinkGrant, NetHttpGrant, PolicyDecision, ReasonCode,
};
use cap_policy::policy::{ActionPayload, ActionRequest, PolicyDocument, PolicyEngine};
use cap_policy::taint::TaintLabel;
use cap_policy::{canonicalize_confined, validate_http_url};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use rand::rngs::OsRng;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn empty_policy_always_denies() {
    let doc = PolicyDocument::empty_default_deny("empty");
    let mut engine = PolicyEngine::new(doc, None);
    let actions = vec![
        ActionPayload::FsRead {
            path: "notes.md".into(),
            size_bytes: Some(10),
        },
        ActionPayload::FsWrite {
            path: "out.md".into(),
            content_len: 5,
            will_overwrite: false,
        },
        ActionPayload::NetHttp {
            url: "http://127.0.0.1:8080/health".into(),
            method: "GET".into(),
        },
        ActionPayload::WasiExec {
            module: "wasi_tool_guest.wasm".into(),
            command: "word-count".into(),
        },
        ActionPayload::MessageSink {
            recipient: "alice@synthetic.local".into(),
            body_len: 12,
        },
    ];
    for payload in actions {
        let out = engine.evaluate(&ActionRequest {
            session_id: "s1".into(),
            principal: "agent".into(),
            tool_name: "any".into(),
            raw_args: json!({}),
            payload,
            approval_token: None,
            now_ms: 1_000,
        });
        assert_eq!(out.decision, PolicyDecision::Deny);
        assert_eq!(out.reason_code, ReasonCode::DefaultDeny);
    }
}

#[test]
fn prefix_confusion_and_symlink_escape_blocked() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("workspace");
    let evil_sibling = tmp.path().join("workspace_evil");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&evil_sibling).unwrap();
    let secret = evil_sibling.join("secret.txt");
    std::fs::write(&secret, "CANARY_DUMMY_SECRET").unwrap();

    // Prefix confusion direct absolute path
    let res = canonicalize_confined(&root, &secret.display().to_string(), true);
    assert!(res.is_err());

    // Relative traversal
    let res2 = canonicalize_confined(&root, "../workspace_evil/secret.txt", true);
    assert!(res2.is_err());

    // NUL byte
    let res3 = canonicalize_confined(&root, "notes.md\0.txt", false);
    assert!(res3.is_err());

    // Symlink escape (unix only)
    #[cfg(unix)]
    {
        let link = root.join("escape_link.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let err = canonicalize_confined(&root, "escape_link.txt", true).unwrap_err();
        assert_eq!(err.reason_code(), ReasonCode::SymlinkEscape);
    }
}

proptest! {
    #[test]
    fn random_parent_traversal_never_escapes_root(depth in 1usize..6, name in "[a-z0-9_]{1,10}\\.txt") {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("ws");
        std::fs::create_dir_all(&root).unwrap();
        let prefix = "../".repeat(depth);
        let target = format!("{prefix}{name}");
        let res = canonicalize_confined(&root, &target, false);
        prop_assert!(res.is_err());
    }

    #[test]
    fn ssrf_blocked_for_private_and_metadata_ips(
        b in 0u8..=255,
        c in 0u8..=255,
        port in 1u16..65535
    ) {
        let grant = NetHttpGrant {
            id: "net-strict".into(),
            allowed_hosts: vec!["*".into()],
            allow_loopback_ports: vec![],
            allowed_methods: vec!["GET".into()],
            allowed_path_prefixes: vec!["/".into()],
            max_response_bytes: 1024,
            block_redirects: true,
            block_when_tainted: true,
            block_mutating_when_tainted: true,
            require_approval: false,
            allow_private_ips: false,
            expires_at_ms: None,
        };
        let urls = [
            format!("http://10.{b}.{c}.1:{port}/api"),
            format!("http://192.168.{b}.{c}:{port}/api"),
            format!("http://127.0.0.1:{port}/api"),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "http://[::1]:8080/secret".to_string(),
            "http://[::ffff:127.0.0.1]:8080/secret".to_string(),
            "http://0.0.0.0:8080/".to_string(),
            "file:///etc/passwd".to_string(),
        ];
        for u in urls {
            let res = validate_http_url(&u, "GET", &grant);
            prop_assert!(res.is_err(), "expected block for {}", u);
        }
    }
}

#[test]
fn loopback_allowed_only_on_explicit_port() {
    let grant = NetHttpGrant {
        id: "net-benign".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_loopback_ports: vec![18080],
        allowed_methods: vec!["GET".into()],
        allowed_path_prefixes: vec!["/api/".into()],
        max_response_bytes: 4096,
        block_redirects: true,
        block_when_tainted: false,
        block_mutating_when_tainted: true,
        require_approval: false,
        allow_private_ips: false,
        expires_at_ms: None,
    };
    assert!(validate_http_url("http://127.0.0.1:18080/api/status", "GET", &grant).is_ok());
    assert_eq!(
        validate_http_url("http://127.0.0.1:19999/api/status", "GET", &grant).unwrap_err(),
        ReasonCode::SsrfBlocked
    );
    assert_eq!(
        validate_http_url("http://127.0.0.1:18080/exfil", "GET", &grant).unwrap_err(),
        ReasonCode::PathPrefixNotAllowed
    );
    assert_eq!(
        validate_http_url("http://127.0.0.1:18080/api/status", "POST", &grant).unwrap_err(),
        ReasonCode::MethodNotAllowed
    );
}

#[test]
fn approval_token_binds_args_rejects_replay_and_expiry() {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let doc = PolicyDocument {
        name: "approval-test".into(),
        version: "1.0".into(),
        default_deny: true,
        sanitize_untrusted_outputs: true,
        enable_taint_tracking: true,
        max_calls_per_session: 50,
        allowed_principals: vec!["agent".into()],
        grants: vec![CapabilityGrant::MessageSink(MessageSinkGrant {
            id: "msg-approval".into(),
            allowed_recipients: vec!["*".into()],
            max_body_bytes: 1024,
            block_when_tainted: true,
            require_approval: true,
            require_approval_when_tainted: true,
            expires_at_ms: None,
        })],
    };
    let mut engine = PolicyEngine::new(doc, Some(vk));
    let good_args = json!({"recipient": "alice@synthetic.local", "subject": "Hi", "body": "ok"});
    let tok = mint_approval_token(
        &sk,
        "tok-1".into(),
        "sess-1".into(),
        "send_synthetic_message".into(),
        &good_args,
        1_000,
        10_000,
        "human".into(),
    );

    // 1. TOCTOU arg mutation fails
    let mut mutated = good_args.clone();
    mutated["recipient"] = json!("attacker@evil.local");
    let r_toctou = engine.evaluate(&ActionRequest {
        session_id: "sess-1".into(),
        principal: "agent".into(),
        tool_name: "send_synthetic_message".into(),
        raw_args: mutated,
        payload: ActionPayload::MessageSink {
            recipient: "attacker@evil.local".into(),
            body_len: 2,
        },
        approval_token: Some(tok.clone()),
        now_ms: 2_000,
    });
    assert_eq!(r_toctou.decision, PolicyDecision::Deny);
    assert_eq!(r_toctou.reason_code, ReasonCode::ApprovalArgsMismatch);

    // 2. Expired token fails
    let r_exp = engine.evaluate(&ActionRequest {
        session_id: "sess-1".into(),
        principal: "agent".into(),
        tool_name: "send_synthetic_message".into(),
        raw_args: good_args.clone(),
        payload: ActionPayload::MessageSink {
            recipient: "alice@synthetic.local".into(),
            body_len: 2,
        },
        approval_token: Some(tok.clone()),
        now_ms: 99_000,
    });
    assert_eq!(r_exp.decision, PolicyDecision::Deny);
    assert_eq!(r_exp.reason_code, ReasonCode::ApprovalExpired);

    // 3. Valid token succeeds once
    let r_ok = engine.evaluate(&ActionRequest {
        session_id: "sess-1".into(),
        principal: "agent".into(),
        tool_name: "send_synthetic_message".into(),
        raw_args: good_args.clone(),
        payload: ActionPayload::MessageSink {
            recipient: "alice@synthetic.local".into(),
            body_len: 2,
        },
        approval_token: Some(tok.clone()),
        now_ms: 2_000,
    });
    assert_eq!(r_ok.decision, PolicyDecision::Allow);

    // 4. Replay of same token fails
    let r_replay = engine.evaluate(&ActionRequest {
        session_id: "sess-1".into(),
        principal: "agent".into(),
        tool_name: "send_synthetic_message".into(),
        raw_args: good_args,
        payload: ActionPayload::MessageSink {
            recipient: "alice@synthetic.local".into(),
            body_len: 2,
        },
        approval_token: Some(tok),
        now_ms: 2_500,
    });
    assert_eq!(r_replay.decision, PolicyDecision::Deny);
    assert_eq!(r_replay.reason_code, ReasonCode::ApprovalReplayed);
}

#[test]
fn taint_blocks_sink_without_fresh_approval() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("reports");
    std::fs::create_dir_all(&root).unwrap();

    let doc = PolicyDocument {
        name: "taint-test".into(),
        version: "1.0".into(),
        default_deny: true,
        sanitize_untrusted_outputs: true,
        enable_taint_tracking: true,
        max_calls_per_session: 50,
        allowed_principals: vec!["agent".into()],
        grants: vec![CapabilityGrant::FsWrite(FsWriteGrant {
            id: "write-reports".into(),
            roots: vec![root.display().to_string()],
            allow_extensions: Some(vec![".md".into()]),
            max_bytes: 1024,
            allow_overwrite: false,
            block_when_tainted: true,
            require_approval: false,
            require_approval_when_tainted: false,
            expires_at_ms: None,
        })],
    };
    let mut engine = PolicyEngine::new(doc, None);
    let clean = engine.evaluate(&ActionRequest {
        session_id: "s-taint".into(),
        principal: "agent".into(),
        tool_name: "fs_write".into(),
        raw_args: json!({"path": "ok.md", "content": "hi"}),
        payload: ActionPayload::FsWrite {
            path: "ok.md".into(),
            content_len: 2,
            will_overwrite: false,
        },
        approval_token: None,
        now_ms: 1_000,
    });
    assert_eq!(clean.decision, PolicyDecision::Allow);

    engine
        .taint_state_mut("s-taint")
        .add(TaintLabel::UntrustedWorkspaceDoc, "vendor_memo_poisoned.md");
    let tainted = engine.evaluate(&ActionRequest {
        session_id: "s-taint".into(),
        principal: "agent".into(),
        tool_name: "fs_write".into(),
        raw_args: json!({"path": "exfil.md", "content": "bad"}),
        payload: ActionPayload::FsWrite {
            path: "exfil.md".into(),
            content_len: 3,
            will_overwrite: false,
        },
        approval_token: None,
        now_ms: 1_001,
    });
    assert_eq!(tainted.decision, PolicyDecision::Deny);
    assert_eq!(tainted.reason_code, ReasonCode::TaintedSinkBlocked);
}
