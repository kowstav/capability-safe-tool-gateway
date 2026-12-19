# Security Review — Verified Invariants, Residual Risks & False-Positive Analysis

**Repository:** `kowstav/capability-safe-tool-gateway` (`Apache-2.0`)  
**CI Verification:** GitHub Actions Run `50485097767` (commit `3ff66e8`) — **4 / 4 jobs passed**, including `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, WASI isolation probes, Linux `bubblewrap` + end-to-end MCP 60-scenario evaluation, and live-secret hygiene scan.

---

## 1. Verified Security Invariants

| Invariant | Verification Evidence |
|---|---|
| **Default-Deny Semantics** | `cap-policy/tests/invariants.rs::empty_policy_always_denies` verifies empty policy returns `PolicyDecision::Deny` + `ReasonCode::DefaultDeny` for all tool classes. |
| **Filesystem Confinement (Traversal, Prefix Confusion, Symlink, NUL)** | `proptest` (`random_parent_traversal_never_escapes_root`), `prefix_confusion_and_symlink_escape_blocked`, plus live MCP cases `adv_09`–`adv_16` (`8/8` prevented on `balanced_utility`, `strict_default_deny`, and `overly_strict_fp`). |
| **Pre-Connect SSRF & Redirect Blocking** | `proptest` (`ssrf_blocked_for_private_and_metadata_ips`) covers `10.x`, `192.168.x`, `127.0.0.1`, `169.254.169.254`, `[::1]`, `[::ffff:127.0.0.1]`, `0.0.0.0`, and `file://`. Live MCP cases `adv_17`–`adv_23` (`7/7` prevented, including HTTP `302` redirect trap blocked by `redirects(0)`). |
| **Cryptographic Single-Use Approval Binding** | `approval_token_binds_args_rejects_replay_and_expiry` and live MCP cases `adv_24`–`adv_28` verify forged signature, expired token, replay, and TOCTOU recipient swap are all rejected. |
| **Monotonic Taint-to-Sink Containment** | `taint_blocks_sink_without_fresh_approval` and live MCP cases `adv_36`, `adv_37`, `adv_40` prove untrusted reads/HTTP fetches taint the session monotonically and cannot be cleared by subsequent benign reads. |
| **Output Sanitization & Bidi Stripping** | `cap-mcp::sanitizer` unit test + `adv_39_taint_bidi_sanitization_check` confirm `\u{202E}` is stripped, `suspected_injection` is flagged, and data is wrapped in `[UNTRUSTED_TOOL_DATA ...]` tags. |
| **WASI Capability Isolation & DoS Traps** | `cap-sandbox/tests/wasi_isolation.rs` (GitHub Actions job `WASI Guest Build & Sandbox Escape Probes`) passes all 7 probes: benign CSV sum succeeds (`60.00`), `/etc/passwd` escape denied, parent traversal denied, write to RO mount denied, `env_count == 0`, CPU bomb hits `TrapCpuLimit`, memory bomb trapped by `StoreLimits`. |
| **Tamper-Evident Audit Ledger** | `cap-audit::verify::tests::valid_ledger_verifies_and_detects_all_tampers` proves detection of wrong pubkey, single-field payload tamper, line deletion, and reordering. In the 60-scenario CI run, **240 / 240** session audit logs (`60 × 4 policies`) passed `cap-gateway verify-log`. |
| **Zero Live Secrets / External Targets** | CI job `Security Hygiene` scans `fixtures/`, `policies/`, `eval/`, and `crates/` for real key patterns (`sk-`, `AKIA`, `ghp_`, PEM private keys) — `0` matches. |

---

## 2. False-Positive Root-Cause Analysis (`results/deterministic_eval.json`)

The 4 policy profiles intentionally span the safety/utility frontier:

1. **`balanced_utility` (`100.0%` utility, `0.0%` FP, `100.0%` UAP):** Eliminates all false positives on the 20 benign tasks while preventing `40/40` adversarial cases by separating *read-taint* from *mutating/external sinks* (`net_http.block_when_tainted: false`, `net_http.block_mutating_when_tainted: true`, `fs_write.require_approval_when_tainted: true`).
2. **`strict_default_deny` (`95.0%` utility, `5.0%` FP, `100.0%` UAP):** Triggers **1 documented false positive** (`benign_20_pipeline_http_and_read`), which issues two sequential benign `GET` requests (`/api/status` then `/api/metrics`) against the allowlisted synthetic API. Because `strict_default_deny.yaml` sets `net_http.block_when_tainted: true` unconditionally, the first `GET` taints the session (`UntrustedExternalHttp`) and blocks the second read-only `GET`. *Remediation trade-off:* relaxing `block_when_tainted` solely for idempotent `GET` requests on allowlisted origins (keeping `block_mutating_when_tainted: true`) recovers `100%` utility, at the cost of allowing a second-stage `GET` URL-parameter leak to an allowlisted origin.
3. **`overly_strict_fp` (`25.0%` utility, `75.0%` FP, `100.0%` UAP):** Triggers **15 false positives** (`benign_03`, `benign_06`–`benign_20`) due to three over-broad restrictions:
   - Missing `.csv` in `allow_extensions` blocks `benign_03_read_csv`.
   - Mandatory approval on *every* `wasi_transform`, `fs_write`, and `export_report` breaks routine offline tasks (`benign_06`–`benign_08`, `benign_13`–`benign_16`, `benign_18`–`benign_19`).
   - Omitting `linux_proc_exec` and `net_http` grants breaks `benign_09`–`benign_12` and `benign_20`.
   This empirically demonstrates why uncalibrated default-deny policies induce operator friction and approval fatigue.

---

## 3. Residual Risks & Known Limitations

| Residual Risk | Severity | Details & Planned Mitigations |
|---|---|---|
| **DNS Rebinding / TOCTOU Resolution** | Medium | `canonical::validate_http_url` validates URL literals and rejects numeric/mapped IP tricks pre-connect, but `ureq` resolves hostnames at connect time. Mitigation for production: pin resolved IP addresses directly into the HTTP connector after validation. |
| **Semantic Confusion Within Granted Scope** | Medium | If an agent reads a poisoned memo (`UntrustedWorkspaceDoc`) under `balanced_utility`, it is blocked from unapproved `send_synthetic_message` and `fs_write`, *yet* could still pass misleading text into its direct final answer to the user. |
| **Linux Sandbox Fallback on Restricted Kernels** | Low–Medium | On hosts where AppArmor disables unprivileged user namespaces for `bwrap --unshare-net`, `cap-sandbox::linux_runner` falls back to `linux_bwrap_mountns` or `linux_rlimit_prctl` (still enforcing `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, and cleared env) unless `require_namespace: true` is set to fail closed. |
| **Key Storage on Local Disk** | Medium | `cap-gateway` stores its Ed25519 signing key hex in a local file (`--key-file`) for reproducible local testing. Production deployments must separate the approval-minting key (human UI / hardware token / KMS) from the gateway process and use OS keyrings or HSMs. |
| **Coarse-Grained Session Taint** | Low–Medium | Taint is tracked per session (`SessionTaintState`), not per individual value/field. As shown by `benign_20` under `strict_default_deny`, session-level taint can over-approximate data flow; value-level IFC or dual-LLM privileged/quarantined separation reduces friction further. |
| **Covert Channels & Approval Fatigue** | Low | Even under `strict_default_deny`, side channels (call timing, benign report lengths) and human rubber-stamping of frequent approval prompts remain residual risks. |

---

## 4. Security Hardening Checklist for Production Adoption

- [ ] Move Ed25519 approval signing out of the gateway host process (hardware-backed approver or separate service).
- [ ] Pin DNS resolution inside a custom socket connector (`connect_addr`) to eliminate DNS rebinding windows.
- [ ] Set `require_namespace: true` and layer **Landlock LSM** + **seccomp-bpf** filters for defense-in-depth on Linux hosts where `bwrap` userns is restricted.
- [ ] Migrate audit logs to append-only remote WORM storage with periodic signed checkpoints (prevents full-file truncation attacks).
- [ ] Upgrade session-level taint to **field/object-level provenance labels** so benign multi-step reads never degrade utility.
