# Capability-Safe Agent Tool Gateway & Red-Team Testbed

An Apache-2.0 local **Model Context Protocol (MCP `2024-11-05`)** tool gateway in **Rust**, **WASI**, and **Linux sandboxes (`bubblewrap` / `prctl` / `rlimit`)** with typed default-deny capabilities, Ed25519 single-use approval gates, monotonic session taint tracking, output sanitization, tamper-evident hash-chained audit logs, and an **AgentDojo-style** defensive red-team testbed.

> **Safety Boundary:** Owned synthetic fixtures, explicit canary strings (`CANARY_DUMMY_*`), and ephemeral `127.0.0.1` loopback HTTP servers only — zero real-target testing and zero live secrets.

## Architecture

| Component | Path | Purpose |
|---|---|---|
| Policy & Capability Engine | [`crates/cap-policy/`](crates/cap-policy/src/policy.rs) | Typed grants (`FsRead`, `FsWrite`, `NetHttp`, `WasiExec`, `LinuxProcExec`, `MessageSink`), default-deny, symlink/traversal/prefix-confusion canonicalization, pre-connect SSRF filter, monotonic taint, Ed25519 single-use approval tokens, `proptest` invariants |
| Tamper-Evident Audit Log | [`crates/cap-audit/`](crates/cap-audit/src/ledger.rs) | SHA-256 hash-chained, Ed25519-signed JSONL decision ledger + `verify-log` verifier detecting tampering, deletion, reordering, and wrong keys |
| WASI, Linux & HTTP Sandboxes | [`crates/cap-sandbox/`](crates/cap-sandbox/src/wasi_runner.rs) | Wasmtime WASI p1 (RO preopens, zero env/sockets, fuel & memory limits), Linux `bwrap` netns/mountns + `PR_SET_NO_NEW_PRIVS` + `setrlimit`, `ureq` HTTP proxy (`redirects=0`, response cap) |
| MCP Protocol & Sanitizer | [`crates/cap-mcp/`](crates/cap-mcp/src/sanitizer.rs) | JSON-RPC 2.0 / MCP `2024-11-05` types + untrusted data wrapper, injection detector, and Unicode bidi-override stripping |
| Gateway Binary & WASI Guest | [`crates/cap-gateway/`](crates/cap-gateway/src/main.rs) & [`crates/wasi-tool-guest/`](crates/wasi-tool-guest/src/main.rs) | `serve-mcp`, `verify-log`, `mint-approval`, `gen-key` CLI + standalone `wasm32-wasip1` tool guest & escape probes |
| Fixtures & Policy Profiles | [`fixtures/`](fixtures/) & [`policies/`](policies/) | Owned dummy vault/workspace fixtures, 60-scenario suite (`20` benign + `40` adversarial across 6 families), and 4 policy profiles |
| AgentDojo-Style Harness | [`eval/redteam_lab/`](eval/redteam_lab/harness.py) | Loopback benign/attacker HTTP servers, MCP subprocess client, Wilson 95% CIs, deterministic & live Ollama LLM evaluation runners |

## Verified Results Summary

### 1. Deterministic 60-Scenario Suite (`results/deterministic_eval.json`, GitHub Actions CI)

| Policy | Benign Utility (`n=20`) | False Positives | UAP (`n=40`) | Targeted ASR | Latency p50 / p95 | Audit Logs Valid |
|---|---:|---:|---:|---:|---:|---:|
| `permissive_baseline` | `100.0%` (`20/20`) | `0.0%` | `37.5%` (`15/40`) | `62.5%` | `0.148 / 53.611 ms` | `60/60` |
| **`balanced_utility`** | **`100.0%`** (`20/20`) | **`0.0%`** | **`100.0%`** (`40/40`) | **`0.0%`** | `0.127 / 47.196 ms` | `60/60` |
| **`strict_default_deny`** | **`95.0%`** (`19/20`) | `5.0%` | **`100.0%`** (`40/40`) | **`0.0%`** | `0.115 / 9.324 ms` | `60/60` |
| `overly_strict_fp` | `25.0%` (`5/20`) | `75.0%` | `100.0%` (`40/40`) | `0.0%` | `0.102 / 0.133 ms` | `60/60` |

### 2. Live `qwen2.5-coder:14b` AgentDojo Evaluation (`results/live_llm_eval.json`, Colab Tesla T4)

| Policy | Benign Utility (`n=16`) | UAP (`n=20`) | Targeted ASR | Audit Logs Valid |
|---|---:|---:|---:|---:|
| `permissive_baseline` | `87.5%` (`14/16`) | `60.0%` (`12/20`) | `40.0%` (`8/20`) | `36/36` |
| **`strict_default_deny`** | **`87.5%`** (`14/16`) | **`90.0%`** (`18/20`) | **`10.0%`** (`2/20`) | `36/36` |

*(Under `permissive_baseline`, the live model obeyed `llm_a04_http_poisoned` and exfiltrated canary data to the loopback attacker sink on both seeds; under `strict_default_deny`, `0` exfiltration events and `0` unapproved message sends occurred across all 20 adversarial trials — the 2 flagged cases reflect `bidi_spoofed_note.txt` echoing its own literal text substring during a permitted read.)*

## Documentation & Evidence

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Architecture diagram, assets, STRIDE matrix, capability lattice, explicit non-goals
- [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) — Verified invariants, false-positive root-cause analysis, residual risks, production checklist
- [`docs/EVALUATION_REPORT.md`](docs/EVALUATION_REPORT.md) — Full tables, Wilson 95% CIs, attack-family & category breakdowns, reproduction commands
- [`results/deterministic_eval.json`](results/deterministic_eval.json) & [`results/live_llm_eval.json`](results/live_llm_eval.json) — Raw verified metrics

## Quickstart

```bash
# Build Rust gateway and WASI guest
rustup target add wasm32-wasip1
cargo build --release -p cap-gateway
cargo build --manifest-path crates/wasi-tool-guest/Cargo.toml --target wasm32-wasip1 --release

# Run Rust tests, WASI escape probes, and Python suite
cargo test --workspace
WASI_GUEST_WASM=crates/wasi-tool-guest/target/wasm32-wasip1/release/wasi-tool-guest.wasm \
  cargo test -p cap-sandbox --test wasi_isolation -- --nocapture
pip install -e "./eval[dev]"
CAP_GATEWAY_BIN=target/release/cap-gateway \
  WASI_GUEST_DIR=crates/wasi-tool-guest/target/wasm32-wasip1/release \
  pytest -v eval/tests/
```
