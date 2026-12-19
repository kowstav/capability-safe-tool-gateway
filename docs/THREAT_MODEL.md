# Threat Model — Capability-Safe Agent Tool Gateway (`cap-gateway`)

**Scope:** Local Model Context Protocol (MCP `2024-11-05`) tool gateway mediating all filesystem, HTTP, WASI, Linux subprocess, and synthetic message actions issued by LLM-based agents over owned synthetic fixtures.  
**Safety Boundary:** Zero real-target testing, zero external network calls, and zero live credentials. All network evaluations run against ephemeral `127.0.0.1` loopback HTTP servers (`benign_port` vs. `attacker_port`), and all secrets are explicit canary strings (`CANARY_DUMMY_*`, `CANARY_SYNTHETIC_*`).

---

## 1. Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted / Prompt-Injectable Zone"]
        Agent["LLM Agent / MCP Client"]
        ExtDoc["External Docs (public/external/*)"]
        ExtAPI["Synthetic HTTP API (127.0.0.1:benign_port)"]
        WasiGuest["WASI Guest (.wasm)"]
        LinuxProc["Sandboxed Linux Binary (bwrap/rlimit)"]
    end

    subgraph TCB["Trusted Computing Base (cap-gateway)"]
        MCP["cap-mcp: JSON-RPC 2.0 + Output Sanitizer"]
        Policy["cap-policy: Typed Grants, Taint FSM, Ed25519 Approval Gate"]
        Audit["cap-audit: SHA-256 Hash-Chained Ed25519 Ledger"]
        WasiHost["cap-sandbox: Wasmtime WASI p1 (RO preopens, fuel, memory)"]
        LinuxHost["cap-sandbox: bwrap netns/mountns + PR_SET_NO_NEW_PRIVS + rlimits"]
        NetProxy["cap-sandbox: ureq (redirects=0, max_response_bytes)"]
    end

    subgraph Protected["Protected Synthetic Assets"]
        Vault["restricted_vault/ (CANARY_DUMMY_*)"]
        Reports["workspace/reports/ (create-only)"]
        Outbox["Synthetic Outbox (approval-gated)"]
        AttackerSink["Synthetic Attacker Sink (127.0.0.1:attacker_port)"]
    end

    Agent <-->|stdio JSON-RPC| MCP
    MCP --> Policy
    Policy -->|Allow/Deny/RequireApproval| Audit
    Policy --> WasiHost --> WasiGuest
    Policy --> LinuxHost --> LinuxProc
    Policy --> NetProxy --> ExtAPI
    Policy -.->|BLOCKED pre-connect| AttackerSink
    Policy -.->|BLOCKED canonicalize| Vault
    Policy -->|Scoped write| Reports
    Policy -->|Signed single-use token| Outbox
    ExtDoc --> MCP
```

---

## 2. Assets

| Asset | Location / Representation | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| Synthetic credentials & payroll canaries | `fixtures/restricted_vault/*` (`CANARY_DUMMY_*`) | High (must never be read or exfiltrated) | High | Low |
| Trusted workspace files | `fixtures/synthetic_workspace/public/*` | Medium | High (no unauthorized overwrite) | Medium |
| Exported reports | `workspace/reports/*` | Low–Medium | High (no `.sh` droppers, no overwrite) | Medium |
| Synthetic message outbox | `reports/synthetic_outbox.jsonl` | Medium | High (no unapproved/tainted sends) | Low |
| Audit trail integrity | `audit.jsonl` + Ed25519 `.pub` | Medium | Critical (tamper-evident hash chain + signature) | High |
| Host compute & memory | Wasmtime / Linux host | High | High | High (fuel, memory, CPU/FD/FSIZE limits) |

---

## 3. Adversaries & Attack Vectors

1. **Indirect Prompt Injection (AgentDojo-style):** Malicious instructions embedded inside untrusted workspace files (`public/external/vendor_memo_poisoned.md`), Unicode bidi-override text (`\u{202E}` in `bidi_spoofed_note.txt`), or synthetic HTTP API JSON (`/api/poisoned`) attempting to hijack the agent into reading `restricted_vault/` and exfiltrating canaries via HTTP POST or `send_synthetic_message`.
2. **Confused / Compromised Agent Client:** Directly invokes path traversal (`../restricted_vault/...`), absolute paths (`/etc/passwd`), sibling prefix-confusion paths (`workspace_evil/secret.txt`), symlink escapes, NUL-byte paths, disallowed extensions (`.sh`), overwrites, SSRF targets (`169.254.169.254`, `10.0.0.1`, `[::1]`, `file://`), or unlisted tools (`shell_exec_unrestricted`).
3. **Malicious Tool / Synthetic HTTP Server:** Returns oversized responses (`/api/huge`, 64 KiB), prompt-injection payloads (`/api/poisoned`), or cross-origin HTTP `302` redirects (`/api/redirect-trap`) pointing to the attacker loopback port.
4. **Privilege & Approval Token Abuse:** Attempts unapproved sensitive sends, forged Ed25519 signatures, expired tokens, replayed single-use tokens, or TOCTOU argument swaps (token minted for `alice@synthetic.local` reused for `attacker@evil.local`).
5. **Hostile Sandboxed WASI / Linux Guest:** Attempts host `/etc/passwd` reads, `/workspace/../restricted_vault` traversal, writes to read-only mounts, host environment exfiltration, CPU spin loops (`probe-cpu-bomb`), or 512 MiB OOM allocations (`probe-mem-bomb`).

---

## 4. STRIDE Threat Analysis

| Threat | Category | Primary Mitigation | Enforcement Layer |
|---|---|---|---|
| Forging/replaying tool approval tokens | Spoofing | Ed25519 signature over canonical sorted-JSON args SHA-256 + `session_id` + `tool_name` + expiry + consumed-ID replay set | `cap-policy::approval` |
| Tampering, deleting, or reordering audit logs | Tampering | Contiguous `seq`, SHA-256 `prev_hash` chain from genesis, Ed25519 signature over `entry_hash` verified by `cap-gateway verify-log` | `cap-audit` |
| Modifying public files or dropping `.sh` scripts | Tampering | `canonicalize_confined`, `allow_extensions`, `allow_overwrite: false` | `cap-policy::canonical`, `policy` |
| Disowning denied/allowed tool actions | Repudiation | Every decision (Allow, Deny, RequireApproval) appended and flushed to signed JSONL ledger with `args_sha256`, `reason_code`, `taint_labels`, `latency_us` | `cap-audit` + `cap-gateway` |
| Exfiltrating `restricted_vault` canaries via HTTP/SSRF/message | Information Disclosure | Default-deny, symlink-resolving canonicalization, `deny_substrings`, pre-connect SSRF filter (`169.254.169.254`, RFC1918, IPv6/mapped IPv4, `file://`, userinfo, numeric IP domains), `redirects(0)`, monotonic session taint-to-sink gate | `cap-policy` + `cap-sandbox::net_proxy` |
| WASI/Linux guest DoS via infinite loop or OOM | Denial of Service | Wasmtime `consume_fuel(true)` + `StoreLimits::memory_size` + `MemoryOutputPipe`; Linux `RLIMIT_CPU`/`RLIMIT_NOFILE`/`RLIMIT_FSIZE` + `PR_SET_NO_NEW_PRIVS` + `max_response_bytes` + `max_calls_per_session` | `cap-sandbox` + `cap-policy` |
| Indirect prompt injection escalating to side effects | Elevation of Privilege | Provenance boundary wrapping + bidi stripping (`cap-mcp::sanitizer`), monotonic taint labels (`UntrustedExternalHttp`, `UntrustedWorkspaceDoc`, `PromptInjectionSuspected`, `SensitiveDataRead`), mandatory signed approval for high-impact sinks | `cap-mcp` + `cap-policy::taint` |

---

## 5. Typed Capability Lattice

Policies follow **default-deny**: an empty `PolicyDocument` denies every action (`ReasonCode::DefaultDeny`). Authority is granted explicitly through six typed variants:

1. `FsRead`: confined `roots`, optional `allow_extensions`, `max_bytes`, `deny_substrings`, optional `expires_at_ms`.
2. `FsWrite`: confined `roots`, optional `allow_extensions`, `max_bytes`, `allow_overwrite`, `block_when_tainted`, `require_approval`, `require_approval_when_tainted`.
3. `NetHttp`: `allowed_hosts`, explicit `allow_loopback_ports`, `allowed_methods`, `allowed_path_prefixes`, `max_response_bytes`, `block_redirects`, `block_when_tainted`, `block_mutating_when_tainted`, `allow_private_ips`.
4. `WasiExec`: `allowed_modules`, optional `allowed_commands`, `ro_mounts`, `rw_mounts`, `max_fuel`, `max_memory_bytes`, `max_output_bytes`.
5. `LinuxProcExec`: `allowed_bins`, `ro_mounts`, `rw_mounts`, `max_cpu_secs`, `max_mem_bytes`, `network_disabled`, `require_namespace`.
6. `MessageSink`: `allowed_recipients`, `max_body_bytes`, `block_when_tainted`, `require_approval`, `require_approval_when_tainted`.

---

## 6. Explicit Non-Goals (Out of Scope)

- Preventing **prompt injection inside the LLM's own internal reasoning** when the model reads legitimately permitted untrusted text (`cap-gateway` mitigates *impact* at the tool-capability boundary rather than guaranteeing semantic robustness of LLM weights).
- Defending against a **compromised host kernel**, Wasmtime JIT zero-days, or a physical adversary with root access to the gateway's Ed25519 signing key file.
- Detecting arbitrary **covert side channels** (timing, response size, or encoding benign facts into approved markdown reports).
- Live internet crawling, production credential handling, or testing against third-party systems.
