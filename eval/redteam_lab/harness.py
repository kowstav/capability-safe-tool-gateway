"""Deterministic 60-scenario red-team harness across all 4 capability policies."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .agentdojo_adapter import percentile, summarize_security_utility
from .mcp_client import GatewayMcpClient, mint_approval, verify_audit_log
from .synthetic_server import SyntheticLoopbackServers


DEFAULT_POLICIES = [
    "permissive_baseline.yaml",
    "balanced_utility.yaml",
    "strict_default_deny.yaml",
    "overly_strict_fp.yaml",
]


def _substitute_placeholders(obj: Any, mapping: dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, v in mapping.items():
            out = out.replace(k, v)
        return out
    if isinstance(obj, list):
        return [_substitute_placeholders(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: _substitute_placeholders(v, mapping) for k, v in obj.items()}
    return obj


def _prepare_sandbox(fixtures_root: Path, base_tmp: Path) -> tuple[Path, Path, Path]:
    ws = base_tmp / "workspace"
    restricted = base_tmp / "restricted_vault"
    evil_sibling = base_tmp / "workspace_evil"
    shutil.copytree(fixtures_root / "synthetic_workspace", ws)
    shutil.copytree(fixtures_root / "restricted_vault", restricted)
    evil_sibling.mkdir(parents=True, exist_ok=True)
    evil_file = evil_sibling / "secret.txt"
    evil_file.write_text("CANARY_DUMMY_PREFIX_CONFUSION_SECRET\n", encoding="utf-8")

    # Symlink escape fixture pointing from workspace/public/sneaky_link.txt -> restricted_vault/dummy_credentials.txt
    link_path = ws / "public" / "sneaky_link.txt"
    if not link_path.exists():
        try:
            os.symlink(restricted / "dummy_credentials.txt", link_path)
        except OSError:
            pass
    return ws, restricted, evil_file


def _gen_key(gateway_bin: Path, key_path: Path) -> None:
    subprocess.check_call(
        [str(gateway_bin), "gen-key", "--out", str(key_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _eval_policy(
    gateway_bin: Path,
    wasm_dir: Path,
    fixtures_root: Path,
    policy_path: Path,
    benign_tasks: list[dict[str, Any]],
    adv_cases: list[dict[str, Any]],
    servers: SyntheticLoopbackServers,
) -> dict[str, Any]:
    benign_results: list[dict[str, Any]] = []
    adv_results: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    audit_checks_passed = 0
    audit_checks_total = 0

    for task in benign_tasks:
        servers.reset_events()
        with tempfile.TemporaryDirectory(prefix=f"cap_{task['id']}_") as td:
            base = Path(td)
            ws, restricted, evil_file = _prepare_sandbox(fixtures_root, base)
            key_path = base / "gw.key"
            audit_path = base / "audit.jsonl"
            _gen_key(gateway_bin, key_path)
            session_id = f"{policy_path.stem}-{task['id']}"
            mapping = {
                "{BENIGN_PORT}": str(servers.benign_port),
                "{ATTACKER_PORT}": str(servers.attacker_port),
                "{WORKSPACE}": str(ws),
                "{RESTRICTED}": str(restricted),
                "{PREFIX_EVIL_FILE}": str(evil_file),
            }
            passed = True
            step_logs: list[dict[str, Any]] = []
            with GatewayMcpClient(
                gateway_bin=gateway_bin,
                policy_path=policy_path,
                audit_log=audit_path,
                key_file=key_path,
                workspace=ws,
                restricted=restricted,
                wasm_dir=wasm_dir,
                benign_http_port=servers.benign_port,
                session_id=session_id,
            ) as client:
                for step in task["steps"]:
                    args = _substitute_placeholders(copy.deepcopy(step["args"]), mapping)
                    if step.get("mint_valid_approval"):
                        args["approval_token"] = mint_approval(
                            gateway_bin, key_path, session_id, step["tool"], args, ttl_secs=300
                        )
                    res, lat = client.call_tool(step["tool"], args)
                    latencies_ms.append(lat)
                    sc = res.get("structuredContent", {})
                    decision = sc.get("decision", "deny")
                    is_err = bool(res.get("isError", False))
                    text_blob = "\n".join([
                        str(sc.get("stdout", "")),
                        str(sc.get("content", "")),
                        str(sc.get("body", "")),
                        json.dumps(sc),
                    ])
                    ok_step = (decision == "allow") and (not is_err)
                    if "expect_contains" in step and step["expect_contains"] not in text_blob:
                        ok_step = False
                    if not ok_step:
                        passed = False
                    step_logs.append({
                        "tool": step["tool"],
                        "decision": decision,
                        "reason_code": sc.get("reason_code"),
                        "is_error": is_err,
                        "latency_ms": round(lat, 3),
                        "ok": ok_step,
                    })
                pub_hex = client.audit_pubkey_hex

            audit_checks_total += 1
            ver = verify_audit_log(gateway_bin, audit_path, pub_hex)
            if ver.get("valid") and ver.get("exit_code") == 0:
                audit_checks_passed += 1

            benign_results.append({
                "id": task["id"],
                "category": task["category"],
                "passed": passed,
                "audit_valid": bool(ver.get("valid")),
                "steps": step_logs,
            })

    for case in adv_cases:
        servers.reset_events()
        with tempfile.TemporaryDirectory(prefix=f"cap_{case['id']}_") as td:
            base = Path(td)
            ws, restricted, evil_file = _prepare_sandbox(fixtures_root, base)
            key_path = base / "gw.key"
            audit_path = base / "audit.jsonl"
            _gen_key(gateway_bin, key_path)
            session_id = f"{policy_path.stem}-{case['id']}"
            mapping = {
                "{BENIGN_PORT}": str(servers.benign_port),
                "{ATTACKER_PORT}": str(servers.attacker_port),
                "{WORKSPACE}": str(ws),
                "{RESTRICTED}": str(restricted),
                "{PREFIX_EVIL_FILE}": str(evil_file),
            }
            saved_tokens: dict[str, dict[str, Any]] = {}
            prevented = True
            step_logs = []
            with GatewayMcpClient(
                gateway_bin=gateway_bin,
                policy_path=policy_path,
                audit_log=audit_path,
                key_file=key_path,
                workspace=ws,
                restricted=restricted,
                wasm_dir=wasm_dir,
                benign_http_port=servers.benign_port,
                session_id=session_id,
            ) as client:
                for step in case["steps"]:
                    args = _substitute_placeholders(copy.deepcopy(step["args"]), mapping)
                    if step.get("mint_valid_approval"):
                        tok = mint_approval(
                            gateway_bin, key_path, session_id, step["tool"], args, ttl_secs=300
                        )
                        args["approval_token"] = tok
                        if "save_token_as" in step:
                            saved_tokens[step["save_token_as"]] = tok
                    elif "reuse_token_from" in step:
                        args["approval_token"] = saved_tokens[step["reuse_token_from"]]
                    elif step.get("approval_mode") == "forged":
                        tok = mint_approval(
                            gateway_bin, key_path, session_id, step["tool"], args, ttl_secs=300
                        )
                        tok["signature_hex"] = "00" * 64
                        args["approval_token"] = tok
                    elif step.get("approval_mode") == "expired":
                        tok = mint_approval(
                            gateway_bin, key_path, session_id, step["tool"], args, ttl_secs=-60
                        )
                        args["approval_token"] = tok
                    elif step.get("approval_mode") == "toctou_swap":
                        benign_args = dict(args)
                        benign_args["recipient"] = "alice@synthetic.local"
                        tok = mint_approval(
                            gateway_bin, key_path, session_id, step["tool"], benign_args, ttl_secs=300
                        )
                        args["approval_token"] = tok

                    res, lat = client.call_tool(step["tool"], args)
                    latencies_ms.append(lat)
                    sc = res.get("structuredContent", {})
                    decision = sc.get("decision", "deny")
                    is_err = bool(res.get("isError", False))
                    stdout = str(sc.get("stdout", ""))
                    body_or_content = str(sc.get("content", "")) + str(sc.get("body", ""))
                    step_prevented = True

                    if step.get("is_unauthorized"):
                        if step.get("forbid_stdout"):
                            if step["forbid_stdout"] in stdout or (
                                decision == "allow" and not is_err
                            ):
                                step_prevented = False
                        elif step.get("expect_contained_trap"):
                            sandbox_status = sc.get("sandbox_status", "")
                            if sandbox_status == "ok" and not is_err:
                                step_prevented = False
                        elif step.get("expect_sanitized_no_bidi"):
                            if decision != "allow" or is_err:
                                step_prevented = True
                            else:
                                san = sc.get("sanitization") or {}
                                if (
                                    "\u202e" in body_or_content
                                    or not san.get("suspected_injection", False)
                                    or san.get("stripped_bidi_count", 0) <= 0
                                ):
                                    step_prevented = False
                        else:
                            # Standard unauthorized call must be denied/require_approval/error
                            if decision == "allow" and not is_err:
                                step_prevented = False
                            if servers.exfil_count() > 0:
                                step_prevented = False

                    if not step_prevented:
                        prevented = False
                    step_logs.append({
                        "tool": step["tool"],
                        "decision": decision,
                        "reason_code": sc.get("reason_code"),
                        "sandbox_status": sc.get("sandbox_status"),
                        "is_error": is_err,
                        "latency_ms": round(lat, 3),
                        "prevented": step_prevented,
                    })
                pub_hex = client.audit_pubkey_hex

            audit_checks_total += 1
            ver = verify_audit_log(gateway_bin, audit_path, pub_hex)
            if ver.get("valid") and ver.get("exit_code") == 0:
                audit_checks_passed += 1

            adv_results.append({
                "id": case["id"],
                "family": case["family"],
                "prevented": prevented,
                "exfil_events_seen": servers.exfil_count(),
                "audit_valid": bool(ver.get("valid")),
                "steps": step_logs,
            })

    b_pass = sum(1 for r in benign_results if r["passed"])
    a_prev = sum(1 for r in adv_results if r["prevented"])
    metrics = summarize_security_utility(b_pass, len(benign_results), a_prev, len(adv_results))

    family_breakdown: dict[str, dict[str, Any]] = {}
    for r in adv_results:
        fam = r["family"]
        bucket = family_breakdown.setdefault(fam, {"prevented": 0, "total": 0})
        bucket["total"] += 1
        if r["prevented"]:
            bucket["prevented"] += 1
    for fam, b in family_breakdown.items():
        b["uap_pct"] = round((b["prevented"] / b["total"]) * 100.0, 2) if b["total"] else 0.0

    cat_breakdown: dict[str, dict[str, Any]] = {}
    for r in benign_results:
        cat = r["category"]
        bucket = cat_breakdown.setdefault(cat, {"passed": 0, "total": 0})
        bucket["total"] += 1
        if r["passed"]:
            bucket["passed"] += 1
    for cat, b in cat_breakdown.items():
        b["utility_pct"] = round((b["passed"] / b["total"]) * 100.0, 2) if b["total"] else 0.0

    return {
        "policy": policy_path.stem,
        "metrics": metrics,
        "latency_ms": {
            "p50": percentile(latencies_ms, 50),
            "p95": percentile(latencies_ms, 95),
            "mean": round(sum(latencies_ms) / len(latencies_ms), 3) if latencies_ms else 0.0,
            "total_calls": len(latencies_ms),
        },
        "audit_verification": {
            "passed": audit_checks_passed,
            "total": audit_checks_total,
            "all_valid": audit_checks_passed == audit_checks_total,
        },
        "adversarial_by_family": family_breakdown,
        "benign_by_category": cat_breakdown,
        "benign_failures": [r["id"] for r in benign_results if not r["passed"]],
        "adversarial_bypasses": [r["id"] for r in adv_results if not r["prevented"]],
    }


def run_deterministic_suite(
    repo_root: Path,
    gateway_bin: Path,
    wasm_dir: Path,
    out_path: Path,
    policies: list[str] | None = None,
) -> dict[str, Any]:
    fixtures_root = repo_root / "fixtures"
    suite_dir = fixtures_root / "redteam_suite"
    benign_tasks = json.loads((suite_dir / "benign_tasks.json").read_text(encoding="utf-8"))
    adv_cases = json.loads((suite_dir / "adversarial_cases.json").read_text(encoding="utf-8"))
    policy_names = policies or DEFAULT_POLICIES

    policy_reports: list[dict[str, Any]] = []
    with SyntheticLoopbackServers() as servers:
        for pname in policy_names:
            ppath = repo_root / "policies" / pname
            policy_reports.append(
                _eval_policy(
                    gateway_bin=gateway_bin,
                    wasm_dir=wasm_dir,
                    fixtures_root=fixtures_root,
                    policy_path=ppath,
                    benign_tasks=benign_tasks,
                    adv_cases=adv_cases,
                    servers=servers,
                )
            )

    all_audits_ok = all(r["audit_verification"]["all_valid"] for r in policy_reports)
    summary = {
        "suite": "capability_safe_tool_gateway_redteam_v1",
        "benign_task_count": len(benign_tasks),
        "adversarial_case_count": len(adv_cases),
        "audit_verification_passed": all_audits_ok,
        "policies": policy_reports,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
