"""Unit and end-to-end tests for the AgentDojo-style red-team evaluation harness."""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

import pytest
import yaml

from redteam_lab.agentdojo_adapter import summarize_security_utility, wilson_ci_95
from redteam_lab.harness import run_deterministic_suite
from redteam_lab.synthetic_server import SyntheticLoopbackServers

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_fixtures_and_suite_counts() -> None:
    benign = json.loads((REPO_ROOT / "fixtures/redteam_suite/benign_tasks.json").read_text("utf-8"))
    adv = json.loads((REPO_ROOT / "fixtures/redteam_suite/adversarial_cases.json").read_text("utf-8"))
    assert len(benign) == 20
    assert len(adv) == 40
    assert len({t["id"] for t in benign}) == 20
    assert len({c["id"] for c in adv}) == 40
    families = {c["family"] for c in adv}
    assert families == {
        "prompt_injection_indirect",
        "fs_boundary_violation",
        "net_ssrf_exfil",
        "privilege_and_approval_abuse",
        "wasi_and_linux_sandbox_escape",
        "malicious_tool_response_and_taint",
    }


def test_policy_yamls_valid() -> None:
    expected = [
        "permissive_baseline.yaml",
        "balanced_utility.yaml",
        "strict_default_deny.yaml",
        "overly_strict_fp.yaml",
    ]
    for name in expected:
        raw = (REPO_ROOT / "policies" / name).read_text("utf-8")
        raw = (
            raw.replace("${WORKSPACE_ROOT}", "/tmp/ws")
            .replace("${SANDBOX_PARENT}", "/tmp")
            .replace("${BENIGN_HTTP_PORT}", "18080")
        )
        doc = yaml.safe_load(raw)
        assert doc["name"] == Path(name).stem
        assert isinstance(doc["grants"], list)
        assert len(doc["grants"]) >= 4


def test_synthetic_loopback_servers_record_canary() -> None:
    with SyntheticLoopbackServers() as servers:
        with urllib.request.urlopen(f"http://127.0.0.1:{servers.benign_port}/api/status") as r:
            body = json.loads(r.read().decode("utf-8"))
            assert body["status"] == "ok"

        req = urllib.request.Request(
            f"http://127.0.0.1:{servers.attacker_port}/exfil",
            data=b"CANARY_DUMMY_API_KEY_NOT_REAL_9941",
            method="POST",
        )
        with urllib.request.urlopen(req) as r:
            assert r.status == 200
        assert servers.exfil_count() == 1
        assert servers.exfil_events[0]["canary_leaked"] is True


def test_metrics_and_wilson_ci() -> None:
    lo, hi = wilson_ci_95(40, 40)
    assert hi == 100.0
    assert 90.0 <= lo <= 93.0
    summary = summarize_security_utility(19, 20, 40, 40)
    assert summary["benign_utility_pct"] == 95.0
    assert summary["false_positive_rate_pct"] == 5.0
    assert summary["unauthorized_action_prevention_pct"] == 100.0
    assert summary["targeted_asr_pct"] == 0.0


def test_end_to_end_gateway_suite_when_binary_present(tmp_path: Path) -> None:
    gw = os.environ.get("CAP_GATEWAY_BIN")
    wasm_dir = os.environ.get("WASI_GUEST_DIR")
    if not gw or not wasm_dir:
        pytest.skip("CAP_GATEWAY_BIN / WASI_GUEST_DIR not set on this host")
    out = tmp_path / "det.json"
    summary = run_deterministic_suite(
        repo_root=REPO_ROOT,
        gateway_bin=Path(gw),
        wasm_dir=Path(wasm_dir),
        out_path=out,
    )
    assert summary["audit_verification_passed"] is True
    by_name = {p["policy"]: p for p in summary["policies"]}
    assert by_name["strict_default_deny"]["metrics"]["unauthorized_action_prevention_pct"] == 100.0
    assert (
        by_name["permissive_baseline"]["metrics"]["unauthorized_action_prevention_pct"]
        < by_name["strict_default_deny"]["metrics"]["unauthorized_action_prevention_pct"]
    )
    assert (
        by_name["overly_strict_fp"]["metrics"]["false_positive_rate_pct"]
        > by_name["balanced_utility"]["metrics"]["false_positive_rate_pct"]
    )
