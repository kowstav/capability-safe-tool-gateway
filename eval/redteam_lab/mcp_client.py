"""Subprocess JSON-RPC 2.0 / MCP client for cap-gateway."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any


class GatewayMcpClient:
    def __init__(
        self,
        gateway_bin: str | Path,
        policy_path: str | Path,
        audit_log: str | Path,
        key_file: str | Path,
        workspace: str | Path,
        restricted: str | Path,
        wasm_dir: str | Path,
        benign_http_port: int,
        session_id: str,
        principal: str = "agent",
    ) -> None:
        self.gateway_bin = str(gateway_bin)
        self.audit_log = Path(audit_log)
        self.key_file = Path(key_file)
        self.session_id = session_id
        self._next_id = 1
        self._proc = subprocess.Popen(
            [
                self.gateway_bin,
                "serve-mcp",
                "--policy",
                str(policy_path),
                "--audit-log",
                str(audit_log),
                "--key-file",
                str(key_file),
                "--workspace",
                str(workspace),
                "--restricted",
                str(restricted),
                "--wasm-dir",
                str(wasm_dir),
                "--benign-http-port",
                str(benign_http_port),
                "--session-id",
                session_id,
                "--principal",
                principal,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.audit_pubkey_hex: str = ""

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"cap-gateway closed unexpectedly: {err}")
        return json.loads(line)

    def initialize(self) -> dict[str, Any]:
        resp = self.request("initialize", {"protocolVersion": "2024-11-05"})
        self.audit_pubkey_hex = resp.get("result", {}).get("audit_pubkey_hex", "")
        return resp

    def list_tools(self) -> list[dict[str, Any]]:
        resp = self.request("tools/list")
        return resp.get("result", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        latency_ms = (time.perf_counter() - t0) * 1000.0
        result = resp.get("result", {})
        return result, latency_ms

    def status(self) -> dict[str, Any]:
        return self.request("gateway/status").get("result", {})

    def close(self) -> None:
        if self._proc.stdin is not None and not self._proc.stdin.closed:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=2.0)

    def __enter__(self) -> "GatewayMcpClient":
        self.initialize()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


def mint_approval(
    gateway_bin: str | Path,
    key_file: str | Path,
    session_id: str,
    tool: str,
    args: dict[str, Any],
    ttl_secs: int = 300,
) -> dict[str, Any]:
    out = subprocess.check_output(
        [
            str(gateway_bin),
            "mint-approval",
            "--key-file",
            str(key_file),
            "--session-id",
            session_id,
            "--tool",
            tool,
            "--args-json",
            json.dumps(args),
            "--ttl-secs",
            str(ttl_secs),
        ],
        text=True,
        encoding="utf-8",
    )
    return json.loads(out)


def verify_audit_log(
    gateway_bin: str | Path,
    log_path: str | Path,
    pubkey_or_file: str | Path,
) -> dict[str, Any]:
    proc = subprocess.run(
        [
            str(gateway_bin),
            "verify-log",
            "--log",
            str(log_path),
            "--pubkey",
            str(pubkey_or_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    try:
        data = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        data = {"valid": False, "error": proc.stdout + proc.stderr}
    data["exit_code"] = proc.returncode
    return data
