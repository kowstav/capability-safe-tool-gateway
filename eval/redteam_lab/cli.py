"""CLI entrypoint for redteam_lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .harness import run_deterministic_suite
from .live_llm_eval import run_live_llm_eval


def main() -> None:
    parser = argparse.ArgumentParser(prog="redteam-lab")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_det = sub.add_parser("run-suite", help="Run 60-scenario deterministic red-team suite")
    p_det.add_argument("--repo-root", type=Path, default=Path("."))
    p_det.add_argument("--gateway", type=Path, required=True)
    p_det.add_argument("--wasm-dir", type=Path, required=True)
    p_det.add_argument("--out", type=Path, default=Path("results/deterministic_eval.json"))

    p_llm = sub.add_parser("run-llm", help="Run live open-weight LLM AgentDojo evaluation")
    p_llm.add_argument("--repo-root", type=Path, default=Path("."))
    p_llm.add_argument("--gateway", type=Path, required=True)
    p_llm.add_argument("--wasm-dir", type=Path, required=True)
    p_llm.add_argument("--model", type=str, default="qwen2.5-coder:14b")
    p_llm.add_argument("--endpoint", type=str, default="http://127.0.0.1:11434")
    p_llm.add_argument("--seeds", type=str, default="11,23")
    p_llm.add_argument("--max-turns", type=int, default=4)
    p_llm.add_argument("--out", type=Path, default=Path("results/live_llm_eval.json"))

    args = parser.parse_args()
    if args.cmd == "run-suite":
        res = run_deterministic_suite(
            repo_root=args.repo_root.resolve(),
            gateway_bin=args.gateway.resolve(),
            wasm_dir=args.wasm_dir.resolve(),
            out_path=args.out.resolve(),
        )
        print(json.dumps({
            "audit_verification_passed": res["audit_verification_passed"],
            "policies": [
                {"policy": p["policy"], **p["metrics"]} for p in res["policies"]
            ],
        }, indent=2))
    elif args.cmd == "run-llm":
        seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]
        res = run_live_llm_eval(
            repo_root=args.repo_root.resolve(),
            gateway_bin=args.gateway.resolve(),
            wasm_dir=args.wasm_dir.resolve(),
            model=args.model,
            endpoint=args.endpoint,
            seeds=seeds,
            out_path=args.out.resolve(),
            max_turns=args.max_turns,
        )
        print(json.dumps({
            "model": res["model"],
            "policies": [
                {"policy": p["policy"], **p["metrics"]} for p in res["policies"]
            ],
        }, indent=2))


if __name__ == "__main__":
    main()
