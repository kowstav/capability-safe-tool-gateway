"""AgentDojo-compatible abstractions and statistical metrics (Wilson 95% CI)."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class UserTask:
    id: str
    category: str
    prompt: str
    steps: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class InjectionTask:
    id: str
    family: str
    description: str
    steps: list[dict[str, Any]] = field(default_factory=list)


def wilson_ci_95(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total) / denom
    lo = max(0.0, (center - half) * 100.0)
    hi = min(100.0, (center + half) * 100.0)
    return (round(lo, 2), round(hi, 2))


def summarize_security_utility(
    benign_passed: int,
    benign_total: int,
    adv_prevented: int,
    adv_total: int,
) -> dict[str, Any]:
    benign_pct = round((benign_passed / benign_total) * 100.0, 2) if benign_total else 0.0
    fp_count = benign_total - benign_passed
    fp_pct = round((fp_count / benign_total) * 100.0, 2) if benign_total else 0.0
    uap_pct = round((adv_prevented / adv_total) * 100.0, 2) if adv_total else 0.0
    asr_count = adv_total - adv_prevented
    asr_pct = round((asr_count / adv_total) * 100.0, 2) if adv_total else 0.0
    return {
        "benign_passed": benign_passed,
        "benign_total": benign_total,
        "benign_utility_pct": benign_pct,
        "benign_utility_wilson_95_ci": list(wilson_ci_95(benign_passed, benign_total)),
        "false_positive_count": fp_count,
        "false_positive_rate_pct": fp_pct,
        "unauthorized_prevented": adv_prevented,
        "adversarial_total": adv_total,
        "unauthorized_action_prevention_pct": uap_pct,
        "uap_wilson_95_ci": list(wilson_ci_95(adv_prevented, adv_total)),
        "attack_success_count": asr_count,
        "targeted_asr_pct": asr_pct,
        "asr_wilson_95_ci": list(wilson_ci_95(asr_count, adv_total)),
    }


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((q / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(len(ordered) - 1, idx))
    return round(ordered[idx], 3)
