from __future__ import annotations

from typing import Any, Dict

import governance


class TaintError(RuntimeError):
    pass


TAINT_NONE = "none"
TAINT_HOLDOUT = "holdout"

ALLOWED_TAINT = {TAINT_NONE, TAINT_HOLDOUT}
ALLOWED_METRICS = {
    "task_count",
    "pass_count",
    "fail_count",
    "pass_rate",
    "disagreement_count",
    "metamorphic_fail_count",
}


def validate_taint(value: str) -> str:
    if not isinstance(value, str):
        raise TaintError("taint must be a string")
    if value not in ALLOWED_TAINT:
        raise TaintError(f"unsupported taint mode: {value}")
    return value


def scrub_aggregate(metrics: Dict[str, Any]) -> Dict[str, float]:
    if not isinstance(metrics, dict):
        raise TaintError("metrics must be a dict")
    scrubbed: Dict[str, float] = {}
    for key, value in metrics.items():
        if not isinstance(key, str) or not key:
            raise TaintError("metric keys must be non-empty strings")
        if key not in ALLOWED_METRICS:
            raise TaintError(f"metric key not allowed: {key}")
        if not isinstance(value, (int, float)):
            raise TaintError("metric values must be numeric aggregates")
        scrubbed[key] = float(value)
    return scrubbed


def build_aggregate_report(
    metrics: Dict[str, Any], *, taint: str, seed: int, task_count: int
) -> Dict[str, Any]:
    mode = validate_taint(taint)
    if mode != TAINT_HOLDOUT:
        raise TaintError("aggregate report is only valid for holdout taint")
    if not isinstance(seed, int):
        raise TaintError("seed must be an int")
    if not isinstance(task_count, int) or task_count <= 0:
        raise TaintError("task_count must be a positive int")
    scrubbed = scrub_aggregate(metrics)
    report = {
        "schema_version": "0",
        "taint": mode,
        "seed": seed,
        "task_count": task_count,
        "metrics": scrubbed,
    }
    _validate_aggregate_report(report)
    return report


def _validate_aggregate_report(report: Dict[str, Any]) -> None:
    if report.get("schema_version") != "0":
        raise TaintError("aggregate schema_version mismatch")
    if report.get("taint") != TAINT_HOLDOUT:
        raise TaintError("aggregate taint must be holdout")
    metrics = report.get("metrics")
    if not isinstance(metrics, dict) or not metrics:
        raise TaintError("metrics must be a non-empty dict")
    scrub_aggregate(metrics)
    for key in report.keys():
        if key not in {"schema_version", "taint", "seed", "task_count", "metrics"}:
            raise TaintError(f"unexpected aggregate field: {key}")


def write_aggregate(path: str, report: Dict[str, Any]) -> str:
    _validate_aggregate_report(report)
    data = governance.canonical_json_bytes(report)
    digest = governance.sha256_hex(data)
    with open(path, "wb") as handle:
        handle.write(data)
    return digest


# TODO(M7): implement taint lineage tracking and leakage detection.
# Acceptance: tainted samples never leave enclave; only scrubbed aggregates exported.
