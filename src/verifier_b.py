from __future__ import annotations

from typing import Any, Dict


class VerifierError(RuntimeError):
    pass


def verify(task_spec: Dict[str, Any], output: str) -> Dict[str, Any]:
    if not isinstance(task_spec, dict):
        raise VerifierError("task_spec must be a dict")
    if task_spec.get("kind") != "toy.echo":
        raise VerifierError("verifier B supports only toy.echo tasks")
    expected = task_spec.get("expected")
    if not isinstance(expected, str):
        raise VerifierError("task_spec.expected must be a string")
    expected_norm = expected.strip()
    actual_norm = output.strip()
    passed = actual_norm == expected_norm
    return {
        "schema_version": "0",
        "verifier": "B",
        "pass": passed,
        "expected": expected_norm,
        "actual": actual_norm,
        "normalization": "strip",
    }


# TODO(M4): replace toy verifier with independent harness.
# Acceptance: verifier B runs in a pinned sandbox and produces canonical verdicts.
