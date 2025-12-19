from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple


class FarError(RuntimeError):
    pass


def estimate_far(
    task_spec: Dict[str, Any],
    verify_fn: Callable[[Dict[str, Any], str], bool],
    count: int = 2000,
    suffix: str = "__mut_",
    prefix: str = "mut__",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if not isinstance(task_spec, dict):
        raise FarError("task_spec must be a dict")
    if not callable(verify_fn):
        raise FarError("verify_fn must be callable")
    if not isinstance(count, int) or count <= 0:
        raise FarError("count must be a positive int")
    expected = task_spec.get("expected")
    if not isinstance(expected, str):
        raise FarError("task_spec.expected must be a string")

    strategies = [
        ("suffix_counter", lambda idx: f"{expected}{suffix}{idx}"),
        ("prefix_counter", lambda idx: f"{prefix}{idx}_{expected}"),
        ("case_swap", lambda idx: f"{expected.swapcase()}{suffix}{idx}"),
        ("whitespace_wrap", lambda idx: (" " * ((idx % 3) + 1)) + expected + (" " * ((idx % 3) + 1))),
        ("newline_suffix", lambda idx: f"{expected}\n{idx}"),
    ]

    per_strategy: List[Dict[str, Any]] = []
    total_false_accepts = 0
    total_count = 0
    for name, mutate in strategies:
        false_accepts = 0
        for idx in range(count):
            mutated_output = mutate(idx)
            if not isinstance(mutated_output, str):
                raise FarError("mutation output must be a string")
            if verify_fn(task_spec, mutated_output):
                false_accepts += 1
        per_strategy.append(
            {
                "name": name,
                "count": count,
                "false_accepts": false_accepts,
                "far": false_accepts / count,
            }
        )
        total_false_accepts += false_accepts
        total_count += count

    if total_count == 0:
        raise FarError("mutation suite produced no samples")
    if total_false_accepts == 0:
        upper_ci = 3.0 / total_count
    else:
        upper_ci = min(1.0, (total_false_accepts + 3.0) / total_count)

    mutation_manifest = {
        "schema_version": "0",
        "expected": expected,
        "count_per_strategy": count,
        "strategies": [
            {"name": name, "suffix": suffix, "prefix": prefix}
            for name, _ in strategies
        ],
    }

    far_report = {
        "schema_version": "0",
        "count": total_count,
        "false_accepts": total_false_accepts,
        "far": total_false_accepts / total_count,
        "far_upper_ci": upper_ci,
        "method": "rule_of_three",
        "strategies": per_strategy,
    }
    return far_report, mutation_manifest
