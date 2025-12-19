from __future__ import annotations

from typing import Any, Callable, Dict, List


class MetamorphicError(RuntimeError):
    pass


def run_suite(
    task_spec: Dict[str, Any],
    output: str,
    tool_runner: Callable[[str], str],
) -> Dict[str, Any]:
    if not isinstance(task_spec, dict):
        raise MetamorphicError("task_spec must be a dict")
    if task_spec.get("kind") != "toy.echo":
        raise MetamorphicError("metamorphic suite supports only toy.echo tasks")
    expected = task_spec.get("expected")
    if not isinstance(expected, str):
        raise MetamorphicError("task_spec.expected must be a string")
    if not callable(tool_runner):
        raise MetamorphicError("tool_runner must be callable")

    transforms: List[Dict[str, Any]] = [
        {"name": "whitespace_intersperse", "input": " ".join(expected)},
        {"name": "case_swap", "input": expected.swapcase()},
        {"name": "newline_suffix", "input": expected + "\n"},
        {"name": "prefix_space", "input": " " + expected},
        {"name": "suffix_space", "input": expected + " "},
    ]
    results = []
    base_pass = output == expected
    results.append(
        {
            "name": "identity",
            "input": expected,
            "expected": expected,
            "actual": output,
            "pass": base_pass,
        }
    )
    for transform in transforms:
        mutated_input = transform["input"]
        if not isinstance(mutated_input, str):
            raise MetamorphicError("transform input must be a string")
        actual = tool_runner(mutated_input)
        if not isinstance(actual, str):
            raise MetamorphicError("tool_runner must return a string")
        passed = actual == mutated_input
        results.append(
            {
                "name": transform["name"],
                "input": mutated_input,
                "expected": mutated_input,
                "actual": actual,
                "pass": passed,
            }
        )

    suite_pass = all(result["pass"] for result in results)
    if not suite_pass:
        raise MetamorphicError("metamorphic suite failed")

    return {"schema_version": "0", "suite_pass": suite_pass, "results": results}
