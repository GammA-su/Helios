from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

import governance
import ir


MODEL_NAME = "toy-student-v0"
PROFILE_NAME = "inference_4090"
MUTATION_COUNT = 2000


@dataclass
class ArtifactStore:
    out_dir: Path
    objects_dir: Path
    entries: List[Dict[str, Any]]

    def __init__(self, out_dir: Path) -> None:
        self.out_dir = out_dir
        self.objects_dir = out_dir / "objects"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.entries = []

    def write_bytes(self, kind: str, content: bytes) -> str:
        digest = governance.sha256_hex(content)
        path = self.objects_dir / digest
        if not path.exists():
            path.write_bytes(content)
        self.entries.append({"kind": kind, "hash": digest, "size": len(content)})
        return digest

    def write_json(self, kind: str, data: Any) -> str:
        content = governance.canonical_json_bytes(data)
        return self.write_bytes(kind, content)

    def write_jsonl(self, kind: str, rows: List[Dict[str, Any]]) -> str:
        lines = [governance.canonical_json(row) for row in rows]
        content = ("\n".join(lines) + "\n").encode("utf-8")
        return self.write_bytes(kind, content)


class SandboxStub:
    def __init__(self, pins: governance.Pins) -> None:
        self._pins = pins
        self._log: List[Dict[str, Any]] = []

    def run_tool(self, tool: str, payload: Dict[str, Any], network: bool = False) -> Dict[str, Any]:
        governance.require_tool_allowlisted(self._pins, tool)
        if network:
            governance.fail_closed("network egress requested")
        result = {"tool": tool, "output": payload.get("text", "")}
        self._log.append(
            {"tool": tool, "payload": payload, "network": network, "result": result}
        )
        return result

    @property
    def log(self) -> List[Dict[str, Any]]:
        return list(self._log)


def generate_task(seed: int) -> Dict[str, Any]:
    task_spec = {
        "kind": "toy.echo",
        "input": "ping",
        "expected": "ping",
    }
    task_id = governance.sha256_hex(governance.canonical_json_bytes(task_spec))
    return {"task_id": task_id, "spec": task_spec, "seed": seed}


def solve_task(
    task_spec: Dict[str, Any], pins: governance.Pins, store: ArtifactStore
) -> Tuple[str, Dict[str, str]]:
    sandbox = SandboxStub(pins)
    tool_result = sandbox.run_tool("builtin:echo", {"text": task_spec["input"]})
    output = tool_result["output"]
    sandbox_log_hash = store.write_json("sandbox_log.json", sandbox.log)
    evidence = {"tool_result": tool_result, "sandbox_log_hash": sandbox_log_hash}
    evidence_hash = store.write_json("evidence.json", evidence)

    action = ir.Action(
        action_type="WRITE_TOOL",
        payload={
            "tool": "builtin:echo",
            "input": task_spec["input"],
            "output": output,
        },
        evidence_hash=evidence_hash,
    ).to_dict()
    ir.validate_trace([action])
    trace_hash = store.write_jsonl("trace.jsonl", [action])

    solution = {"output": output, "trace_hash": trace_hash}
    solution_hash = store.write_json("solution.json", solution)

    return output, {
        "sandbox_log_hash": sandbox_log_hash,
        "evidence_hash": evidence_hash,
        "trace_hash": trace_hash,
        "solution_hash": solution_hash,
    }


def verify_output(task_spec: Dict[str, Any], output: str) -> bool:
    return output == task_spec["expected"]


def run_verifier(name: str, task_spec: Dict[str, Any], output: str) -> Dict[str, Any]:
    passed = verify_output(task_spec, output)
    return {
        "verifier": name,
        "pass": passed,
        "expected": task_spec["expected"],
        "actual": output,
    }


def run_metamorphic(task_spec: Dict[str, Any], output: str) -> Dict[str, Any]:
    transforms = [
        {
            "name": "identity",
            "input": task_spec["input"],
            "expected": task_spec["expected"],
        }
    ]
    results = []
    for transform in transforms:
        expected = transform["expected"]
        actual = output
        passed = actual == expected
        results.append(
            {
                "name": transform["name"],
                "expected": expected,
                "actual": actual,
                "pass": passed,
            }
        )
    suite_pass = all(result["pass"] for result in results)
    if not suite_pass:
        governance.fail_closed("metamorphic suite failed")
    return {"suite_pass": suite_pass, "results": results}


def estimate_far(
    task_spec: Dict[str, Any], store: ArtifactStore, count: int = MUTATION_COUNT
) -> Tuple[Dict[str, Any], str]:
    if count <= 0:
        governance.fail_closed("mutation count must be positive")
    expected = task_spec["expected"]
    mutation_manifest = {
        "schema_version": "0",
        "strategy": "suffix_counter",
        "expected": expected,
        "count": count,
        "suffix": "__mut_",
    }
    mutation_manifest_hash = store.write_json(
        "mutation_manifest.json", mutation_manifest
    )

    false_accepts = 0
    for idx in range(count):
        mutated_output = f"{expected}__mut_{idx}"
        if verify_output(task_spec, mutated_output):
            false_accepts += 1

    far = false_accepts / count
    if false_accepts == 0:
        upper_ci = 3.0 / count
    else:
        upper_ci = min(1.0, (false_accepts + 3.0) / count)

    far_report = {
        "schema_version": "0",
        "count": count,
        "false_accepts": false_accepts,
        "far": far,
        "far_upper_ci": upper_ci,
        "method": "rule_of_three",
        "mutation_manifest_hash": mutation_manifest_hash,
    }
    return far_report, mutation_manifest_hash


def verify_task(
    task_spec: Dict[str, Any],
    output: str,
    store: ArtifactStore,
    pins: governance.Pins,
) -> Dict[str, str]:
    verdict_a = run_verifier("A", task_spec, output)
    verdict_a_hash = store.write_json("verdict_a.json", verdict_a)
    verdict_b = run_verifier("B", task_spec, output)
    verdict_b_hash = store.write_json("verdict_b.json", verdict_b)

    if not verdict_a["pass"] or not verdict_b["pass"]:
        governance.fail_closed("verifier failed")
    if verdict_a["expected"] != verdict_b["expected"]:
        governance.fail_closed("verifier disagreement on expected")
    if verdict_a["actual"] != verdict_b["actual"]:
        governance.fail_closed("verifier disagreement on actual")

    metamorphic = run_metamorphic(task_spec, output)
    metamorphic_hash = store.write_json("metamorphic.json", metamorphic)

    far_report, mutation_manifest_hash = estimate_far(task_spec, store)
    far_hash = store.write_json("far_report.json", far_report)
    governance.check_far_budget(far_report, pins)

    verdict = {
        "schema_version": "0",
        "pass": True,
        "verifier_a_hash": verdict_a_hash,
        "verifier_b_hash": verdict_b_hash,
        "metamorphic_hash": metamorphic_hash,
        "far_report_hash": far_hash,
    }
    verdict_hash = store.write_json("verdict.json", verdict)

    return {
        "verdict_hash": verdict_hash,
        "verdict_a_hash": verdict_a_hash,
        "verdict_b_hash": verdict_b_hash,
        "metamorphic_hash": metamorphic_hash,
        "far_report_hash": far_hash,
        "mutation_manifest_hash": mutation_manifest_hash,
    }


def build_run_manifest(
    pins: governance.Pins, task_id: str, model_hash: str
) -> Dict[str, Any]:
    profile = pins.data["profiles"][PROFILE_NAME]
    run_id = governance.sha256_hex(
        governance.canonical_json_bytes(
            {"pins_hash": pins.digest, "task_id": task_id, "model_hash": model_hash}
        )
    )
    return {
        "schema_version": "0",
        "run_id": run_id,
        "pins_hash": pins.digest,
        "task_id": task_id,
        "model": {"name": MODEL_NAME, "hash": model_hash},
        "profile": {
            "name": PROFILE_NAME,
            "certified_profile_hash": profile["certified_profile_hash"],
            "gpu_name": profile["gpu_name"],
            "vram_gb": profile["vram_gb"],
        },
        "seed": 0,
        "created_utc": "1970-01-01T00:00:00Z",
    }


def learn_stub() -> None:
    raise NotImplementedError(
        "TODO(M8): implement teacher->student learning. "
        "Acceptance: training uses only verified traces and replay receipts; "
        "fail closed on any unverifiable row."
    )


def promote_stub() -> None:
    raise NotImplementedError(
        "TODO(M10): implement promotion gating and cert issuance. "
        "Acceptance: cert binds model/eval/pins hashes and refuses mismatch."
    )


def run_toy_loop(store: ArtifactStore, pins: governance.Pins) -> str:
    task = generate_task(seed=0)
    task_hash = store.write_json("task.json", task)

    model_hash = governance.sha256_hex(MODEL_NAME.encode("utf-8"))
    run_manifest = build_run_manifest(pins, task["task_id"], model_hash)
    run_manifest_hash = store.write_json("run_manifest.json", run_manifest)

    output, solve_artifacts = solve_task(task["spec"], pins, store)
    verify_artifacts = verify_task(task["spec"], output, store, pins)

    artifact_hashes = {
        "run_manifest": run_manifest_hash,
        "task": task_hash,
        "solution": solve_artifacts["solution_hash"],
        "trace": solve_artifacts["trace_hash"],
        "evidence": solve_artifacts["evidence_hash"],
        "sandbox_log": solve_artifacts["sandbox_log_hash"],
        "verdict": verify_artifacts["verdict_hash"],
        "verdict_a": verify_artifacts["verdict_a_hash"],
        "verdict_b": verify_artifacts["verdict_b_hash"],
        "metamorphic": verify_artifacts["metamorphic_hash"],
        "far_report": verify_artifacts["far_report_hash"],
        "mutation_manifest": verify_artifacts["mutation_manifest_hash"],
    }

    receipt = {
        "schema_version": "0",
        "task_id": task["task_id"],
        "run_id": run_manifest["run_id"],
        "pins_hash": pins.digest,
        "artifacts": artifact_hashes,
        "replay": {
            "command": "scripts/run_loop.sh",
            "pins": "pins.lock.json",
            "seed": 0,
        },
    }
    receipt_hash = store.write_json("receipt.json", receipt)
    artifact_hashes["receipt"] = receipt_hash

    bundle_manifest = {
        "schema_version": "0",
        "bundle_kind": "proof_bundle",
        "run_id": run_manifest["run_id"],
        "pins_hash": pins.digest,
        "artifacts": artifact_hashes,
    }
    bundle_hash = store.write_json("bundle_manifest.json", bundle_manifest)

    return bundle_hash


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Helios toy loop")
    parser.add_argument("--out", required=True, help="Output proof bundle directory")
    parser.add_argument("--pins", required=True, help="pins.lock.json path")
    parser.add_argument(
        "--uv-lock",
        default=None,
        help="uv.lock path (default: alongside pins.lock.json)",
    )
    args = parser.parse_args(argv)

    pins = governance.load_pins(args.pins)
    governance.require_no_network(pins)

    uv_lock_path = args.uv_lock or str(Path(args.pins).parent / "uv.lock")
    governance.verify_uv_lock_hash(pins, uv_lock_path)

    store = ArtifactStore(Path(args.out))
    bundle_hash = run_toy_loop(store, pins)
    print(bundle_hash)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
