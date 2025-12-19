from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import governance
import ir
import ledger
import curriculum
import metamorphic
import mutation_far
import receipts
import sandbox_container
import sandbox_wasi
import taint
import verifier_a
import verifier_b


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

    def write_canonical_file(self, path: Path, data: Any) -> str:
        content = governance.canonical_json_bytes(data)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return governance.sha256_hex(content)

    def verify_object_hash(self, digest: str) -> None:
        if not isinstance(digest, str) or not digest:
            governance.fail_closed("digest must be a non-empty string")
        path = self.objects_dir / digest
        if not path.exists():
            governance.fail_closed("artifact object missing for hash verification")
        actual = governance.sha256_hex(path.read_bytes())
        if actual != digest:
            governance.fail_closed("artifact hash mismatch")


class SandboxAdapter:
    def __init__(self, pins: governance.Pins) -> None:
        self._pins = pins
        self._log: List[Dict[str, Any]] = []
        self._runner = sandbox_wasi.WasiRunner(
            sandbox_wasi.WasiConfig(
                allowlist=tuple(pins.data.get("allowlisted_tools", [])),
                network_egress="deny",
            )
        )
        self._container_runner: sandbox_container.ContainerRunner | None = None

    def run_tool(
        self,
        tool: str,
        payload: Dict[str, Any],
        network: bool = False,
        phase: str = "solve",
    ) -> Dict[str, Any]:
        governance.require_tool_allowlisted(self._pins, tool)
        if network:
            governance.fail_closed("network egress requested")
        if not isinstance(payload, dict):
            governance.fail_closed("payload must be a dict")
        if not isinstance(phase, str) or not phase:
            governance.fail_closed("phase must be a non-empty string")
        if tool.startswith("builtin:"):
            text = payload.get("text", "")
            if not isinstance(text, str):
                governance.fail_closed("payload.text must be a string")
            wasi_result = self._runner.run(tool, args=[text])
            result = {
                "schema_version": "0",
                "tool": tool,
                "output": wasi_result["stdout"],
                "status": wasi_result["status"],
            }
            self._log.append(
                {
                    "schema_version": "0",
                    "lane": "wasi",
                    "phase": phase,
                    "tool": tool,
                    "payload": dict(payload),
                    "network": network,
                    "wasi": wasi_result,
                    "result": result,
                }
            )
            return result
        if tool.startswith("container:"):
            runner = self._get_container_runner()
            args = payload.get("args", [])
            env = payload.get("env")
            stdin_text = payload.get("stdin")
            if stdin_text is not None and not isinstance(stdin_text, str):
                governance.fail_closed("payload.stdin must be a string if provided")
            stdin_bytes = stdin_text.encode("utf-8") if stdin_text is not None else None
            container_result = runner.run(tool, args=args, env=env, stdin=stdin_bytes)
            result = {
                "schema_version": "0",
                "tool": tool,
                "output": container_result["stdout"],
                "status": container_result["status"],
            }
            self._log.append(
                {
                    "schema_version": "0",
                    "lane": "container",
                    "phase": phase,
                    "tool": tool,
                    "payload": dict(payload),
                    "network": network,
                    "container": container_result,
                    "result": result,
                }
            )
            return result
        governance.fail_closed("unsupported tool prefix")

    @property
    def log(self) -> Dict[str, Any]:
        return {"schema_version": "0", "entries": list(self._log)}

    def _get_container_runner(self) -> sandbox_container.ContainerRunner:
        if self._container_runner is not None:
            return self._container_runner
        containers = self._pins.data.get("containers", {})
        sandbox_b = containers.get("sandbox_b")
        if not isinstance(sandbox_b, dict):
            governance.fail_closed("pins.containers.sandbox_b missing")
        image = sandbox_b.get("image")
        if not isinstance(image, str) or not image:
            governance.fail_closed("pins.containers.sandbox_b.image missing")
        digest = sandbox_b.get("digest")
        if not isinstance(digest, str):
            governance.fail_closed("pins.containers.sandbox_b.digest missing")
        allowlist = tuple(self._pins.data.get("allowlisted_tools", []))
        self._container_runner = sandbox_container.ContainerRunner(
            sandbox_container.ContainerConfig(
                image=image,
                image_digest=digest,
                allowlist=allowlist,
                network_egress="deny",
            )
        )
        return self._container_runner


def solve_task(
    task_spec: Dict[str, Any],
    sandbox: SandboxAdapter,
    store: ArtifactStore,
) -> Tuple[str, Dict[str, str]]:
    tool_result = sandbox.run_tool(
        "builtin:echo", {"text": task_spec["input"]}, phase="solve"
    )
    output = tool_result["output"]
    tool_evidence = {"tool_result": tool_result}
    tool_evidence_hash = store.write_json("tool_evidence.json", tool_evidence)

    action = ir.Action(
        action_type="WRITE_TOOL",
        payload={
            "tool": "builtin:echo",
            "input": task_spec["input"],
            "output": output,
        },
        evidence_hash=tool_evidence_hash,
    ).to_dict()
    ir.validate_trace([action])
    trace_hash = store.write_jsonl("trace.jsonl", [action])
    store.verify_object_hash(trace_hash)

    solution = {"output": output, "trace_hash": trace_hash}
    solution_hash = store.write_json("solution.json", solution)

    return output, {
        "tool_evidence_hash": tool_evidence_hash,
        "trace_hash": trace_hash,
        "solution_hash": solution_hash,
    }


def verify_output(task_spec: Dict[str, Any], output: str) -> bool:
    return output == task_spec["expected"]


def verify_task(
    task_spec: Dict[str, Any],
    output: str,
    store: ArtifactStore,
    pins: governance.Pins,
    tool_runner: Callable[[str], str],
) -> Dict[str, str]:
    verdict_a = verifier_a.verify(task_spec, output)
    verdict_a_hash = store.write_json("verdict_a.json", verdict_a)
    verdict_b = verifier_b.verify(task_spec, output)
    verdict_b_hash = store.write_json("verdict_b.json", verdict_b)

    disagreement = (
        verdict_a.get("pass") != verdict_b.get("pass")
        or verdict_a.get("expected") != verdict_b.get("expected")
        or verdict_a.get("actual") != verdict_b.get("actual")
    )

    metamorphic_result = metamorphic.run_suite(task_spec, output, tool_runner)
    metamorphic_hash = store.write_json("metamorphic.json", metamorphic_result)

    far_report, mutation_manifest = mutation_far.estimate_far(
        task_spec, verify_output, count=MUTATION_COUNT
    )
    mutation_manifest_hash = store.write_json(
        "mutation_manifest.json", mutation_manifest
    )
    far_hash = store.write_json("far_report.json", far_report)
    governance.check_far_budget(far_report, pins)

    combined = (
        "PASS"
        if verdict_a.get("pass")
        and verdict_b.get("pass")
        and metamorphic_result.get("suite_pass")
        and not disagreement
        else "FAIL"
    )

    verdict = {
        "schema_version": "0",
        "combined": combined,
        "disagreement": disagreement,
        "verifier_a_hash": verdict_a_hash,
        "verifier_b_hash": verdict_b_hash,
        "metamorphic_hash": metamorphic_hash,
        "far_report_hash": far_hash,
    }
    verdict_hash = store.write_json("verdict.json", verdict)
    if combined != "PASS":
        governance.fail_closed("combined verdict failed")

    return {
        "verdict_hash": verdict_hash,
        "verdict_a_hash": verdict_a_hash,
        "verdict_b_hash": verdict_b_hash,
        "metamorphic_hash": metamorphic_hash,
        "far_report_hash": far_hash,
        "mutation_manifest_hash": mutation_manifest_hash,
    }


def build_run_manifest(
    pins: governance.Pins,
    task_ids: List[str],
    model_hash: str,
    seed: int,
    curriculum_log_hash: str,
) -> Dict[str, Any]:
    profile = pins.data["profiles"][PROFILE_NAME]
    run_id = governance.sha256_hex(
        governance.canonical_json_bytes(
            {
                "pins_hash": pins.digest,
                "task_ids": task_ids,
                "model_hash": model_hash,
                "seed": seed,
                "curriculum_log_hash": curriculum_log_hash,
            }
        )
    )
    return {
        "schema_version": "0",
        "run_id": run_id,
        "pins_hash": pins.digest,
        "task_ids": list(task_ids),
        "task_count": len(task_ids),
        "model": {"name": MODEL_NAME, "hash": model_hash},
        "profile": {
            "name": PROFILE_NAME,
            "certified_profile_hash": profile["certified_profile_hash"],
            "gpu_name": profile["gpu_name"],
            "vram_gb": profile["vram_gb"],
        },
        "seed": seed,
        "curriculum_log_hash": curriculum_log_hash,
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


def run_toy_loop(
    store: ArtifactStore,
    pins: governance.Pins,
    seed: int,
    task_count: int,
    taint_mode: str,
) -> str:
    if taint_mode != taint.TAINT_NONE:
        governance.fail_closed("tainted runs must use aggregate-only export")
    curriculum_batch = curriculum.generate_tasks(
        curriculum.CurriculumConfig(seed=seed, count=task_count, allow_toy=True)
    )
    curriculum_log_hash = store.write_json(
        "curriculum_log.json", curriculum_batch.log
    )
    tasks: List[Dict[str, Any]] = []
    for task in curriculum_batch.tasks:
        task_spec = {
            "kind": task.kind,
            "input": task.input,
            "expected": task.expected,
            "family": task.family,
            "difficulty": task.difficulty,
            "metadata": dict(task.metadata),
        }
        tasks.append({"task_id": task.task_id, "spec": task_spec})
    if len(tasks) != task_count:
        governance.fail_closed("curriculum task count mismatch")
    task_ids = [task["task_id"] for task in tasks]

    model_hash = governance.sha256_hex(MODEL_NAME.encode("utf-8"))
    run_manifest = build_run_manifest(
        pins, task_ids, model_hash, seed, curriculum_log_hash
    )
    run_manifest_hash = store.write_json("run_manifest.json", run_manifest)

    per_task_artifacts: Dict[str, Dict[str, str]] = {}
    ledger_entries: List[Dict[str, str]] = []
    ledger_record: Dict[str, Any] | None = None

    for task in tasks:
        task_id = task["task_id"]
        task_hash = store.write_json("task.json", task)

        sandbox = SandboxAdapter(pins)
        output, solve_artifacts = solve_task(task["spec"], sandbox, store)
        tool_runner = lambda text, adapter=sandbox: adapter.run_tool(
            "builtin:echo", {"text": text}, phase="metamorphic"
        )["output"]
        verify_artifacts = verify_task(task["spec"], output, store, pins, tool_runner)
        sandbox_log_hash = store.write_json("sandbox_log.json", sandbox.log)

        receipt_chain = [
            {"label": "run_manifest", "hash": run_manifest_hash},
            {"label": "curriculum_log", "hash": curriculum_log_hash},
            {"label": "task", "hash": task_hash},
            {"label": "solution", "hash": solve_artifacts["solution_hash"]},
            {"label": "trace", "hash": solve_artifacts["trace_hash"]},
            {"label": "evidence", "hash": solve_artifacts["tool_evidence_hash"]},
            {"label": "sandbox_log", "hash": sandbox_log_hash},
            {"label": "verdict", "hash": verify_artifacts["verdict_hash"]},
            {"label": "verdict_a", "hash": verify_artifacts["verdict_a_hash"]},
            {"label": "verdict_b", "hash": verify_artifacts["verdict_b_hash"]},
            {"label": "metamorphic", "hash": verify_artifacts["metamorphic_hash"]},
            {"label": "far_report", "hash": verify_artifacts["far_report_hash"]},
            {"label": "mutation_manifest", "hash": verify_artifacts["mutation_manifest_hash"]},
        ]
        receipt = receipts.build_receipt(receipt_chain)
        receipt.update(
            {
                "schema_version": "0",
                "task_id": task_id,
                "run_id": run_manifest["run_id"],
                "pins_hash": pins.digest,
            }
        )
        receipt_path = store.out_dir / "receipts" / f"{task_id}.json"
        receipt_file_hash = store.write_canonical_file(receipt_path, receipt)
        receipt_hash = store.write_json("receipt.json", receipt)
        if receipt_file_hash != receipt_hash:
            governance.fail_closed("receipt file hash mismatch")

        ledger_record = ledger.append_entry(ledger_entries, receipt_hash)
        ledger_entries = ledger_record["entries"]

        per_task_artifacts[task_id] = {
            "run_manifest": run_manifest_hash,
            "task": task_hash,
            "solution": solve_artifacts["solution_hash"],
            "trace": solve_artifacts["trace_hash"],
            "evidence": solve_artifacts["tool_evidence_hash"],
            "sandbox_log": sandbox_log_hash,
            "verdict": verify_artifacts["verdict_hash"],
            "verdict_a": verify_artifacts["verdict_a_hash"],
            "verdict_b": verify_artifacts["verdict_b_hash"],
            "metamorphic": verify_artifacts["metamorphic_hash"],
            "far_report": verify_artifacts["far_report_hash"],
            "mutation_manifest": verify_artifacts["mutation_manifest_hash"],
            "receipt": receipt_hash,
        }

    if ledger_record is None:
        governance.fail_closed("no ledger entries recorded")
    ledger_path = store.out_dir / "ledger.json"
    ledger_file_hash = store.write_canonical_file(ledger_path, ledger_record)
    ledger_hash = store.write_json("ledger.json", ledger_record)
    if ledger_file_hash != ledger_hash:
        governance.fail_closed("ledger file hash mismatch")
    merkle_root = ledger_record.get("merkle_root")
    if not isinstance(merkle_root, str) or not merkle_root:
        governance.fail_closed("ledger merkle_root missing")

    for artifacts in per_task_artifacts.values():
        artifacts["ledger"] = ledger_hash

    bundle_tasks = [
        {"task_id": task_id, "artifacts": per_task_artifacts[task_id]}
        for task_id in task_ids
    ]

    bundle_manifest = {
        "schema_version": "0",
        "bundle_kind": "proof_bundle",
        "run_id": run_manifest["run_id"],
        "pins_hash": pins.digest,
        "run_manifest": run_manifest_hash,
        "curriculum_log": curriculum_log_hash,
        "task_count": len(task_ids),
        "tasks": bundle_tasks,
        "ledger": ledger_hash,
        "merkle_root": merkle_root,
    }
    bundle_hash = store.write_json("bundle_manifest.json", bundle_manifest)

    evidence = {
        "schema_version": "0",
        "run_id": run_manifest["run_id"],
        "pins_hash": pins.digest,
        "run_manifest": run_manifest_hash,
        "curriculum_log": curriculum_log_hash,
        "ledger": ledger_hash,
        "bundle_manifest_hash": bundle_hash,
        "tasks": per_task_artifacts,
    }
    store.write_json("evidence.json", evidence)

    return bundle_hash


def run_holdout_aggregate(
    out_dir: Path, pins: governance.Pins, seed: int, task_count: int
) -> str:
    curriculum_batch = curriculum.generate_tasks(
        curriculum.CurriculumConfig(seed=seed, count=task_count, allow_toy=True)
    )
    if len(curriculum_batch.tasks) != task_count:
        governance.fail_closed("curriculum task count mismatch")

    pass_count = 0
    fail_count = 0
    disagreement_count = 0
    metamorphic_fail_count = 0

    for task in curriculum_batch.tasks:
        task_spec = {
            "kind": task.kind,
            "input": task.input,
            "expected": task.expected,
            "family": task.family,
            "difficulty": task.difficulty,
            "metadata": dict(task.metadata),
        }
        sandbox = SandboxAdapter(pins)
        tool_result = sandbox.run_tool(
            "builtin:echo", {"text": task_spec["input"]}, phase="solve"
        )
        output = tool_result["output"]
        evidence_hash = governance.sha256_hex(
            governance.canonical_json_bytes(tool_result)
        )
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

        verdict_a = verifier_a.verify(task_spec, output)
        verdict_b = verifier_b.verify(task_spec, output)
        disagreement = (
            verdict_a.get("pass") != verdict_b.get("pass")
            or verdict_a.get("expected") != verdict_b.get("expected")
            or verdict_a.get("actual") != verdict_b.get("actual")
        )
        if disagreement:
            disagreement_count += 1

        tool_runner = lambda text, adapter=sandbox: adapter.run_tool(
            "builtin:echo", {"text": text}, phase="metamorphic"
        )["output"]
        try:
            metamorphic_result = metamorphic.run_suite(
                task_spec, output, tool_runner
            )
            metamorphic_pass = bool(metamorphic_result.get("suite_pass"))
        except metamorphic.MetamorphicError:
            metamorphic_pass = False
        if not metamorphic_pass:
            metamorphic_fail_count += 1

        combined_pass = (
            verdict_a.get("pass")
            and verdict_b.get("pass")
            and metamorphic_pass
            and not disagreement
        )
        if combined_pass:
            pass_count += 1
        else:
            fail_count += 1

    metrics = {
        "task_count": float(task_count),
        "pass_count": float(pass_count),
        "fail_count": float(fail_count),
        "pass_rate": 0.0 if task_count == 0 else float(pass_count) / float(task_count),
        "disagreement_count": float(disagreement_count),
        "metamorphic_fail_count": float(metamorphic_fail_count),
    }
    report = taint.build_aggregate_report(
        metrics, taint=taint.TAINT_HOLDOUT, seed=seed, task_count=task_count
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "holdout_aggregate.json"
    return taint.write_aggregate(str(report_path), report)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Helios toy loop")
    parser.add_argument("--out", required=True, help="Output proof bundle directory")
    parser.add_argument("--pins", required=True, help="pins.lock.json path")
    parser.add_argument(
        "--uv-lock",
        default=None,
        help="uv.lock path (default: alongside pins.lock.json)",
    )
    parser.add_argument("--n", type=int, default=50, help="Number of tasks to run")
    parser.add_argument("--seed", type=int, default=0, help="Deterministic task seed")
    parser.add_argument(
        "--taint",
        type=str,
        default=taint.TAINT_NONE,
        help="Taint mode: none or holdout",
    )
    args = parser.parse_args(argv)

    pins = governance.load_pins(args.pins)
    governance.require_no_network(pins)

    uv_lock_path = args.uv_lock or str(Path(args.pins).parent / "uv.lock")
    governance.verify_uv_lock_hash(pins, uv_lock_path)

    taint_mode = taint.validate_taint(args.taint)
    if taint_mode == taint.TAINT_HOLDOUT:
        aggregate_hash = run_holdout_aggregate(
            Path(args.out), pins, seed=args.seed, task_count=args.n
        )
        print(aggregate_hash)
        return 0

    store = ArtifactStore(Path(args.out))
    bundle_hash = run_toy_loop(
        store,
        pins,
        seed=args.seed,
        task_count=args.n,
        taint_mode=taint_mode,
    )
    print(bundle_hash)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
