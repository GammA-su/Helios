from __future__ import annotations

from dataclasses import dataclass, field
import random
import re
from typing import Any, Dict, Iterable, List, Tuple

import governance


class CurriculumError(RuntimeError):
    pass


@dataclass(frozen=True)
class Task:
    task_id: str
    kind: str
    input: str
    expected: str
    family: str
    difficulty: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "kind": self.kind,
            "input": self.input,
            "expected": self.expected,
            "family": self.family,
            "difficulty": self.difficulty,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class CurriculumConfig:
    seed: int
    count: int
    allow_toy: bool = True
    pool_size: int = 8
    max_attempts: int = 0
    quarantine_limit_per_family: int = 1


@dataclass(frozen=True)
class CurriculumBatch:
    tasks: List[Task]
    log: Dict[str, Any]


def toy_task(allow_toy: bool = False) -> Task:
    if not allow_toy:
        raise CurriculumError("toy tasks disabled (fail closed)")
    spec = {
        "kind": "toy.echo",
        "input": "ping",
        "expected": "ping",
        "family": "toy",
        "difficulty": "trivial",
        "metadata": {"schema_version": "0", "seed": 0, "variant": 0, "quarantine": False},
    }
    task_id = _hash_task_spec(spec)
    return Task(task_id=task_id, **spec)


def generate_tasks(config: CurriculumConfig) -> CurriculumBatch:
    if not isinstance(config, CurriculumConfig):
        raise CurriculumError("config must be CurriculumConfig")
    if not config.allow_toy:
        raise CurriculumError("toy tasks disabled (fail closed)")
    if not isinstance(config.count, int) or config.count <= 0:
        raise CurriculumError("config.count must be a positive int")
    if not isinstance(config.seed, int):
        raise CurriculumError("config.seed must be an int")
    if not isinstance(config.pool_size, int) or config.pool_size <= 0:
        raise CurriculumError("config.pool_size must be a positive int")
    if not isinstance(config.quarantine_limit_per_family, int) or config.quarantine_limit_per_family < 0:
        raise CurriculumError("config.quarantine_limit_per_family must be >= 0")

    families = ("plain", "spaced", "upper", "mixed")
    difficulties = ("easy", "medium", "hard")
    max_attempts = config.max_attempts if config.max_attempts > 0 else config.count * 20

    rng = random.Random(config.seed)
    seen: set[str] = set()
    tasks: List[Task] = []
    decisions: List[Dict[str, Any]] = []
    quarantine_counts = {family: 0 for family in families}
    last_accepted: Tuple[str, str, int] | None = None
    attempt = 0

    def record_decision(
        decision: str,
        reason: str,
        task_id: str,
        family: str,
        difficulty: str,
        quarantine: bool,
        variant: int,
        attempt_idx: int,
    ) -> None:
        decisions.append(
            {
                "schema_version": "0",
                "decision": decision,
                "reason": reason,
                "task_id": task_id,
                "family": family,
                "difficulty": difficulty,
                "quarantine": quarantine,
                "variant": variant,
                "attempt": attempt_idx,
            }
        )

    def consider_candidate(
        family: str, difficulty: str, variant: int, attempt_idx: int
    ) -> None:
        nonlocal last_accepted
        task = _build_task(family, difficulty, variant, config.seed)
        quarantine = bool(task.metadata.get("quarantine"))
        if quarantine and quarantine_counts[family] >= config.quarantine_limit_per_family:
            record_decision(
                "reject",
                "quarantine_limit",
                task.task_id,
                family,
                difficulty,
                quarantine,
                variant,
                attempt_idx,
            )
            return
        if not novelty_gate(task, seen):
            record_decision(
                "reject",
                "duplicate",
                task.task_id,
                family,
                difficulty,
                quarantine,
                variant,
                attempt_idx,
            )
            return
        seen.add(task.task_id)
        tasks.append(task)
        if quarantine:
            quarantine_counts[family] += 1
        record_decision(
            "accept",
            "novel",
            task.task_id,
            family,
            difficulty,
            quarantine,
            variant,
            attempt_idx,
        )
        last_accepted = (family, difficulty, variant)

    for family in families:
        if len(tasks) >= config.count:
            break
        consider_candidate(family, "easy", 0, attempt)
        attempt += 1

    while len(tasks) < config.count:
        if attempt >= max_attempts:
            raise CurriculumError("curriculum generation exceeded max_attempts")
        if last_accepted is not None and attempt % 5 == 0:
            family, difficulty, variant = last_accepted
        else:
            family = families[rng.randrange(len(families))]
            difficulty = difficulties[rng.randrange(len(difficulties))]
            variant = rng.randrange(config.pool_size)
        consider_candidate(family, difficulty, variant, attempt)
        attempt += 1

    log = {
        "schema_version": "0",
        "seed": config.seed,
        "requested": config.count,
        "accepted": len(tasks),
        "families": list(families),
        "difficulties": list(difficulties),
        "decisions": decisions,
        "quarantine_counts": dict(quarantine_counts),
    }
    return CurriculumBatch(tasks=tasks, log=log)


def novelty_gate(task: Task, seen: set[str]) -> bool:
    if not isinstance(task, Task):
        raise CurriculumError("task must be a Task")
    if not isinstance(seen, set):
        raise CurriculumError("seen must be a set")
    expected_id = _hash_task_spec(_task_spec_for_hash(task))
    if task.task_id != expected_id:
        raise CurriculumError("task_id does not match task spec hash")
    return task.task_id not in seen


def delta_debug(_: Task, __: Dict[str, Any]) -> Task:
    raise CurriculumError(
        "TODO(M1): implement delta-debugging for failing tasks. "
        "Acceptance: minimized tasks reproduce failures under pinned verifiers."
    )


def _hash_task_spec(spec: Dict[str, Any]) -> str:
    if not isinstance(spec, dict):
        raise CurriculumError("task spec must be a dict")
    return governance.sha256_hex(governance.canonical_json_bytes(spec))


def _task_spec_for_hash(task: Task) -> Dict[str, Any]:
    return {
        "kind": task.kind,
        "input": task.input,
        "expected": task.expected,
        "family": task.family,
        "difficulty": task.difficulty,
        "metadata": dict(task.metadata),
    }


def _build_task(family: str, difficulty: str, variant: int, seed: int) -> Task:
    if family not in ("plain", "spaced", "upper", "mixed"):
        raise CurriculumError("unsupported family")
    if difficulty not in ("easy", "medium", "hard"):
        raise CurriculumError("unsupported difficulty")
    if not isinstance(variant, int) or variant < 0:
        raise CurriculumError("variant must be a non-negative int")
    base = f"{family}_{seed}_{variant}"
    if difficulty == "medium":
        base = f"{base}_m"
    elif difficulty == "hard":
        base = f"{base}_h{variant}"

    if family == "plain":
        text = base
    elif family == "spaced":
        text = " ".join(base.split("_"))
    elif family == "upper":
        text = base.upper()
    else:
        text = f"{base}!?"

    if not re.fullmatch(r"[A-Za-z0-9 _!?-]+", text):
        raise CurriculumError("generated input contains invalid characters")

    quarantine = difficulty == "hard" and variant % 7 == 0
    metadata = {
        "schema_version": "0",
        "seed": seed,
        "variant": variant,
        "quarantine": quarantine,
    }
    spec = {
        "kind": "toy.echo",
        "input": text,
        "expected": text,
        "family": family,
        "difficulty": difficulty,
        "metadata": metadata,
    }
    task_id = _hash_task_spec(spec)
    return Task(task_id=task_id, **spec)
