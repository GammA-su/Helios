from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Iterable, List


class ActionType(str, Enum):
    PATCH = "PATCH"
    RUN_TESTS = "RUN_TESTS"
    RUN_FUZZ = "RUN_FUZZ"
    STATIC_CHECK = "STATIC_CHECK"
    PROVE = "PROVE"
    EXTRACT_DATA = "EXTRACT_DATA"
    WRITE_TOOL = "WRITE_TOOL"


ALLOWED_ACTIONS = {action.value for action in ActionType}


@dataclass(frozen=True)
class Action:
    action_type: str
    payload: Dict[str, Any]
    evidence_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type,
            "payload": self.payload,
            "evidence_hash": self.evidence_hash,
        }


def validate_action(action: Dict[str, Any]) -> None:
    if not isinstance(action, dict):
        raise ValueError("action must be a dict")
    action_type = action.get("action_type")
    if action_type not in ALLOWED_ACTIONS:
        raise ValueError(f"unsupported action_type: {action_type!r}")
    payload = action.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    evidence_hash = action.get("evidence_hash")
    if not isinstance(evidence_hash, str) or not evidence_hash:
        raise ValueError("evidence_hash must be a non-empty string")


def validate_trace(actions: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if actions is None:
        raise ValueError("actions must be provided")
    normalized = list(actions)
    if not normalized:
        raise ValueError("actions must not be empty")
    for action in normalized:
        validate_action(action)
    return normalized
