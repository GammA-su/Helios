from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class AdapterError(RuntimeError):
    pass


@dataclass(frozen=True)
class AdapterSpec:
    adapter_id: str
    adapter_type: str
    sha256: str


def _normalize_hash(value: str) -> str:
    if value.startswith("sha256:"):
        value = value[len("sha256:") :]
    if not SHA256_RE.match(value):
        raise AdapterError("adapter sha256 must be a hex digest")
    return value


def validate_adapter_spec(spec: AdapterSpec) -> None:
    if not spec.adapter_id:
        raise AdapterError("adapter_id required")
    if not spec.adapter_type:
        raise AdapterError("adapter_type required")
    _normalize_hash(spec.sha256)


def load_adapter(_: AdapterSpec) -> Dict[str, Any]:
    raise AdapterError(
        "TODO(M8): implement adapter loading with hash verification. "
        "Acceptance: adapter hash matches registry and loads from content-addressed store."
    )
