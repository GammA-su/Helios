from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

import governance


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ZERO_HASH = "0" * 64


class RegistryError(RuntimeError):
    pass


def _require_hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.match(value):
        raise RegistryError(f"{label} must be 64-char hex")
    return value


def _entry_payload(entry: Dict[str, Any]) -> Dict[str, Any]:
    payload = dict(entry)
    payload.pop("entry_hash", None)
    return payload


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    payload = _entry_payload(entry)
    return governance.sha256_hex(governance.canonical_json_bytes(payload))


def build_entry(prev_hash: str, cert_hash: str, extra: Dict[str, Any] | None = None) -> Dict[str, Any]:
    entry = {
        "schema_version": "0",
        "cert_hash": _require_hash(cert_hash, "cert_hash"),
        "prev_hash": _require_hash(prev_hash, "prev_hash"),
    }
    if extra:
        entry.update(extra)
    entry_hash = compute_entry_hash(entry)
    entry["entry_hash"] = entry_hash
    return entry


def load_registry(path: str) -> List[Dict[str, Any]]:
    try:
        text = Path(path).read_text()
    except FileNotFoundError as exc:
        raise RegistryError(f"registry file missing: {path}") from exc

    lines = text.splitlines()
    if not lines:
        raise RegistryError("registry must not be empty")

    entries: List[Dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        if not line:
            raise RegistryError(f"registry line {idx} is empty")
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RegistryError(f"registry line {idx} is invalid JSON") from exc
        if not isinstance(entry, dict):
            raise RegistryError(f"registry line {idx} must be an object")
        canonical = governance.canonical_json(entry)
        if canonical != line:
            raise RegistryError(f"registry line {idx} must be canonical JSON")
        entries.append(entry)

    return entries


def verify_chain(entries: List[Dict[str, Any]]) -> None:
    prev = ZERO_HASH
    for idx, entry in enumerate(entries, start=1):
        if entry.get("schema_version") != "0":
            raise RegistryError(f"registry entry {idx} schema_version mismatch")
        cert_hash = _require_hash(entry.get("cert_hash"), f"entry {idx} cert_hash")
        prev_hash = _require_hash(entry.get("prev_hash"), f"entry {idx} prev_hash")
        entry_hash = _require_hash(entry.get("entry_hash"), f"entry {idx} entry_hash")
        if prev_hash != prev:
            raise RegistryError(f"registry entry {idx} prev_hash mismatch")
        expected_hash = compute_entry_hash(entry)
        if entry_hash != expected_hash:
            raise RegistryError(f"registry entry {idx} entry_hash mismatch")
        prev = entry_hash


def contains_cert(entries: List[Dict[str, Any]], cert_hash: str) -> bool:
    target = _require_hash(cert_hash, "cert_hash")
    return any(entry.get("cert_hash") == target for entry in entries)


def load_and_verify(path: str, cert_hash: str) -> None:
    entries = load_registry(path)
    verify_chain(entries)
    if not contains_cert(entries, cert_hash):
        raise RegistryError("cert not found in registry")
