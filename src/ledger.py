from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ZERO_HASH = "0" * 64


class LedgerError(RuntimeError):
    pass


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _normalize_hash(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise LedgerError(f"{label} must be a string")
    if value.startswith("sha256:"):
        value = value[len("sha256:") :]
    if not SHA256_RE.match(value):
        raise LedgerError(f"{label} must be sha256 hex")
    return value


def build_entry(prev_hash: str | None, receipt_hash: str) -> Dict[str, str]:
    prev = ZERO_HASH if prev_hash is None else _normalize_hash(prev_hash, "prev_hash")
    receipt = _normalize_hash(receipt_hash, "receipt_hash")
    body = {"prev": prev, "receipt": receipt}
    entry_hash = _sha256_hex(_canonical_json_bytes(body))
    return {"prev": prev, "receipt": receipt, "entry_hash": entry_hash}


def append_entry(entries: List[Dict[str, str]], receipt_hash: str) -> Dict[str, Any]:
    if not isinstance(entries, list):
        raise LedgerError("entries must be a list")
    prev = entries[-1]["entry_hash"] if entries else None
    entry = build_entry(prev, receipt_hash)
    new_entries = list(entries) + [entry]
    receipts = [item.get("receipt") for item in new_entries]
    merkle_root = compute_merkle_root(receipts)
    ledger_hash = _sha256_hex(_canonical_json_bytes(new_entries))
    return {
        "schema_version": "0",
        "entries": new_entries,
        "ledger_hash": ledger_hash,
        "merkle_root": merkle_root,
    }


def verify_ledger(ledger: Dict[str, Any]) -> None:
    if ledger.get("schema_version") != "0":
        raise LedgerError("ledger schema_version mismatch")
    entries = ledger.get("entries")
    if not isinstance(entries, list):
        raise LedgerError("ledger entries must be a list")
    if "merkle_root" not in ledger:
        raise LedgerError("ledger merkle_root missing")
    prev = None
    for entry in entries:
        if not isinstance(entry, dict):
            raise LedgerError("ledger entry must be an object")
        expected = build_entry(prev, entry.get("receipt")).get("entry_hash")
        if entry.get("entry_hash") != expected:
            raise LedgerError("ledger entry hash mismatch")
        prev = entry.get("entry_hash")
    expected_ledger_hash = _sha256_hex(_canonical_json_bytes(entries))
    if ledger.get("ledger_hash") != expected_ledger_hash:
        raise LedgerError("ledger hash mismatch")
    expected_root = compute_merkle_root([entry.get("receipt") for entry in entries])
    if ledger.get("merkle_root") != expected_root:
        raise LedgerError("ledger merkle_root mismatch")

def compute_merkle_root(receipt_hashes: List[str]) -> str:
    if not isinstance(receipt_hashes, list) or not receipt_hashes:
        raise LedgerError("receipt hashes must be a non-empty list")
    level = [_normalize_hash(h, "receipt_hash") for h in receipt_hashes]
    while len(level) > 1:
        next_level = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
    return level[0]


def build_inclusion_proof(
    receipt_hashes: List[str], target_hash: str
) -> List[Dict[str, str]]:
    if not isinstance(receipt_hashes, list) or not receipt_hashes:
        raise LedgerError("receipt hashes must be a non-empty list")
    normalized = [_normalize_hash(h, "receipt_hash") for h in receipt_hashes]
    target = _normalize_hash(target_hash, "target_hash")
    indices = [idx for idx, value in enumerate(normalized) if value == target]
    if len(indices) != 1:
        raise LedgerError("target hash must appear exactly once")
    idx = indices[0]
    proof: List[Dict[str, str]] = []
    level = list(normalized)
    while len(level) > 1:
        if idx % 2 == 0:
            sibling_idx = idx + 1 if idx + 1 < len(level) else idx
            sibling = level[sibling_idx]
            position = "right"
        else:
            sibling_idx = idx - 1
            sibling = level[sibling_idx]
            position = "left"
        proof.append({"position": position, "hash": sibling})
        next_level = []
        for offset in range(0, len(level), 2):
            left = level[offset]
            right = level[offset + 1] if offset + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
        idx //= 2
    return proof


def verify_inclusion_proof(
    leaf_hash: str, proof: List[Dict[str, str]], merkle_root: str
) -> None:
    current = _normalize_hash(leaf_hash, "leaf_hash")
    if not isinstance(proof, list):
        raise LedgerError("proof must be a list")
    for step in proof:
        if not isinstance(step, dict):
            raise LedgerError("proof step must be an object")
        position = step.get("position")
        sibling = _normalize_hash(step.get("hash"), "proof hash")
        if position == "right":
            current = _hash_pair(current, sibling)
        elif position == "left":
            current = _hash_pair(sibling, current)
        else:
            raise LedgerError("proof position must be left or right")
    root = _normalize_hash(merkle_root, "merkle_root")
    if current != root:
        raise LedgerError("merkle proof verification failed")


def _hash_pair(left: str, right: str) -> str:
    try:
        left_bytes = bytes.fromhex(left)
        right_bytes = bytes.fromhex(right)
    except ValueError as exc:
        raise LedgerError("hash must be hex") from exc
    return _sha256_hex(left_bytes + right_bytes)
