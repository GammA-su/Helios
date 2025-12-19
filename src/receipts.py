from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ReceiptError(RuntimeError):
    pass


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _normalize_hash(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ReceiptError(f"{label} must be a string")
    if value.startswith("sha256:"):
        value = value[len("sha256:") :]
    if not SHA256_RE.match(value):
        raise ReceiptError(f"{label} must be sha256 hex")
    return value


def build_receipt(chain: List[Dict[str, str]]) -> Dict[str, Any]:
    if not isinstance(chain, list) or not chain:
        raise ReceiptError("chain must be a non-empty list")
    normalized: List[Dict[str, str]] = []
    for entry in chain:
        if not isinstance(entry, dict):
            raise ReceiptError("chain entry must be an object")
        label = entry.get("label")
        if not isinstance(label, str) or not label:
            raise ReceiptError("chain entry label must be a non-empty string")
        digest = _normalize_hash(entry.get("hash"), "hash")
        normalized.append({"label": label, "hash": digest})

    receipt_hash = _sha256_hex(_canonical_json_bytes(normalized))
    return {
        "schema_version": "0",
        "chain": normalized,
        "receipt_hash": receipt_hash,
    }


def verify_receipt(receipt: Dict[str, Any]) -> None:
    if receipt.get("schema_version") != "0":
        raise ReceiptError("receipt schema_version mismatch")
    chain = receipt.get("chain")
    if not isinstance(chain, list) or not chain:
        raise ReceiptError("receipt chain missing or empty")
    expected = build_receipt(chain)["receipt_hash"]
    if receipt.get("receipt_hash") != expected:
        raise ReceiptError("receipt hash mismatch")
