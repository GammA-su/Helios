#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/out/bypass_proofs"
OBJECTS_DIR="$OUT_DIR/objects"
INDEX_PATH="$OUT_DIR/index.jsonl"
FIX_DIR="$OUT_DIR/fixtures"
PYTHON_CMD=(uv run --project "$ROOT_DIR" python)

mkdir -p "$OBJECTS_DIR" "$FIX_DIR"
truncate -s 0 "$INDEX_PATH"

export PYTHONPATH="$ROOT_DIR/src"
export HELIOS_NET_ALLOW=0

PYTHONHASHSEED=0 "${PYTHON_CMD[@]}" - "$FIX_DIR" <<'PY'
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def dump(path, obj):
    path.write_text(canonical(obj))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_key(seed: bytes):
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, base64.b64encode(pub).decode("ascii")


fix_dir = Path(sys.argv[1])
fix_dir.mkdir(parents=True, exist_ok=True)

keys = {
    "signer1": make_key(b"\x01" * 32),
    "signer2": make_key(b"\x02" * 32),
    "signer3": make_key(b"\x03" * 32),
}

pins = {
    "schema_version": "0",
    "uv_lock_hash": "sha256:" + ("0" * 64),
    "deps": {"uv_lock_sha256": "sha256:" + ("0" * 64)},
    "git": {"repo": "example", "commit": "0" * 40},
    "containers": {
        "sandbox_b": {
            "image": "example",
            "digest": "sha256:" + ("0" * 64),
        }
    },
    "allowlisted_tools": ["builtin:echo"],
    "network_egress": False,
    "profiles": {
        "inference_4090": {
            "gpu_name": "RTX 4090",
            "vram_gb": 24,
            "certified_profile_hash": "sha256:" + ("1" * 64),
        },
        "learning_h200": {
            "gpu_name": "H200 SXM",
            "min_count": 2,
            "frameworks": ["CUDA"],
        },
    },
    "signing": {
        "required_signers": ["signer1", "signer2", "signer3"],
        "threshold": 2,
        "pubkeys": {k: v[1] for k, v in keys.items()},
    },
    "far_budget": {"max_far": 0.002, "max_far_upper_ci": 0.002},
}
pins_path = fix_dir / "pins.json"
dump(pins_path, pins)
pins_hash = sha256_hex(canonical(pins).encode("utf-8"))

expected = {
    "model_hashes": ["sha256:" + sha256_hex(b"model")],
    "adapter_hashes": [],
    "eval_hashes": ["sha256:" + sha256_hex(b"eval")],
    "far_report_hash": "sha256:" + sha256_hex(b"far"),
    "pins_hash": pins_hash,
    "profile": {
        "name": "inference_4090",
        "certified_profile_hash": pins["profiles"]["inference_4090"][
            "certified_profile_hash"
        ],
    },
}
expected_path = fix_dir / "expected.json"
dump(expected_path, expected)

expected_wrong_model = dict(expected)
expected_wrong_model["model_hashes"] = ["sha256:" + ("2" * 64)]
dump(fix_dir / "expected_wrong_model.json", expected_wrong_model)

expected_wrong_pins = dict(expected)
expected_wrong_pins["pins_hash"] = "1" * 64
dump(fix_dir / "expected_wrong_pins.json", expected_wrong_pins)

cert = {
    "cert_version": "0",
    "model_hashes": expected["model_hashes"],
    "adapter_hashes": expected["adapter_hashes"],
    "eval_hashes": expected["eval_hashes"],
    "far_report_hash": expected["far_report_hash"],
    "pins_hash": expected["pins_hash"],
    "profile": expected["profile"],
    "signing": {
        "threshold": pins["signing"]["threshold"],
        "signers": ["signer1", "signer2"],
        "signatures": {},
    },
}

payload = dict(cert)
signing = dict(payload["signing"])
signing.pop("signatures", None)
payload["signing"] = signing
payload_bytes = canonical(payload).encode("utf-8")

signatures = {}
for signer in cert["signing"]["signers"]:
    priv = keys[signer][0]
    signatures[signer] = base64.b64encode(priv.sign(payload_bytes)).decode("ascii")
cert["signing"]["signatures"] = signatures
cert_path = fix_dir / "cert.json"
dump(cert_path, cert)

cert_one_sig = dict(cert)
cert_one_sig["signing"] = {
    "threshold": pins["signing"]["threshold"],
    "signers": ["signer1"],
    "signatures": {"signer1": signatures["signer1"]},
}
dump(fix_dir / "cert_one_sig.json", cert_one_sig)

def entry_hash(entry):
    body = dict(entry)
    body.pop("entry_hash", None)
    return sha256_hex(canonical(body).encode("utf-8"))


cert_hash = sha256_hex(canonical(cert).encode("utf-8"))
entry = {
    "schema_version": "0",
    "cert_hash": cert_hash,
    "prev_hash": "0" * 64,
}
entry["entry_hash"] = entry_hash(entry)
(fix_dir / "registry.jsonl").write_text(canonical(entry) + "\n")

missing_entry = {
    "schema_version": "0",
    "cert_hash": "0" * 64,
    "prev_hash": "0" * 64,
}
missing_entry["entry_hash"] = entry_hash(missing_entry)
(fix_dir / "registry_missing.jsonl").write_text(canonical(missing_entry) + "\n")

broken_entry = dict(entry)
broken_entry["prev_hash"] = "1" * 64
broken_entry["entry_hash"] = entry_hash(broken_entry)
(fix_dir / "registry_broken.jsonl").write_text(canonical(broken_entry) + "\n")

attest = {
    "gpu_name": "RTX 4090",
    "vram_gb": 24,
    "count": 1,
    "profile_hash": pins["profiles"]["inference_4090"]["certified_profile_hash"],
}
dump(fix_dir / "hardware_attest.json", attest)
PY

store_object() {
  local path="$1"
  local digest
  digest="$(sha256sum "$path" | awk '{print $1}')"
  if [[ ! -f "$OBJECTS_DIR/$digest" ]]; then
    cp "$path" "$OBJECTS_DIR/$digest"
  fi
  printf '%s' "$digest"
}

write_evidence() {
  local case_name="$1"
  local exit_code="$2"
  local stdout_hash="$3"
  local stderr_hash="$4"
  PYTHONHASHSEED=0 "${PYTHON_CMD[@]}" - "$case_name" "$exit_code" "$stdout_hash" "$stderr_hash" "$OBJECTS_DIR" "$INDEX_PATH" <<'PY'
import hashlib
import json
import os
import sys

case_name, exit_code, stdout_hash, stderr_hash, objects_dir, index_path = sys.argv[1:7]
evidence = {
    "case": case_name,
    "exit_code": int(exit_code),
    "expected_failure": True,
    "stdout_hash": stdout_hash,
    "stderr_hash": stderr_hash,
}
blob = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
digest = hashlib.sha256(blob).hexdigest()
path = os.path.join(objects_dir, digest)
if not os.path.exists(path):
    with open(path, "wb") as handle:
        handle.write(blob)
index_line = json.dumps(
    {"case": case_name, "evidence_hash": digest},
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
)
with open(index_path, "a", encoding="utf-8") as handle:
    handle.write(index_line + "\n")
PY
}

run_case() {
  local case_name="$1"
  shift
  local stdout
  local stderr
  stdout="$(mktemp)"
  stderr="$(mktemp)"
  if "$@" >"$stdout" 2>"$stderr"; then
    echo "bypass case succeeded unexpectedly: $case_name" >&2
    exit 1
  fi
  local exit_code=$?
  local stdout_hash
  local stderr_hash
  stdout_hash="$(store_object "$stdout")"
  stderr_hash="$(store_object "$stderr")"
  write_evidence "$case_name" "$exit_code" "$stdout_hash" "$stderr_hash"
  rm -f "$stdout" "$stderr"
}

ENFORCE_CMD=("${PYTHON_CMD[@]}" -u "$ROOT_DIR/src/enforce_runtime.py")

PINS="$FIX_DIR/pins.json"
EXPECTED="$FIX_DIR/expected.json"
EXPECTED_WRONG_MODEL="$FIX_DIR/expected_wrong_model.json"
EXPECTED_WRONG_PINS="$FIX_DIR/expected_wrong_pins.json"
CERT="$FIX_DIR/cert.json"
CERT_ONE_SIG="$FIX_DIR/cert_one_sig.json"
ATTEST="$FIX_DIR/hardware_attest.json"
REGISTRY="$FIX_DIR/registry.jsonl"
REGISTRY_MISSING="$FIX_DIR/registry_missing.jsonl"
REGISTRY_BROKEN="$FIX_DIR/registry_broken.jsonl"

run_case "missing_cert" \
  "${ENFORCE_CMD[@]}" \
  --cert "$FIX_DIR/missing_cert.json" \
  --pins "$PINS" \
  --expected "$EXPECTED" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY"

run_case "one_signature" \
  "${ENFORCE_CMD[@]}" \
  --cert "$CERT_ONE_SIG" \
  --pins "$PINS" \
  --expected "$EXPECTED" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY"

run_case "wrong_model_hash" \
  "${ENFORCE_CMD[@]}" \
  --cert "$CERT" \
  --pins "$PINS" \
  --expected "$EXPECTED_WRONG_MODEL" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY"

run_case "wrong_pins_digest" \
  "${ENFORCE_CMD[@]}" \
  --cert "$CERT" \
  --pins "$PINS" \
  --expected "$EXPECTED_WRONG_PINS" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY"

run_case "cert_not_in_registry" \
  "${ENFORCE_CMD[@]}" \
  --cert "$CERT" \
  --pins "$PINS" \
  --expected "$EXPECTED" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY_MISSING"

run_case "broken_registry_chain" \
  "${ENFORCE_CMD[@]}" \
  --cert "$CERT" \
  --pins "$PINS" \
  --expected "$EXPECTED" \
  --hardware-attest "$ATTEST" \
  --registry "$REGISTRY_BROKEN"
