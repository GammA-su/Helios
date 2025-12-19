from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import enforce_runtime
import governance
import registry


class PromoteError(RuntimeError):
    pass


# DEV-ONLY deterministic signing keys. Replace before production use.
_DEV_SEEDS = {
    "signer1": b"\x01" * 32,
    "signer2": b"\x02" * 32,
    "signer3": b"\x03" * 32,
}


def _load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError as exc:
        raise PromoteError(f"missing {label} file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PromoteError(f"invalid {label} JSON: {exc}") from exc


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(governance.canonical_json_bytes(data))


def _dev_keys() -> Dict[str, Tuple[ed25519.Ed25519PrivateKey, str]]:
    keys: Dict[str, Tuple[ed25519.Ed25519PrivateKey, str]] = {}
    for name, seed in _DEV_SEEDS.items():
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        keys[name] = (priv, base64.b64encode(pub).decode("ascii"))
    return keys


def _require_matching_dev_keys(pins: governance.Pins, keys: Dict[str, Tuple[Any, str]]) -> None:
    pubkeys = pins.data["signing"]["pubkeys"]
    for signer, (_, pub_b64) in keys.items():
        if signer not in pubkeys:
            raise PromoteError(f"pins missing pubkey for {signer}")
        if pubkeys[signer] != pub_b64:
            raise PromoteError("pins pubkeys do not match dev keys")


def _derive_expected(
    bundle: Dict[str, Any], run_manifest: Dict[str, Any], pins: governance.Pins, bundle_hash: str
) -> Dict[str, Any]:
    tasks = bundle.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise PromoteError("bundle tasks missing or empty")
    first = tasks[0]
    artifacts = first.get("artifacts", {})
    far_report = artifacts.get("far_report")
    if not isinstance(far_report, str):
        raise PromoteError("bundle far_report hash missing")

    model = run_manifest.get("model", {})
    model_hash = model.get("hash")
    if not isinstance(model_hash, str):
        raise PromoteError("run_manifest model hash missing")

    profile = pins.data["profiles"]["inference_4090"]
    expected = {
        "model_hashes": [f"sha256:{model_hash}"],
        "adapter_hashes": [],
        "eval_hashes": [f"sha256:{bundle_hash}"],
        "far_report_hash": f"sha256:{far_report}",
        "pins_hash": pins.digest,
        "profile": {
            "name": "inference_4090",
            "certified_profile_hash": profile["certified_profile_hash"],
        },
    }
    return expected


def _build_cert(
    expected: Dict[str, Any],
    pins: governance.Pins,
    signers: list[str],
    keys: Dict[str, Tuple[ed25519.Ed25519PrivateKey, str]],
) -> Dict[str, Any]:
    threshold = pins.data["signing"]["threshold"]
    cert = {
        "cert_version": "0",
        "model_hashes": expected["model_hashes"],
        "adapter_hashes": expected["adapter_hashes"],
        "eval_hashes": expected["eval_hashes"],
        "far_report_hash": expected["far_report_hash"],
        "pins_hash": expected["pins_hash"],
        "profile": expected["profile"],
        "signing": {
            "threshold": threshold,
            "signers": signers,
            "signatures": {},
        },
    }
    payload = enforce_runtime._canonical_cert_payload(cert)
    signatures: Dict[str, str] = {}
    for signer in signers:
        priv = keys[signer][0]
        signatures[signer] = base64.b64encode(priv.sign(payload)).decode("ascii")
    cert["signing"]["signatures"] = signatures
    return cert


def issue_promotion(
    bundle_hash: str,
    bundle_dir: Path,
    pins_path: Path,
    registry_path: Path,
    attest_path: Path,
    out_dir: Path,
) -> Tuple[str, str]:
    pins = governance.load_pins(str(pins_path))
    enforce_runtime._verify_hardware_attest(str(attest_path), pins)

    bundle_path = bundle_dir / "objects" / bundle_hash
    bundle = _load_json(bundle_path, "bundle")
    run_manifest_hash = bundle.get("run_manifest")
    if not isinstance(run_manifest_hash, str):
        raise PromoteError("bundle run_manifest hash missing")
    run_manifest = _load_json(bundle_dir / "objects" / run_manifest_hash, "run_manifest")

    keys = _dev_keys()
    _require_matching_dev_keys(pins, keys)

    expected = _derive_expected(bundle, run_manifest, pins, bundle_hash)
    _write_json(out_dir / "expected.json", expected)

    required = pins.data["signing"]["required_signers"]
    threshold = pins.data["signing"]["threshold"]
    if threshold > len(required):
        raise PromoteError("pins signing threshold exceeds signers")
    signers = list(required[:threshold])
    cert = _build_cert(expected, pins, signers, keys)
    _write_json(out_dir / "cert.json", cert)

    cert_hash = governance.sha256_hex(governance.canonical_json_bytes(cert))

    prev_hash = registry.ZERO_HASH
    entries = []
    if registry_path.exists():
        entries = registry.load_registry(str(registry_path))
        registry.verify_chain(entries)
        prev_hash = entries[-1]["entry_hash"]
    entry = registry.build_entry(
        prev_hash,
        cert_hash,
        extra={
            "bundle_hash": bundle_hash,
            "merkle_root": bundle.get("merkle_root"),
        },
    )
    line = governance.canonical_json(entry)
    with registry_path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    return cert_hash, entry["entry_hash"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Helios promotion issuance (dev-only)")
    parser.add_argument("--bundle-hash", required=True, help="bundle manifest hash")
    parser.add_argument(
        "--bundle-dir",
        default="out/proof_bundle",
        help="bundle directory (default: out/proof_bundle)",
    )
    parser.add_argument("--pins", required=True, help="pins.lock.json path")
    parser.add_argument("--registry", required=True, help="registry JSONL path")
    parser.add_argument(
        "--profile-attest",
        required=True,
        help="hardware attestation JSON path",
    )
    parser.add_argument(
        "--out",
        default="out/promotion",
        help="output directory for expected.json and cert.json",
    )
    args = parser.parse_args(argv)

    cert_hash, entry_hash = issue_promotion(
        bundle_hash=args.bundle_hash,
        bundle_dir=Path(args.bundle_dir),
        pins_path=Path(args.pins),
        registry_path=Path(args.registry),
        attest_path=Path(args.profile_attest),
        out_dir=Path(args.out),
    )
    print(f"cert_hash={cert_hash}")
    print(f"registry_entry_hash={entry_hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
