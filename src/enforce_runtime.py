from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict

import governance


def _load_json(path: str, label: str) -> Dict[str, Any]:
    try:
        return json.loads(Path(path).read_bytes())
    except FileNotFoundError:
        governance.fail_closed(f"missing {label} file: {path}")
    except json.JSONDecodeError as exc:
        governance.fail_closed(f"invalid {label} JSON: {exc}")


def _require_keys(obj: Dict[str, Any], keys: list[str], label: str) -> None:
    for key in keys:
        if key not in obj:
            governance.fail_closed(f"missing {label}.{key}")


def _canonical_cert_payload(cert: Dict[str, Any]) -> bytes:
    payload = dict(cert)
    signing = dict(payload.get("signing", {}))
    signing.pop("signatures", None)
    payload["signing"] = signing
    return governance.canonical_json_bytes(payload)


def _verify_signatures(cert: Dict[str, Any], pins: governance.Pins) -> None:
    _require_keys(cert, ["signing"], "cert")
    signing = cert["signing"]
    _require_keys(signing, ["threshold", "signers", "signatures"], "cert.signing")

    required = pins.data["signing"]["required_signers"]
    threshold = pins.data["signing"]["threshold"]
    if signing["threshold"] != threshold:
        governance.fail_closed("cert signing threshold mismatch")

    signers = signing["signers"]
    signatures = signing["signatures"]
    if not isinstance(signers, list) or not signers:
        governance.fail_closed("cert.signing.signers must be a non-empty list")
    if not isinstance(signatures, dict) or not signatures:
        governance.fail_closed("cert.signing.signatures must be a non-empty object")

    for signer in signers:
        if signer not in required:
            governance.fail_closed(f"cert signer not allowlisted: {signer}")

    if len(signatures) < threshold:
        governance.fail_closed("cert has insufficient signatures")

    payload = _canonical_cert_payload(cert)
    for signer in signers:
        provided = signatures.get(signer)
        if not isinstance(provided, str):
            governance.fail_closed(f"missing signature for {signer}")
        expected = "sha256:" + governance.sha256_hex(payload + signer.encode("utf-8"))
        if provided != expected:
            governance.fail_closed(f"invalid signature for {signer}")

    # TODO(M10): replace placeholder signature check with real multi-sig crypto.
    # Acceptance: verify 2-of-3 signatures against pinned pubkeys and fail on mismatch.


def _verify_hardware_attest(attest_path: str, pins: governance.Pins) -> None:
    attest = _load_json(attest_path, "hardware_attest")
    _require_keys(attest, ["gpu_name", "vram_gb", "count", "profile_hash"], "attest")

    profile = pins.data["profiles"]["inference_4090"]
    if attest["gpu_name"] != profile["gpu_name"]:
        governance.fail_closed("hardware gpu_name mismatch")
    if attest["vram_gb"] != profile["vram_gb"]:
        governance.fail_closed("hardware vram_gb mismatch")
    if attest["count"] != 1:
        governance.fail_closed("hardware count must be 1")
    if attest["profile_hash"] != profile["certified_profile_hash"]:
        governance.fail_closed("hardware profile_hash mismatch")

    # TODO(M10): replace attestation file with measured runtime profile.
    # Acceptance: verify GPU identity and perf metrics from trusted probe.


def _verify_cert_matches_expected(
    cert: Dict[str, Any], expected: Dict[str, Any], pins: governance.Pins
) -> None:
    _require_keys(
        cert,
        [
            "cert_version",
            "model_hashes",
            "adapter_hashes",
            "eval_hashes",
            "far_report_hash",
            "pins_hash",
            "profile",
        ],
        "cert",
    )
    if cert["cert_version"] != "0":
        governance.fail_closed("cert_version must be '0'")

    _require_keys(
        expected,
        [
            "model_hashes",
            "adapter_hashes",
            "eval_hashes",
            "far_report_hash",
            "pins_hash",
            "profile",
        ],
        "expected",
    )

    if cert["pins_hash"] != pins.digest:
        governance.fail_closed("cert pins_hash does not match pins.lock.json")

    for key in [
        "model_hashes",
        "adapter_hashes",
        "eval_hashes",
        "far_report_hash",
        "pins_hash",
        "profile",
    ]:
        if cert[key] != expected[key]:
            governance.fail_closed(f"cert field mismatch: {key}")

    profile = cert["profile"]
    _require_keys(
        profile,
        ["name", "certified_profile_hash"],
        "cert.profile",
    )
    pins_profile = pins.data["profiles"]["inference_4090"]
    if profile["name"] != "inference_4090":
        governance.fail_closed("cert profile name must be inference_4090")
    if profile["certified_profile_hash"] != pins_profile["certified_profile_hash"]:
        governance.fail_closed("cert profile hash mismatch")


def verify_or_die(
    cert_path: str, pins_path: str, expected_path: str, attest_path: str
) -> None:
    pins = governance.load_pins(pins_path)
    expected = _load_json(expected_path, "expected")
    cert = _load_json(cert_path, "cert")

    _verify_cert_matches_expected(cert, expected, pins)
    _verify_signatures(cert, pins)
    _verify_hardware_attest(attest_path, pins)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Helios runtime enforcement")
    parser.add_argument("--cert", required=True, help="promotion cert path")
    parser.add_argument("--pins", required=True, help="pins.lock.json path")
    parser.add_argument(
        "--expected", required=True, help="expected hashes/profile JSON path"
    )
    parser.add_argument(
        "--hardware-attest",
        required=True,
        help="hardware attestation JSON path",
    )
    args = parser.parse_args(argv)

    verify_or_die(args.cert, args.pins, args.expected, args.hardware_attest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
