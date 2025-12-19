from __future__ import annotations

from dataclasses import dataclass
import base64
import binascii
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable


SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class GovernanceError(RuntimeError):
    pass


def fail_closed(message: str) -> None:
    raise GovernanceError(message)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical_json_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Pins:
    data: Dict[str, Any]
    digest: str


def load_pins(path: str) -> Pins:
    raw = Path(path).read_bytes()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        fail_closed(f"pins.lock.json is not valid JSON: {exc}")
    _validate_pins(data)
    digest = sha256_hex(canonical_json_bytes(data))
    return Pins(data=data, digest=digest)


def verify_uv_lock_hash(pins: Pins, uv_lock_path: str) -> None:
    expected = pins.data["uv_lock_hash"]
    actual = "sha256:" + sha256_hex(Path(uv_lock_path).read_bytes())
    if actual != expected:
        fail_closed(
            "uv.lock hash mismatch: expected {expected}, got {actual}".format(
                expected=expected, actual=actual
            )
        )
    legacy = pins.data.get("deps", {}).get("uv_lock_sha256")
    if legacy is not None and legacy != expected:
        fail_closed("pins.deps.uv_lock_sha256 must match pins.uv_lock_hash")


def require_no_network(pins: Pins) -> None:
    if pins.data.get("network_egress") is not False:
        fail_closed("network_egress must be false")


def require_tool_allowlisted(pins: Pins, tool_name: str) -> None:
    allowlist = pins.data.get("allowlisted_tools")
    if tool_name not in allowlist:
        fail_closed(f"tool not allowlisted: {tool_name}")


def check_far_budget(far_report: Dict[str, Any], pins: Pins) -> None:
    budget = pins.data["far_budget"]
    max_far = budget["max_far"]
    max_upper = budget["max_far_upper_ci"]
    far = far_report.get("far")
    far_upper = far_report.get("far_upper_ci")
    if far is None or far_upper is None:
        fail_closed("far_report missing far or far_upper_ci")
    if far > max_far or far_upper > max_upper:
        fail_closed(
            "FAR budget exceeded: far={far} upper={upper}".format(
                far=far, upper=far_upper
            )
        )


def verify_git_commit_stub() -> None:
    raise NotImplementedError(
        "TODO(M0): verify pins git.commit matches repo HEAD. "
        "Acceptance: fail if repo is dirty or commit hash mismatch."
    )


def verify_container_digests_stub() -> None:
    raise NotImplementedError(
        "TODO(M0): verify pinned container digests match local images. "
        "Acceptance: pull by digest only and fail on mismatch."
    )


def _validate_pins(data: Dict[str, Any]) -> None:
    _require_keys(
        data,
        [
            "schema_version",
            "uv_lock_hash",
            "deps",
            "git",
            "containers",
            "allowlisted_tools",
            "network_egress",
            "profiles",
            "signing",
            "far_budget",
        ],
        context="pins",
    )
    if data["schema_version"] != "0":
        fail_closed("pins.schema_version must be '0'")
    if data["network_egress"] is not False:
        fail_closed("pins.network_egress must be false")
    allowlisted = data["allowlisted_tools"]
    if not isinstance(allowlisted, list) or not allowlisted:
        fail_closed("pins.allowlisted_tools must be a non-empty list")
    if not all(isinstance(tool, str) and tool for tool in allowlisted):
        fail_closed("pins.allowlisted_tools must contain non-empty strings")

    deps = data["deps"]
    _require_keys(deps, ["uv_lock_sha256"], context="pins.deps")
    _require_sha256_prefixed(deps["uv_lock_sha256"], "pins.deps.uv_lock_sha256")
    _require_sha256_prefixed(data["uv_lock_hash"], "pins.uv_lock_hash")

    git = data["git"]
    _require_keys(git, ["repo", "commit"], context="pins.git")
    _require_non_empty_str(git["repo"], "pins.git.repo")
    _require_non_empty_str(git["commit"], "pins.git.commit")
    if not GIT_COMMIT_RE.match(git["commit"]):
        fail_closed("pins.git.commit must be a 40-char lowercase hex hash")

    containers = data["containers"]
    if not isinstance(containers, dict) or not containers:
        fail_closed("pins.containers must be a non-empty object")
    for name, container in containers.items():
        _require_keys(container, ["image", "digest"], context=f"pins.containers.{name}")
        _require_non_empty_str(container["image"], f"pins.containers.{name}.image")
        _require_sha256_prefixed(container["digest"], f"pins.containers.{name}.digest")

    profiles = data["profiles"]
    _require_keys(
        profiles, ["inference_4090", "learning_h200"], context="pins.profiles"
    )
    inference = profiles["inference_4090"]
    _require_keys(
        inference,
        ["gpu_name", "vram_gb", "certified_profile_hash"],
        context="pins.profiles.inference_4090",
    )
    _require_non_empty_str(inference["gpu_name"], "pins.profiles.inference_4090.gpu_name")
    if inference["vram_gb"] != 24:
        fail_closed("pins.profiles.inference_4090.vram_gb must be 24")
    _require_sha256_prefixed(
        inference["certified_profile_hash"],
        "pins.profiles.inference_4090.certified_profile_hash",
    )

    learning = profiles["learning_h200"]
    _require_keys(
        learning,
        ["gpu_name", "min_count", "frameworks"],
        context="pins.profiles.learning_h200",
    )
    _require_non_empty_str(learning["gpu_name"], "pins.profiles.learning_h200.gpu_name")
    if learning["min_count"] < 2:
        fail_closed("pins.profiles.learning_h200.min_count must be >= 2")
    if not isinstance(learning["frameworks"], list) or not learning["frameworks"]:
        fail_closed("pins.profiles.learning_h200.frameworks must be a non-empty list")

    signing = data["signing"]
    _require_keys(
        signing, ["required_signers", "threshold", "pubkeys"], context="pins.signing"
    )
    signers = signing["required_signers"]
    if not isinstance(signers, list) or not signers:
        fail_closed("pins.signing.required_signers must be a non-empty list")
    if not all(isinstance(signer, str) and signer for signer in signers):
        fail_closed("pins.signing.required_signers must contain non-empty strings")
    threshold = signing["threshold"]
    if not isinstance(threshold, int) or threshold <= 0:
        fail_closed("pins.signing.threshold must be a positive int")
    if threshold > len(signers):
        fail_closed("pins.signing.threshold exceeds required_signers count")
    pubkeys = signing["pubkeys"]
    if not isinstance(pubkeys, dict) or not pubkeys:
        fail_closed("pins.signing.pubkeys must be a non-empty object")
    for signer in signers:
        if signer not in pubkeys:
            fail_closed(f"pins.signing.pubkeys missing key for signer: {signer}")
        _require_ed25519_pubkey(pubkeys[signer], f"pins.signing.pubkeys.{signer}")

    far_budget = data["far_budget"]
    _require_keys(
        far_budget, ["max_far", "max_far_upper_ci"], context="pins.far_budget"
    )
    _require_number(far_budget["max_far"], "pins.far_budget.max_far")
    _require_number(far_budget["max_far_upper_ci"], "pins.far_budget.max_far_upper_ci")


def _require_keys(container: Dict[str, Any], keys: Iterable[str], context: str) -> None:
    if not isinstance(container, dict):
        fail_closed(f"{context} must be an object")
    for key in keys:
        if key not in container:
            fail_closed(f"missing {context}.{key}")


def _require_sha256_prefixed(value: str, context: str) -> None:
    if not isinstance(value, str) or not SHA256_PREFIX_RE.match(value):
        fail_closed(f"{context} must be a sha256:... hex string")


def _require_non_empty_str(value: Any, context: str) -> None:
    if not isinstance(value, str) or not value:
        fail_closed(f"{context} must be a non-empty string")


def _require_number(value: Any, context: str) -> None:
    if not isinstance(value, (int, float)):
        fail_closed(f"{context} must be a number")


def _require_ed25519_pubkey(value: Any, context: str) -> None:
    if not isinstance(value, str) or not value:
        fail_closed(f"{context} must be a non-empty string")
    try:
        decoded = base64.b64decode(value, validate=True)
    except binascii.Error:
        fail_closed(f"{context} must be base64")
    if len(decoded) != 32:
        fail_closed(f"{context} must decode to 32 bytes")
