from __future__ import annotations

from typing import Any, Dict


class DistillError(RuntimeError):
    pass


def _require_profile(profile: Dict[str, Any]) -> None:
    if profile.get("gpu_name") != "RTX 4090":
        raise DistillError("gpu_name must be RTX 4090")
    if profile.get("vram_gb") != 24:
        raise DistillError("vram_gb must be 24")
    if "certified_profile_hash" not in profile:
        raise DistillError("certified_profile_hash required")


def distill_student(config: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise DistillError("config must be a dict")
    profile = config.get("profile")
    if not isinstance(profile, dict):
        raise DistillError("profile must be provided")
    if config.get("network_egress") != "deny":
        raise DistillError("network_egress must be deny")
    _require_profile(profile)

    raise DistillError(
        "TODO(M8): implement student distillation. "
        "Acceptance: distillation uses verified traces and passes 4090 SLO gates."
    )
