from __future__ import annotations

import os
from typing import Any, Dict, List


ALLOWED_FRAMEWORKS = {"CUDA", "NCCL", "PyTorch", "vLLM", "llama.cpp"}


class TrainingError(RuntimeError):
    pass


def _get_gpu_count(config: Dict[str, Any]) -> int:
    if "gpu_count" in config:
        count = config["gpu_count"]
    else:
        env = os.getenv("HELIOS_H200_COUNT")
        if env is None:
            raise TrainingError("gpu_count missing and HELIOS_H200_COUNT not set")
        try:
            count = int(env)
        except ValueError as exc:
            raise TrainingError("HELIOS_H200_COUNT must be an integer") from exc
    if not isinstance(count, int) or count <= 0:
        raise TrainingError("gpu_count must be a positive int")
    return count


def _require_profile(profile: Dict[str, Any], count: int) -> None:
    if profile.get("gpu_name") != "H200 SXM":
        raise TrainingError("gpu_name must be H200 SXM")
    min_count = profile.get("min_count")
    if not isinstance(min_count, int) or min_count < 2:
        raise TrainingError("min_count must be >= 2")
    if count < min_count:
        raise TrainingError("insufficient H200 GPUs")
    frameworks = profile.get("frameworks")
    if not isinstance(frameworks, list) or not frameworks:
        raise TrainingError("frameworks must be a non-empty list")


def _require_stack(config: Dict[str, Any]) -> None:
    stack = config.get("stack")
    if not isinstance(stack, list) or not stack:
        raise TrainingError("stack must be a non-empty list")
    if not set(stack).issubset(ALLOWED_FRAMEWORKS):
        raise TrainingError("stack includes unsupported components")


def train_teacher(config: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise TrainingError("config must be a dict")
    profile = config.get("profile")
    if not isinstance(profile, dict):
        raise TrainingError("profile must be provided")
    if config.get("network_egress") != "deny":
        raise TrainingError("network_egress must be deny")

    count = _get_gpu_count(config)
    _require_profile(profile, count)
    _require_stack(config)

    raise TrainingError(
        "TODO(M8): implement teacher training on H200. "
        "Acceptance: uses >=2 H200, pinned containers, and verified trace receipts only."
    )
