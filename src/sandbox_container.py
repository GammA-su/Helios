from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Sequence

import governance


class SandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class ContainerConfig:
    image: str
    image_digest: str
    allowlist: tuple[str, ...] = ()
    network_egress: str = "deny"
    cpu_ms_limit: int = 0
    mem_mb_limit: int = 0


def _enforce_no_network(network_egress: str) -> None:
    if network_egress != "deny":
        raise SandboxError("network egress forbidden in container lane")
    env = os.getenv("HELIOS_NET_ALLOW", "0").strip().lower()
    if env not in ("0", "false", "no", "deny", ""):
        raise SandboxError("network egress forbidden; HELIOS_NET_ALLOW must be 0")


def _validate_digest(digest: str) -> None:
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise SandboxError("image_digest must be a pinned sha256 digest")


def _validate_image(image: str) -> None:
    if not isinstance(image, str) or not image.strip():
        raise SandboxError("image must be a non-empty string")


class ContainerRunner:
    def __init__(self, config: ContainerConfig) -> None:
        _validate_image(config.image)
        _validate_digest(config.image_digest)
        self.config = config

    def run(
        self,
        tool: str,
        args: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
        stdin: bytes | None = None,
    ) -> Dict[str, Any]:
        _enforce_no_network(self.config.network_egress)
        if not isinstance(tool, str) or not tool:
            raise SandboxError("tool must be a non-empty string")
        if not tool.startswith("container:"):
            raise SandboxError("container lane requires tool prefix container:")
        if tool not in self.config.allowlist:
            raise SandboxError("tool not allowlisted")
        if args is not None and not isinstance(args, (list, tuple)):
            raise SandboxError("args must be a sequence")
        if env is not None and not isinstance(env, dict):
            raise SandboxError("env must be a mapping")
        if stdin is not None and not isinstance(stdin, (bytes, bytearray)):
            raise SandboxError("stdin must be bytes")
        args_list = _normalize_args(args)
        env_map = _normalize_env(env)
        entrypoint = tool.split(":", 1)[1]
        if not entrypoint:
            raise SandboxError("container tool entrypoint is empty")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", entrypoint):
            raise SandboxError("container tool entrypoint has invalid characters")

        caps = _caps_for_config(self.config)
        stdin_bytes = bytes(stdin) if stdin is not None else b""
        image_ref = _image_ref(self.config.image, self.config.image_digest)
        run_id = _run_id(
            tool=tool,
            args=args_list,
            env=env_map,
            stdin_bytes=stdin_bytes,
            stdin_present=stdin is not None,
            image_ref=image_ref,
        )

        workspace = _prepare_workspace(run_id)
        snapshot_before = _snapshot_fs(workspace)

        runtime = _select_runtime()
        timeout_prefix = _timeout_prefix(caps["wall_ms_limit"])
        cmd = _build_command(
            runtime,
            image_ref,
            entrypoint,
            args_list,
            env_map,
            workspace,
            caps,
            timeout_prefix,
        )

        cpu_ms = 0
        max_rss_mb = 0
        usage_before = _get_child_usage()
        result = subprocess.run(
            cmd,
            input=stdin_bytes if stdin is not None else None,
            capture_output=True,
            check=False,
        )
        usage_after = _get_child_usage()
        cpu_ms = _usage_cpu_ms(usage_before, usage_after)
        max_rss_mb = _usage_max_rss_mb(usage_before, usage_after)

        try:
            stdout = result.stdout.decode("utf-8")
            stderr = result.stderr.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError(f"container output was not utf-8: {exc}") from exc

        fs_diff = _build_fs_diff(snapshot_before, workspace, run_id)
        fs_diff_hash = governance.sha256_hex(governance.canonical_json_bytes(fs_diff))

        return {
            "schema_version": "0",
            "run_id": run_id,
            "tool": tool,
            "args": list(args_list),
            "image_digest": self.config.image_digest,
            "status": result.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "cpu_ms": cpu_ms,
            "max_rss_mb": max_rss_mb,
            "caps": caps,
            "fs_diff": fs_diff,
            "fs_diff_hash": fs_diff_hash,
        }


def _normalize_args(args: Sequence[str] | None) -> list[str]:
    if args is None:
        return []
    args_list: list[str] = []
    for arg in args:
        if not isinstance(arg, str):
            raise SandboxError("args must contain strings")
        args_list.append(arg)
    return args_list


def _normalize_env(env: Mapping[str, str] | None) -> Dict[str, str]:
    if env is None:
        return {}
    env_map: Dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SandboxError("env keys and values must be strings")
        env_map[key] = value
    return env_map


def _run_id(
    tool: str,
    args: Sequence[str],
    env: Mapping[str, str],
    stdin_bytes: bytes,
    stdin_present: bool,
    image_ref: str,
) -> str:
    payload = {
        "tool": tool,
        "args": list(args),
        "env": dict(env),
        "stdin_hash": governance.sha256_hex(stdin_bytes),
        "stdin_present": bool(stdin_present),
        "image_ref": image_ref,
    }
    return governance.sha256_hex(governance.canonical_json_bytes(payload))


def _prepare_workspace(run_id: str) -> Path:
    base_dir = Path.cwd() / "out" / "container_runs"
    if base_dir.exists() and base_dir.is_symlink():
        raise SandboxError("container run base directory must not be a symlink")
    base_dir.mkdir(parents=True, exist_ok=True)
    workspace = base_dir / run_id
    try:
        workspace.mkdir()
    except FileExistsError as exc:
        raise SandboxError("container run workspace already exists") from exc
    return workspace


def _select_runtime() -> str:
    for candidate in ("docker", "podman"):
        if shutil.which(candidate):
            return candidate
    raise SandboxError("container runtime not available (docker/podman)")


def _build_command(
    runtime: str,
    image_ref: str,
    entrypoint: str,
    args: Sequence[str],
    env: Mapping[str, str],
    workspace: Path,
    caps: Dict[str, int],
    timeout_prefix: Sequence[str],
) -> list[str]:
    cmd = [
        runtime,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--pull=never",
        "--workdir",
        "/work",
        "--volume",
        f"{workspace.resolve()}:/work:rw",
        "--entrypoint",
        entrypoint,
    ]
    for key in sorted(env.keys()):
        cmd.extend(["-e", f"{key}={env[key]}"])
    if caps["cpu_ms_limit"] > 0:
        cmd.extend(
            [
                "--cpu-period",
                str(caps["cpu_period_us"]),
                "--cpu-quota",
                str(caps["cpu_quota_us"]),
            ]
        )
    if caps["mem_mb_limit"] > 0:
        cmd.extend(["--memory", f"{caps['mem_mb_limit']}m"])
    cmd.append(image_ref)
    cmd.extend(args)
    return list(timeout_prefix) + cmd


def _caps_for_config(config: ContainerConfig) -> Dict[str, int]:
    if not isinstance(config.cpu_ms_limit, int) or config.cpu_ms_limit < 0:
        raise SandboxError("cpu_ms_limit must be a non-negative int")
    if not isinstance(config.mem_mb_limit, int) or config.mem_mb_limit < 0:
        raise SandboxError("mem_mb_limit must be a non-negative int")
    cpu_period_us = 0
    cpu_quota_us = 0
    if config.cpu_ms_limit > 0:
        cpu_period_us = 100000
        ratio = max(0.001, min(1.0, float(config.cpu_ms_limit) / 1000.0))
        cpu_quota_us = max(1000, int(cpu_period_us * ratio))
    return {
        "cpu_ms_limit": int(config.cpu_ms_limit),
        "mem_mb_limit": int(config.mem_mb_limit),
        "wall_ms_limit": int(config.cpu_ms_limit),
        "cpu_period_us": cpu_period_us,
        "cpu_quota_us": cpu_quota_us,
    }


def _timeout_prefix(wall_ms_limit: int) -> list[str]:
    if wall_ms_limit <= 0:
        return []
    timeout_bin = shutil.which("timeout")
    if not timeout_bin:
        raise SandboxError("timeout command required for wall_ms_limit")
    seconds = f"{wall_ms_limit / 1000.0:.3f}"
    return [timeout_bin, "--preserve-status", seconds]


def _image_ref(image: str, image_digest: str) -> str:
    _validate_image(image)
    _validate_digest(image_digest)
    return f"{image}@{image_digest}"


def _snapshot_fs(root: Path) -> Dict[str, str]:
    if root.is_symlink():
        raise SandboxError("workspace must not be a symlink")
    snapshot: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        if os.path.islink(dirpath):
            raise SandboxError("symlinked directories are not allowed in workspace")
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink():
                raise SandboxError("symlinked files are not allowed in workspace")
            rel = str(path.relative_to(root))
            snapshot[rel] = governance.sha256_hex(path.read_bytes())
    return snapshot


def _build_fs_diff(before: Dict[str, str], root: Path, run_id: str) -> Dict[str, Any]:
    try:
        after = _snapshot_fs(root)
        created = []
        modified = []
        deleted = []
        for path in sorted(after.keys()):
            after_hash = after[path]
            before_hash = before.get(path)
            if before_hash is None:
                created.append({"path": path, "hash": after_hash})
            elif before_hash != after_hash:
                modified.append(
                    {"path": path, "before_hash": before_hash, "after_hash": after_hash}
                )
        for path in sorted(before.keys()):
            before_hash = before[path]
            if path not in after:
                deleted.append({"path": path, "hash": before_hash})
        return {
            "schema_version": "0",
            "run_id": run_id,
            "created": created,
            "modified": modified,
            "deleted": deleted,
        }
    except Exception as exc:
        if os.getenv("HELIOS_ALLOW_NO_FSDIFF", "0") == "1":
            return {
                "schema_version": "0",
                "run_id": run_id,
                "created": [],
                "modified": [],
                "deleted": [],
                "status": "skipped",
                "reason": str(exc),
            }
        raise SandboxError(f"fs diff failed: {exc}") from exc


def _get_child_usage() -> Dict[str, float]:
    try:
        import resource
    except ImportError:
        return {"cpu_s": 0.0, "rss_kb": 0.0}
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "cpu_s": float(usage.ru_utime + usage.ru_stime),
        "rss_kb": float(usage.ru_maxrss),
    }


def _usage_cpu_ms(before: Dict[str, float], after: Dict[str, float]) -> int:
    cpu_s = max(0.0, after.get("cpu_s", 0.0) - before.get("cpu_s", 0.0))
    return int(cpu_s * 1000.0)


def _usage_max_rss_mb(before: Dict[str, float], after: Dict[str, float]) -> int:
    rss_kb = max(0.0, after.get("rss_kb", 0.0) - before.get("rss_kb", 0.0))
    return int(rss_kb // 1024.0)
