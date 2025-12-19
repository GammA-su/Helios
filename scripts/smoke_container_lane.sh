#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME=""

if command -v docker >/dev/null 2>&1; then
  RUNTIME="docker"
elif command -v podman >/dev/null 2>&1; then
  RUNTIME="podman"
else
  echo "No container runtime found (docker/podman); skipping smoke test."
  exit 0
fi

HELIOS_RUNTIME="$RUNTIME" PYTHONPATH="$ROOT_DIR/src" python - "$ROOT_DIR" <<'PY'
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import governance
import sandbox_container

root = None
if len(sys.argv) > 1 and sys.argv[1]:
    root = Path(sys.argv[1]).resolve()
else:
    env_root = os.environ.get("HELIOS_REPO_ROOT")
    if env_root:
        root = Path(env_root).resolve()
if root is None:
    raise SystemExit("repo root not provided")

runtime = os.environ.get("HELIOS_RUNTIME", "")
if runtime not in ("docker", "podman"):
    raise SystemExit("HELIOS_RUNTIME must be docker or podman")

pins_path = root / "pins.lock.json"
pins = json.loads(pins_path.read_text())

containers = pins.get("containers", {})
sandbox_b = containers.get("sandbox_b", {})
image = sandbox_b.get("image")
digest = sandbox_b.get("digest")
allowlist = pins.get("allowlisted_tools", [])
if not isinstance(image, str) or not image:
    raise SystemExit("pins.containers.sandbox_b.image missing")
if not isinstance(digest, str) or not digest:
    raise SystemExit("pins.containers.sandbox_b.digest missing")
if "container:echo" not in allowlist:
    raise SystemExit("container:echo is not allowlisted in pins.lock.json")

image_ref = sandbox_container._image_ref(image, digest)

runner = sandbox_container.ContainerRunner(
    sandbox_container.ContainerConfig(
        image=image,
        image_digest=digest,
        allowlist=tuple(allowlist),
        network_egress="deny",
    )
)

result = runner.run("container:echo", args=["ping"])
if result.get("status") != 0:
    raise SystemExit(f"container tool failed: status={result.get('status')}")

result_hash = governance.sha256_hex(governance.canonical_json_bytes(result))
print(f"runtime={runtime}")
print(f"image_ref={image_ref}")
print(f"result_hash={result_hash}")
PY
