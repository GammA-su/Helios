from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Sequence


class SandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class WasiConfig:
    allowlist: tuple[str, ...] = ()
    network_egress: str = "deny"
    cpu_ms_limit: int = 0
    mem_mb_limit: int = 0


def _enforce_no_network(network_egress: str) -> None:
    if network_egress != "deny":
        raise SandboxError("network egress forbidden in WASI lane")
    env = os.getenv("HELIOS_NET_ALLOW", "0").strip().lower()
    if env not in ("0", "false", "no", "deny", ""):
        raise SandboxError("network egress forbidden; HELIOS_NET_ALLOW must be 0")


class WasiRunner:
    def __init__(self, config: WasiConfig) -> None:
        self.config = config

    def run(
        self,
        module: str,
        args: Sequence[str] | None = None,
        stdin: bytes | None = None,
    ) -> Dict[str, Any]:
        _enforce_no_network(self.config.network_egress)
        if module not in self.config.allowlist:
            raise SandboxError("WASI module not allowlisted")
        if args is not None and not isinstance(args, (list, tuple)):
            raise SandboxError("args must be a sequence")
        if stdin is not None and not isinstance(stdin, (bytes, bytearray)):
            raise SandboxError("stdin must be bytes")
        args_list: list[str] = []
        if args:
            for arg in args:
                if not isinstance(arg, str):
                    raise SandboxError("args must contain strings")
                args_list.append(arg)
        if module != "builtin:echo":
            raise SandboxError(
                "TODO(M3): implement deterministic WASI runner. "
                "Acceptance: WASI execution is deterministic, logged, and no-network by default."
            )
        text = ""
        if args_list:
            text = args_list[0]
        elif stdin is not None:
            text = stdin.decode("utf-8")
        return {
            "schema_version": "0",
            "module": module,
            "args": args_list,
            "stdin_len": 0 if stdin is None else len(stdin),
            "stdout": text,
            "stderr": "",
            "status": 0,
        }
