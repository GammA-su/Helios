from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Set

from ir import ActionType


class RouterError(RuntimeError):
    pass


@dataclass(frozen=True)
class RouterConfig:
    routes: Dict[str, str] = field(default_factory=dict)
    allowlist: Set[str] = field(default_factory=set)


def route_action(action_type: ActionType | str, config: RouterConfig) -> str:
    action_key = action_type.value if isinstance(action_type, ActionType) else str(action_type)
    if action_key not in config.routes:
        raise RouterError("no route for action_type")
    adapter_id = config.routes[action_key]
    if adapter_id not in config.allowlist:
        raise RouterError("adapter not allowlisted")
    return adapter_id


# TODO(M8): replace static routing with learned router + verified replay checks.
# Acceptance: router decisions are logged and replayed in verification.
