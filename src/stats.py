from __future__ import annotations

import random
from typing import Any, Dict, List


class StatsError(RuntimeError):
    pass


def paired_bootstrap_ci(
    deltas: List[float],
    resamples: int = 10000,
    seed: int = 0,
    alpha: float = 0.05,
) -> Dict[str, Any]:
    if not deltas:
        raise StatsError("deltas must be non-empty")
    if resamples < 1000:
        raise StatsError("resamples must be >= 1000")
    if not (0.0 < alpha < 1.0):
        raise StatsError("alpha must be between 0 and 1")
    rng = random.Random(seed)
    n = len(deltas)
    means: List[float] = []
    for _ in range(resamples):
        total = 0.0
        for _ in range(n):
            total += deltas[rng.randrange(n)]
        means.append(total / n)
    means.sort()
    lower_idx = int((alpha / 2.0) * resamples)
    upper_idx = int((1.0 - alpha / 2.0) * resamples) - 1
    return {"lower": means[lower_idx], "upper": means[upper_idx]}


def sprt_prefilter(_: List[float]) -> Dict[str, Any]:
    raise StatsError(
        "TODO(M5/M10): implement SPRT prefilter. "
        "Acceptance: SPRT decisions match configured alpha/beta and are logged."
    )
