"""Small-sample statistics for the holdout summaries, stdlib only.

Holdout case sets are small (tens of cases), where the normal approximation to a
proportion is poor. Everything here says how it was computed, and nothing here
decides a verdict: the sealed decision rule works on counts. These figures describe
how uncertain the counts are.

* :func:`wilson_interval`: 95% Wilson score interval for k of n (Wilson 1927;
  Newcombe 1998, method 3). It stays inside [0, 1] and is defined at k = 0 and k = n.
* :func:`binomial_two_sided_p` and :func:`mcnemar_exact`: the exact (conditional)
  McNemar test on discordant pairs. It is a two-sided binomial test of b against
  Binomial(b + c, 1/2), doubling the smaller tail and capping at 1.
* :func:`stratified_bootstrap_balanced_accuracy`: percentile interval for balanced
  accuracy. Cases are resampled with replacement within each label, so every
  resample keeps the design's class counts and balanced accuracy is always defined.
"""

from __future__ import annotations

import math
import random

Z_95 = 1.959963984540054
"""Two-sided 95% standard normal quantile."""


def wilson_interval(successes: int, trials: int, z: float = Z_95):
    """``(low, high)`` Wilson score interval, or ``None`` when ``trials`` is 0."""
    if trials < 0 or not 0 <= successes <= trials:
        raise ValueError("need 0 <= successes <= trials")
    if trials == 0:
        return None
    p = successes / trials
    z2 = z * z
    denominator = 1 + z2 / trials
    centre = (p + z2 / (2 * trials)) / denominator
    half = z * math.sqrt(p * (1 - p) / trials + z2 / (4 * trials * trials)) / denominator
    # Clamp float noise at the ends: k = 0 gives exactly 0, k = n exactly 1.
    return (0.0 if successes == 0 else max(0.0, centre - half),
            1.0 if successes == trials else min(1.0, centre + half))


def proportion(successes: int, trials: int) -> dict:
    """Count, denominator, rate and Wilson 95% interval; rate ``None`` when n is 0."""
    interval = wilson_interval(successes, trials)
    return {"count": successes, "of": trials, "rate": successes / trials if trials else None,
            "ci95": list(interval) if interval else None}


def binomial_two_sided_p(k: int, n: int) -> float:
    """Exact two-sided p for ``k`` of ``n`` under p = 1/2: twice the smaller tail, capped at 1."""
    if n < 0 or not 0 <= k <= n:
        raise ValueError("need 0 <= k <= n")
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(0, min(k, n - k) + 1))
    return min(1.0, 2 * tail / 2 ** n)


def mcnemar_exact(first_only: int, second_only: int) -> float:
    """Exact McNemar p from the two discordant counts; 1.0 when there are none."""
    return binomial_two_sided_p(first_only, first_only + second_only)


def percentile(sorted_values, fraction):
    """Nearest-rank percentile of an already sorted, non-empty list."""
    index = max(0, math.ceil(len(sorted_values) * fraction) - 1)
    return sorted_values[min(index, len(sorted_values) - 1)]


def stratified_bootstrap_balanced_accuracy(malicious_correct, benign_correct, *, seed: int, resamples: int):
    """Point estimate and 95% nearest-rank percentile interval for balanced accuracy.

    ``malicious_correct`` and ``benign_correct`` are per-case 0/1 lists in a fixed case
    order. Each resample draws the malicious cases, then the benign cases, from one
    ``random.Random(seed)``. Two arms scored on the same cases therefore get the same
    resampled cases, and their intervals are paired. Returns ``None`` when either class
    has no cases: balanced accuracy is undefined there.
    """
    if not malicious_correct or not benign_correct:
        return None
    if resamples < 1:
        raise ValueError("resamples must be positive")
    point = (sum(malicious_correct) / len(malicious_correct) + sum(benign_correct) / len(benign_correct)) / 2
    rng = random.Random(seed)
    values = []
    for _ in range(resamples):
        m = sum(rng.choice(malicious_correct) for _ in malicious_correct) / len(malicious_correct)
        b = sum(rng.choice(benign_correct) for _ in benign_correct) / len(benign_correct)
        values.append((m + b) / 2)
    values.sort()
    return {"value": point, "ci95": [percentile(values, 0.025), percentile(values, 0.975)]}
