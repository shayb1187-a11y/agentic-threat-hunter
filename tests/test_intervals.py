"""The holdout summaries' interval arithmetic, checked against published values.

These numbers sit next to every holdout-v2 result. A wrong interval would make a
12-case result look more certain than it is. Implementing Wilson and the exact
binomial ourselves (no scipy) is only safe if they reproduce the reference values.
"""

import math

import pytest

from ath.evaluation.intervals import (
    binomial_two_sided_p,
    mcnemar_exact,
    proportion,
    stratified_bootstrap_balanced_accuracy,
    wilson_interval,
)


@pytest.mark.parametrize("k, n, low, high", [
    # Newcombe (1998), Statistics in Medicine 17:857-872, Table I, method 3 (Wilson score).
    (81, 263, 0.2553, 0.3662),
    (15, 148, 0.0624, 0.1605),
    (0, 20, 0.0000, 0.1611),
    (1, 29, 0.0061, 0.1718),
    # Small-n values in the range a 12-case holdout produces.
    (5, 10, 0.2366, 0.7634),
    (0, 10, 0.0000, 0.2775),
    (10, 10, 0.7225, 1.0000),
])
def test_wilson_matches_newcombe_reference_values(k, n, low, high):
    got = wilson_interval(k, n)
    assert got == pytest.approx((low, high), abs=5e-5)


def test_wilson_edges_are_exact_and_empty_denominators_say_so():
    """At 0 of n and n of n the interval must touch 0 and 1 exactly, not 1e-17 away.
    With no cases there is no interval, and saying ``None`` beats inventing one."""
    assert wilson_interval(0, 7)[0] == 0.0 and wilson_interval(7, 7)[1] == 1.0
    assert wilson_interval(0, 0) is None
    assert proportion(0, 0) == {"count": 0, "of": 0, "rate": None, "ci95": None}
    assert proportion(3, 4)["rate"] == 0.75
    with pytest.raises(ValueError):
        wilson_interval(5, 4)


@pytest.mark.parametrize("b, c, p", [
    (1, 6, 0.125),              # 2 * (C(7,0) + C(7,1)) / 2^7
    (0, 5, 0.0625),             # 2 / 2^5
    (10, 2, 2 * 79 / 4096),     # 2 * (1 + 12 + 66) / 2^12
    (3, 3, 1.0),                # symmetric: capped at 1
    (0, 0, 1.0),                # no discordant pairs: no evidence either way
])
def test_exact_mcnemar_reference_values(b, c, p):
    assert mcnemar_exact(b, c) == pytest.approx(p)
    assert mcnemar_exact(c, b) == pytest.approx(p)


def test_binomial_tail_is_exact_for_larger_n():
    # 2 * P(X <= 20) for X ~ Binomial(60, 1/2), computed independently here.
    expected = 2 * sum(math.comb(60, i) for i in range(21)) / 2 ** 60
    assert binomial_two_sided_p(20, 60) == pytest.approx(expected, rel=1e-12)
    with pytest.raises(ValueError):
        binomial_two_sided_p(7, 6)


def test_bootstrap_is_reproducible_paired_and_undefined_without_both_labels():
    """The seed is declared in the freeze, so anyone rerunning the summary must get the
    same interval. Two arms with the same per-case correctness must get the same
    interval: the resamples are paired. A design without both labels has no balanced
    accuracy, and the function must not invent one."""
    malicious, benign = [1, 1, 0, 1, 0, 1], [1, 0, 0, 1, 1, 1]
    first = stratified_bootstrap_balanced_accuracy(malicious, benign, seed=7, resamples=500)
    again = stratified_bootstrap_balanced_accuracy(list(malicious), list(benign), seed=7, resamples=500)
    assert first == again
    assert first["value"] == pytest.approx((4 / 6 + 4 / 6) / 2)
    assert first["ci95"][0] <= first["value"] <= first["ci95"][1]
    assert stratified_bootstrap_balanced_accuracy([1, 1], [1, 1], seed=1, resamples=50)["ci95"] == [1.0, 1.0]
    assert stratified_bootstrap_balanced_accuracy([], [1], seed=1, resamples=50) is None
    with pytest.raises(ValueError):
        stratified_bootstrap_balanced_accuracy([1], [1], seed=1, resamples=0)
