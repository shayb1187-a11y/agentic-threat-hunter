"""The offline v8 reachability check (scripts/v8_reachability.py), on an invented case.

Why this test matters
---------------------
The check is how the v8 menu is compared with v6's without a model call: it enumerates
every probe sequence each menu offers and reports the best achievable labelled useful
evidence. If its enumeration or scoring drifted, a "v8 reaches more" table would mean
nothing. On the invented implant case the two sibling commands are reachable only through
parent_activity, so the check must report 0 for v6 and 2 for v8c -- and label itself as
seen-case, dev-only output.
"""

from __future__ import annotations

from ath.agent.operational import ControlPlaneProfile, V8DepthProfile
from test_operational_v8 import _incident


def test_the_reachability_check_finds_the_siblings_only_the_v8_menu_can_reach():
    """The offline check enumerates each menu's probe sequences with no model; on the
    invented implant case the two sibling commands are reachable only through v8's
    parent_activity, and v6's menu can reach neither."""
    import scripts.v8_reachability as reach

    case, _ = _incident()
    v6 = reach.reachability(case, ControlPlaneProfile())
    v8c = reach.reachability(case, V8DepthProfile())
    assert (v6["useful_available"], v6["best_retrieved"], v6["best_shown"]) == (2, 0, 0)
    assert (v8c["best_retrieved"], v8c["best_shown"]) == (2, 2)
    assert v8c["best_retrieved_path"][0].startswith("parent_activity(")
    assert reach.LABEL == "SEEN CASES — dev only"
