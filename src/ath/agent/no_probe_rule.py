"""Operational-v8's no-probe rule: no verdict on the seed alone.

Why this exists
---------------
On holdout-v1-windows (``docs/holdout-v1-windows-results.md``), two of the three unsafe
clears on operational-v6 (h01, h03) were decided on the seed command alone: the model
ran no probe. A command that deletes a temporary directory or stops a process looks
routine in isolation; the context that makes it malicious is never in the seed row. The
v7 benign guard withholds a benign whose ancestry was never retrieved; this rule is
broader and symmetric: a model that concludes **malicious or benign** having run **zero
probes** has judged the seed row alone, and the application withholds that verdict as
``abstain``, recording why.

The rule does not ask *which* probe ran or whether it helped -- that is the guard's
question. Abstain is never touched. An incomplete run is already withheld as abstain and
is recorded as such, not counted twice. The deterministic engine has no model
disposition and is recorded as not reviewed.

:func:`no_probe_decision` is pure, so a replay over sealed rows reaches the same answer
as the live path.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

NO_PROBE_RULE_VERSION = "no-probe-rule-v1"


def no_probe_decision(model_disposition: str | None, probes_run: Sequence[str], *,
                      complete: bool, engine: str = "d1") -> dict[str, Any]:
    """Whether to withhold the model's verdict because it ran no probe, and why.

    Returns ``{"version", "applied", "reason", "model_disposition", "probes_run"}``; every
    outcome carries a reason.
    """
    decision: dict[str, Any] = {"version": NO_PROBE_RULE_VERSION, "applied": False,
                                "model_disposition": model_disposition,
                                "probes_run": len(probes_run)}
    if engine != "d1":
        decision["reason"] = f"{engine} engine: there is no model disposition to review"
    elif model_disposition not in ("malicious", "benign"):
        decision["reason"] = (f"model disposition is {model_disposition or 'none'}; the rule "
                              "reviews only malicious and benign conclusions")
    elif not complete:
        decision["reason"] = "run incomplete; the disposition is already withheld as abstain"
    elif probes_run:
        decision["reason"] = f"the model ran {len(probes_run)} probe(s) before concluding"
    else:
        decision.update({"applied": True, "reason": (
            f"{model_disposition} withheld: the model concluded without running any probe, so the "
            "verdict rests on the seed rows alone")})
    return decision
