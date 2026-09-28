"""Operational-v7's structural benign guard: no benign clearance of a process without its ancestry.

Why this exists
---------------
On the pre-registered holdout (``docs/holdout-v1-windows-results.md``) qwen3.5:9b on
operational-v6 cleared three of six malicious Windows cases as benign. Two were cleared on
the seed command alone, with no probe: deleting a temporary directory and killing a
process look like maintenance in isolation, and the malicious context was in the process
ancestry, which was never requested. A prompt can ask for ancestry; this module makes it
a condition the application enforces, whatever the model was told or answered.

The rule
--------
When a case's seed contains a process-creation record and the model concludes
``benign``, the benign stands only if the investigation retrieved that process's parent.
Otherwise the disposition becomes ``abstain`` and the reason is recorded. The run stays
complete: the model did answer, and the system refused a clearance the evidence it
gathered cannot support. Malicious and abstain are never touched. Seeds with no process
record (control-plane actions, logons) are not guarded, and say so.

What counts as the parent, and as retrieved
-------------------------------------------
* **The parent** is identified by the same rule ``ToolBox.process_tree`` walks with
  (``tools._resolve_parent``). When the seed row names its creator's instance identity,
  every process or network row carrying that identity is the parent -- each records the
  parent's image. When it names none, the parent is the single process instance that
  held the parent pid on that device; an ambiguous pid names no parent.
* **Retrieved** means a tool call that was not refused showed one of those rows during
  the run: its ``shown_event_ids`` when the result was cut, its ``event_ids`` otherwise --
  the same set as :func:`ath.agent.state.shown_ids`. ``process_tree`` returns the
  ancestry, so running it on the seed retrieves the parent when the parent is recorded.
* **The seed row itself never counts**, although it records the parent's name. That name
  is exactly what the seed alone showed in the two cases cleared without a probe.
* A parent with **no record in the telemetry** (it started before the capture) cannot be
  retrieved; the benign is withheld with that reason, stated separately from "no tool
  showed it", so a reader can tell a skipped probe from a gap in the data.

:func:`benign_guard_decision` is pure: the live path (``investigate_operational``) and the
offline replay (``scripts/replay_benign_guard.py``) both call it, so they cannot diverge.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import pandas as pd

from ath.agent.tools import _identity_of, _instances_of, _parent_identity_of, _resolve_parent
from ath.telemetry.loader import Telemetry

GUARD_VERSION = "benign-guard-v1"
NOT_PROCESS_SEED = "not a process seed"


# Why a seed process's parent has no record, as :func:`seed_ancestry` records it. Four
# different situations leave ``parent_event_ids`` empty, and only the first is evidence
# that the parent started before the capture.
PARENT_IDENTITY_UNMATCHED = "identity_unmatched"
"""The seed names its creator's instance identity (GUID) and no row carries it."""
PARENT_PID_AMBIGUOUS = "pid_ambiguous"
"""No identity; several process instances held the parent pid on that device."""
PARENT_PID_ABSENT = "pid_absent"
"""No identity; no process record on that device holds the parent pid."""
PARENT_NO_PID = "no_parent_pid"
"""The seed row records neither a parent identity nor a parent pid."""

# Keys seed_ancestry adds for guard v2. Guard v1 (operational-v7, frozen) never reads
# them and drops them from its output, so a v7 decision stays byte-identical.
_V2_ANCESTRY_KEYS = frozenset({"parent_missing", "parent_process_event_ids"})


def seed_ancestry(telemetry: Telemetry, seed_event_ids: Iterable[str]) -> list[dict[str, Any]]:
    """For each process-creation record in the seed: the ids of its parent's records.

    Reads recorded telemetry only -- no labels, no model output. An empty list means the
    seed holds no process record, so the guard does not apply.

    Each entry also says, for guard v2, which of those ids are *process* records
    (``parent_process_event_ids``: a network row carrying the parent's identity records
    no image) and, when there are none at all, why (``parent_missing``: one of
    :data:`PARENT_IDENTITY_UNMATCHED`, :data:`PARENT_PID_AMBIGUOUS`,
    :data:`PARENT_PID_ABSENT`, :data:`PARENT_NO_PID`; ``None`` when a record exists).
    """
    procs = telemetry.processes
    wanted = {str(e) for e in seed_event_ids}
    if procs.empty or not wanted:
        return []
    seeds = procs[procs["event_id"].astype(str).isin(wanted)].sort_values(["timestamp", "event_id"])
    out = []
    for row in seeds.to_dict("records"):
        identity = _parent_identity_of(row)
        host = procs[procs["device"] == row["device"]]
        parent, _, _ = _resolve_parent(procs, host, row)
        parents: set[str] = set()
        process_parents: set[str] = set()
        if identity:
            process_parents = _ids_with_identity(procs, identity)
            parents = process_parents | _ids_with_identity(telemetry.network, identity)
        elif parent is not None:
            process_parents = {str(parent["event_id"])}
            parents = set(process_parents)
        parents.discard(str(row["event_id"]))
        process_parents.discard(str(row["event_id"]))
        out.append({
            "event_id": str(row["event_id"]),
            "process_name": _text(row.get("process_name")),
            "parent_process_name": _text(row.get("parent_process_name")),
            "parent_identified_by": "identity" if identity else ("pid" if parent is not None else "none"),
            "parent_event_ids": sorted(parents),
            "parent_process_event_ids": sorted(process_parents),
            "parent_missing": None if parents else _why_parent_missing(host, row, identity),
        })
    return out


def _why_parent_missing(host: pd.DataFrame, row: Mapping[str, Any], identity: str) -> str:
    """Which of the four situations left a seed row with no parent record."""
    if identity:
        return PARENT_IDENTITY_UNMATCHED
    parent_pid = row.get("parent_process_id")
    if parent_pid is None or pd.isna(parent_pid):
        return PARENT_NO_PID
    return PARENT_PID_AMBIGUOUS if len(_instances_of(host, "process_id", int(parent_pid))) > 1 else PARENT_PID_ABSENT


def _ids_with_identity(frame: pd.DataFrame, identity: str) -> set[str]:
    if frame.empty or "process_guid" not in frame:
        return set()
    return {str(r["event_id"]) for r in frame.to_dict("records") if _identity_of(r) == identity}


def _text(value: Any) -> str:
    return "" if value is None or (not isinstance(value, str) and pd.isna(value)) else str(value)


def retrieved_event_ids(tool_calls: Iterable[Any]) -> frozenset[str]:
    """Ids a tool showed during the run, from ``ToolCall`` objects or their ``to_dict()``.

    The same rule as :func:`ath.agent.state.shown_ids`, readable from a sealed row too.
    """
    ids: set[str] = set()
    for call in tool_calls:
        get = call.get if isinstance(call, Mapping) else lambda k, d=None, c=call: getattr(c, k, d)
        if get("refused", False):
            continue
        ids.update(str(e) for e in (get("shown_event_ids", ()) if get("truncated", False) else get("event_ids", ())))
    return frozenset(ids)


def benign_guard_decision(
    model_disposition: str | None,
    ancestry: Sequence[Mapping[str, Any]],
    retrieved: Iterable[str],
    *,
    complete: bool = True,
) -> dict[str, Any]:
    """Whether to withhold a benign disposition, and why. Pure; records every outcome.

    Args:
        model_disposition: The model's final disposition before any downgrade.
        ancestry: :func:`seed_ancestry` of the case's seed.
        retrieved: :func:`retrieved_event_ids` of the run's tool calls.
        complete: Whether the operational run otherwise completed. An incomplete run is
            already withheld as abstain; the guard then records that and changes nothing.
    """
    if not ancestry:
        return {"version": GUARD_VERSION, "applied": False, "reason": NOT_PROCESS_SEED}
    shown = frozenset(retrieved)
    seeds = [{**{k: v for k, v in s.items() if k not in _V2_ANCESTRY_KEYS},
              "parent_retrieved": bool(set(s["parent_event_ids"]) & shown)} for s in ancestry]
    decision: dict[str, Any] = {"version": GUARD_VERSION, "applied": False,
                                "model_disposition": model_disposition, "seeds": seeds}
    if model_disposition != "benign":
        decision["reason"] = (f"model disposition is {model_disposition or 'none'}; "
                              "the guard reviews only benign conclusions")
        return decision
    if not complete:
        decision["reason"] = "run incomplete; the disposition is already withheld as abstain"
        return decision
    missing = [s for s in seeds if not s["parent_retrieved"]]
    if not missing:
        decision["reason"] = "the parent of every seed process was retrieved: " + "; ".join(
            f"{s['process_name'] or '?'} [{s['event_id']}] <- {s['parent_process_name'] or '?'}" for s in seeds)
        return decision
    parts = []
    for s in missing:
        what = f"seed process {s['process_name'] or '?'} [{s['event_id']}]"
        parent = s["parent_process_name"] or "unnamed parent"
        if s["parent_event_ids"]:
            parts.append(f"{what}: no tool showed its parent {parent} during the investigation")
        else:
            parts.append(f"{what}: its parent {parent} has no record in this telemetry, "
                         "so its ancestry could not be established")
    decision.update({"applied": True, "reason": "benign withheld, ancestry not retrieved -- " + "; ".join(parts)})
    return decision


GUARD_V2_VERSION = "benign-guard-v2"
"""Operational-v8's guard: v1's ancestry rule, plus image risk facts on the seed and parent."""


def benign_guard_v2_decision(
    model_disposition: str | None,
    ancestry: Sequence[Mapping[str, Any]],
    retrieved: Iterable[str],
    *,
    complete: bool = True,
    **context: Any,
) -> dict[str, Any]:
    """Operational-v8's benign guard. Pure; the live path and any replay share it.

    A model ``benign`` on a process seed stands only if, for every seed process, either

    * **its parent's process record was retrieved** -- a tool that was not refused showed
      a *process* row of the parent. A network row carrying the parent's identity does not
      count: it records no image, so the parent's image is unknown, and that is stated as
      the blocking reason; or
    * **its ancestry is unavailable, and the run established that**: the seed names its
      parent's instance identity, no row carries it (``identity_unmatched``: the parent
      started before the capture), *and* the run ran a non-refused ``process_tree`` on that
      seed process (its identity, or a pid that resolves to it, on its device). That is the
      only relaxation of v1: no probe could retrieve such a parent, and the investigation
      looked. A parent missing for any other reason -- ``pid_ambiguous``, ``pid_absent``,
      ``no_parent_pid`` -- still withholds, with that reason: without an identity, "no
      record" cannot be told apart from a record the loader dropped or a pid another
      process held;

    and **no image risk fact** is on the seed or a retrieved parent
    (:func:`image_risk_facts`): a user-writable folder with no company string, or an image
    rare in this environment by the one definition ATH-013 and the seed veto use
    (:func:`rarity_measure`). Otherwise the benign becomes ``abstain`` with the reason.

    Legitimate per-user software also runs from user-writable folders; it passes when it
    declares a company and is not rare. The cost -- benign cases withheld -- is reported by
    the evaluation, not hidden. ``context`` must carry ``telemetry`` and may carry
    ``environment`` and ``tool_calls`` (``ToolCall`` objects or their ``to_dict()``).

    Output: v1's fields (each seed also carries ``parent_missing``,
    ``parent_process_event_ids`` and ``parent_process_retrieved``), plus ``risk_facts``,
    ``rarity`` (how rarity was measured, or why it could not be), ``ancestry_unavailable``
    (one entry per seed with no parent record: its reason and whether it was relaxed) and
    ``parents_predating_capture`` -- the earlier field name, kept for its readers, and now
    exactly the seeds relaxed as ``identity_unmatched``.
    """
    decision = benign_guard_decision(model_disposition, ancestry, retrieved, complete=complete)
    decision = {**decision, "version": GUARD_V2_VERSION}
    if not ancestry or model_disposition != "benign" or not complete:
        return decision
    telemetry = context.get("telemetry")
    environment = context.get("environment")
    shown = frozenset(retrieved)
    tree_runs = _process_tree_targets(context.get("tool_calls") or ())
    by_event = {str(s["event_id"]): s for s in ancestry}
    seeds, blocking, unavailable = [], [], []
    for base in decision["seeds"]:
        full = by_event[base["event_id"]]
        process_parents = list(full.get("parent_process_event_ids", base["parent_event_ids"]))
        seed = {**base, "parent_missing": full.get("parent_missing"),
                "parent_process_event_ids": process_parents,
                "parent_process_retrieved": bool(set(process_parents) & shown)}
        seeds.append(seed)
        if seed["parent_process_retrieved"]:
            continue
        what = f"seed process {seed['process_name'] or '?'} [{seed['event_id']}]"
        parent = seed["parent_process_name"] or "unnamed parent"
        if seed["parent_event_ids"]:
            if process_parents:
                blocking.append(f"{what}: no tool showed its parent {parent}'s process record during "
                                "the investigation")
            else:
                other = sorted(seed["parent_event_ids"])
                seen = "was retrieved only as" if set(other) & shown else "is recorded only in"
                blocking.append(f"{what}: parent image unknown -- its parent {parent} {seen} non-process "
                                f"row(s) {', '.join(other)}, which record no image to judge")
            continue
        reason = seed["parent_missing"] or PARENT_PID_ABSENT
        relaxed = reason == PARENT_IDENTITY_UNMATCHED and _tree_ran_on(telemetry, seed["event_id"], tree_runs)
        unavailable.append({"event_id": seed["event_id"], "reason": reason, "relaxed": relaxed})
        if not relaxed:
            blocking.append(f"{what}: {_missing_text(reason, parent)}")
    rarity = rarity_measure(environment)
    facts = image_risk_facts(telemetry, environment, ancestry, shown) if telemetry is not None else []
    relaxed_ids = [u["event_id"] for u in unavailable if u["relaxed"]]
    decision.update({"seeds": seeds, "risk_facts": facts, "rarity": rarity,
                     "ancestry_unavailable": unavailable, "parents_predating_capture": relaxed_ids})
    reasons = []
    if blocking:
        reasons.append("ancestry not retrieved -- " + "; ".join(blocking))
    if facts:
        reasons.append("risk facts in the retrieved ancestry -- " + "; ".join(f["fact"] for f in facts))
    if reasons:
        decision.update({"applied": True, "reason": "benign withheld, " + " | ".join(reasons)})
        return decision
    decision.update({"applied": False, "reason": (
        "every seed's parent process record was retrieved, or its ancestry is unavailable and a "
        "process_tree on the seed established that; no image risk fact on the seed or its parent"
        + (f"; ancestry unavailable for {len(relaxed_ids)} seed process(es) "
           f"({PARENT_IDENTITY_UNMATCHED}: the parent instance has no record, it predates the capture)"
           if relaxed_ids else "")
        + ("" if rarity["measurable"] else f"; {rarity['note']}"))})
    return decision


def _missing_text(reason: str, parent: str) -> str:
    """Why a seed's parent has no record, in words, with the machine-readable reason."""
    return {
        PARENT_IDENTITY_UNMATCHED: (
            f"its parent {parent} is named by an instance identity no row carries "
            f"({PARENT_IDENTITY_UNMATCHED}); it may predate the capture, but no process_tree was "
            "run on the seed process to establish that"),
        PARENT_PID_AMBIGUOUS: (
            f"its parent {parent} cannot be identified: the seed names no parent identity and "
            f"several process instances held the parent pid on that host ({PARENT_PID_AMBIGUOUS})"),
        PARENT_PID_ABSENT: (
            f"no process record on that host holds the parent pid of {parent}, and the seed names no "
            f"parent identity ({PARENT_PID_ABSENT}); that cannot be told apart from a record the "
            "capture or the loader lost"),
        PARENT_NO_PID: (
            f"the seed row records neither a parent identity nor a parent pid for {parent} "
            f"({PARENT_NO_PID}), so its ancestry cannot be established"),
    }.get(reason, f"its parent {parent} has no record in this telemetry ({reason})")


def _process_tree_targets(tool_calls: Iterable[Any]) -> list[tuple[str, str, Any]]:
    """``(device, process_guid, pid)`` of every ``process_tree`` call that was not refused."""
    targets = []
    for call in tool_calls:
        get = call.get if isinstance(call, Mapping) else lambda k, d=None, c=call: getattr(c, k, d)
        if get("tool") != "process_tree" or get("refused", False):
            continue
        arguments = get("arguments", None) or {}
        targets.append((str(arguments.get("device") or ""), str(arguments.get("process_guid") or ""),
                        arguments.get("pid")))
    return targets


def _tree_ran_on(telemetry: Telemetry | None, seed_event_id: str,
                 targets: Sequence[tuple[str, str, Any]]) -> bool:
    """Whether one of ``targets`` walked this seed process, on its own device.

    By identity when the call named one (it takes precedence in ``process_tree``); by pid
    only when that pid resolves to exactly this instance there -- an ambiguous pid walked
    no single process.
    """
    if telemetry is None or not targets or telemetry.processes.empty:
        return False
    procs = telemetry.processes
    rows = procs[procs["event_id"].astype(str) == seed_event_id]
    if rows.empty:
        return False
    seed = rows.iloc[0].to_dict()
    identity = _identity_of(seed)
    for device, guid, pid in targets:
        if device != str(seed["device"]):
            continue
        if guid:
            if identity and guid == identity:
                return True
            continue
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            continue
        instances = _instances_of(procs[procs["device"] == seed["device"]], "process_id", pid)
        if len(instances) == 1 and (str(instances[0]["event_id"]) == seed_event_id
                                    or (identity and _identity_of(instances[0]) == identity)):
            return True
    return False


def rarity_measure(environment: Any) -> dict[str, Any]:
    """How rarity is measured here: the one definition ATH-013 and the seed veto use.

    An image path is rare when ``environment.path_prevalence.is_rare(path,
    HuntConfig().rare_image_median_ratio)``: its share of process-reporting hosts is below
    that ratio times the median path share. Rarity is *measurable* only when some image
    could be rare -- when the bar (``ratio x median share x process hosts``) is above one
    host, the smallest reach an image can have. On a one-host slice, or a small one where
    the typical binary runs on few hosts, nothing can be rare, and the record says so
    rather than reading the silence as "nothing rare".
    """
    from ath.hunting.base import HuntConfig

    ratio = HuntConfig().rare_image_median_ratio
    prevalence = getattr(environment, "path_prevalence", None)
    hosts = int(getattr(prevalence, "host_count", 0) or 0)
    share = float(getattr(prevalence, "median_fraction", 0.0) or 0.0)
    bar = ratio * share * hosts
    measurable = bool(prevalence is not None and prevalence.measurable and bar > 1)
    record = {"definition": "path_prevalence.is_rare", "ratio": ratio, "process_hosts": hosts,
              "median_path_share": round(share, 4), "rare_below_hosts": round(bar, 2),
              "measurable": measurable}
    if measurable:
        record["note"] = (f"rare means on fewer than {bar:.2f} of {hosts} process hosts "
                          f"({ratio:g} x the median path share of {share:.0%})")
    else:
        record["note"] = (f"rarity not measurable here: with {hosts} process host(s) and a median path "
                          f"share of {share:.0%}, rare at ratio {ratio:g} means on fewer than {bar:.2f} "
                          "host(s), and the smallest reach an image can have is 1 host")
    return record


def image_risk_facts(telemetry: Telemetry, environment: Any, ancestry: Sequence[Mapping[str, Any]],
                     shown: frozenset[str]) -> list[dict[str, Any]]:
    """Risk facts on each seed process and on each parent *process* row the run retrieved.

    A fact is recorded telemetry, never a judgement: an image in a user-writable folder
    with no company string (:func:`ath.hunting.company.normalise_company`), or one that is
    rare by :func:`rarity_measure`'s definition. A parent the run never retrieved, and a
    parent row that is not a process record, contribute nothing -- the guard reasons only
    from images the investigation saw.
    """
    from ath.hunting.company import normalise_company
    from ath.hunting.path_class import USER_WRITABLE, path_class

    procs = telemetry.processes
    if procs.empty:
        return []
    by_id = {str(r["event_id"]): r for r in procs.to_dict("records")}
    rarity = rarity_measure(environment)
    prevalence = getattr(environment, "path_prevalence", None)
    facts, seen = [], set()
    for seed in ancestry:
        rows = [("seed", by_id.get(seed["event_id"]))]
        rows += [("parent", by_id.get(e)) for e in seed["parent_event_ids"] if e in shown]
        for role, row in rows:
            if row is None:
                continue
            path = _text(row.get("file_path"))
            if path_class(path) != USER_WRITABLE or path.lower() in seen:
                continue
            company = normalise_company(row.get("signer"))
            rare = bool(rarity["measurable"] and prevalence.is_rare(path, rarity["ratio"]))
            if company and not rare:
                continue
            seen.add(path.lower())
            why = []
            if not company:
                why.append("has no company string")
            if rare:
                share = prevalence.fraction(path)
                why.append(f"is rare here: run on {round(share * rarity['process_hosts'])} of "
                           f"{rarity['process_hosts']} process hosts ({share:.0%}), under the bar of "
                           f"{rarity['rare_below_hosts']:g} ({rarity['ratio']:g} x the median path share "
                           f"of {rarity['median_path_share']:.0%})")
            text = f"{role} image {path} is in a user-writable folder and " + " and ".join(why)
            if not rarity["measurable"]:
                text += f" ({rarity['note']})"
            facts.append({"role": role, "event_id": str(row["event_id"]), "image": path,
                          "path_class": USER_WRITABLE, "company": company or None, "rare": rare,
                          "rarity_measurable": rarity["measurable"], "fact": text})
    return facts


def guard_from_row(state: Mapping[str, Any], telemetry: Telemetry,
                   seed_event_ids: Iterable[str]) -> dict[str, Any]:
    """The guard's decision for a recorded run, from a sealed row's ``state`` dict.

    Uses the row's model disposition, operational outcome and every recorded tool call,
    and the case's own telemetry for the ancestry: the same inputs the live path reads,
    through the same :func:`benign_guard_decision`.
    """
    operational = state["investigation"]["operational"]
    calls = [call for result in state.get("results", ()) for call in result.get("tool_calls", ())]
    return benign_guard_decision(
        operational.get("model_disposition") if operational.get("engine") == "d1" else None,
        seed_ancestry(telemetry, seed_event_ids), retrieved_event_ids(calls),
        complete=operational.get("outcome") == "complete",
    )


def guard_v2_from_row(state: Mapping[str, Any], telemetry: Telemetry,
                      seed_event_ids: Iterable[str]) -> dict[str, Any]:
    """Guard v2's decision for a recorded run: the same inputs as :func:`guard_from_row`,
    plus the environment built from the case's own telemetry, through the same
    :func:`benign_guard_v2_decision` the live v8 path calls."""
    from ath.environment import build_environment_model

    operational = state["investigation"]["operational"]
    calls = [call for result in state.get("results", ()) for call in result.get("tool_calls", ())]
    return benign_guard_v2_decision(
        operational.get("model_disposition") if operational.get("engine") == "d1" else None,
        seed_ancestry(telemetry, seed_event_ids), retrieved_event_ids(calls),
        complete=operational.get("outcome") == "complete",
        telemetry=telemetry, environment=build_environment_model(telemetry), tool_calls=calls,
    )
