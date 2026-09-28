"""Read-only process tools for operational-v8: image paths, parents' other children, prevalence.

Why these exist
---------------
The holdout-v1 forensic replay (``docs/holdout-v1-windows-results.md``) found the model
starved of evidence it could not ask for:

* ``process_tree`` returned each ancestor and child without its image path, so a
  program running from a user's AppData looked like one running from System32;
* no tool returned the *other* children of the seed's parent, which is where the
  decisive activity sat in the implant cases: the implant ran the seed and, beside it,
  the commands that made the campaign malicious;
* nothing said how common an image path was in the environment.

Like :class:`~ath.agent.control_tools.ControlPlaneTools`, this class is deliberately
**not** a set of :class:`~ath.agent.tools.ToolBox` methods: the ToolBox method set is the
frozen tool surface (``tool_surface`` hashes it). It wraps a ToolBox by composition and
uses its bookkeeping, so every call shares the same budget, row and character caps,
refusals and ledger digests, and lands in the same ``ToolBox.calls`` audit trail.

Payload keys are plain words (``image``, ``company``, ``path_class``, ``prevalence``)
rather than canonical column names, because rendered prompts keep the prompt contract
(:mod:`ath.agent.contract`). ``company`` is the version-info *Company* string Sysmon and
Defender record from the file itself; it is text the file's author chose, not a code
signature, and every payload that carries it says so.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

from ath.agent.path_class import path_class
from ath.agent.tools import (
    ToolBox,
    _children_of,
    _identity_of,
    _instances_of,
    _jsonable,
    _parent_identity_of,
    _resolve_parent,
)
from ath.environment.model import EnvironmentModel
from ath.instance_identity import RESOLVED_BY_IDENTITY

TOOL_NAMES = ("parent_activity", "image_prevalence")
"""The new v8 probes. ``process_tree`` keeps its name: the v8 view is the same tool with
image fields, recorded with ``view="image"`` in its arguments."""

COMPANY_NOTE = "version-info text, not a signature"
NO_COMPANY = "none"
NOT_RECORDED = "not recorded"


def _text(value: Any) -> str:
    if value is None or (not isinstance(value, str) and pd.isna(value)):
        return ""
    text = str(value).strip()
    return "" if text in ("nan", "None", "NaT", "<NA>") else text


def image_fields(row: dict[str, Any] | None, environment: EnvironmentModel,
                 detail: bool = False) -> dict[str, str]:
    """The v8 evidence surface of one process row: image, path class, company, prevalence.

    Every field is always present. An empty value is stated (``not recorded``,
    ``none``), never dropped: the v6 describer silently omitted an empty signer, so an
    unsigned-looking image and an unrecorded one read the same.
    """
    row = row or {}
    image = _text(row.get("file_path"))
    company = _text(row.get("signer"))
    reach = environment.path_reach(image) if image else None
    unmeasurable = environment.prevalence_unavailable()
    if not image:
        prevalence = "no image path recorded"
    elif unmeasurable:
        # "seen on 1 of 1 hosts" is true of every image on a one-host slice and says
        # nothing about how common it is; state that instead of a count.
        prevalence = unmeasurable
    elif reach is None:  # pragma: no cover -- a recorded path is always profiled
        prevalence = "not profiled"
    else:
        prevalence = reach.render(detail)
    return {
        "image": image or NOT_RECORDED,
        "path_class": path_class(image) or NOT_RECORDED,
        "company": company or NO_COMPANY,
        "prevalence": prevalence,
    }


class V8Tools:
    """Three read-only process views, recorded in the ToolBox ledger."""

    def __init__(self, toolbox: ToolBox, environment: EnvironmentModel) -> None:
        self.box = toolbox
        self.environment = environment
        procs = toolbox.telemetry.processes
        self._index = pd.Index(procs["event_id"].astype(str)) if not procs.empty else pd.Index([])

    # -- helpers --------------------------------------------------------------------

    def row(self, event_id: Any) -> dict[str, Any] | None:
        """The process row with this id, or ``None`` (missing or duplicated)."""
        positions = self._index.get_indexer_for([str(event_id)])
        hits = [int(p) for p in positions if p >= 0]
        if len(hits) != 1:
            return None
        return self.box.telemetry.processes.iloc[hits[0]].to_dict()

    def enrich(self, entry: dict[str, Any]) -> dict[str, str]:
        return image_fields(self.row(entry.get("event_id")), self.environment)

    def _entry(self, row: dict[str, Any]) -> dict[str, Any]:
        command, _ = self.box._cap_text(row.get("command_line"))
        return {
            "event_id": str(row["event_id"]),
            "timestamp": _jsonable(row["timestamp"]),
            "process_name": _text(row.get("process_name")),
            "process_id": int(row["process_id"]) if pd.notna(row.get("process_id")) else None,
            "process_guid": _identity_of(row),
            "command_line": command,
            "user": _text(row.get("user")),
            **image_fields(row, self.environment),
        }

    def _seed(self, device: str, pid: int | None, process_guid: str) -> tuple[dict | None, str]:
        """The instance the caller named, or ``None`` and why -- never an arbitrary pick."""
        procs = self.box.telemetry.processes
        if procs.empty:
            return None, "no process telemetry"
        if process_guid:
            rows = procs[procs["process_guid"].astype("string").fillna("") == process_guid]
            if rows.empty:
                return None, "no row carries that identity"
            return rows.sort_values("timestamp").iloc[0].to_dict(), ""
        if pid is None:
            return None, "no process named"
        instances = _instances_of(procs[procs["device"] == device], "process_id", int(pid))
        if not instances:
            return None, "unknown pid"
        if len(instances) > 1:
            return None, (f"pid {pid} on {device} was held by {len(instances)} process instances; "
                          "no single process is named")
        return instances[0], ""

    def _parent(self, seed: dict[str, Any]) -> tuple[dict | None, str, str]:
        procs = self.box.telemetry.processes
        host = procs[procs["device"] == seed["device"]]
        parent, resolved_by, note = _resolve_parent(procs, host, seed)
        if parent is None and not note:
            note = (f"the parent of {seed['process_name']} has no record in this telemetry "
                    "and the seed names no parent instance")
        return parent, resolved_by, note

    # -- tools ----------------------------------------------------------------------

    def process_tree(self, device: str, pid: int | None = None, depth: int = 3,
                     agent: str = "endpoint", process_guid: str = "") -> dict[str, Any]:
        """``ToolBox.process_tree`` with image, path class, company and prevalence on
        every ancestry, child and candidate entry. Same walk, same caps, same record."""
        return self.box._process_tree(device, pid, depth, agent, process_guid,
                                      enrich=self.enrich, view="image")

    def parent_activity(self, device: str, pid: int | None = None, process_guid: str = "",
                        agent: str = "endpoint") -> dict[str, Any]:
        """The other processes the seed's parent started: its siblings.

        The parent is found by the rule ``process_tree`` walks with. Siblings are that
        parent's children (``_children_of``), minus the seed. When the parent has no
        record but the seed names its instance identity, siblings are the rows naming the
        same parent identity; with neither, siblings cannot be attributed and the result
        says so instead of guessing on a reusable pid. Siblings are chosen nearest in time
        to the seed first, then capped at the toolbox's ``max_rows`` and returned in time
        order, so a busy parent's cap drops the most distant activity, not the closest.
        ``total`` counts every sibling found and ``kept`` those returned ("kept K of T").
        """
        arguments = {"device": device, "pid": pid, "process_guid": process_guid}
        shape = {**arguments, "seed": None, "parent": None, "parent_resolution": "",
                 "siblings": [], "total": 0, "notes": []}
        if self.box.budget_exhausted:
            return self.box._refuse("parent_activity", arguments, agent, shape)
        seed, why = self._seed(device, pid, process_guid)
        if seed is None:
            payload = {**shape, "notes": [why]}
            self.box._record("parent_activity", arguments, agent, why, result=payload)
            return payload
        procs = self.box.telemetry.processes
        host = procs[procs["device"] == seed["device"]]
        parent, resolved_by, note = self._parent(seed)
        notes = [note] if note else []
        if parent is not None:
            children = _children_of(host, parent)
        elif _parent_identity_of(seed):
            # The parent started before the capture, but the seed names its instance:
            # only children naming the same instance are its siblings, never a pid match.
            stand_in = {"process_guid": _parent_identity_of(seed), "device": seed["device"],
                        "process_id": seed.get("parent_process_id")}
            children = [c for c in _children_of(host, stand_in)
                        if c["resolved_by"] == RESOLVED_BY_IDENTITY]
            notes.append("siblings matched on the parent instance identity the seed names")
        else:
            children = []
            notes.append("siblings cannot be attributed without a parent record or identity")
        seed_id, seed_guid = str(seed["event_id"]), _identity_of(seed)
        siblings = [c for c in children if str(c["event_id"]) != seed_id
                    and not (seed_guid and c.get("process_guid") == seed_guid)]
        seed_time = pd.Timestamp(seed["timestamp"])
        nearest = sorted(siblings, key=lambda c: (abs(pd.Timestamp(c["timestamp"]) - seed_time),
                                                  str(c["timestamp"]), str(c["event_id"])))
        kept, truncated = self.box._cap(nearest)
        kept = sorted(kept, key=lambda c: (str(c["timestamp"]), str(c["event_id"])))
        rows = [self.row(c["event_id"]) for c in kept]
        sibling_entries = [{**self._entry(r), "resolved_by": c["resolved_by"]}
                           for c, r in zip(kept, rows) if r is not None]
        payload = {
            **arguments, "seed": self._entry(seed),
            "parent": self._entry(parent) if parent is not None else None,
            "parent_resolution": resolved_by, "siblings": sibling_entries,
            "total": len(siblings), "kept": len(sibling_entries),
            "selection": "nearest in time to the seed", "notes": notes,
        }
        if truncated:
            payload["truncated"] = True
        ids = ((str(parent["event_id"]),) if parent is not None else ()) + tuple(
            str(c["event_id"]) for c in siblings)
        shown = ((str(parent["event_id"]),) if parent is not None else ()) + tuple(
            e["event_id"] for e in sibling_entries)
        self.box._record(
            "parent_activity", arguments, agent,
            f"parent {'found' if parent is not None else 'not recorded'}, "
            f"kept {len(sibling_entries)} of {len(siblings)} sibling(s), nearest in time to the seed",
            ids, result=payload, truncated=truncated, shown_event_ids=shown,
        )
        return payload

    def image_prevalence(self, device: str, pid: int | None = None, process_guid: str = "",
                         agent: str = "endpoint") -> dict[str, Any]:
        """Image path, path class, company text and host prevalence of the seed and its parent."""
        arguments = {"device": device, "pid": pid, "process_guid": process_guid}
        shape = {**arguments, "images": [], "notes": []}
        if self.box.budget_exhausted:
            return self.box._refuse("image_prevalence", arguments, agent, shape)
        seed, why = self._seed(device, pid, process_guid)
        if seed is None:
            payload = {**shape, "notes": [why]}
            self.box._record("image_prevalence", arguments, agent, why, result=payload)
            return payload
        parent, _, note = self._parent(seed)
        images = []
        for role, row in (("seed", seed), ("parent", parent)):
            if row is None:
                continue
            fields = image_fields(row, self.environment, detail=True)
            reach = self.environment.path_reach(_text(row.get("file_path")))
            images.append({
                "role": role, "event_id": str(row["event_id"]),
                "process_name": _text(row.get("process_name")), **fields,
                "companies_for_path": list(reach.companies) if reach else [],
                "reach": reach.to_dict() if reach else None,
            })
        payload = {**arguments, "images": images, "notes": [note] if note else []}
        ids = tuple(i["event_id"] for i in images)
        self.box._record("image_prevalence", arguments, agent,
                         f"{len(images)} image(s) profiled", ids, result=payload)
        return payload
