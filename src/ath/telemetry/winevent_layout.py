"""Name the layout of a Windows event record, so a loader that cannot read it can say so.

Why this exists
---------------
Three ATH loaders read Windows event logs, each in one JSON layout, and public corpora
ship at least four. Admission (:mod:`ath.telemetry.admission`) recognises a *shape* from
a handful of keys, and two layouts can share those keys: a Winlogbeat 6 record carries
top-level ``event_id`` and ``@timestamp``, which is enough for the Elastic/HELK loader
to admit it, and then every record routes nowhere. That load used to finish with zero
rows and a count of "unmapped" classes, which reads like a quiet export rather than a
wrong loader. The opposite happened in the Winlogbeat loader: the same file was refused
at admission and reported only in a log warning.

Both are silent degradation. The rule the loaders now follow:

* an **admitted** file whose records route to no canonical table is an error, never an
  empty result;
* a **rejected** file whose records are recognisably Windows event telemetry in a layout
  another loader (or no loader) reads is an error too: it is telemetry, not a sidecar,
  and dropping it would shrink the capture without anyone deciding to.

The message names the layout the records look like and which source kind reads it.
Recognition here is by keys only, like admission; it never reads a value.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

WINLOGBEAT_ECS = "Winlogbeat 7+ ECS (nested winlog.channel / winlog.event_id); source kind 'winlogbeat'"
WINLOGBEAT_6 = ("Winlogbeat 6 (top-level log_name / event_id / computer_name with a nested event_data); "
                "no ATH source kind reads this layout")
FLAT = ("flat Windows events (top-level Channel / EventID / Hostname, raw Sysmon field names: "
        "the OTRF/Mordor NXLog layout and export_sysmon_jsonl.ps1); source kind 'winevent-flat'")
HELK = ("Elastic/HELK flattened fields (event_id with _channel, process_name, host_name); "
        "source kind 'elastic-winevent'")
KNOWN_LAYOUTS = (WINLOGBEAT_ECS, WINLOGBEAT_6, FLAT, HELK)


class UnreadableLayoutError(ValueError):
    """A loader met Windows event telemetry it cannot route. Raised, never logged away."""


def likely_layout(record: Any) -> str:
    """The layout ``record`` looks like: one of :data:`KNOWN_LAYOUTS`, or a description."""
    if not isinstance(record, dict):
        return f"not a JSON object ({type(record).__name__})"
    if isinstance(record.get("_source"), dict):
        return likely_layout(record["_source"])
    if isinstance(record.get("winlog"), dict):
        return WINLOGBEAT_ECS
    if isinstance(record.get("event_data"), dict):
        return WINLOGBEAT_6
    # HELK keeps Winlogbeat's log_name too, so its own keys are checked before the
    # Winlogbeat 6 fallback (computer_name) that a record without event_data needs.
    if "event_id" in record and any(k in record for k in ("_channel", "host_name", "process_name")):
        return HELK
    if "event_id" in record and "computer_name" in record:
        return WINLOGBEAT_6
    if "Channel" in record and "EventID" in record:
        return FLAT
    keys = ", ".join(sorted(map(str, record))[:8])
    return f"an unrecognised layout (top-level keys include: {keys})"


def is_known_layout(layout: str) -> bool:
    return layout in KNOWN_LAYOUTS


def first_record(lines: Iterable[str]) -> Any:
    """The first line that parses as JSON, or ``None``. Reads no further than that."""
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            continue
    return None


def refuse_unrouted(source: str, file_name: str, records: int, routed: int, sample: Any,
                    unmapped: dict[str, int], own_layout: str) -> None:
    """Raise when an admitted file held records and routed none of them.

    ``unmapped`` is the file's own per-class count. When the records are in this loader's
    own layout and only in classes it does not map, the message says that instead of
    blaming the layout, because the remedy differs: another export, not another loader.
    """
    if records == 0 or routed > 0:
        return
    layout = likely_layout(sample)
    top = ", ".join(f"{k} x{v}" for k, v in sorted(unmapped.items(), key=lambda kv: (-kv[1], kv[0]))[:5])
    if layout == own_layout:
        why = (f"its records are in this loader's layout, but every one is in a class it does "
               f"not map ({top or 'none counted'})")
    else:
        why = f"its records look like {layout}"
    raise UnreadableLayoutError(
        f"{source}: admitted {file_name} but routed 0 of {records} record(s) to a canonical "
        f"table; {why}. Refusing rather than loading nothing from it.")


def refuse_foreign_layout(source: str, file_name: str, sample: Any, own_layout: str) -> None:
    """Raise when a file the boundary rejected is Windows event telemetry of another layout."""
    layout = likely_layout(sample)
    if is_known_layout(layout) and layout != own_layout:
        raise UnreadableLayoutError(
            f"{source}: {file_name} is Windows event telemetry in another layout: {layout}. "
            "It was not admitted, and it is not a sidecar, so the load stops here instead of "
            "leaving it out of the capture.")
