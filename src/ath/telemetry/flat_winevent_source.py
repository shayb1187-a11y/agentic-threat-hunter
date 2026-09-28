"""Flat JSON-lines Windows events: the OTRF/Mordor NXLog layout and ATH's own exporter.

What this reads
---------------
One JSON object per line, one Windows event per object, with the event's own fields at
the top level beside ``Hostname``, ``Channel`` and ``EventID``. Two producers write it:

* **OTRF Security-Datasets (Mordor)**, shipped by NXLog ``im_msvistalog`` through a WEC
  collector: raw Sysmon field names (``Image``, ``CommandLine``, ``ProcessGuid``,
  ``ParentProcessGuid``, ``ParentImage``, ``ProcessId``, ``ParentProcessId``, ``User``,
  ``Hashes``, ``Company``, ``UtcTime``) plus NXLog's own ``EventTime`` (host local time,
  no zone), ``RecordNumber`` and the collector's ``@timestamp``, ``host``, ``port`` and
  ``tags``.
* **scripts/export_sysmon_jsonl.ps1**, which writes ``Hostname``, ``Channel``,
  ``EventID``, ``RecordNumber`` and ``TimeCreated`` (UTC, ISO 8601) plus the event's
  ``EventData`` fields, so a recording made on a lab machine is read by the same code.

Why a fourth Windows loader
---------------------------
The Winlogbeat loader reads ECS (nested ``winlog.*``), the Elastic/HELK loader reads a
pipeline's renamed fields (``process_name``, ``process_parent_guid``). This layout is
neither: it is the raw Windows field names, unrenamed. Converting it into the HELK names
first (as a research prototype did) worked, but put a second, unreviewed field map
between the record and the table. Reading the raw names directly is shorter and says
what it expects.

What maps
---------
* Sysmon 1 -> ``process``: ``file_path`` = ``Image``, ``process_name`` its base name,
  ``command_line``, ``process_id``, the parent's base name and PID, ``sha256`` from
  ``Hashes``, ``signer`` = ``Company`` (version-info text, never a signature verdict, so
  ``signature_status`` is ``unknown`` exactly as in the other Sysmon loaders), and the
  ``sysmon:`` instance identities from ``ProcessGuid`` / ``ParentProcessGuid`` through
  :func:`ath.instance_identity.sysmon_identity` (braces stripped, lower-cased).
* Sysmon 3 -> ``network``. Security 4624 / 4625 -> ``logon``. ``Channel`` is compared
  case-insensitively: the same capture writes ``Security`` and ``security``.
* ``device`` is the short, lower-cased ``Hostname``. ``user`` drops ``DOMAIN\\``.

Everything else is counted per ``<Channel>:<EventID>`` in ``unmapped``.

Collector fields are never read
-------------------------------
NXLog's ``host`` is the WEC collector, not the machine that logged the event; ``port``
and ``tags`` describe the shipping. Nothing here reads them, and ``device`` comes only
from ``Hostname``: a record without one is refused, never attributed to the collector.

Time
----
Preferred, in order: Sysmon's ``UtcTime`` (UTC by definition, written without a zone),
``TimeCreated``, ``EventTime``, ``@timestamp``. Every field after ``UtcTime`` must carry
its own timezone. NXLog's ``EventTime`` is the host's local wall-clock time with no zone,
and reading it as UTC would shift every event by the host's offset; a naive value is
skipped, and a record with no zone-bearing time is refused with an issue. Which field
was used is counted per table in :attr:`SourceLoadResult.timestamp_fields`.

Provenance
----------
``source_ref`` is ``host=<h>;channel=<sysmon|security>;record=<RecordNumber>`` when the
record has a ``RecordNumber``; otherwise ``host=<h>;eid=1;guid=<ProcessGuid>`` for a
process create; otherwise ``host=<h>;line=<n>``. The file comes **last**, as
``file=<token>``, where the token is the first 10 hex digits of the SHA-256 of the
file's base name (an archive member's own name, so a zip and its extracted copy give the
same refs). Last, because :mod:`ath.evaluation.external_labels` matches whole
``key=value`` pairs: a file name glued to the first pair (``x.jsonl:host=a``) made every
``host=`` ref unresolvable. A token, because a dataset's file name names the dataset.

Input forms
-----------
A directory, or one file: ``*.json`` / ``*.jsonl`` / ``*.ndjson``, and ``*.zip`` /
``*.tar.gz`` / ``*.tgz`` archives holding such members.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zipfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

from ath.instance_identity import start_identity, sysmon_identity
from ath.logging_setup import get_logger
from ath.schema import (
    EVENT_CONTROL,
    EVENT_LOGON,
    EVENT_NETWORK,
    EVENT_PROCESS,
    SIG_UNKNOWN,
    TABLE_COLUMNS,
)
from ath.telemetry.admission import FileAdmission, admit_lines
from ath.telemetry.normalize import coerce_validate_and_quarantine
from ath.telemetry.source import NormalizationIssue, SourceLoadResult, TelemetrySource
from ath.telemetry.winevent_layout import (
    FLAT,
    first_record,
    refuse_foreign_layout,
    refuse_unrouted,
)
from ath.telemetry.winlogbeat_source import LOGON_FAILURE_REASONS

logger = get_logger(__name__)

SOURCE_NAME = "winevent_flat"
TELEMETRY_NAME = "flat Windows event records"

SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
SECURITY_CHANNEL = "security"
CHANNEL_TOKENS = {SYSMON_CHANNEL: "sysmon", SECURITY_CHANNEL: "security"}
ROUTING: dict[tuple[str, int], str] = {
    (SYSMON_CHANNEL, 1): EVENT_PROCESS,
    (SYSMON_CHANNEL, 3): EVENT_NETWORK,
    (SECURITY_CHANNEL, 4624): EVENT_LOGON,
    (SECURITY_CHANNEL, 4625): EVENT_LOGON,
}
TIMESTAMP_FIELDS = ("UtcTime", "TimeCreated", "EventTime", "@timestamp")
"""Tried in this order. ``UtcTime`` alone may be written without a zone (Sysmon's own
format); every later field must state one."""
RECORD_SUFFIXES = (".json", ".jsonl", ".ndjson")
ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz")
EVENT_ID_PREFIX = "evt"
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _text(value: Any) -> str:
    """Windows writes ``-`` for "no value"; the canonical schema writes ``""``."""
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("-", "null") else text


def _int_or_na(value: Any) -> Any:
    text = _text(value)
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return pd.NA


def _short_host(value: Any) -> str:
    """``WS-ALPHA.example.test`` -> ``ws-alpha``: one spelling per machine.

    An address is kept whole. Security logons sometimes put an IP in ``WorkstationName``;
    cut at the first dot, ``10.0.1.4`` became a "host" named ``10``, and identity aliasing
    then rewrote every standalone ``10`` in the case (IP addresses, version strings).
    """
    text = _text(value)
    if _IPV4.match(text) or ":" in text:
        return text.lower()
    return text.split(".", 1)[0].lower()


def _account(value: Any) -> str:
    """``EXAMPLE\\jdoe`` -> ``jdoe``; ``user@domain`` is kept as written."""
    return _text(value).rsplit("\\", 1)[-1]


def _basename(path: Any) -> str:
    return _text(path).replace("/", "\\").rsplit("\\", 1)[-1]


def _sha256_of(hashes: Any) -> str:
    """The ``SHA256=`` part of Sysmon's ``Hashes`` list, lower-cased, or ``""``."""
    for part in _text(hashes).split(","):
        name, _, value = part.partition("=")
        if name.strip().upper() == "SHA256" and value.strip():
            return value.strip().lower()
    return ""


def file_token(name: str) -> str:
    """The neutral ``file=`` token of a file (or archive member): see the module docstring."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:10]


def _event_time(record: dict[str, Any]) -> tuple[Any, str, str]:
    """``(timestamp, field used, "")`` or ``(NaT, "", why none was usable)``."""
    naive = []
    for name in TIMESTAMP_FIELDS:
        raw = _text(record.get(name))
        if not raw:
            continue
        try:
            stamp = pd.Timestamp(raw)
        except (TypeError, ValueError):
            continue
        if stamp is pd.NaT:
            continue
        if stamp.tzinfo is None:
            if name != "UtcTime":
                naive.append(name)
                continue
            stamp = stamp.tz_localize("UTC")
        return stamp.tz_convert("UTC").as_unit("ns"), name, ""
    if naive:
        return pd.NaT, "", (f"only timestamps without a timezone ({', '.join(naive)}); "
                            "refused rather than guessing the host's offset")
    return pd.NaT, "", "no parseable timestamp in " + ", ".join(TIMESTAMP_FIELDS)


def _looks_like_record(record: Any) -> bool:
    """The keys :meth:`FlatWinEventSource.load` routes on, plus any time field."""
    if not isinstance(record, dict):
        return False
    if not _text(record.get("Channel")) or not _text(record.get("EventID")):
        return False
    return any(_text(record.get(name)) for name in TIMESTAMP_FIELDS)


def _reference(record: dict[str, Any], channel: str, event_id: int, line: int, token: str) -> str:
    host = _short_host(record.get("Hostname"))
    number = _text(record.get("RecordNumber"))
    guid = _text(record.get("ProcessGuid")).strip("{}").lower()
    if number:
        head = f"host={host};channel={CHANNEL_TOKENS.get(channel, channel)};record={number}"
    elif channel == SYSMON_CHANNEL and event_id == 1 and guid:
        head = f"host={host};eid=1;guid={guid}"
    else:
        head = f"host={host};line={line}"
    return f"{head};file={token}"


@contextmanager
def _members(path: Path) -> Iterator[list[tuple[str, Any]]]:
    """``[(name, opener)]`` for one input file; archives list their record members."""
    lower = path.name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            yield [(f"{path.name}:{info.filename}",
                    (lambda info=info: io.TextIOWrapper(archive.open(info), encoding="utf-8", errors="replace")))
                   for info in archive.infolist()
                   if not info.is_dir() and info.filename.lower().endswith(RECORD_SUFFIXES)]
        return
    if lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as archive:
            yield [(f"{path.name}:{member.name}",
                    (lambda member=member: io.TextIOWrapper(archive.extractfile(member), encoding="utf-8",
                                                            errors="replace")))
                   for member in archive.getmembers()
                   if member.isfile() and member.name.lower().endswith(RECORD_SUFFIXES)]
        return
    yield [(path.name, lambda: path.open("r", encoding="utf-8", errors="replace"))]


def _lines(handle) -> Iterator[str]:
    with handle as stream:
        for line in stream:
            yield line.rstrip("\n")


@dataclass
class FlatWinEventSource(TelemetrySource):
    """Read flat JSON-lines Windows events (a directory or one file) into canonical tables."""

    directory: Path
    name: str = SOURCE_NAME

    def _inputs(self) -> list[Path]:
        path = Path(self.directory)
        if path.is_file():
            return [path]
        if path.is_dir():
            return sorted(p for p in path.iterdir()
                          if p.is_file() and p.name.lower().endswith(RECORD_SUFFIXES + ARCHIVE_SUFFIXES))
        return []

    def load(self) -> SourceLoadResult:
        inputs = self._inputs()
        if not inputs:
            raise FileNotFoundError(
                f"No flat Windows event files (*.json, *.jsonl, *.ndjson, *.zip, *.tar.gz) at {self.directory}.")

        rows: dict[str, list[dict[str, Any]]] = {EVENT_PROCESS: [], EVENT_NETWORK: [], EVENT_LOGON: []}
        issues: list[NormalizationIssue] = []
        unmapped: Counter[str] = Counter()
        time_fields: Counter[str] = Counter()
        admissions: list[FileAdmission] = []
        rows_read = 0

        for path in inputs:
            with _members(path) as members:
                if not members:
                    raise ValueError(f"{self.name}: {path.name} holds no *.json / *.jsonl member")
                for member, opener in members:
                    token = file_token(member.rsplit(":", 1)[-1])
                    admission, numbered = admit_lines(member, _lines(opener()), _looks_like_record,
                                                      telemetry=TELEMETRY_NAME)
                    admissions.append(admission)
                    if not admission.admitted:
                        refuse_foreign_layout(self.name, member, first_record(_lines(opener())), FLAT)
                        continue
                    records = routed = 0
                    sample: Any = None
                    file_unmapped: Counter[str] = Counter()
                    for line_number, line in numbered:
                        if not line.strip():
                            continue
                        rows_read += 1
                        records += 1
                        try:
                            record = json.loads(line)
                        except json.JSONDecodeError as exc:
                            issues.append(NormalizationIssue(
                                event_type=EVENT_PROCESS, reason=f"line is not valid JSON: {exc}",
                                raw_reference=f"line={line_number};file={token}"))
                            continue
                        if sample is None:
                            sample = record
                        if not isinstance(record, dict):
                            issues.append(NormalizationIssue(
                                event_type=EVENT_PROCESS, reason="line is not a JSON object",
                                raw_reference=f"line={line_number};file={token}"))
                            continue
                        channel = _text(record.get("Channel")).lower()
                        event_id = _int_or_na(record.get("EventID"))
                        table = ROUTING.get((channel, event_id)) if event_id is not pd.NA else None
                        if table is None:
                            key = f"{_text(record.get('Channel')) or '<no channel>'}:{_text(record.get('EventID')) or '?'}"
                            file_unmapped[key] += 1
                            continue
                        routed += 1
                        reference = _reference(record, channel, event_id, line_number, token)
                        row, issue, used = _build(record, table, event_id, reference, self.name)
                        if issue is not None:
                            issues.append(issue)
                            continue
                        time_fields[f"{table}:{used}"] += 1
                        rows[table].append(row)
                    unmapped.update(file_unmapped)
                    refuse_unrouted(self.name, member, records, routed, sample, dict(file_unmapped), FLAT)

        tables: dict[str, pd.DataFrame] = {
            EVENT_CONTROL: coerce_validate_and_quarantine(
                pd.DataFrame(columns=list(TABLE_COLUMNS[EVENT_CONTROL])), EVENT_CONTROL)[0],
        }
        for event_type, built in rows.items():
            for position, row in enumerate(built, start=1):
                row["event_id"] = f"{EVENT_ID_PREFIX}-{event_type}-{position:07d}"
            table, quarantined = coerce_validate_and_quarantine(
                pd.DataFrame(built, columns=list(TABLE_COLUMNS[event_type])), event_type)
            tables[event_type] = table
            issues.extend(quarantined)
        rejected = [a for a in admissions if not a.admitted]
        logger.info(
            "%s: %d file(s) admitted, %d rejected; %d record(s) read, %d process + %d network + "
            "%d logon row(s), %d issue(s), %d unmapped across %d class(es); time fields %s",
            self.name, len(admissions) - len(rejected), len(rejected), rows_read,
            len(rows[EVENT_PROCESS]), len(rows[EVENT_NETWORK]), len(rows[EVENT_LOGON]), len(issues),
            sum(unmapped.values()), len(unmapped), dict(sorted(time_fields.items())))
        for refusal in rejected:
            logger.warning("%s: %s", self.name, refusal)
        return SourceLoadResult(
            tables=tables, issues=issues, rows_read=rows_read, unmapped=dict(unmapped),
            admitted_files=tuple(admissions), timestamp_fields=dict(sorted(time_fields.items())))


def _build(record: dict[str, Any], table: str, event_id: int, reference: str, source: str):
    """``(row, None, time field)`` or ``(None, issue, "")``."""
    stamp, used, why = _event_time(record)
    if pd.isna(stamp):
        return None, NormalizationIssue(event_type=table, field="UtcTime", raw_reference=reference,
                                        reason=why), ""
    device = _short_host(record.get("Hostname"))
    if not device:
        # Never the collector's `host`: that names the WEC server, not the machine.
        return None, NormalizationIssue(event_type=table, field="Hostname", raw_reference=reference,
                                        reason="event names no host"), ""
    core = {"event_id": "", "timestamp": stamp, "event_type": table, "device": device,
            "user": _account(record.get("User")), "source": source, "source_ref": reference}
    if table == EVENT_PROCESS:
        row, issue = _process_row(record, core, reference)
    elif table == EVENT_NETWORK:
        row, issue = _network_row(record, core, reference)
    else:
        row, issue = _logon_row(record, core, reference, success=event_id == 4624)
    return row, issue, used if row is not None else ""


def _process_row(record, core, reference):
    image = _text(record.get("Image"))
    name = _basename(image)
    if not name:
        return None, NormalizationIssue(event_type=EVENT_PROCESS, field="Image", raw_reference=reference,
                                        reason="process-create event names no image")
    return {**core,
            "process_name": name,
            "process_id": _int_or_na(record.get("ProcessId")),
            "command_line": _text(record.get("CommandLine")),
            "parent_process_name": _basename(record.get("ParentImage")),
            "parent_process_id": _int_or_na(record.get("ParentProcessId")),
            "file_path": image,
            "sha256": _sha256_of(record.get("Hashes")),
            # Version-info company, not a signature verdict; see the module docstring.
            "signer": _text(record.get("Company")),
            "signature_status": SIG_UNKNOWN,
            # Sysmon 1's own time is the child's creation time, which is the one case a
            # `start` key may be derived from an event's timestamp (see instance_identity).
            "process_guid": (sysmon_identity(_text(record.get("ProcessGuid")))
                             or start_identity(core["device"], _text(record.get("ProcessId")), core["timestamp"])),
            # No fallback for the parent: this event does not say when the parent started.
            "parent_process_guid": sysmon_identity(_text(record.get("ParentProcessGuid"))),
            }, None


def _network_row(record, core, reference):
    remote_ip = _text(record.get("DestinationIp"))
    if not remote_ip:
        return None, NormalizationIssue(event_type=EVENT_NETWORK, field="DestinationIp", raw_reference=reference,
                                        reason="network-connection event names no destination")
    initiated = _text(record.get("Initiated")).lower()
    return {**core,
            "process_name": _basename(record.get("Image")),
            "process_id": _int_or_na(record.get("ProcessId")),
            # No fallback: a socket's time is not its process's creation time.
            "process_guid": sysmon_identity(_text(record.get("ProcessGuid"))),
            "remote_ip": remote_ip,
            "remote_port": _int_or_na(record.get("DestinationPort")),
            "protocol": _text(record.get("Protocol")).lower(),
            "direction": "outbound" if initiated == "true" else ("inbound" if initiated == "false" else ""),
            "remote_url": "",  # Sysmon 3 sees sockets, never URLs
            }, None


def _logon_row(record, core, reference, *, success):
    user = _account(record.get("TargetUserName"))
    if not user:
        return None, NormalizationIssue(event_type=EVENT_LOGON, field="TargetUserName", raw_reference=reference,
                                        reason="logon event names no target account")
    failure_reason = ""
    if not success:
        code = (_text(record.get("SubStatus")) or _text(record.get("Status"))).lower()
        if code in ("0x0", ""):
            code = _text(record.get("Status")).lower()
        failure_reason = LOGON_FAILURE_REASONS.get(code, code)
    return {**core,
            "user": user,
            "logon_type": _int_or_na(record.get("LogonType")),
            "source_ip": _text(record.get("IpAddress")),
            "source_device": _short_host(record.get("WorkstationName")),
            "action": "success" if success else "failure",
            "failure_reason": failure_reason,
            }, None
