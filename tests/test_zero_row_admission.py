"""No loader may admit a Windows file and return nothing from it; no case may be empty.

The defect: a Winlogbeat 6 export (top-level ``log_name`` / ``event_id`` /
``event_data``) carries ``event_id`` and ``@timestamp``, which is enough for the
Elastic/HELK loader's admission sniff. It was admitted, routed 0 rows, and reported its
records as "unmapped" -- a load that looked like a quiet export. The Winlogbeat loader
refused the same file at admission and said so only in a log warning. A case built on
either load had an empty slice, and nothing stopped it being built.

Every record below is a tiny invented one (host ``ws-alpha``, user ``jdoe``).
"""

from __future__ import annotations

import json

import pytest

from ath.evaluation import real_cases as real
from ath.telemetry.elastic_winevent_source import ElasticWinEventSource
from ath.telemetry.winevent_layout import (
    FLAT,
    HELK,
    WINLOGBEAT_6,
    UnreadableLayoutError,
    likely_layout,
)
from ath.telemetry.winlogbeat_source import WinlogbeatSource

WLB6 = {"@timestamp": "2019-05-18T20:19:20.052Z", "log_name": "Microsoft-Windows-Sysmon/Operational",
        "event_id": 1, "computer_name": "ws-alpha.example.test", "record_number": "7",
        "event_data": {"Image": "C:\\Windows\\System32\\cmd.exe", "User": "EXAMPLE\\jdoe"}}
FLAT_RECORD = {"Hostname": "ws-alpha", "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1,
               "RecordNumber": 7, "UtcTime": "2019-05-18 20:19:20.052", "Image": "C:\\Windows\\System32\\cmd.exe"}
HELK_RECORD = {"_channel": "sysmon", "event_id": "1", "event_original_time": "2019-05-18T20:19:20Z",
               "host_name": "ws-alpha", "process_name": "cmd.exe"}
ECS_RECORD = {"@timestamp": "2019-05-18T20:19:20.052Z", "host": {"name": "ws-alpha"},
              "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational", "event_id": 1, "record_id": 7},
              "process": {"name": "cmd.exe", "pid": 4}}


def _write(directory, *records, name="events.jsonl"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return directory


def test_layouts_are_named_by_their_keys():
    """The error has to say what the file is, or the reader cannot pick the right loader."""
    assert likely_layout(WLB6) == WINLOGBEAT_6
    assert likely_layout(FLAT_RECORD) == FLAT
    assert likely_layout(HELK_RECORD) == HELK
    assert likely_layout({**HELK_RECORD, "log_name": "Security"}) == HELK  # HELK keeps log_name
    assert likely_layout({"_source": HELK_RECORD}) == HELK


def test_elastic_loader_refuses_an_admitted_winlogbeat6_file_instead_of_loading_nothing(tmp_path):
    with pytest.raises(UnreadableLayoutError, match=r"routed 0 of 2 record\(s\).*Winlogbeat 6"):
        ElasticWinEventSource(_write(tmp_path / "in", WLB6, {**WLB6, "record_number": "8"})).load()


def test_winlogbeat_loader_raises_on_a_winlogbeat6_file_instead_of_warning(tmp_path):
    with pytest.raises(UnreadableLayoutError, match="Winlogbeat 6"):
        WinlogbeatSource(_write(tmp_path / "in", WLB6)).load()


def test_each_windows_loader_names_the_kind_that_reads_a_foreign_file(tmp_path):
    """A flat file given to the Winlogbeat or Elastic loader points at winevent-flat."""
    for source in (WinlogbeatSource, ElasticWinEventSource):
        with pytest.raises(UnreadableLayoutError, match="winevent-flat"):
            source(_write(tmp_path / source.__name__, FLAT_RECORD)).load()


def test_own_layout_with_only_unmapped_classes_says_so(tmp_path):
    """Right loader, nothing it maps: the remedy is another export, and the message says that."""
    access = {**ECS_RECORD, "winlog": {**ECS_RECORD["winlog"], "event_id": 10}}
    with pytest.raises(UnreadableLayoutError, match="class it does not map"):
        WinlogbeatSource(_write(tmp_path / "in", access)).load()


def test_sidecars_are_still_refused_quietly_beside_telemetry(tmp_path):
    """The loud path is only for Windows telemetry; a statistics file stays a sidecar."""
    directory = _write(tmp_path / "in", ECS_RECORD)
    (directory / "stats.json").write_text(json.dumps({"lines": 1}) + "\n", encoding="utf-8")
    result = WinlogbeatSource(directory).load()
    assert len(result.tables["process"]) == 1 and len(result.rejected_files) == 1


def test_build_refuses_a_case_whose_slice_is_empty(tmp_path):
    """A window that misses the data would otherwise build an evidence-free case."""
    source = _write(tmp_path / "flat", FLAT_RECORD)
    spec = {"spec_version": real.SPEC_VERSION, "name": "empty", "cases": [{
        "key": "c1", "source": {"kind": "winevent-flat", "path": str(source)},
        "window": {"start": "2020-01-01T00:00:00Z", "end": "2020-01-01T01:00:00Z"},
        "expected_decision": "benign", "provenance": "synthetic", "label_source": "test",
        "anchor_refs": ["host=ws-alpha;channel=sysmon;record=7"]}]}
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match=r"case 'c1': the slice holds 0 rows \(the source kept 1\)"):
        real.build_bundle(path, tmp_path / "bundle")
