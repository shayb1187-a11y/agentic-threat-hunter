"""The flat Windows-event loader (``winevent-flat``): OTRF/NXLog records and ATH's exporter.

Every record here is invented (hosts ``ws-alpha``/``ws-beta``, user ``jdoe``, domain
``EXAMPLE``); none is a slice of a corpus. What the tests protect:

* **The mapping.** Raw Sysmon names become canonical columns, and the process identity
  is minted exactly as the Winlogbeat loader mints it, so one Sysmon GUID has one
  identity whichever loader read it.
* **The clock.** Sysmon's ``UtcTime`` wins; a later field is used only when it states a
  zone, and a record whose only time is naive local time is refused, not shifted.
* **The label path.** ``source_ref`` resolves through
  :func:`ath.evaluation.external_labels.resolve_refs`; the file is a neutral token placed
  last, because a file name glued to the first pair once made every ``host=`` ref miss.
* **No silent degradation.** An admitted file that routes nothing, or a Windows file in
  another layout, stops the load; a sidecar does not.
"""

from __future__ import annotations

import io
import json
import tarfile
import zipfile

import pandas as pd
import pytest

from ath.evaluation.external_labels import RESOLVED, resolve_refs
from ath.evaluation.real_cases import load_source
from ath.schema import SIG_UNKNOWN
from ath.telemetry.flat_winevent_source import FlatWinEventSource, file_token
from ath.telemetry.winevent_layout import UnreadableLayoutError
from ath.telemetry.winlogbeat_source import WinlogbeatSource

SYSMON = "Microsoft-Windows-Sysmon/Operational"

# NXLog through a WEC collector: `host`, `port` and `tags` describe the collector.
NXLOG_PROCESS = {
    "Hostname": "WS-ALPHA.example.test", "Channel": SYSMON, "EventID": 1, "RecordNumber": 5001,
    "host": "collector.example.test", "port": 60737, "tags": ["dataset"],
    "UtcTime": "2021-03-04 05:06:07.891", "EventTime": "2021-03-04 00:06:07",
    "@timestamp": "2021-03-04T05:06:09.000Z",
    "Image": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\tool.exe",
    "CommandLine": "\"C:\\Users\\jdoe\\AppData\\Local\\Temp\\tool.exe\" /q",
    "ProcessGuid": "{AAAA1111-2222-3333-4444-555566667777}", "ProcessId": "4242",
    "ParentProcessGuid": "{BBBB1111-2222-3333-4444-555566667777}", "ParentProcessId": "900",
    "ParentImage": "C:\\Windows\\explorer.exe", "User": "EXAMPLE\\jdoe",
    "Hashes": "SHA1=00AA,MD5=11BB,SHA256=ABCDEF0123,IMPHASH=22CC", "Company": "-",
}

# What scripts/export_sysmon_jsonl.ps1 writes: TimeCreated in UTC with 7 fraction digits.
EXPORT_PROCESS = {
    "Hostname": "ws-beta", "Channel": SYSMON, "EventID": 1, "RecordNumber": 77,
    "TimeCreated": "2021-03-04T06:00:00.1234567Z",
    "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
    "ProcessGuid": "{cccc1111-2222-3333-4444-555566667777}", "ProcessId": "12",
    "ParentImage": "C:\\Windows\\explorer.exe", "ParentProcessId": "11",
    "User": "WS-BETA\\jdoe", "Hashes": "SHA256=FEED", "Company": "Microsoft Corporation",
}

NETWORK = {
    "Hostname": "WS-ALPHA.example.test", "Channel": SYSMON, "EventID": 3, "RecordNumber": 5002,
    "UtcTime": "2021-03-04 05:06:10.000", "Image": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\tool.exe",
    "ProcessGuid": "{AAAA1111-2222-3333-4444-555566667777}", "ProcessId": "4242",
    "User": "EXAMPLE\\jdoe", "Protocol": "tcp", "Initiated": "true",
    "DestinationIp": "192.0.2.10", "DestinationPort": "443",
}


def _logon(channel, event_id, record, **extra):
    return {"Hostname": "ws-alpha", "Channel": channel, "EventID": event_id, "RecordNumber": record,
            "TimeCreated": "2021-03-04T05:00:00+00:00", "TargetUserName": "jdoe",
            "TargetDomainName": "EXAMPLE", "LogonType": "3", "IpAddress": "192.0.2.20",
            "WorkstationName": "WS-BETA.example.test", **extra}


def _write(directory, *records, name="events.jsonl"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return directory


def _load(directory):
    return FlatWinEventSource(directory).load()


def test_nxlog_process_create_maps_raw_sysmon_fields(tmp_path):
    """Every canonical column comes from the event's own field, never from the collector."""
    result = _load(_write(tmp_path / "in", NXLOG_PROCESS))
    row = result.tables["process"].iloc[0]
    assert row["device"] == "ws-alpha"  # short, lower-cased Hostname; not the collector's `host`
    assert row["user"] == "jdoe"
    assert row["file_path"] == NXLOG_PROCESS["Image"] and row["process_name"] == "tool.exe"
    assert row["command_line"] == NXLOG_PROCESS["CommandLine"]
    assert (row["process_id"], row["parent_process_id"]) == (4242, 900)
    assert row["parent_process_name"] == "explorer.exe"
    assert row["sha256"] == "abcdef0123"
    assert row["signer"] == "" and row["signature_status"] == SIG_UNKNOWN  # "-" is no company
    assert row["process_guid"] == "sysmon:aaaa1111-2222-3333-4444-555566667777"
    assert row["parent_process_guid"] == "sysmon:bbbb1111-2222-3333-4444-555566667777"
    assert "collector" not in " ".join(str(v) for v in row.to_dict().values())


def test_process_identity_is_the_one_winlogbeat_mints_for_the_same_guid(tmp_path):
    """Two loaders reading one Sysmon GUID must agree, or a cross-source join splits it."""
    ecs = {"@timestamp": "2021-03-04T05:06:07.891Z", "host": {"name": "ws-alpha"},
           "winlog": {"channel": SYSMON, "event_id": 1, "record_id": 1},
           "process": {"name": "tool.exe", "pid": 4242, "entity_id": NXLOG_PROCESS["ProcessGuid"],
                       "parent": {"entity_id": NXLOG_PROCESS["ParentProcessGuid"]}}}
    winlogbeat = WinlogbeatSource(_write(tmp_path / "wlb", ecs)).load().tables["process"].iloc[0]
    flat = _load(_write(tmp_path / "flat", NXLOG_PROCESS)).tables["process"].iloc[0]
    assert flat["process_guid"] == winlogbeat["process_guid"]
    assert flat["parent_process_guid"] == winlogbeat["parent_process_guid"]


def test_exporter_layout_reads_time_created_and_keeps_signer(tmp_path):
    """The lab exporter writes no UtcTime on this record; its zoned TimeCreated is used."""
    result = _load(_write(tmp_path / "in", EXPORT_PROCESS))
    row = result.tables["process"].iloc[0]
    assert row["timestamp"] == pd.Timestamp("2021-03-04T06:00:00.1234567Z")
    assert row["device"] == "ws-beta" and row["user"] == "jdoe"
    assert row["signer"] == "Microsoft Corporation" and row["sha256"] == "feed"
    assert result.timestamp_fields == {"process:TimeCreated": 1}


def test_utc_time_wins_and_naive_local_time_is_refused_not_shifted(tmp_path):
    """NXLog's EventTime is the host's wall clock with no zone. Reading it as UTC would
    move the event by the host's offset (five hours here), so it is never used."""
    naive_only = {**EXPORT_PROCESS, "RecordNumber": 78, "EventTime": "2021-03-04 01:00:00"}
    del naive_only["TimeCreated"]
    collector = {**naive_only, "RecordNumber": 79, "@timestamp": "2021-03-04T06:00:05Z"}
    result = _load(_write(tmp_path / "in", NXLOG_PROCESS, naive_only, collector))
    stamps = dict(zip(result.tables["process"]["source_ref"].str.split(";file").str[0],
                      result.tables["process"]["timestamp"]))
    assert stamps["host=ws-alpha;channel=sysmon;record=5001"] == pd.Timestamp("2021-03-04T05:06:07.891Z")
    assert stamps["host=ws-beta;channel=sysmon;record=79"] == pd.Timestamp("2021-03-04T06:00:05Z")
    assert "host=ws-beta;channel=sysmon;record=78" not in stamps
    (issue,) = result.issues
    assert "without a timezone (EventTime)" in issue.reason
    assert result.timestamp_fields == {"process:@timestamp": 1, "process:UtcTime": 1}


def test_source_refs_resolve_and_carry_a_neutral_file_token_last(tmp_path):
    """Refs are how a label names a record. A file name leaks the dataset and, glued to the
    first pair, broke resolution; the token is last and says nothing about the dataset."""
    no_record = {k: v for k, v in EXPORT_PROCESS.items() if k != "RecordNumber"}
    no_anything = {**no_record, "ProcessGuid": ""}
    directory = _write(tmp_path / "in", NXLOG_PROCESS, no_record, no_anything, name="apt-lab-day1.jsonl")
    result = _load(directory)
    refs = list(result.tables["process"]["source_ref"])
    token = file_token("apt-lab-day1.jsonl")
    assert refs == [f"host=ws-alpha;channel=sysmon;record=5001;file={token}",
                    f"host=ws-beta;eid=1;guid=cccc1111-2222-3333-4444-555566667777;file={token}",
                    f"host=ws-beta;line=3;file={token}"]
    assert "apt" not in token and all(r.endswith(f";file={token}") for r in refs)

    telemetry, _ = load_source("winevent-flat", directory)
    wanted = ["host=ws-alpha;channel=sysmon;record=5001",
              "host=ws-beta;eid=1;guid=cccc1111-2222-3333-4444-555566667777"]
    resolved = resolve_refs(wanted, telemetry)
    assert all(resolved[ref].status == RESOLVED for ref in wanted)


def test_mixed_channels_route_by_class_and_count_the_rest(tmp_path):
    """One capture writes `Security` and `security`; both are the Security log. A Sysmon
    class with no canonical table is counted, not dropped silently and not guessed at."""
    records = [
        NXLOG_PROCESS, NETWORK,
        _logon("Security", 4624, 9001),
        _logon("security", 4625, 9002, TargetUserName="EXAMPLE\\jdoe", SubStatus="0xC000006A"),
        {**NETWORK, "EventID": 10, "RecordNumber": 5003},
        _logon("System", 7036, 9003),
    ]
    result = _load(_write(tmp_path / "in", *records))
    net = result.tables["network"].iloc[0]
    assert (net["remote_ip"], net["remote_port"], net["direction"], net["protocol"]) == ("192.0.2.10", 443, "outbound", "tcp")
    assert net["process_guid"] == "sysmon:aaaa1111-2222-3333-4444-555566667777"
    logons = result.tables["logon"].sort_values("source_ref").reset_index(drop=True)
    assert list(logons["action"]) == ["success", "failure"]
    assert list(logons["user"]) == ["jdoe", "jdoe"]
    assert logons["failure_reason"].iloc[1] == "bad_password"
    assert logons["source_device"].iloc[0] == "ws-beta"
    assert logons["source_ref"].iloc[1].startswith("host=ws-alpha;channel=security;record=9002")
    assert result.unmapped == {f"{SYSMON}:10": 1, "System:7036": 1}
    assert result.tables["control"].empty


def test_an_ip_workstation_name_stays_an_address_and_never_becomes_a_host_to_alias(tmp_path):
    """Cut at the first dot, ``10.0.1.4`` became a host named ``10``; identity aliasing then
    rewrote every standalone ``10`` in a case, IP addresses and version strings included."""
    from ath.evaluation.leak_lint import identity_tokens
    from ath.evaluation.real_cases import _telemetry

    records = [_logon("Security", 4624, 9101, WorkstationName="10.0.1.4"),
               _logon("Security", 4624, 9102, WorkstationName="fe80::1")]
    result = _load(_write(tmp_path / "in", *records))
    assert sorted(result.tables["logon"]["source_device"]) == ["10.0.1.4", "fe80::1"]
    hosts = {value for (kind, value) in identity_tokens(_telemetry(result.tables)) if kind == "host"}
    assert hosts == {"ws-alpha"}


def test_zip_and_tar_members_give_the_same_refs_as_the_extracted_file(tmp_path):
    """OTRF ships archives. A ref must not depend on whether a file was unpacked first."""
    body = (json.dumps(NXLOG_PROCESS) + "\n").encode()
    plain = _load(_write(tmp_path / "plain", NXLOG_PROCESS, name="capture.json"))
    with zipfile.ZipFile(tmp_path / "capture.zip", "w") as archive:
        archive.writestr("inner/capture.json", body)
    with tarfile.open(tmp_path / "capture.tar.gz", "w:gz") as archive:
        info = tarfile.TarInfo("inner/capture.json")
        info.size = len(body)
        archive.addfile(info, io.BytesIO(body))
    expected = list(plain.tables["process"]["source_ref"])
    for archive_name in ("capture.zip", "capture.tar.gz"):
        loaded = FlatWinEventSource(tmp_path / archive_name).load()
        assert list(loaded.tables["process"]["source_ref"]) == expected


def test_a_sidecar_is_refused_quietly_but_other_windows_layouts_stop_the_load(tmp_path):
    """A statistics file is not telemetry. A Winlogbeat 6 file is, and leaving it out would
    shrink the capture without anyone deciding to."""
    directory = _write(tmp_path / "in", NXLOG_PROCESS)
    (directory / "stats.json").write_text(json.dumps({"rows": 3, "hosts": 1}) + "\n", encoding="utf-8")
    result = _load(directory)
    assert len(result.tables["process"]) == 1 and len(result.rejected_files) == 1

    wlb6 = {"@timestamp": "2019-05-18T20:19:20.052Z", "log_name": "Security", "event_id": 4624,
            "computer_name": "ws-alpha", "event_data": {"TargetUserName": "jdoe"}}
    _write(directory, wlb6, name="old-beat.json")
    with pytest.raises(UnreadableLayoutError, match="Winlogbeat 6"):
        _load(directory)


def test_an_admitted_file_that_routes_nothing_is_an_error(tmp_path):
    """Only unmapped classes in a file means this loader contributes nothing from it; that
    is said out loud rather than returned as an empty table."""
    only_access = {**NETWORK, "EventID": 10}
    with pytest.raises(UnreadableLayoutError, match="routed 0 of 1 record"):
        _load(_write(tmp_path / "in", only_access))


def test_the_elastic_loader_keeps_an_ip_host_whole_too():
    """Same defect, second loader: an address cut at its first dot becomes a host named
    after its first octet, which identity aliasing would then rewrite across the case."""
    from ath.telemetry.elastic_winevent_source import _short_host

    assert _short_host("10.0.1.4") == "10.0.1.4"
    assert _short_host("fe80::1") == "fe80::1"
    assert _short_host("WS-02.corp.example") == "ws-02"
