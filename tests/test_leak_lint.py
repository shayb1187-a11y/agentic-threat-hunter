"""Source-identifying tokens and identity aliasing for mixed-source holdouts.

If one dataset's host names only ever appear on attacked cases, a model can learn the
host name instead of the attack. These tests pin what the lint finds, what aliasing
rewrites (and what it deliberately does not), and the limit that a neutral alias still
identifies a source by co-occurrence unless the alias pools overlap.
"""

import pandas as pd

from ath.evaluation.leak_lint import (
    alias_identities,
    alias_residue,
    identity_mapping,
    identity_tokens,
    source_identifying_tokens,
)
from ath.schema import EVENT_CONTROL, EVENT_LOGON, EVENT_NETWORK, EVENT_PROCESS, TABLE_COLUMNS
from ath.telemetry.loader import Telemetry
from ath.telemetry.normalize import coerce_and_validate

T0 = pd.Timestamp("2026-09-01T10:00:00Z")


def _telemetry(processes=(), logons=()):
    def frame(kind, rows):
        base = {"timestamp": T0, "event_type": kind, "source": "fixture", "source_ref": "", "user": "", "device": ""}
        return coerce_and_validate(pd.DataFrame([{**base, **r} for r in rows], columns=list(TABLE_COLUMNS[kind])), kind)

    return Telemetry(frame(EVENT_PROCESS, processes), frame(EVENT_NETWORK, []),
                     frame(EVENT_LOGON, logons), frame(EVENT_CONTROL, []))


def _lab_a():
    return _telemetry(
        processes=[{"event_id": "a1", "device": "DC01.corp.local", "user": r"CORP\jdoe", "process_name": "cmd.exe",
                    "command_line": r"cmd.exe /c copy C:\Users\jdoe\x.txt \\WS1\c$\ && ping WS10",
                    "file_path": r"C:\Users\jdoe\AppData\tool.exe", "process_guid": "start:DC01|4|2026",
                    "source_ref": "host.name=DC01;record_id=1"},
                   {"event_id": "a2", "device": "WS1", "user": "SYSTEM", "process_name": "svchost.exe",
                    "command_line": r"C:\Windows\System32\svchost.exe -k netsvcs", "source_ref": "host.name=WS1"}],
        logons=[{"event_id": "a3", "device": "DC01", "user": "WS1$", "source_device": "ws1", "source_ip": "10.0.0.5",
                 "action": "success", "logon_type": 3}])


def _lab_b():
    return _telemetry(processes=[
        {"event_id": "b1", "device": "VM-LAB", "user": "analyst", "process_name": "powershell.exe",
         "command_line": r"powershell -f C:\Users\analyst\run.ps1", "source_ref": "host.name=VM-LAB"}])


def test_identity_tokens_find_hosts_users_domains_and_profile_paths():
    """Built-in accounts and IP addresses are not identities of a lab; flagging them
    would bury the real tokens in noise."""
    tokens = {kind + ":" + value for (kind, _), value in identity_tokens(_lab_a()).items()}
    assert {"host:DC01", "domain:corp.local", "host:WS1", "user:jdoe", "domain:CORP",
            "profile_path:C:\\Users\\jdoe"} <= tokens
    # WS1$ is WS1's machine account: the same host, not a separate user.
    assert "user:WS1$" not in tokens
    assert not any(t.lower() in ("user:system", "host:10") for t in tokens)
    assert not any("10.0.0.5" in t for t in tokens)


def test_lint_flags_tokens_of_one_source_and_says_when_it_does_not_apply():
    shared = _telemetry(processes=[{"event_id": "s1", "device": "WS1", "user": "analyst"}])
    report = source_identifying_tokens([("a", "lab-a", _lab_a()), ("b", "lab-b", _lab_b()), ("s", "lab-b", shared)])
    flagged = {(t["kind"], t["value"], t["source_id"]) for t in report["identifying_tokens"]}
    assert ("host", "DC01", "lab-a") in flagged and ("host", "VM-LAB", "lab-b") in flagged
    # WS1 occurs in both sources, so it cannot tell them apart; analyst occurs in lab-b only.
    assert not any(value == "WS1" for _, value, _ in flagged) and ("user", "analyst", "lab-b") in flagged
    assert report["applicable"] and report["by_kind"]["host"] >= 2
    single = source_identifying_tokens([("a", "lab-a", _lab_a())])
    assert single["applicable"] is False and single["identifying_tokens"] == []


def test_aliasing_is_consistent_across_columns_and_respects_name_boundaries():
    """The same host must become the same alias in the device column, a command line,
    a UNC path, a logon's source device and a process GUID, whatever the case. Otherwise
    the model sees two hosts where there was one. ``WS10`` is not ``WS1``."""
    original = _lab_a()
    mapping = {"DC01": "HOST-01", "WS1": "HOST-02", "jdoe": "USER-01"}
    aliased = alias_identities(original, mapping)
    p, logon = aliased.processes.set_index("event_id"), aliased.logons.iloc[0]
    assert p.loc["a1", "device"] == "HOST-01.corp.local" and p.loc["a1", "user"] == r"CORP\USER-01"
    assert p.loc["a1", "command_line"] == r"cmd.exe /c copy C:\Users\USER-01\x.txt \\HOST-02\c$\ && ping WS10"
    assert p.loc["a1", "file_path"] == r"C:\Users\USER-01\AppData\tool.exe"
    assert p.loc["a1", "process_guid"] == "start:HOST-01|4|2026"
    assert logon["user"] == "HOST-02$" and logon["source_device"] == "HOST-02" and logon["device"] == "HOST-01"
    # Identifiers and the native pointer stay: refs resolve on them and the model never sees them.
    assert p.loc["a1", "source_ref"] == "host.name=DC01;record_id=1"
    assert list(aliased.processes["event_id"]) == list(original.processes["event_id"])
    assert original.processes.iloc[0]["device"] == "DC01.corp.local"  # input not mutated
    assert alias_residue(original, mapping) and alias_residue(aliased, mapping) == []


def test_residue_reports_original_names_a_partial_mapping_left_behind():
    """A mapping that misses a name leaves it in place, and the residue says where."""
    aliased = alias_identities(_lab_a(), {"DC01": "HOST-01"})
    residue = {(r["name"], r["column"]) for r in alias_residue(aliased, {"DC01": "HOST-01", "jdoe": "USER-01"})}
    assert ("jdoe", "command_line") in residue and ("jdoe", "user") in residue
    assert not any(name == "DC01" for name, _ in residue)


def test_per_source_mappings_overlap_so_aliases_stop_marking_the_source():
    """The limit of aliasing, measured: one global mapping gives every name a unique
    alias, so the lint still flags them all. A mapping per source draws both sources
    from the same pool (HOST-01 in each), and only the surplus stays identifying. That
    surplus is the residual a report must state."""
    a, b = _lab_a(), _lab_b()
    one = identity_mapping([a, b])
    globally = source_identifying_tokens([("a", "lab-a", alias_identities(a, one)),
                                          ("b", "lab-b", alias_identities(b, one))])
    per_source = source_identifying_tokens([("a", "lab-a", alias_identities(a, identity_mapping([a]))),
                                            ("b", "lab-b", alias_identities(b, identity_mapping([b])))])
    hosts = {t["value"] for t in per_source["identifying_tokens"] if t["kind"] == "host"}
    assert "HOST-01" not in hosts and hosts == {"HOST-02"}
    assert len(per_source["identifying_tokens"]) < len(globally["identifying_tokens"])
    assert identity_mapping([a]) == identity_mapping([a])  # stable
    assert identity_mapping([a]) == {"DC01": "HOST-01", "WS1": "HOST-02", "jdoe": "USER-01"}
    assert alias_identities(a, identity_mapping([a])).logons.iloc[0]["user"] == "HOST-02$"
