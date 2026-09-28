"""``"alias_identities": true``: host and user names aliased at build, after ref resolution.

When a holdout mixes datasets, a host or user name can say which dataset a case came
from, and where datasets differ in label mix the name can stand in for the label. The
builder can now replace them with neutral aliases. What must hold:

* every model-visible column is rewritten consistently (the device, the account, and the
  same names inside command lines and paths get the same alias);
* labels still resolve: refs were resolved on the native slice, and ``source_ref`` is
  kept native in the bundle;
* the estate baseline is aliased with the same mapping, so "seen on 1 of 4 hosts" still
  finds its path and names only aliases;
* the mapping is deterministic, stored and sealed; the leak lint is re-run on the
  aliased slices and both counts are kept.

Records are invented (``ws-01``, ``jdoe``, ``example.test``; ``pc-01``, ``asmith``,
``other.test``).
"""

from __future__ import annotations

import hashlib
import json

import pytest

from ath.evaluation import real_cases as real

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _process(host, domain, user, record, image, minute):
    return {"Hostname": f"{host}.{domain}", "Channel": SYSMON, "EventID": 1, "RecordNumber": record,
            "UtcTime": f"2021-03-04 05:{minute:02d}:00.000", "Image": image,
            "CommandLine": f"\"{image}\" \\\\{host}\\share --user {user}",
            "ProcessGuid": f"{{0000{record:04d}-0000-0000-0000-000000000000}}", "ProcessId": str(record),
            "ParentImage": "C:\\Windows\\explorer.exe", "User": f"CORP\\{user}", "Company": "-"}


def _capture(directory, hosts, domain, user):
    records, number = [], 0
    for host in hosts:
        for image in ("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\cmd.exe"):
            number += 1
            records.append(_process(host, domain, user, number, image, number))
    records.append(_process(hosts[0], domain, user, 99, f"C:\\Users\\{user}\\AppData\\Local\\Temp\\{hosts[0]}\\tool.exe", 59))
    directory.mkdir(parents=True)
    (directory / "capture.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


@pytest.fixture(scope="module")
def two_sources(tmp_path_factory):
    root = tmp_path_factory.mktemp("alias")
    _capture(root / "a", ("ws-01", "ws-02"), "example.test", "jdoe")
    _capture(root / "b", ("pc-01", "pc-02"), "other.test", "asmith")
    return root


def _case(key, path, host, source_id, decision):
    return {"key": key, "source": {"kind": "winevent-flat", "path": path}, "devices": [host],
            "expected_decision": decision, "provenance": "synthetic", "label_source": "test fixture",
            "anchor_refs": [f"host={host};channel=sysmon;record=99"], "source_id": source_id,
            "baseline_source": [path]}


def _spec(root, name="aliased", alias=True):
    spec = {"spec_version": real.SPEC_VERSION, "name": name, "seed_mode": real.ANALYST, "alias_identities": alias,
            "cases": [_case("a1", "a", "ws-01", "lab-a", "malicious"),
                      _case("b1", "b", "pc-01", "lab-b", "benign")]}
    path = root / f"{name}.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def built(two_sources):
    bundle_dir = two_sources / "bundle"
    return {"dir": bundle_dir, "bundle": real.build_bundle(_spec(two_sources), bundle_dir)}


def _visible_text(telemetry):
    frame = telemetry.processes.drop(columns=["source_ref", "source", "event_id", "timestamp", "event_type"])
    return " ".join(str(v) for v in frame.to_numpy().ravel()).lower()


def test_names_are_aliased_everywhere_the_model_can_read_them(built):
    cases = {c.key: c for c in real.real_cases(built["dir"])}
    text = _visible_text(cases["a1"].telemetry)
    for native in ("ws-01", "jdoe"):
        assert native not in text
    row = cases["a1"].telemetry.processes.set_index("event_id").loc[cases["a1"].anchor_ids[0]]
    # One alias per name, the same in the device column, the account and inside strings.
    assert row["device"].startswith("HOST-") and row["user"].startswith("USER-")
    assert f"\\\\{row['device']}\\share --user {row['user']}" in row["command_line"]
    assert f"\\Users\\{row['user']}\\" in row["file_path"] and f"\\{row['device']}\\tool.exe" in row["file_path"]


def test_labels_still_resolve_and_source_ref_stays_native(built):
    """Resolution happened on the native slice; the bundle keeps the native pointer."""
    for entry in built["bundle"]["cases"]:
        assert entry["status"] == real.INVESTIGABLE and len(entry["anchor_ids"]) == 1
    case = next(c for c in real.real_cases(built["dir"]) if c.key == "a1")
    refs = case.telemetry.processes.set_index("event_id")["source_ref"]
    assert refs.loc[case.anchor_ids[0]].startswith("host=ws-01;channel=sysmon;record=99;file=")


def test_the_baseline_is_aliased_with_the_same_mapping(built):
    case = next(c for c in real.real_cases(built["dir"]) if c.key == "a1")
    env = real.prepare(case)[2]
    tool = case.telemetry.processes.set_index("event_id").loc[case.anchor_ids[0], "file_path"]
    reach = env.path_reach(tool)
    assert reach is not None and reach.render() == "seen on 1 of 2 hosts"
    assert all(h.startswith("HOST-") for h in case.baseline["hosts"])
    assert "ws-0" not in json.dumps(case.baseline)


def test_the_alias_map_is_stored_sealed_and_deterministic(built, two_sources):
    record = built["bundle"]["identity_aliasing"]
    data = (built["dir"] / "ALIASES.json").read_bytes()
    assert record["sha256"] == hashlib.sha256(data).hexdigest()
    groups = json.loads(data)["groups"]
    assert set(groups["lab-a"]) == {"ws-01", "ws-02", "jdoe"} and set(groups["lab-b"]) == {"pc-01", "pc-02", "asmith"}
    # Both sources draw from one pool, so an alias alone does not name a source.
    assert sorted(groups["lab-a"].values()) == sorted(groups["lab-b"].values())
    assert record["residue"] == {}
    again = real.build_bundle(_spec(two_sources), two_sources / "again")
    assert (two_sources / "again" / "ALIASES.json").read_bytes() == data
    assert again["bundle_sha256"] == built["bundle"]["bundle_sha256"]


def test_the_leak_lint_is_rerun_on_the_aliased_slices(built):
    """Before aliasing, host, user and profile-path tokens each name one source; after
    it, none does, because both sources draw aliases from one pool. The record keeps
    both counts, and names the columns aliasing never touches."""
    record = built["bundle"]["identity_aliasing"]
    assert set(record["leak_lint_before"]["by_kind"]) == {"host", "user", "profile_path"}
    assert record["leak_lint_after"]["identifying_tokens"] == 0
    assert "source_ref" in record["not_aliased_columns"]


def test_the_flag_must_be_a_boolean(two_sources, tmp_path):
    spec = json.loads(_spec(two_sources, name="flag").read_text(encoding="utf-8"))
    spec["alias_identities"] = "yes"
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match="alias_identities must be true or false"):
        real.load_spec(path)


def test_without_the_flag_nothing_is_aliased(two_sources):
    bundle = real.build_bundle(_spec(two_sources, name="plain", alias=False), two_sources / "plain")
    assert "identity_aliasing" not in bundle and not (two_sources / "plain" / "ALIASES.json").exists()
    case = next(c for c in real.real_cases(two_sources / "plain") if c.key == "a1")
    assert set(case.telemetry.processes["device"]) == {"ws-01"}
