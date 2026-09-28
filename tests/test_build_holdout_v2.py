"""The holdout-v2 builder's declared rules, on tiny invented records.

What these tests protect:

* **The selection rules do what SELECTION_RULES says.** The diversity caps keep at most
  the declared number per behaviour pattern and per (capture, host), by a seeded draw,
  and say why each dropped case went.
* **A draft cannot pass for a final set.** Without VM recordings and a complete
  ``labels.json`` the builder writes only ``*.DRAFT.json`` files marked ``"final":
  false`` and names what is missing.
* **Window matching is duration first.** A benign window keeps its partner's duration
  by shifting inside its allowed span, and is clipped only when the span is shorter; a
  window never runs past its host's attack onset minus the margin.
* **The VM sampler is seeded and spreads its picks.**

Every record here is invented. No OTRF, DEDALE or VM data is read.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_holdout_v2 as h2  # noqa: E402
from ath.evaluation import real_cases as real  # noqa: E402

T0 = pd.Timestamp("2021-03-01T10:00:00Z")


def _minutes(n):
    return T0 + pd.Timedelta(minutes=n)


# -- diversity ----------------------------------------------------------------------------------


def _cand(i, parent, image, capture="day1", host="alpha"):
    return {"_id": f"m{i}", "parent": parent, "image": image, "capture": capture, "host": host}


def test_pattern_cap_keeps_at_most_the_declared_number_per_parent_child_pattern():
    candidates = [_cand(i, "C:\\Windows\\explorer.exe", "cmd.exe", host=f"h{i}") for i in range(4)]
    candidates.append(_cand(9, "services.exe", "cmd.exe", host="h9"))
    kept, dropped = h2.diversity_select(candidates, pattern_cap=2, host_cap=10)
    assert len(kept) == 3
    assert sum(c["parent"].endswith("explorer.exe") for c in kept) == 2
    assert [d["_excluded"] for d in dropped] == ["more than 2 cases share this parent->child pattern"] * 2
    # a seeded draw: the same inputs drop the same cases
    again, _ = h2.diversity_select(candidates, pattern_cap=2, host_cap=10)
    assert [c["_id"] for c in again] == [c["_id"] for c in kept]


def test_host_capture_cap_applies_after_the_pattern_cap_and_keeps_anchor_order():
    candidates = [_cand(i, "p.exe", f"c{i}.exe", host="alpha") for i in range(6)]
    candidates.append(_cand(7, "p.exe", "c7.exe", capture="day2", host="alpha"))
    kept, dropped = h2.diversity_select(candidates, pattern_cap=2, host_cap=4)
    day1 = [c for c in kept if c["capture"] == "day1"]
    assert len(day1) == 4 and len(dropped) == 2
    assert [c["_id"] for c in kept] == sorted((c["_id"] for c in kept), key=lambda k: int(k[1:]))
    assert all(d["_excluded"] == "more than 4 cases share this capture and host" for d in dropped)
    assert any(c["capture"] == "day2" for c in kept)


def test_seed_family_is_a_fixed_table_over_the_parent_image():
    assert h2.seed_family("C:\\Windows\\explorer.exe") == "user-shell-launch"
    assert h2.seed_family("WSMPROVHOST.EXE") == "winrm-remote"
    assert h2.seed_family("") == h2.OTHER_FAMILY
    assert h2.seed_family(None) == h2.OTHER_FAMILY


def test_gain_threshold_is_a_quarter_of_the_planned_cases():
    assert h2.gain_threshold(12) == 3
    assert h2.gain_threshold(25) == 6
    assert h2.gain_threshold(15) == 4
    assert h2.gain_threshold(2) == 1


# -- onsets, spans, windows -------------------------------------------------------------------------


def test_a_domain_controller_takes_its_capture_s_first_onset():
    onsets = h2.attack_onsets({("day1", "a"): _minutes(10), ("day1", "b"): _minutes(3), ("day2", "a"): _minutes(50)},
                              dc_hosts=("dc",), captures=("day1", "day2"))
    assert onsets[("day1", "dc")] == _minutes(3)
    assert onsets[("day2", "dc")] == _minutes(50)
    assert ("day1", "c") not in onsets  # a host no step names has no onset


def test_allowed_span_ends_at_onset_minus_margin_or_at_the_capture_end():
    capture = (_minutes(0), _minutes(40))
    assert h2.allowed_span(capture) == (_minutes(0), _minutes(40))
    assert h2.allowed_span(capture, _minutes(20)) == (_minutes(0), _minutes(18))
    assert h2.allowed_span(capture, _minutes(60)) == (_minutes(0), _minutes(40))


def test_place_window_shifts_to_keep_the_duration_and_clips_only_a_short_span():
    duration = pd.Timedelta(minutes=30)
    start, end, shift, clipped = h2.place_window(_minutes(-10), duration, (_minutes(0), _minutes(60)))
    assert (start, end, clipped) == (_minutes(0), _minutes(30), []) and shift == pd.Timedelta(minutes=10)
    start, end, shift, clipped = h2.place_window(_minutes(45), duration, (_minutes(0), _minutes(60)))
    assert (start, end, clipped) == (_minutes(30), _minutes(60), [])
    start, end, _, clipped = h2.place_window(_minutes(0), duration, (_minutes(0), _minutes(12)))
    assert (start, end, clipped) == (_minutes(0), _minutes(12), ["end"])


def _mal(i, start, end, seed):
    return {"_id": f"mal{i}", "window": {"start": h2._iso(start), "end": h2._iso(end)}, "_seed_ts": seed}


def test_window_matching_takes_partner_durations_in_turn_and_respects_the_onset_bound():
    malicious = [_mal(1, _minutes(0), _minutes(30), _minutes(10)), _mal(2, _minutes(0), _minutes(20), _minutes(5))]
    benign = [{"_id": f"ben{i}", "_seed_ts": _minutes(100 + 5 * i), "_span": (_minutes(80), _minutes(140))}
              for i in range(3)]
    benign.append({"_id": "ben-onset", "_seed_ts": _minutes(90), "_span": h2.allowed_span((_minutes(80), _minutes(140)),
                                                                                        _minutes(97))})
    pairs = h2.match_windows(malicious, benign, seed=7)
    partners = list(malicious)
    random.Random(7).shuffle(partners)
    assert [p["malicious"] for p in pairs] == [partners[i % 2]["_id"] for i in range(4)]
    for pair, ben in zip(pairs, benign):
        start, end = pd.Timestamp(ben["window"]["start"]), pd.Timestamp(ben["window"]["end"])
        assert start <= ben["_seed_ts"] <= end
        assert end <= ben["_span"][1]
        if not ben["_clipped"]:
            assert round((end - start).total_seconds() / 3600, 3) == pair["duration_hours"]
    onset_case = benign[-1]
    assert pd.Timestamp(onset_case["window"]["end"]) <= _minutes(95)


def test_window_matching_refuses_a_seed_outside_its_allowed_span():
    malicious = [_mal(1, _minutes(0), _minutes(30), _minutes(10))]
    late = [{"_id": "late", "_seed_ts": _minutes(99), "_span": (_minutes(0), _minutes(50))}]
    with pytest.raises(ValueError, match="outside its allowed span"):
        h2.match_windows(malicious, late)


def test_malicious_window_is_seed_plus_minus_the_pad_clipped_to_the_capture():
    start, end = h2.malicious_window(_minutes(10), (_minutes(0), _minutes(100)))
    assert (start, end) == (_minutes(0), _minutes(40))


# -- VM: labels, inventory, draft-vs-final ------------------------------------------------------------


def _labels(sessions):
    return {"format": "ath-vm-labels-v1", "sessions": sessions}


def test_vm_labels_must_declare_every_session_and_agree_with_their_attacks():
    files = ["s1.jsonl", "s2.jsonl"]
    assert h2.validate_vm_labels({"sessions": {}}, files)[0].startswith("labels.json must be")
    problems = h2.validate_vm_labels(_labels({"s1.jsonl": {"attack_activity": False}}), files)
    assert problems == ["session 's2.jsonl' is not declared in labels.json"]
    attack = {"test_id": "T0000-1", "technique": "T0000", "host": "WS", "start": "2021-03-01T10:00:00Z",
              "end": "2021-03-01T10:05:00Z", "anchor_contains": "tool.exe"}
    ok = _labels({"s1.jsonl": {"attack_activity": False}, "s2.jsonl": {"attack_activity": True, "attacks": [attack]}})
    assert h2.validate_vm_labels(ok, files) == []
    liar = _labels({"s1.jsonl": {"attack_activity": False, "attacks": [attack]}, "s2.jsonl": {"attack_activity": False}})
    assert "attack_activity is False but 1 attack(s) are listed" in " ".join(h2.validate_vm_labels(liar, files))
    naive = _labels({"s1.jsonl": {"attack_activity": False},
                     "s2.jsonl": {"attack_activity": True, "attacks": [{**attack, "start": "2021-03-01T10:00:00"}]}})
    assert "UTC ISO" in " ".join(h2.validate_vm_labels(naive, files))


def test_no_vm_recordings_means_draft_with_what_is_missing(tmp_path):
    final, missing = h2.final_status(h2.inventory_vm(tmp_path))
    assert final is False
    assert any("no VM recordings" in m for m in missing) and any("labels.json" in m for m in missing)


def test_recordings_without_labels_are_still_a_draft_and_complete_labels_make_it_final(tmp_path):
    sessions = tmp_path / "vm" / "WS01" / "sessions"
    sessions.mkdir(parents=True)
    (sessions / "s1.jsonl").write_text("{}\n", encoding="utf-8")
    final, missing = h2.final_status(h2.inventory_vm(tmp_path))
    assert final is False and missing == ["WS01: no labels.json beside sessions/ (the recorder's notes; format in VM_LAYOUT)"]
    (tmp_path / "vm" / "WS01" / "labels.json").write_text(
        json.dumps(_labels({"s1.jsonl": {"attack_activity": False}})), encoding="utf-8")
    inventory = h2.inventory_vm(tmp_path)
    assert h2.final_status(inventory) == (True, [])
    assert inventory["WS01"]["source_id"] == "vm-ws01"


def test_vm_benign_is_split_evenly_with_the_remainder_to_earlier_names():
    assert h2.split_vm_benign(["b", "a", "c"], total=10) == {"a": 4, "b": 3, "c": 3}
    assert h2.split_vm_benign([], total=10) == {}


def _record(session, host, minute, n, admin=False):
    return {"session": session, "host": host, "ts": _minutes(minute), "ref": f"host={host};record={n}", "admin": admin}


def test_vm_sampler_spreads_keeps_the_gap_prefers_admin_picks_and_is_seeded():
    records = [_record("s1", "ws", m, m) for m in range(0, 180, 5)]
    records += [_record("s2", "ws", m, 1000 + m, admin=(m % 20 == 0)) for m in range(0, 120, 5)]
    picks = h2.sample_vm_benign(records, 4, seed=3, min_gap=pd.Timedelta(minutes=45), admin_picks=1)
    assert len(picks) == 4
    assert {p["session"] for p in picks} == {"s1", "s2"}
    for session in ("s1", "s2"):
        times = sorted(p["ts"] for p in picks if p["session"] == session)
        assert all(b - a >= pd.Timedelta(minutes=45) for a, b in zip(times, times[1:]))
    assert sum(p["admin"] for p in picks) >= 1
    assert picks == h2.sample_vm_benign(records, 4, seed=3, min_gap=pd.Timedelta(minutes=45), admin_picks=1)


def test_vm_sampler_returns_fewer_picks_when_the_gap_rule_cannot_be_met():
    records = [_record("s1", "ws", m, m) for m in range(0, 30, 5)]
    assert len(h2.sample_vm_benign(records, 3, min_gap=pd.Timedelta(minutes=45))) == 1


# -- post-build checks ------------------------------------------------------------------------------


def test_dataset_tokens_are_counted_in_every_column_and_file_names_only_in_provenance_columns():
    frame = pd.DataFrame({"command_line": ["copy C:\\ProgramData\\Victim\\x.zip y", "a"],
                          "source_ref": ["host=a;record=1;file=abc", "host=a;record=2;file=cap.jsonl"]})
    found = h2.scan_dataset_tokens({"process": frame}, tokens=("victim", "cap"))
    assert found["victim"] == {"process.command_line": 1}
    assert found["file_names"] == {"process.source_ref": 1}
    assert found["cap"] == {"process.source_ref": 1}


def test_label_separation_flags_a_single_threshold_that_splits_a_source():
    rows = [{"source_id": "s", "expected_decision": "malicious", "events": n} for n in (100, 200)]
    rows += [{"source_id": "s", "expected_decision": "benign", "events": n} for n in (10, 20)]
    rows += [{"source_id": "t", "expected_decision": "benign", "events": 5}]
    report = h2.label_separation(rows, "events")
    assert report["s"]["one_threshold_separates_labels"] is True
    assert report["t"]["one_threshold_separates_labels"] is None
    rows.append({"source_id": "s", "expected_decision": "benign", "events": 150})
    assert h2.label_separation(rows, "events")["s"]["one_threshold_separates_labels"] is False


def test_numeric_or_tiny_alias_names_are_flagged():
    groups = {"src": {"10": "HOST-03", "WS-01": "HOST-01", "ab": "USER-02", "alice": "USER-01"}}
    assert [s["name"] for s in h2.suspect_aliases(groups)] == ["10", "ab"]


def test_shared_slices_groups_identical_telemetry():
    entries = [{"key": "c1", "telemetry_sha256": "x"}, {"key": "c2", "telemetry_sha256": "y"},
               {"key": "c3", "telemetry_sha256": "x"}]
    assert h2.shared_slices(entries) == [["c1", "c3"]]


# -- end to end on an invented capture: the draft is written, never a final spec ----------------------


def _sysmon(host, record, minute, image, parent, guid, parent_guid):
    return {"Hostname": f"{host.upper()}.example.local", "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1, "RecordNumber": record, "UtcTime": _minutes(minute).strftime("%Y-%m-%d %H:%M:%S.000"),
            "Image": f"C:\\Windows\\System32\\{image}", "ParentImage": f"C:\\Windows\\{parent}",
            "ProcessGuid": "{" + guid + "}", "ParentProcessGuid": "{" + parent_guid + "}",
            "ProcessId": record % 9000, "ParentProcessId": 4, "User": "EXAMPLE\\someone",
            "CommandLine": f"{image} /x"}


@pytest.fixture
def invented_external(tmp_path, monkeypatch):
    capture = tmp_path / "otrf" / "repo" / "datasets" / "compound" / "apt29" / "day1"
    capture.mkdir(parents=True)
    rows = [_sysmon("alpha", 100 + m, m, "tool.exe" if m in (20, 22) else "svc.exe",
                    "explorer.exe" if m == 20 else "services.exe", f"g-{m}", "g-root") for m in range(0, 40, 2)]
    rows.append(_sysmon("beta", 900, 5, "noise.exe", "svchost.exe", "g-b", "g-root"))
    rows.append(_sysmon("beta", 901, 30, "late.exe", "svchost.exe", "g-b2", "g-root"))
    (capture / "capture.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    monkeypatch.setattr(h2, "APT29_ANCHORS", [
        ("M01", "day1", "alpha", "host=alpha;channel=sysmon;record=120", "1.A", "User Execution", "T1204"),
        ("M02", "day1", "alpha", "host=alpha;channel=sysmon;record=122", "2.A", "Execution", "T1059")])
    monkeypatch.setattr(h2, "APT29_BENIGN_CANDIDATES", [
        ("B01", "day1", "beta", "host=beta;channel=sysmon;record=900"),
        ("B02", "day1", "beta", "host=beta;channel=sysmon;record=901")])
    monkeypatch.setattr(h2, "APT29_ONSETS", {
        ("day1", "alpha"): ("host=alpha;channel=sysmon;record=120", "first step"),
        ("day1", "beta"): ("host=beta;channel=sysmon;record=901", "late step")})
    monkeypatch.setattr(h2, "APT29_DOMAIN_CONTROLLERS", ())
    return tmp_path


def test_without_vm_data_the_builder_writes_only_a_draft_that_still_loads_as_holdout_v2(invented_external, tmp_path):
    out = tmp_path / "out"
    assert h2.main(["--out", str(out), "--data-external", str(invented_external), "--no-build"]) == 0
    assert not (out / "spec-holdout-v2.json").exists() and not (out / "HOLDOUT-V2-MANIFEST.json").exists()
    spec = json.loads((out / "spec-holdout-v2.DRAFT.json").read_text(encoding="utf-8"))
    manifest = json.loads((out / "HOLDOUT-V2-MANIFEST.DRAFT.json").read_text(encoding="utf-8"))
    assert spec["final"] is False and manifest["final"] is False
    assert spec["missing_for_final"] == manifest["missing_for_final"] and spec["missing_for_final"]
    assert spec["alias_identities"] is True and spec["protocol"] == "holdout-v2"
    # B02 sits after its host's onset: excluded with the reason, never clipped into a case
    assert [e["id"] for e in manifest["excluded"]["apt29_benign"]] == ["B02"]
    assert {c["expected_decision"] for c in spec["cases"]} == {"malicious", "benign"}
    for case in spec["cases"]:
        assert case["platform"] == "windows" and case["source_id"] == "otrf-apt29" and case["capture"] == "day1"
        assert case["quadrant"] == f"windows-{case['expected_decision']}" and case["seed_type"]
    arms = {a["role"]: a for a in spec["holdout_v2"]["arms"] if a.get("role")}
    assert arms["primary"]["profile"] == "operational-v8.1" and len(arms["primary"]["profile_sha256"]) == 64
    assert arms["baseline"]["engine"] == "deterministic"
    real.load_spec(out / "spec-holdout-v2.DRAFT.json")  # a valid holdout-v2 spec, just not a final one


def test_the_spec_normalises_label_words_and_declares_the_rule(invented_external, tmp_path):
    from ath.evaluation.leak_lint import NORMALISED_LABEL_WORDS, label_words_sha256

    out = tmp_path / "out"
    assert h2.main(["--out", str(out), "--data-external", str(invented_external), "--no-build"]) == 0
    spec = json.loads((out / "spec-holdout-v2.DRAFT.json").read_text(encoding="utf-8"))
    assert spec["normalise_label_words"] is True
    rule = h2.SELECTION_RULES["label_words"]
    assert label_words_sha256(NORMALISED_LABEL_WORDS) in rule and "'victim'" in rule
    assert any("Label-word normalisation" in limit for limit in h2.LIMITATIONS)
    manifest = json.loads((out / "HOLDOUT-V2-MANIFEST.DRAFT.json").read_text(encoding="utf-8"))
    assert manifest["selection_rules"]["label_words"] == rule


def test_a_later_build_number_leaves_the_earlier_spec_and_manifest(invented_external, tmp_path):
    out = tmp_path / "out"
    assert h2.main(["--out", str(out), "--data-external", str(invented_external), "--no-build"]) == 0
    first = (out / "spec-holdout-v2.DRAFT.json").read_bytes()
    assert h2.main(["--out", str(out), "--data-external", str(invented_external), "--no-build", "--build", "2"]) == 0
    assert (out / "spec-holdout-v2.DRAFT.json").read_bytes() == first
    assert (out / "spec-holdout-v2.DRAFT-2.json").exists() and (out / "HOLDOUT-V2-MANIFEST.DRAFT-2.json").exists()
    with pytest.raises(SystemExit):  # never overwrites an earlier build's spec
        h2.main(["--out", str(out), "--data-external", str(invented_external), "--no-build", "--build", "2"])
