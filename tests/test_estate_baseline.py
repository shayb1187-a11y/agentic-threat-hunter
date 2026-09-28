"""Estate prevalence baselines: path rarity measured over the whole capture, not the slice.

A real case's slice is often one host, and on one host every image runs on "1 of 1"
hosts: rarity is not measurable, and a rare implant looks exactly as common as
``svchost.exe``. The capture the slice came from usually holds the rest of the estate.
These tests hold that:

* a baseline makes rarity measurable where the slice alone cannot;
* a baseline restored over its own telemetry reproduces the model's fields exactly, so
  it is the model's measurement stored, not a second implementation;
* bundles without baselines build and prepare exactly as before (a pinned holdout-v1
  bundle, digests recorded from the code before baselines existed);
* the baseline is sealed: altering its file or its hash is refused.

Telemetry is invented flat Windows events (hosts ``ws-01``..``ws-04``, user ``jdoe``) or
the generator's synthetic scenarios.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from ath.environment import baseline as estate
from ath.environment import build_environment_model
from ath.evaluation import auth_execution as pilot
from ath.evaluation import real_cases as real
from ath.hunting.base import RULE_IDS_BEFORE_V8
from test_real_cases import _ref, _write_source

SYSMON = "Microsoft-Windows-Sysmon/Operational"
TOOL = "C:\\Users\\jdoe\\AppData\\Local\\Temp\\tool.exe"
COMMON = ("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\cmd.exe",
          "C:\\Windows\\explorer.exe")


def _process(host, record, image, minute):
    return {"Hostname": f"{host}.example.test", "Channel": SYSMON, "EventID": 1, "RecordNumber": record,
            "UtcTime": f"2021-03-04 05:{minute:02d}:00.000", "Image": image, "CommandLine": image,
            "ProcessGuid": f"{{0000{record:04d}-0000-0000-0000-000000000000}}", "ProcessId": str(record),
            "ParentImage": "C:\\Windows\\explorer.exe", "User": "EXAMPLE\\jdoe", "Company": "-"}


@pytest.fixture(scope="module")
def estate_capture(tmp_path_factory):
    """Four hosts run the same three system images; ws-01 alone also runs a Temp tool."""
    root = tmp_path_factory.mktemp("estate")
    records, number = [], 0
    for host in ("ws-01", "ws-02", "ws-03", "ws-04"):
        for image in COMMON:
            number += 1
            records.append(_process(host, number, image, number))
    records.append(_process("ws-01", 99, TOOL, 59))
    (root / "capture").mkdir()
    (root / "capture" / "capture.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return root


def _spec(root, name, *, baselines=None, baseline_source=None, alias=None):
    case = {"key": "c1", "source": {"kind": "winevent-flat", "path": "capture"}, "devices": ["ws-01"],
            "expected_decision": "malicious", "provenance": "synthetic", "label_source": "test fixture",
            "anchor_refs": ["host=ws-01;channel=sysmon;record=99"], "source_id": "lab-a"}
    if baseline_source is not None:
        case["baseline_source"] = baseline_source
    spec = {"spec_version": real.SPEC_VERSION, "name": name, "seed_mode": real.ANALYST, "cases": [case]}
    if baselines is not None:
        spec["baselines"] = baselines
    if alias is not None:
        spec["alias_identities"] = alias
    path = root / f"{name}.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def _prepared(bundle_dir):
    (case,) = real.real_cases(bundle_dir)
    return case, real.prepare(case)[2]


def test_a_baseline_makes_rarity_measurable_on_a_one_host_slice(estate_capture):
    root = estate_capture
    plain_dir, based_dir = root / "plain", root / "based"
    real.build_bundle(_spec(root, "plain"), plain_dir)
    bundle = real.build_bundle(_spec(root, "based", baselines={"lab-a": {"kind": "winevent-flat",
                                                                       "paths": ["capture"]}}), based_dir)

    _, plain = _prepared(plain_dir)
    assert plain.prevalence_basis == "slice"
    assert plain.process_hosts == 1 and not plain.path_prevalence.measurable
    assert plain.prevalence_unavailable()

    case, based = _prepared(based_dir)
    assert based.prevalence_basis == "estate-baseline:lab-a"
    assert based.process_hosts == 4 and based.path_prevalence.measurable
    assert based.prevalence_unavailable() == ""
    assert based.path_prevalence.is_rare(TOOL) and not based.path_prevalence.is_rare(COMMON[0])
    assert based.path_reach(TOOL).render() == "seen on 1 of 4 hosts"
    # Only path prevalence moved: hosts, identities and the window are still the slice's.
    assert set(based.hosts) == {"ws-01"} and based.event_count == plain.event_count

    entry = bundle["cases"][0]
    assert entry["prevalence_basis"] == {"basis": "estate-baseline", "source_id": "lab-a",
                                         "baseline_sha256": bundle["baselines"]["lab-a"]["sha256"]}
    assert bundle["baselines"]["lab-a"]["process_hosts"] == 4
    assert real.manifest(based_dir)[0]["baseline_sha256"] == case.baseline_sha256


def test_a_case_level_baseline_source_is_the_same_declaration(estate_capture, tmp_path):
    """``baseline_source`` on a case defaults to the case's kind and keys by its source_id."""
    bundle = real.build_bundle(_spec(estate_capture, "case-level", baseline_source=["capture"]),
                               tmp_path / "bundle")
    assert bundle["baselines"]["lab-a"]["process_hosts"] == 4


def test_restored_baseline_reproduces_the_models_own_fields():
    """Built from the same telemetry, a baseline and the model must not disagree."""
    telemetry = pilot.scenarios("dev")[0].telemetry
    model = build_environment_model(telemetry)
    data = estate.baseline_bytes(estate.build_baseline(telemetry.processes, source_id="gen"))
    image_paths, prevalence, process_hosts = estate.restore(json.loads(data))
    assert image_paths == model.image_paths
    assert prevalence == model.path_prevalence
    assert process_hosts == model.process_hosts


@pytest.mark.parametrize("mutate, message", [
    (lambda spec: spec.update(baselines={"lab-a": {"paths": ["capture"]}}), "baseline kind must be one of"),
    (lambda spec: spec.update(baselines={"lab-z": {"kind": "winevent-flat", "paths": ["capture"]}}),
     "sources no case has"),
    (lambda spec: spec["cases"][0].pop("source_id"), "keyed by source_id"),
    (lambda spec: spec.update(baselines={"lab-a": {"kind": "winevent-flat", "paths": ["other"]}}),
     "already has a different baseline"),
])
def test_baseline_declarations_are_refused_when_ambiguous(estate_capture, tmp_path, mutate, message):
    """One source has one baseline; a typo'd source or a missing kind is not guessed at."""
    spec = json.loads(_spec(estate_capture, "refuse", baseline_source=["capture"]).read_text(encoding="utf-8"))
    mutate(spec)
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        real.load_spec(path)


def test_the_baseline_is_sealed(estate_capture, tmp_path):
    """A baseline changes what the model is told about every image; it cannot drift."""
    bundle_dir = tmp_path / "bundle"
    real.build_bundle(_spec(estate_capture, "sealed", baseline_source=["capture"]), bundle_dir)
    file = bundle_dir / "baselines" / "lab-a.json"
    original = file.read_bytes()
    file.write_bytes(original.replace(b'"process_hosts":4', b'"process_hosts":9'))
    with pytest.raises(ValueError, match="differs from the sealed bundle"):
        real.real_cases(bundle_dir)
    file.write_bytes(original)
    bundle = json.loads((bundle_dir / "BUNDLE.json").read_text(encoding="utf-8"))
    bundle["baselines"]["lab-a"]["sha256"] = "0" * 64
    (bundle_dir / "BUNDLE.json").write_text(json.dumps(bundle), encoding="utf-8")
    with pytest.raises(ValueError, match="altered"):
        real.real_cases(bundle_dir)


# -- holdout-v1 bundles are unchanged ---------------------------------------------------

PINNED_BUNDLE_SHA256 = "5ccaf88cde6cb817db1781c763f04ddd59764625ea47a614675c088f410a32d4"
PINNED_ENVIRONMENTS = {
    "mal-01": "8301565f00c086a7dcdccc74d65d5675c66827a05d4778a2690be01235d3fee6",
    "ben-01": "8301565f00c086a7dcdccc74d65d5675c66827a05d4778a2690be01235d3fee6",
    "routine-01": "4aec1c4967256b5ee870eac30a0548f6d44ac36e86cee703859ed2044f0d3a4a",
}


def _environment_digest(env):
    prevalence = env.path_prevalence
    fields = {"process_hosts": env.process_hosts, "median": prevalence.median_fraction,
              "hc": prevalence.host_count,
              "paths": {k: sorted(v) for k, v in sorted(prevalence.hosts_by_path.items())},
              "image_paths": {k: [p.path, list(p.hosts), p.executions, list(p.companies), p.windowed.to_dict()]
                              for k, p in sorted(env.image_paths.items())}}
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def test_holdout_v1_bundle_and_prepared_environments_are_unchanged(tmp_path, monkeypatch):
    """Digests recorded at f3a2c2c, before baselines, from this exact spec. The detector
    set is pinned to the pre-v8 rules so a rule added later does not move the bundle
    digest; everything else -- slices, refs, incidents, CASE.json, the environment
    prepare() hands the investigator -- must be byte-for-byte what it was."""
    monkeypatch.setattr(real, "registered_rule_ids", lambda: tuple(RULE_IDS_BEFORE_V8))
    malicious, benign, _ = pilot.scenarios("dev")
    _write_source(malicious, tmp_path / "src-mal")
    _write_source(benign, tmp_path / "src-ben")
    routine = malicious.telemetry.processes
    notepad = routine[routine["device"] == "OFFICE-01"]["event_id"].iloc[0]

    def case(key, source, decision, anchors, **extra):
        return {"key": key, "source": {"kind": "canonical", "path": source}, "expected_decision": decision,
                "provenance": "synthetic", "label_source": "generator (test fixture)", "anchor_refs": anchors,
                "platform": "windows", "provenance_class": "injected", "quadrant": f"windows-{decision}", **extra}

    spec = {"spec_version": real.SPEC_VERSION, "name": "pin", "seed_mode": "analyst", "protocol": "holdout-v1",
            "cases": [case("mal-01", "src-mal", "malicious", [_ref(malicious.link.event_id)],
                           useful_refs=[_ref(malicious.link.other_event_id)]),
                      case("ben-01", "src-ben", "benign", [_ref(benign.link.event_id)]),
                      case("routine-01", "src-mal", "benign", [_ref(notepad)], devices=["OFFICE-01"])]}
    (tmp_path / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    bundle = real.build_bundle(tmp_path / "spec.json", tmp_path / "bundle")
    assert bundle["bundle_sha256"] == PINNED_BUNDLE_SHA256
    assert "baselines" not in bundle and not (tmp_path / "bundle" / "baselines").exists()
    for case_ in real.real_cases(tmp_path / "bundle"):
        env = real.prepare(case_)[2]
        assert env.prevalence_basis == "slice" and case_.baseline is None
        assert _environment_digest(env) == PINNED_ENVIRONMENTS[case_.key]


def test_established_tooling_never_divides_slice_hosts_by_estate_hosts(estate_capture):
    """Per-name process profiles stay the slice's; only path prevalence comes from the
    estate. The one triage signal that divides a per-name host count by process_hosts
    must keep both sides from the same population, or a larger estate silently turns
    "runs on every host here" into "runs on 4% of hosts"."""
    from ath.triage.benign import _established_tooling

    full, _ = real.load_source("winevent-flat", estate_capture / "capture")
    two_hosts = real.slice_telemetry(full, devices=["ws-01", "ws-02"])
    model = build_environment_model(two_hosts)
    wide = estate.build_baseline(full.processes, source_id="lab-a")
    wide["process_hosts"] = 50  # an estate far larger than the slice
    based = estate.apply_baseline(model, wide)

    class Finding:
        metadata = {"parent_process": "explorer.exe"}

    reason = _established_tooling(Finding(), model)
    assert reason is not None and "100% of hosts" in reason
    assert _established_tooling(Finding(), based) == reason


def test_apply_baseline_of_none_is_the_identity():
    model = build_environment_model(pilot.scenarios("dev")[0].telemetry)
    assert estate.apply_baseline(model, None) is model
