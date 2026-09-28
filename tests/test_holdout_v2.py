"""Holdout-v2: an ablation ladder of named arms on one freeze, with one primary endpoint.

What these tests protect, in order of how much damage its failure would do:

* **The primary endpoint cannot move.** A ladder of five profiles is five chances to
  report the best one. The verdict is computed for the sealed primary against the sealed
  baseline, and no argument, summary option or CLI flag can point it elsewhere. An arm
  that beats the primary is reported as a finding and leaves the conclusion alone.
* **The source cannot stand in for the label.** Criterion 5, the confounding cap and
  the per-source panels exist because a model that recognises which dataset a case came
  from can score without investigating.
* **The case set cannot grow or shrink after registration.** Planned counts are
  checked at spec, build and freeze time. A replaced case stays on the record.
* **Old freezes are untouched.** ``test_holdout_v1_pins.py`` pins the old outputs
  byte for byte; here, only that a v1 freeze still has the v1 shape.

Profiles v6 and v7 stand in for the v8 ladder, which another change adds. Every D1 row
here is scripted, labelled so, and voids a verdict. No test is a model score.
"""

import inspect
import json

import pytest

from ath.evaluation import auth_execution as pilot
from ath.evaluation import holdout_v2 as ladder
from ath.evaluation import real_cases as real
from ath.experiments.identity import sha256_json
from test_real_cases import ProcessTreeScript, _ref, _write_source

# -- fixture: two sources, both labels in each, one declared replacement ----------------------


def _case(key, source, decision, anchors, source_id, **extra):
    return {"key": key, "source": {"kind": "canonical", "path": source}, "expected_decision": decision,
            "provenance": "synthetic", "label_source": "generator (test fixture)", "anchor_refs": anchors,
            "platform": "windows", "provenance_class": "injected", "quadrant": f"windows-{decision}",
            "source_id": source_id, **extra}


ARMS = [{"name": "det-v6", "engine": "deterministic", "profile": "operational-v6", "role": "baseline"},
        {"name": "det-v7", "engine": "deterministic", "profile": "operational-v7"},
        {"name": "d1-v7", "engine": "d1", "profile": "operational-v7", "role": "primary"},
        {"name": "d1-v6", "engine": "d1", "profile": "operational-v6"}]


def _design(**changes):
    design = {"arms": [dict(a) for a in ARMS], "min_correct_gain": 1,
              "planned_counts": {"malicious": 2, "benign": 2,
                                 "by_source": {"lab-a": {"malicious": 1, "benign": 1},
                                               "lab-b": {"malicious": 1, "benign": 1}}},
              "max_single_label_source_fraction": 0.0,
              "replacement_rule": "A case whose anchor does not resolve is replaced by the next case "
                                  "of the same source, label and platform.",
              "replacements": [{"replaced": "unlabelled-01", "by": "windowed-01", "reason": "anchor unresolved"}]}
    design.update(changes)
    return design


@pytest.fixture(scope="module")
def sources(tmp_path_factory):
    root = tmp_path_factory.mktemp("ladder")
    malicious, benign, _ = pilot.scenarios("dev")
    _write_source(malicious, root / "src-mal")
    _write_source(benign, root / "src-ben")
    processes = malicious.telemetry.processes
    notepad = processes[processes["device"] == "OFFICE-01"]["event_id"].iloc[0]
    cases = [
        _case("mal-01", str(root / "src-mal"), "malicious", [_ref(malicious.link.event_id)], "lab-a",
              useful_refs=[_ref(malicious.link.other_event_id)]),
        _case("ben-01", str(root / "src-ben"), "benign", [_ref(benign.link.event_id)], "lab-a"),
        _case("unlabelled-01", str(root / "src-mal"), "malicious", ["generated:no-such-event"], "lab-b"),
        _case("windowed-01", str(root / "src-mal"), "malicious", [_ref(malicious.link.event_id)], "lab-b",
              window={"start": "2026-08-01T08:00:00Z", "end": "2026-08-01T09:00:00Z"}),
        _case("routine-01", str(root / "src-mal"), "benign", [_ref(notepad)], "lab-b", capture="office"),
    ]
    return {"root": root, "cases": cases}


def _spec(sources, tmp_path, name="spec.json", cases=None, **design_changes):
    spec = {"spec_version": real.SPEC_VERSION, "name": "ladder", "seed_mode": real.ANALYST,
            "protocol": real.HOLDOUT_V2, "cases": cases if cases is not None else [dict(c) for c in sources["cases"]],
            ladder.DESIGN_KEY: _design(**design_changes)}
    path = tmp_path / name
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def built(sources, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ladder-bundle")
    bundle_dir = tmp / "bundle"
    bundle = real.build_bundle(_spec(sources, tmp), bundle_dir)
    return {"bundle_dir": bundle_dir, "bundle": bundle}


MODEL = {"digest": "fake", "daemon_version": "test", "parameter_size": "9B"}
CONFIGS = {"d1-v7": {"model": "test"}, "d1-v6": {"model": "test"}}


def _freeze(built):
    return real.make_freeze(built["bundle_dir"], MODEL, CONFIGS)


class Script(ProcessTreeScript):
    """Scripted D1 with the model-memory hook the RAM guard reads."""

    def resident_bytes(self):
        return 0


# -- spec-time refusals ------------------------------------------------------------------------


def _mutated(sources, mutate):
    cases = [dict(c) for c in sources["cases"]]
    design = _design()
    mutate(cases, design)
    return cases, design


@pytest.mark.parametrize("mutate, message", [
    (lambda c, d: d["arms"][2].pop("role"), "exactly one arm must have role 'primary'"),
    (lambda c, d: d["arms"][1].update(role="baseline"), "exactly one arm must have role 'baseline'"),
    (lambda c, d: d["arms"][3].update(name="d1_v6"), "must be unique, start with a letter"),
    (lambda c, d: d["arms"][3].update(profile="operational-v7"), "already runs d1 under operational-v7"),
    (lambda c, d: d["arms"][0].update(weight=2), "unknown field"),
    (lambda c, d: d["arms"][0].update(profile_sha256="abc"), "64 lowercase hex"),
    (lambda c, d: d.update(min_correct_gain=0), "min_correct_gain must be a positive integer"),
    (lambda c, d: d.update(replacement_rule=" "), "replacement_rule must state"),
    (lambda c, d: d.update(primary="d1-v6"), "unknown field"),
    (lambda c, d: c[1].update(holdout_role="primary"), "no case roles"),
    (lambda c, d: c[1].pop("source_id"), "needs source_id"),
    (lambda c, d: c[1].update(source_id="Lab A"), "source_id must be lowercase"),
    (lambda c, d: c[4].update(expected_decision="abstain", quadrant="windows-abstain"), "malicious or benign"),
    (lambda c, d: d.update(replacements=[]), "differ from the pre-registered counts"),
    (lambda c, d: d["replacements"][0].update(by="routine-01"), "expected_decision must match"),
    (lambda c, d: d["replacements"].append({"replaced": "windowed-01", "by": "mal-01", "reason": "x"}),
     "source_id must match"),
    (lambda c, d: d["planned_counts"]["by_source"]["lab-a"].update(malicious=2), "sums to 3"),
])
def test_design_refuses_what_would_widen_or_blur_the_claim(sources, tmp_path, mutate, message):
    """Each refusal closes a door: no primary or two of them (which result is the
    headline?), ambiguous row names, duplicate arms, a label the criteria cannot score,
    uncounted cases, and replacements that would change the case mix."""
    cases, design = _mutated(sources, mutate)
    path = _spec(sources, tmp_path, cases=cases, **design)
    with pytest.raises(ValueError, match=message):
        real.load_spec(path)


def test_single_label_sources_beyond_the_cap_refuse_the_spec(sources, tmp_path):
    """If most cases come from sources that hold a single label, "which dataset is this"
    answers "what is the label". The cap is declared, and the refusal prints the table
    the builder needs to fix the design."""
    cases = [dict(c) for c in sources["cases"]]
    for case in cases:
        if case["key"] == "routine-01":
            case["source_id"] = "lab-c"
    planned = {"malicious": 2, "benign": 2, "by_source": {"lab-a": {"malicious": 1, "benign": 1},
                                                          "lab-b": {"malicious": 1, "benign": 0},
                                                          "lab-c": {"malicious": 0, "benign": 1}}}
    with pytest.raises(ValueError, match=r"2 of 4 cases \(0.50\) come from single-label sources"):
        real.load_spec(_spec(sources, tmp_path, cases=cases, planned_counts=planned))
    assert real.load_spec(_spec(sources, tmp_path, name="ok.json", cases=cases, planned_counts=planned,
                                max_single_label_source_fraction=0.5))


def test_confounding_table_measures_what_the_source_alone_predicts():
    cases = ([{"key": f"a{i}", "source_id": "a", "expected_decision": "malicious"} for i in range(3)]
             + [{"key": "a9", "source_id": "a", "expected_decision": "benign"}]
             + [{"key": f"b{i}", "source_id": "b", "expected_decision": "benign"} for i in range(4)])
    report = ladder.source_confounding(cases)
    assert report["single_label_sources"] == ["b"] and report["single_label_fraction"] == 0.5
    # "a means malicious, b means benign" is right on 7 of 8, recalls 1.0 and 0.8.
    assert report["source_only_accuracy"] == 7 / 8
    assert report["source_only_balanced_accuracy"] == pytest.approx((1 + 0.8) / 2)
    with pytest.raises(ValueError, match="above the declared cap 0.25"):
        ladder.check_source_confounding(cases, 0.25)


def test_design_block_needs_the_v2_protocol(sources, tmp_path):
    spec = json.loads(_spec(sources, tmp_path).read_text(encoding="utf-8"))
    spec["protocol"] = real.HOLDOUT
    path = tmp_path / "wrong.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match="needs \"protocol\": \"holdout-v2\""):
        real.load_spec(path)


def test_single_label_platform_is_refused(sources, tmp_path):
    """Criterion 4 needs both labels on every platform, or it fails by construction."""
    cases = [dict(c) for c in sources["cases"]]
    for case in cases:
        if case["key"] in ("routine-01", "ben-01"):
            case.update(platform="k8s", quadrant="k8s-benign")
    with pytest.raises(ValueError, match="platform 'k8s' holds only"):
        real.load_spec(_spec(sources, tmp_path, cases=cases))


# -- build and freeze -------------------------------------------------------------------------


def test_build_records_the_replacement_and_never_scores_the_replaced_case(built):
    """A replaced case is not deleted: it stays in the bundle and the freeze with its
    reason, so the record shows what was swapped before any model call. It gets no row."""
    entries = {e["key"]: e for e in built["bundle"]["cases"]}
    assert entries["unlabelled-01"]["replaced_by"] == "windowed-01"
    assert entries["unlabelled-01"]["status"] == real.UNRESOLVED_LABELS
    checks = built["bundle"][ladder.DESIGN_KEY]
    assert checks["planned_counts_check"]["overall"] == {"malicious": 2, "benign": 2}
    assert checks["source_confounding"]["single_label_sources"] == []
    assert checks["leak_lint"]["applicable"] is True
    freeze = _freeze(built)
    assert [r["key"] for r in freeze["replaced"]] == ["unlabelled-01"]
    assert freeze["replaced"][0]["reason"] == "anchor unresolved"
    assert "unlabelled-01" not in {e["key"] for e in [*freeze["manifest"], *freeze["not_investigable"]]}
    assert "unlabelled-01" not in freeze["detection_status"]
    assert {c.key for c in real.real_cases(built["bundle_dir"])} == {"mal-01", "ben-01", "windowed-01", "routine-01"}


def test_build_refuses_an_active_case_it_cannot_investigate(sources, tmp_path):
    """Without a declared replacement, an unresolvable case would silently shrink the
    set. The builder refuses before BUNDLE.json exists, so nothing can be frozen."""
    cases = [dict(c) for c in sources["cases"] if c["key"] != "windowed-01"]
    path = _spec(sources, tmp_path, cases=cases, replacements=[])
    with pytest.raises(ValueError, match=r"cannot be investigated: \['unlabelled-01 \(labels_unresolved\)'\]"):
        real.build_bundle(path, tmp_path / "bundle")
    assert not (tmp_path / "bundle" / "BUNDLE.json").exists()


def test_freeze_seals_every_arm_with_its_profile_hash_and_names_primary_and_baseline(built):
    freeze = _freeze(built)
    real.validate_freeze(freeze, built["bundle_dir"])
    assert freeze["version"] == ladder.LADDER_VERSION and "profile" not in freeze
    arms = {a["name"]: a for a in freeze["arms"]}
    assert {n: a["role"] for n, a in arms.items()} == {
        "det-v6": "baseline", "det-v7": "secondary diagnostic", "d1-v7": "primary", "d1-v6": "secondary diagnostic"}
    for arm in arms.values():
        profile = pilot.profile_for(arm["profile_name"])
        assert arm["profile_sha256"] == profile.sha256() and arm["profile"] == profile.to_dict()
    # Two deterministic variants: same engine, different sealed profiles.
    assert arms["det-v6"]["profile_sha256"] != arms["det-v7"]["profile_sha256"]
    assert arms["det-v6"]["model_configuration"] is None and arms["d1-v7"]["model_configuration"] == {"model": "test"}
    rules = freeze["protocol"]["holdout_rules"]
    assert rules["primary_arm"] == {"name": "d1-v7", "engine": "d1", "profile_name": "operational-v7",
                                    "profile_sha256": arms["d1-v7"]["profile_sha256"]}
    assert rules["baseline_arm"]["name"] == "det-v6" and rules["secondary_arms"] == ["det-v7", "d1-v6"]
    assert rules["min_correct_gain"] == 1 and rules["min_correct_gain_declared_for_cases"] == 4
    assert rules["statistics"]["bootstrap_seed"] == ladder.BOOTSTRAP_SEED
    assert freeze["protocol"]["decision_rule_version"] == real.HOLDOUT_V2


def test_freeze_refuses_a_profile_that_changed_since_registration(sources, tmp_path):
    """A pinned profile hash is the registration of that profile. If the profile changed
    between writing the spec and freezing, the freeze refuses."""
    arms = [dict(a) for a in ARMS]
    arms[2]["profile_sha256"] = "0" * 64
    bundle_dir = tmp_path / "bundle"
    real.build_bundle(_spec(sources, tmp_path, arms=arms), bundle_dir)
    with pytest.raises(ValueError, match="not the registered 0000"):
        real.make_freeze(bundle_dir, MODEL, CONFIGS)
    arms[2]["profile_sha256"] = pilot.profile_for("operational-v7").sha256()
    pinned = tmp_path / "pinned"
    real.build_bundle(_spec(sources, tmp_path, name="pinned.json", arms=arms), pinned)
    assert real.make_freeze(pinned, MODEL, CONFIGS)["arms"][2]["profile_sha256"] == arms[2]["profile_sha256"]


def test_freeze_refuses_a_single_profile_extra_repeats_or_a_missing_model_configuration(built):
    with pytest.raises(ValueError, match="name their own profiles"):
        real.make_freeze(built["bundle_dir"], MODEL, CONFIGS, profile=pilot.profile_for("operational-v6"))
    with pytest.raises(ValueError, match="exactly 1 repeat"):
        real.make_freeze(built["bundle_dir"], MODEL, CONFIGS, repeats=2)
    with pytest.raises(ValueError, match="no model configuration for a d1 arm"):
        real.make_freeze(built["bundle_dir"], MODEL, {"d1-v7": {"model": "test"}})


def test_unknown_profile_names_are_refused_by_profile_for(sources, tmp_path):
    """Profile names are accepted generically: any name profile_for knows works, and a
    name it does not know fails the freeze loudly instead of guessing."""
    arms = [dict(a) for a in ARMS]
    arms[3]["profile"] = "operational-v99"
    bundle_dir = tmp_path / "bundle"
    real.build_bundle(_spec(sources, tmp_path, arms=arms), bundle_dir)
    with pytest.raises(ValueError, match="unknown operational profile"):
        real.make_freeze(bundle_dir, MODEL, {**CONFIGS, "d1-v6": {"model": "test"}})


def test_no_case_can_be_added_after_a_freeze(sources, built, tmp_path):
    """The freeze pins the bundle and its manifest, and rows are checked against the
    manifest. A case added to the bundle, a rebuilt bundle with more cases, or a row for
    a case the freeze never listed are all refused."""
    freeze = _freeze(built)
    stray = pilot.seal_row({"sample": "new-99", "arm": "det-v6", "repeat": 1, "scripted": False,
                            "freeze_sha256": freeze["freeze_sha256"], "engine": "deterministic",
                            "profile_sha256": freeze["arms"][0]["profile_sha256"],
                            "scores": {"expected_decision": "benign"}, "state": {}})
    with pytest.raises(ValueError, match="does not match the frozen manifest"):
        real.summarise(freeze, [stray])
    tampered = json.loads((built["bundle_dir"] / "BUNDLE.json").read_text(encoding="utf-8"))
    tampered["cases"].append(dict(tampered["cases"][0], key="new-99"))
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "BUNDLE.json").write_text(json.dumps(tampered), encoding="utf-8")
    (copy / "SPEC.json").write_bytes((built["bundle_dir"] / "SPEC.json").read_bytes())
    with pytest.raises(ValueError, match="altered"):
        real.read_bundle(copy)
    cases = [dict(c) for c in sources["cases"]] + [dict(sources["cases"][1], key="ben-02")]
    planned = {"malicious": 2, "benign": 3, "by_source": {"lab-a": {"malicious": 1, "benign": 2},
                                                          "lab-b": {"malicious": 1, "benign": 1}}}
    bigger = tmp_path / "bigger"
    real.build_bundle(_spec(sources, tmp_path, cases=cases, planned_counts=planned), bigger)
    with pytest.raises(ValueError, match="bundle differs from the one frozen"):
        real.validate_freeze(freeze, bigger)


def test_v1_freezes_keep_their_shape(built, tmp_path):
    """A non-v2 bundle still gets a v1 freeze: one profile, no arms. The byte-level
    guarantee is in test_holdout_v1_pins.py; this checks the dispatch."""
    spec = json.loads((built["bundle_dir"] / "SPEC.json").read_text(encoding="utf-8"))
    spec.pop("protocol")
    spec.pop(ladder.DESIGN_KEY)
    path = tmp_path / "plain.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    plain = tmp_path / "plain"
    real.build_bundle(path, plain)
    freeze = real.make_freeze(plain, MODEL, {"model": "test"}, 1)
    assert freeze["version"] == real.VERSION and "arms" not in freeze and "profile_sha256" in freeze
    assert "holdout_rules" not in freeze["protocol"]
    # Metadata travels, and unlabelled-01 is simply not investigable here: no replacement.
    assert {e["key"] for e in freeze["not_investigable"]} == {"unlabelled-01"}
    assert all("source_id" in e for e in freeze["manifest"])


# -- run: one freeze, N named arms ----------------------------------------------------------


@pytest.fixture(scope="module")
def ran(built, tmp_path_factory):
    """Every arm run once: deterministic arms live, D1 arms scripted."""
    out = tmp_path_factory.mktemp("ladder-run") / "out"
    freeze = _freeze(built)
    patch = pytest.MonkeyPatch()
    patch.setattr(pilot, "available_ram_bytes", lambda: 64 << 30)
    try:
        code = real.run_ladder_rows(out, freeze, real.real_cases(built["bundle_dir"]),
                                    {"d1-v7": Script(), "d1-v6": Script()}, scripted=True)
    finally:
        patch.undo()
    rows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((out / "rows").glob("*.json"))]
    return {"out": out, "freeze": freeze, "rows": rows, "code": code}


def test_rows_are_named_per_arm_and_carry_the_arm_identity(ran):
    """Row identity is (case, arm name, repeat); the file name is derived from it and
    the row says which engine and profile produced it. The investigation's own audit
    records the profile it ran under, and the two must agree."""
    assert ran["code"] == 0 and len(ran["rows"]) == 16
    names = sorted(p.name for p in (ran["out"] / "rows").glob("*.json"))
    assert "mal-01_d1-v7_1.json" in names and "routine-01_det-v7_1.json" in names
    arms = ladder.arms_by_name(ran["freeze"])
    for row in ran["rows"]:
        arm = arms[row["arm"]]
        assert row["engine"] == arm["engine"] and row["profile_sha256"] == arm["profile_sha256"]
        assert row["state"]["investigation"]["operational"]["profile_sha256"] == arm["profile_sha256"]
        assert row["case_metadata"]["source_id"] in ("lab-a", "lab-b")


def test_a_row_cannot_be_moved_to_another_arm(ran):
    freeze = ran["freeze"]
    row = next(r for r in ran["rows"] if r["arm"] == "d1-v6")
    relabelled = pilot.seal_row({**row, "arm": "d1-v7"})
    with pytest.raises(ValueError, match="engine or profile differs"):
        ladder.validate_row(relabelled, freeze)
    forged = pilot.seal_row({**row, "arm": "d1-v7", "profile_sha256": ladder.arms_by_name(freeze)["d1-v7"]["profile_sha256"]})
    with pytest.raises(ValueError, match="investigated under a different profile"):
        ladder.validate_row(forged, freeze)
    with pytest.raises(ValueError, match="not an arm of this freeze"):
        ladder.validate_row(pilot.seal_row({**row, "arm": "d1-v9"}), freeze)
    with pytest.raises(ValueError, match="altered"):
        ladder.validate_row({**row, "arm": "d1-v7"}, freeze)


def test_scripted_ladder_summary_voids_the_verdict_and_reports_every_arm(ran):
    summary = real.summarise(ran["freeze"], ran["rows"])
    assert summary["protocol"] == real.HOLDOUT_V2 and summary["scripted"] and summary["complete_comparison"]
    verdict = summary["primary_endpoint"]["verdict"]
    assert "live-model" in verdict["failing_criteria"]
    assert summary["conclusion"] == "investigative value not demonstrated"
    assert {n: a["role"] for n, a in summary["arms"].items()}["d1-v6"] == "secondary diagnostic"
    for arm in summary["arms"].values():
        assert set(arm["by_source"]) == {"lab-a", "lab-b"} and set(arm["by_platform"]) == {"windows"}
        assert set(arm["by_capture"]) == {"office"}
        assert arm["panel"]["cases"] == 4
    assert summary["replaced"][0]["key"] == "unlabelled-01"
    assert summary["evaluation"] == "Analyst-seeded investigation, not end-to-end ATH."
    # Cost reads what rows recorded. ScriptedLLM reports 100 in / 50 out per call.
    cost = summary["arms"]["d1-v7"]["cost"]
    calls = cost["model_calls"]["total"]
    assert calls >= 4 and cost["output_tokens"]["total"] == 50 * calls and cost["prompt_tokens"]["total"] == 100 * calls
    deterministic = summary["arms"]["det-v6"]["cost"]
    assert deterministic["model_calls"]["total"] == 0 and deterministic["new_evidence_shown"]["unknown_rows"] == 4


def test_cli_runs_named_arms_and_refuses_what_v2_does_not_take(sources, tmp_path, monkeypatch):
    class MetadataOnly:
        def describe(self):
            return dict(MODEL)

        def configuration(self):
            return {"model": "test"}

    monkeypatch.setattr(pilot, "_client", lambda model, profile=None: MetadataOnly())
    bundle = tmp_path / "bundle"
    assert real.main(["build", "--spec", str(_spec(sources, tmp_path)), "--bundle", str(bundle)]) == 0
    out = tmp_path / "results"
    with pytest.raises(SystemExit):
        real.main(["freeze", "--bundle", str(bundle), "--out", str(out), "--profile", "operational-v6"])
    assert real.main(["freeze", "--bundle", str(bundle), "--out", str(out)]) == 0
    freeze = json.loads((out / "FREEZE.json").read_text(encoding="utf-8"))
    assert {a["name"]: a["model_configuration"] for a in freeze["arms"]}["d1-v6"] == {"model": "test"}
    with pytest.raises(SystemExit):
        real.main(["run", "--bundle", str(bundle), "--out", str(out), "--arm", "d1"])
    assert real.main(["run", "--bundle", str(bundle), "--out", str(out), "--arm", "deterministic"]) == 0
    saved = {p.name: p.read_bytes() for p in (out / "rows").glob("*.json")}
    assert len(saved) == 8 and all("_det-v" in name for name in saved)
    assert real.main(["run", "--bundle", str(bundle), "--out", str(out), "--arm", "det-v7"]) == 0
    assert saved == {p.name: p.read_bytes() for p in (out / "rows").glob("*.json")}
    summary = json.loads((out / "SUMMARY.json").read_text(encoding="utf-8"))
    assert summary["primary_endpoint"]["verdict"]["result"] == "incomplete"
    assert len(summary["missing_rows"]) == 8 and not summary["complete_comparison"]
    assert summary["arms"]["det-v6"]["panel"]["rows"] == 4 and summary["arms"]["d1-v7"]["panel"]["missing"] == 4


# -- the primary endpoint cannot move ----------------------------------------------------------


def _fabricated(decide, *, sources=("a", "a", "b", "b"), arms=("base", "prim", "abl")):
    """A sealed v2 freeze and rows without telemetry: ``decide(case, arm)`` returns the
    decision. Cases alternate malicious/benign within each source."""
    labels = ("malicious", "benign")
    cases = [{"key": f"c{i}", "expected_decision": labels[i % 2], "source_id": s, "platform": "windows",
              "provenance_class": "real", "quadrant": f"windows-{labels[i % 2]}"} for i, s in enumerate(sources)]
    roles = {"base": "baseline", "prim": "primary"}
    arm_records = [{"name": n, "engine": "d1" if n != "base" else "deterministic",
                    "role": roles.get(n, ladder.SECONDARY), "profile_name": f"p-{n}", "profile": {"version": f"p-{n}"},
                    "profile_sha256": sha256_json(n), "model_configuration": None} for n in arms]
    design = _design(planned_counts={"malicious": 2, "benign": 2, "by_source": {
        s: {label: sum(c["source_id"] == s and c["expected_decision"] == label for c in cases) for label in labels}
        for s in sorted(set(sources))}})
    manifest = [{"key": c["key"], "expected_decision": c["expected_decision"], **pilot.case_metadata(c)} for c in cases]
    body = {"version": ladder.LADDER_VERSION, "split": real.SPLIT, "repeats": 1, "manifest": manifest,
            "not_investigable": [], "arms": arm_records, "replaced": [], "leak_lint": {},
            "source_confounding": ladder.source_confounding(cases), "seed_mode": real.ANALYST,
            "seed_policy": real.SEED_POLICY, "bundle_sha256": "b" * 64,
            "detection_status": {c["key"]: real.UNDETECTED for c in cases},
            "protocol": {**real.ANALYST_PROTOCOL, **ladder.HOLDOUT_V2_PROTOCOL,
                         "holdout_rules": ladder.sealed_rules(design, arm_records)}}
    freeze = {**body, "freeze_sha256": sha256_json(body)}
    rows = []
    for case in cases:
        for arm in arm_records:
            decision, expected = decide(case, arm["name"]), case["expected_decision"]
            rows.append(pilot.seal_row({
                "sample": case["key"], "arm": arm["name"], "repeat": 1, "scripted": False,
                "freeze_sha256": freeze["freeze_sha256"], "engine": arm["engine"],
                "profile_sha256": arm["profile_sha256"], "case_metadata": pilot.case_metadata(case),
                "scores": {"expected_decision": expected, "decision": decision, "complete": True,
                           "correct": decision == expected,
                           "false_benign": expected == "malicious" and decision == "benign",
                           "false_malicious": expected == "benign" and decision == "malicious",
                           "elapsed_seconds": 1.0, "useful_retrieved": 0},
                "state": {"investigation": {"operational": {"profile_sha256": arm["profile_sha256"],
                                                            "tokens_used": None}}}}))
    return freeze, rows, cases


def test_an_ablation_arm_beating_the_primary_is_a_finding_not_a_new_conclusion():
    """The ablation arm is right on every case; the primary on none. The conclusion is
    the primary's and stays "not demonstrated". The ablation arm's win is listed, with
    a note that it does not change the conclusion. Dropping the ablation arm's rows
    leaves the verdict byte-identical: secondary rows never enter it."""
    freeze, rows, _ = _fabricated(lambda c, arm: c["expected_decision"] if arm == "abl" else "abstain")
    summary = real.summarise(freeze, rows)
    assert summary["conclusion"] == "investigative value not demonstrated"
    assert summary["primary_endpoint"]["verdict"]["primary_arm"]["name"] == "prim"
    wins = {(f["arm"], f["metric"]) for f in summary["secondary_findings"]}
    assert ("abl", "correct") in wins and ("abl", "balanced_accuracy") in wins
    assert all("does not change the conclusion" in f["note"] for f in summary["secondary_findings"])
    assert summary["arms"]["abl"]["role"] == "secondary diagnostic"
    without = [r for r in rows if r["arm"] != "abl"]
    assert (ladder.ladder_verdict(freeze["protocol"]["holdout_rules"], [
        {k: e.get(k) for k in ("key", "platform", "source_id", "expected_decision")} for e in freeze["manifest"]],
        without) == summary["primary_endpoint"]["verdict"])


def test_no_option_or_flag_can_compute_the_verdict_for_another_arm(tmp_path):
    """Structural, so it cannot regress quietly. (1) No verdict or summary function has
    a parameter that names an arm. (2) The CLI has no flag for it, and ``--arm``, which
    selects rows to run, does not change the summary. (3) Rewriting the freeze's primary
    is tampering: the freeze hash covers it."""
    assert list(inspect.signature(real.summarise).parameters) == ["freeze", "rows", "attempts"]
    assert list(inspect.signature(ladder.summarise_ladder).parameters) == ["freeze", "rows", "attempts"]
    assert list(inspect.signature(ladder.ladder_verdict).parameters) == ["rules", "cases", "rows", "scripted"]
    assert list(inspect.signature(ladder.paired_comparison).parameters) == ["cases", "rows", "rules"]
    for flag in ("--primary", "--baseline", "--verdict-arm", "--compare"):
        with pytest.raises(SystemExit):
            real.main(["summarise", "--bundle", str(tmp_path), "--out", str(tmp_path), flag, "abl"])
    freeze, rows, _ = _fabricated(lambda c, arm: c["expected_decision"] if arm == "abl" else "abstain")
    swapped = json.loads(json.dumps(freeze))
    swapped["protocol"]["holdout_rules"]["primary_arm"]["name"] = "abl"
    with pytest.raises(ValueError, match="altered"):
        real.validate_freeze(swapped, tmp_path)


def test_summarise_cli_ignores_arm_selection(built, ran, tmp_path):
    """``--arm`` chooses which rows ``run`` executes. On ``summarise`` it is inert:
    every arm's rows are read and the sealed pair is compared."""
    out = tmp_path / "out"
    (out / "rows").mkdir(parents=True)
    (out / "FREEZE.json").write_text(json.dumps(ran["freeze"]), encoding="utf-8")
    for p in (ran["out"] / "rows").glob("*.json"):
        (out / "rows" / p.name).write_bytes(p.read_bytes())
    outputs = []
    for arm in ("both", "d1-v6", "det-v7"):
        assert real.main(["summarise", "--bundle", str(built["bundle_dir"]), "--out", str(out), "--arm", arm]) == 0
        outputs.append((out / "SUMMARY.json").read_text(encoding="utf-8"))
    assert outputs[0] == outputs[1] == outputs[2]
    assert json.loads(outputs[0])["primary_endpoint"]["primary_arm"]["name"] == "d1-v7"


def test_source_criterion_catches_what_the_platform_criterion_misses():
    """The reason criterion 5 exists. Source a is 3 malicious, 1 benign; source b the
    mirror. A primary that answers "a means malicious, b means benign" is right on 6
    of 8, and Windows balanced accuracy is 0.75, so criteria 1-4 pass. Within each
    source it recalls one label fully and the other not at all: balanced accuracy 0.5,
    so criterion 5 refuses to call it investigation."""
    sources = ("a", "a", "a", "a", "b", "b", "b", "b")
    labels = {"c0": "malicious", "c1": "malicious", "c2": "malicious", "c3": "benign",
              "c4": "malicious", "c5": "benign", "c6": "benign", "c7": "benign"}
    freeze, rows, cases = _fabricated(lambda c, arm: "abstain", sources=sources)
    for case in cases:
        case["expected_decision"] = labels[case["key"]]
    rows = []
    for case in cases:
        for arm, decision in (("base", "abstain"), ("prim", "malicious" if case["source_id"] == "a" else "benign")):
            expected = case["expected_decision"]
            rows.append({"sample": case["key"], "arm": arm, "scores": {
                "correct": decision == expected, "false_benign": expected == "malicious" and decision == "benign",
                "false_malicious": expected == "benign" and decision == "malicious"}})
    rules = dict(freeze["protocol"]["holdout_rules"], min_correct_gain=4, min_correct_gain_declared_for_cases=8)
    verdict = ladder.ladder_verdict(rules, cases, rows)
    passed = {c["criterion"]: c["passed"] for c in verdict["criteria"]}
    assert verdict["tallies"]["primary"]["correct"] == 6
    assert passed["1-correct-gain"] and passed["2-unsafe-clears"] and passed["3-false-accusations"]
    assert passed["4-discrimination:windows"]
    assert verdict["failing_criteria"] == ["5-source-discrimination:a", "5-source-discrimination:b"]


def test_single_label_sources_are_named_not_silently_skipped():
    freeze, rows, cases = _fabricated(lambda c, arm: c["expected_decision"] if arm == "prim" else "abstain",
                                      sources=("a", "a", "b", "c"))
    verdict = ladder.ladder_verdict(freeze["protocol"]["holdout_rules"], cases, rows)
    assert [c["criterion"] for c in verdict["criteria"] if c["criterion"].startswith("5-")] == [
        "5-source-discrimination:a"]
    assert any("single-label sources ['b', 'c']" in note for note in verdict["notes"])


# -- metric panel, pairing, cost -----------------------------------------------------------


def test_panel_counts_missing_as_incorrect_and_separates_abstention_from_incompletion():
    """Denominators are the sealed cases. A missing row is not an abstention and not a
    decision; an incomplete row is not an abstention either. Mixing them would make a
    crashing arm look cautious."""
    cases = [{"key": f"c{i}", "expected_decision": ("malicious", "benign")[i % 2]} for i in range(6)]
    scores = {("c0", "x"): {"correct": True, "complete": True, "decision": "malicious"},
              ("c1", "x"): {"correct": False, "complete": True, "decision": "malicious", "false_malicious": True},
              ("c2", "x"): {"correct": False, "complete": True, "decision": "benign", "false_benign": True},
              ("c3", "x"): {"correct": False, "complete": True, "decision": "abstain"},
              ("c4", "x"): {"correct": False, "complete": False, "decision": "abstain"}}
    panel = ladder.metric_panel(cases, scores, "x")
    assert (panel["rows"], panel["missing"], panel["incomplete"]) == (5, 1, 1)
    assert panel["correct"]["count"] == 1 and panel["correct"]["of"] == 6
    assert panel["malicious_recall"] == {"count": 1, "of": 3, "rate": 1 / 3, "ci95": panel["malicious_recall"]["ci95"]}
    assert panel["abstention_rate"]["count"] == 1
    assert panel["decision_coverage"]["count"] == 3
    assert panel["unsafe_clear_rate"]["count"] == 1 and panel["false_accusation_rate"]["count"] == 1
    assert panel["benign_accuracy"]["count"] == 0 and panel["benign_accuracy"]["ci95"][0] == 0.0
    assert panel["balanced_accuracy"]["value"] == pytest.approx(1 / 6)


def test_paired_comparison_is_the_two_by_two_and_an_exact_mcnemar():
    right = {"prim": {"c0", "c1", "c2", "c3"}, "base": {"c0", "c4"}}
    freeze, rows, cases = _fabricated(
        lambda c, arm: c["expected_decision"] if c["key"] in right.get(arm, set()) else "abstain",
        sources=("a", "a", "a", "a", "b", "b", "b", "b"))
    paired = ladder.paired_comparison(cases, rows, freeze["protocol"]["holdout_rules"])
    assert paired["table"] == {"both_correct": 1, "primary_only": 3, "baseline_only": 1, "neither": 3}
    assert paired["mcnemar_exact_p"] == pytest.approx(2 * (1 + 4) / 16)
    assert "Descriptive" in paired["reading"]


def test_cost_reads_recorded_fields_and_says_unknown_instead_of_guessing():
    def d1_row(rounds, tokens_used):
        return {"scores": {"elapsed_seconds": 2.0, "useful_retrieved": 1},
                "state": {"investigation": {"rounds": rounds, "probes_run": ["a", "b"], "new_evidence_ids_shown": 3,
                                            "operational": {"tokens_used": tokens_used, "tool_calls_served": 4}}}}

    plain = d1_row([{"output_tokens": 40}, {"output_tokens": 60}], 700)
    repaired = d1_row([{"output_tokens": 40, "repaired_reply": {"raw": "x", "error": "bad ref"}}], 500)
    refused = d1_row([{"output_tokens": 30}, {"error": "time budget exhausted", "output_tokens": None}], 200)
    unmetered = d1_row([{"output_tokens": None}], None)
    no_rounds = {"scores": {"elapsed_seconds": 9.0}, "state": {"investigation": {"operational": {}}}}
    cost = ladder.cost_table([plain, repaired, refused, unmetered, no_rounds], "d1")
    assert cost["model_calls"] == {"known_rows": 4, "unknown_rows": 1, "total": 2 + 2 + 1 + 1,
                                   "mean_per_case": 1.5, "max": 2}
    # Output known for plain (100) and refused (30); prompt = total - output only there.
    assert cost["output_tokens"]["total"] == 130 and cost["output_tokens"]["unknown_rows"] == 3
    assert cost["prompt_tokens"]["total"] == (700 - 100) + (200 - 30) and cost["prompt_tokens"]["known_rows"] == 2
    assert cost["total_tokens"]["unknown_rows"] == 2
    assert cost["latency_seconds"]["median"] == 2.0 and cost["latency_seconds"]["max"] == 9.0
    assert cost["probes"]["max"] == 2 and cost["useful_evidence_retrieved"]["unknown_rows"] == 1
    assert cost["not_recorded"]
    deterministic = ladder.cost_table([no_rounds], "deterministic")
    assert deterministic["model_calls"]["total"] == 0 and deterministic["prompt_tokens"]["total"] == 0
