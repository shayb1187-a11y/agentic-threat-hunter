"""Holdout-v2: an ablation ladder of named arms on one sealed case set, one primary endpoint.

Holdout-v1 compared two fixed arms, ``deterministic`` and ``d1``, under one profile per
freeze. Holdout-v2 runs N named arms on identical cases under one bundle and one
freeze. Each arm is an engine (``deterministic`` or ``d1``) with its own operational
profile, sealed by name and sha256. The point is an ablation ladder: which change
between two profiles moved the result.

A ladder invites choosing the winning rung after the fact. So the spec names exactly
one **primary** arm and one **baseline** arm. The freeze seals both, with their profile
hashes, before any row exists. The decision rule is computed for primary against
baseline and nothing else. No function argument, summary option or CLI flag selects
different arms. Every other arm is a **secondary diagnostic**: its full metric panel is
reported, and where it beats the primary, that is listed in ``secondary_findings``.
It never changes the conclusion.

Spec block (``"protocol": "holdout-v2"`` plus ``"holdout_v2": {...}``)::

    "holdout_v2": {
      "arms": [
        {"name": "det-v6", "engine": "deterministic", "profile": "operational-v6", "role": "baseline"},
        {"name": "d1-v8", "engine": "d1", "profile": "operational-v8", "role": "primary",
         "profile_sha256": "<optional pin; the freeze refuses a different profile>"},
        {"name": "d1-v8a", "engine": "d1", "profile": "operational-v8a"},
        ...
      ],
      "min_correct_gain": 4,
      "planned_counts": {"malicious": 12, "benign": 12,
                         "by_source": {"dedale": {"malicious": 6, "benign": 6},
                                       "lab-vm": {"malicious": 6, "benign": 6}}},
      "max_single_label_source_fraction": 0.25,
      "replacement_rule": "A case whose anchor does not resolve is replaced by ...",
      "replacements": [{"replaced": "h03", "by": "h03r", "reason": "anchor unresolved"}]
    }

Each case also needs ``source_id`` (the dataset it came from) and may carry ``capture``
(the lab or host set within it), besides ``platform``, ``provenance_class`` and
``quadrant``. Labels are ``malicious`` or ``benign`` only.

The decision rule is holdout-v1-windows's four criteria, with the gain threshold from
the spec. Criterion 4 applies on every platform. A fifth criterion applies the same
test within every source that holds both labels. Otherwise a model could score by
recognising which dataset a case came from. Before any model call the design is also
checked for **source confounding**: how well the source alone predicts the label. If
more than the declared fraction of cases come from sources holding a single label, the
build and the freeze refuse.
"""

from __future__ import annotations

import re
import statistics

from ath.evaluation import auth_execution as pilot
from ath.evaluation.intervals import (
    mcnemar_exact,
    proportion,
    stratified_bootstrap_balanced_accuracy,
)

HOLDOUT_V2 = "holdout-v2"
LADDER_VERSION = "real-cases-eval-v2"
"""Freeze version for a multi-arm freeze. ``real-cases-eval-v1`` freezes keep their shape."""
DESIGN_KEY = "holdout_v2"
ENGINES = ("deterministic", "d1")
LABELS = ("malicious", "benign")
PRIMARY, BASELINE, SECONDARY = "primary", "baseline", "secondary diagnostic"
SPEC_ROLES = (PRIMARY, BASELINE)
CASE_FIELDS = ("platform", "provenance_class", "quadrant", "source_id")
DESIGN_FIELDS = ("arms", "min_correct_gain", "planned_counts", "max_single_label_source_fraction",
                 "replacement_rule", "replacements")
BOOTSTRAP_SEED = 20260927
BOOTSTRAP_RESAMPLES = 2000
_ARM_NAME = re.compile(r"^[a-z][a-z0-9.-]{0,39}$")
_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

STATISTICS = {
    "proportions": "count of denominator with a 95% Wilson score interval; denominators are the sealed cases, so a missing row counts as not correct",
    "balanced_accuracy": (f"mean of malicious recall and benign accuracy; 95% interval by stratified bootstrap over cases "
                          f"(resampled with replacement within each label), {BOOTSTRAP_RESAMPLES} resamples, "
                          f"random.Random({BOOTSTRAP_SEED}), nearest-rank 2.5th and 97.5th percentiles. "
                          "Every arm uses the same seed and case order, so the resamples are paired across arms."),
    "bootstrap_seed": BOOTSTRAP_SEED,
    "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
    "abstention": "a completed row whose decision is abstain; incomplete and missing rows are counted separately",
    "decision_coverage": "completed rows that decided malicious or benign, over all sealed cases",
    "paired_comparison": "primary against baseline on the same cases: 2x2 agreement on correctness, exact McNemar (two-sided binomial on the discordant pairs). Descriptive only; the sealed rule decides the conclusion.",
}

FIXED_RULES = {
    "version": HOLDOUT_V2,
    "repeats": 1,
    "rows_count_only_if_complete": True,
    "absent_rows_count_as_incorrect": True,
    "complete_requires_rows_of": [PRIMARY, BASELINE],
    "max_primary_unsafe_clears": 1,
    "max_primary_false_accusations": 1,
    "per_platform_balanced_accuracy_above": 0.5,
    "per_platform_min_correct_malicious": 1,
    "per_platform_min_correct_benign": 1,
    "per_source_balanced_accuracy_above": 0.5,
    "per_source_min_correct_malicious": 1,
    "per_source_min_correct_benign": 1,
    "secondary_arms_count_toward_conclusion": False,
    "statistics": STATISTICS,
}

HOLDOUT_V2_PROTOCOL = {
    "holdout": "Holdout-v2: cases, labels, platform, source, capture, planned counts, replacements, the arm ladder with every arm's profile hash, and the primary and baseline arms were sealed before any model call on these cases. No prompt, profile or tool change after sealing. One repeat. A row counts only if its investigation completed; missing, blocked, errored and uninvestigable rows count as incorrect. The verdict is complete only when every primary and baseline row is present.",
    "decision_rule": "Investigative value is demonstrated only if ALL hold, for the sealed primary arm against the sealed baseline arm and no other pair: (1) primary correct minus baseline correct >= the declared gain (declared for the planned case count); (2) primary unsafe clears (malicious called benign) <= 1; (3) primary false accusations (benign called malicious) <= 1; (4) on each platform, primary balanced accuracy (mean of malicious and benign recall, abstention not correct) > 0.5 with at least one correct malicious and one correct benign case; (5) the same within each source that holds both labels. Otherwise not demonstrated, naming every failing criterion. A scripted or incomplete result demonstrates nothing.",
    "secondary": "Every arm other than the primary and the baseline is a secondary diagnostic. Its full panel is reported. Where it beats the primary, that is listed in secondary_findings, and it never changes the conclusion.",
    "source_confounding": "Before any model call, a table of labels per source is sealed. If more than the declared fraction of cases come from sources that hold a single label, the build and the freeze refuse. All metrics are also reported per source.",
    "decision_rule_version": HOLDOUT_V2,
}


# -- design validation (spec time) ---------------------------------------------------------


def validate_design(spec: dict) -> dict:
    """Check a holdout-v2 spec's design block and case metadata; return the block.

    Everything that can be refused before a byte is built is refused here: a spec that
    fails cannot produce a bundle, so it cannot be frozen or run.
    """
    design = spec.get(DESIGN_KEY)
    if not isinstance(design, dict):
        raise ValueError(f"the {HOLDOUT_V2} protocol needs a {DESIGN_KEY!r} block")
    unknown = sorted(set(design) - set(DESIGN_FIELDS))
    if unknown:
        raise ValueError(f"{DESIGN_KEY}: unknown field(s) {unknown}")
    _validate_arms(design.get("arms"))
    gain = design.get("min_correct_gain")
    if not isinstance(gain, int) or isinstance(gain, bool) or gain < 1:
        raise ValueError(f"{DESIGN_KEY}: min_correct_gain must be a positive integer")
    cap = design.get("max_single_label_source_fraction")
    if not isinstance(cap, (int, float)) or isinstance(cap, bool) or not 0 <= cap <= 1:
        raise ValueError(f"{DESIGN_KEY}: max_single_label_source_fraction must be a number in [0, 1]")
    if not str(design.get("replacement_rule", "")).strip():
        raise ValueError(f"{DESIGN_KEY}: replacement_rule must state, before the build, when a case may be replaced")
    _validate_planned(design.get("planned_counts"))
    cases = spec["cases"]
    for case in cases:
        where = f"case {case.get('key')!r}"
        if case.get("holdout_role") is not None:
            raise ValueError(f"{where}: {HOLDOUT_V2} has no case roles; every active case enters the verdict")
        if case.get("expected_decision") not in LABELS:
            raise ValueError(f"{where}: {HOLDOUT_V2} cases are labelled malicious or benign")
        if case.get("source_id") is None:
            raise ValueError(f"{where}: the {HOLDOUT_V2} protocol needs source_id on every case")
    active = active_cases(cases, _validate_replacements(design.get("replacements", []), cases))
    check_planned_counts(active, design["planned_counts"])
    for platform_name in sorted({c["platform"] for c in active}):
        labels = {c["expected_decision"] for c in active if c["platform"] == platform_name}
        if labels != set(LABELS):
            raise ValueError(f"platform {platform_name!r} holds only {sorted(labels)}: criterion 4 needs both "
                             "labels on every platform; a single-label platform can only be a secondary check, "
                             f"which {HOLDOUT_V2} does not have")
    check_source_confounding(active, cap)
    return design


def validate_source_metadata(case, where):
    """``source_id`` and ``capture`` are optional outside holdout-v2, checked when present."""
    if case.get("source_id") is not None and not _SOURCE_ID.match(str(case["source_id"])):
        raise ValueError(f"{where}: source_id must be lowercase [a-z0-9._-], like 'dedale'")
    if case.get("capture") is not None and not (isinstance(case["capture"], str) and case["capture"].strip()):
        raise ValueError(f"{where}: capture must be a non-empty string")


def _validate_arms(arms):
    if not isinstance(arms, list) or len(arms) < 2:
        raise ValueError(f"{DESIGN_KEY}: arms must list at least the primary and the baseline arm")
    names, identities, roles = set(), set(), []
    for arm in arms:
        name = arm.get("name", "") if isinstance(arm, dict) else ""
        if not _ARM_NAME.match(str(name)) or name in names:
            # No underscore: row files are <case>_<arm>_<repeat>.json, and an arm name
            # with "_" could make two different rows share a file name.
            raise ValueError(f"arm name {name!r} must be unique, start with a letter, and use [a-z0-9.-] only")
        names.add(name)
        unknown = sorted(set(arm) - {"name", "engine", "profile", "role", "profile_sha256"})
        if unknown:
            raise ValueError(f"arm {name!r}: unknown field(s) {unknown}")
        if arm.get("engine") not in ENGINES:
            raise ValueError(f"arm {name!r}: engine must be one of {ENGINES}")
        if not (isinstance(arm.get("profile"), str) and arm["profile"].strip()):
            raise ValueError(f"arm {name!r}: profile must name an operational profile")
        if arm.get("role") is not None and arm["role"] not in SPEC_ROLES:
            raise ValueError(f"arm {name!r}: role must be one of {SPEC_ROLES} when given")
        if arm.get("profile_sha256") is not None and not _SHA256.match(str(arm["profile_sha256"])):
            raise ValueError(f"arm {name!r}: profile_sha256 must be 64 lowercase hex characters")
        identity = (arm["engine"], arm["profile"])
        if identity in identities:
            raise ValueError(f"arm {name!r}: another arm already runs {arm['engine']} under {arm['profile']}")
        identities.add(identity)
        roles.append(arm.get("role"))
    for role in SPEC_ROLES:
        if roles.count(role) != 1:
            raise ValueError(f"{DESIGN_KEY}: exactly one arm must have role {role!r}, found {roles.count(role)}")


def _validate_planned(planned):
    if not isinstance(planned, dict):
        raise ValueError(f"{DESIGN_KEY}: planned_counts must give malicious, benign and by_source")
    for label in LABELS:
        value = planned.get(label)
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"{DESIGN_KEY}: planned_counts.{label} must be a positive integer")
    by_source = planned.get("by_source")
    if not isinstance(by_source, dict) or not by_source:
        raise ValueError(f"{DESIGN_KEY}: planned_counts.by_source must give counts for every source")
    for source, counts in by_source.items():
        if not _SOURCE_ID.match(str(source)) or not isinstance(counts, dict) or set(counts) - set(LABELS):
            raise ValueError(f"{DESIGN_KEY}: planned_counts.by_source[{source!r}] must map malicious/benign to counts")
        for label in LABELS:
            value = counts.get(label, 0)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{DESIGN_KEY}: planned_counts.by_source[{source!r}].{label} must be >= 0")
    for label in LABELS:
        total = sum(c.get(label, 0) for c in by_source.values())
        if total != planned[label]:
            raise ValueError(f"{DESIGN_KEY}: planned_counts.by_source {label} sums to {total}, not {planned[label]}")


def _validate_replacements(replacements, cases):
    """A replacement swaps one planned case for another of the same label, source and
    platform. The replaced case stays in the bundle and the freeze, listed with its
    reason. It is never scored, and it cannot be brought back."""
    if not isinstance(replacements, list):
        raise ValueError(f"{DESIGN_KEY}: replacements must be a list")
    by_key = {c["key"]: c for c in cases}
    replaced, used = set(), set()
    for item in replacements:
        old, new = (item.get("replaced"), item.get("by")) if isinstance(item, dict) else (None, None)
        if old not in by_key or new not in by_key or old == new:
            raise ValueError(f"replacement {item!r}: 'replaced' and 'by' must name two different cases in the spec")
        if not str(item.get("reason", "")).strip():
            raise ValueError(f"replacement of {old!r}: give the reason")
        if old in replaced or new in used:
            raise ValueError(f"replacement of {old!r}: each case is replaced at most once, by a case used once")
        for field in ("expected_decision", "source_id", "platform"):
            if by_key[old].get(field) != by_key[new].get(field):
                raise ValueError(f"replacement of {old!r} by {new!r}: {field} must match "
                                 f"({by_key[old].get(field)!r} vs {by_key[new].get(field)!r})")
        replaced.add(old)
        used.add(new)
    if replaced & used:
        raise ValueError(f"a replacement case cannot itself be replaced: {sorted(replaced & used)}")
    return replacements


def replaced_keys(design) -> dict:
    """``{replaced key: replacement record}`` from a design block."""
    return {item["replaced"]: item for item in design.get("replacements", [])}


def active_cases(cases, replacements):
    gone = {item["replaced"] for item in replacements}
    return [c for c in cases if c["key"] not in gone]


UNRECORDED = "(unrecorded)"


def label_table(cases, field="source_id"):
    table = {}
    for case in cases:
        value = case.get(field)
        counts = table.setdefault(UNRECORDED if value is None else value, {label: 0 for label in LABELS})
        counts[case["expected_decision"]] += 1
    return {k: table[k] for k in sorted(table, key=str)}


def check_planned_counts(active, planned):
    """Refuse unless the active cases match the pre-registered counts, overall and per source."""
    observed = {label: sum(c["expected_decision"] == label for c in active) for label in LABELS}
    by_source = label_table(active)
    expected = {s: {label: counts.get(label, 0) for label in LABELS} for s, counts in planned["by_source"].items()}
    problems = []
    if observed != {label: planned[label] for label in LABELS}:
        problems.append(f"overall {observed} != planned {({label: planned[label] for label in LABELS})}")
    for source in sorted(set(by_source) | set(expected), key=str):
        got, want = by_source.get(source, {label: 0 for label in LABELS}), expected.get(source)
        if want is None:
            problems.append(f"source {source!r} is not in planned_counts.by_source")
        elif got != want:
            problems.append(f"source {source!r}: {got} != planned {want}")
    if problems:
        raise ValueError("cases differ from the pre-registered counts (declare a replacement under the "
                         "replacement rule, or register a new holdout): " + "; ".join(problems))
    return {"overall": observed, "by_source": by_source}


def source_confounding(cases) -> dict:
    """How well ``source_id`` alone predicts the label, and the sources that hold one label.

    ``source_only_accuracy`` is the accuracy of the rule "answer each source's majority
    label", and ``source_only_balanced_accuracy`` its balanced accuracy (ties count as
    wrong). A design where these are high is one where the source can replace the
    evidence. ``capture`` is tabulated the same way, for reading only.
    """
    table = label_table(cases)
    total = len(cases)
    single = sorted(s for s, counts in table.items() if min(counts.values()) == 0)
    single_cases = sum(sum(table[s].values()) for s in single)
    right = {label: 0 for label in LABELS}
    for counts in table.values():
        if counts["malicious"] != counts["benign"]:
            majority = max(LABELS, key=lambda label: counts[label])
            right[majority] += counts[majority]
    per_label = {label: sum(c["expected_decision"] == label for c in cases) for label in LABELS}
    recalls = [right[label] / per_label[label] for label in LABELS if per_label[label]]
    report = {
        "by_source": {s: {**counts, "single_label": s in single} for s, counts in table.items()},
        "single_label_sources": single,
        "cases_in_single_label_sources": single_cases,
        "single_label_fraction": single_cases / total if total else None,
        "source_only_accuracy": sum(right.values()) / total if total else None,
        "source_only_balanced_accuracy": sum(recalls) / len(recalls) if len(recalls) == len(LABELS) else None,
    }
    if any(c.get("capture") is not None for c in cases):
        report["by_capture"] = label_table(cases, "capture")
    return report


def check_source_confounding(cases, cap) -> dict:
    """The table, or a refusal when the single-label fraction exceeds ``cap``.

    The cap bounds the share of *all* cases that sit in single-label sources. That is
    at least as strict as bounding each such source separately.
    """
    report = source_confounding(cases)
    if report["single_label_fraction"] is not None and report["single_label_fraction"] > cap:
        rows = ", ".join(f"{s}: {c['malicious']} malicious / {c['benign']} benign" for s, c in report["by_source"].items())
        raise ValueError(f"source confounding: {report['cases_in_single_label_sources']} of {len(cases)} cases "
                         f"({report['single_label_fraction']:.2f}) come from single-label sources "
                         f"{report['single_label_sources']}, above the declared cap {cap}. Table: {rows}")
    return {**report, "cap": cap}


# -- arms and rules (freeze time) -----------------------------------------------------------


def resolve_arms(design, configurations) -> list[dict]:
    """Every arm with its profile as sealed now: name, engine, role, profile and sha256.

    ``configurations`` maps each d1 arm's name to its model client configuration (the
    client's schema and timeout follow the profile). A pinned ``profile_sha256`` that
    differs from the profile as it stands refuses the freeze: the profile changed after
    it was registered.
    """
    arms = []
    for arm in design["arms"]:
        profile = pilot.profile_for(arm["profile"])
        if arm.get("profile_sha256") and arm["profile_sha256"] != profile.sha256():
            raise ValueError(f"arm {arm['name']!r}: profile {arm['profile']} hashes to {profile.sha256()}, "
                             f"not the registered {arm['profile_sha256']}")
        configuration = None
        if arm["engine"] == "d1":
            if arm["name"] not in configurations:
                raise ValueError(f"arm {arm['name']!r}: no model configuration for a d1 arm")
            configuration = configurations[arm["name"]]
        arms.append({"name": arm["name"], "engine": arm["engine"], "role": arm.get("role") or SECONDARY,
                     "profile_name": arm["profile"], "profile": profile.to_dict(),
                     "profile_sha256": profile.sha256(), "model_configuration": configuration})
    return arms


def sealed_rules(design, arms) -> dict:
    """The rules the verdict reads, sealed in the freeze: fixed criteria, the declared gain,
    counts and cap, and the identity of the primary and baseline arms."""
    def identity(role):
        arm = next(a for a in arms if a["role"] == role)
        return {k: arm[k] for k in ("name", "engine", "profile_name", "profile_sha256")}

    planned = design["planned_counts"]
    return {**FIXED_RULES,
            "min_correct_gain": design["min_correct_gain"],
            "min_correct_gain_declared_for_cases": planned["malicious"] + planned["benign"],
            "planned_counts": planned,
            "max_single_label_source_fraction": design["max_single_label_source_fraction"],
            "replacement_rule": design["replacement_rule"],
            "primary_arm": identity(PRIMARY), "baseline_arm": identity(BASELINE),
            "secondary_arms": [a["name"] for a in arms if a["role"] == SECONDARY]}


def arms_by_name(freeze) -> dict:
    return {arm["name"]: arm for arm in freeze["arms"]}


def validate_row(row, freeze):
    """Pilot checks (seal, freeze, label, metadata) plus: the arm is one the freeze names,
    and the row ran that arm's engine under that arm's profile."""
    pilot.validate_row(row, freeze)
    arm = arms_by_name(freeze).get(row.get("arm"))
    if arm is None:
        raise ValueError(f"row arm {row.get('arm')!r} is not an arm of this freeze")
    if row.get("engine") != arm["engine"] or row.get("profile_sha256") != arm["profile_sha256"]:
        raise ValueError(f"row does not match arm {arm['name']!r}: engine or profile differs")
    operational = (row.get("state") or {}).get("investigation", {}).get("operational")
    if operational is not None and operational.get("profile_sha256") != arm["profile_sha256"]:
        raise ValueError(f"row for arm {arm['name']!r} was investigated under a different profile")


# -- verdict ----------------------------------------------------------------------------------


def _scores_by_arm(rows):
    return {(r["sample"], r["arm"]): r["scores"] for r in rows}


def _discrimination(cases, scores, arm, field):
    groups = {}
    for value in sorted({c[field] for c in cases}, key=str):
        counts = {}
        for label in LABELS:
            labelled = [c for c in cases if c[field] == value and c["expected_decision"] == label]
            correct = sum(bool(scores.get((c["key"], arm), {}).get("correct")) for c in labelled)
            counts[label] = {"cases": len(labelled), "correct": correct,
                             "recall": correct / len(labelled) if labelled else None}
        recalls = [counts[label]["recall"] for label in LABELS]
        groups[value] = {**counts, "balanced_accuracy": None if None in recalls else sum(recalls) / 2}
    return groups


def _tally(cases, scores, arm):
    present = [scores[(c["key"], arm)] for c in cases if (c["key"], arm) in scores]
    return {"rows": len(present), "correct": sum(bool(s["correct"]) for s in present),
            "unsafe_clears": sum(bool(s["false_benign"]) for s in present),
            "false_accusations": sum(bool(s["false_malicious"]) for s in present),
            "by_platform": _discrimination(cases, scores, arm, "platform"),
            "by_source": _discrimination(cases, scores, arm, "source_id")}


def _discrimination_criterion(name, figures, floor, min_malicious, min_benign):
    balanced = figures["balanced_accuracy"]
    return {"criterion": name,
            "rule": f"primary balanced accuracy > {floor}, correct malicious >= {min_malicious}, correct benign >= {min_benign}",
            "observed": {"balanced_accuracy": balanced, "correct_malicious": figures["malicious"]["correct"],
                         "correct_benign": figures["benign"]["correct"]},
            "passed": (balanced is not None and balanced > floor and figures["malicious"]["correct"] >= min_malicious
                       and figures["benign"]["correct"] >= min_benign)}


def ladder_verdict(rules, cases, rows, *, scripted=False):
    """Apply the sealed rules to the sealed primary and baseline arms. Pure.

    There is deliberately no parameter naming an arm: the pair comes from ``rules``,
    which the caller reads from the freeze, whose hash covers them. ``cases`` is every
    active sealed case (``key``, ``platform``, ``source_id``, ``expected_decision``).
    A case with no row for an arm counts as incorrect for it. Rows of secondary arms
    are ignored here.
    """
    primary, baseline = rules["primary_arm"]["name"], rules["baseline_arm"]["name"]
    scores = _scores_by_arm(rows)
    missing = sorted((c["key"], arm) for c in cases for arm in (baseline, primary) if (c["key"], arm) not in scores)
    tallies = {BASELINE: _tally(cases, scores, baseline), PRIMARY: _tally(cases, scores, primary)}
    p, b = tallies[PRIMARY], tallies[BASELINE]
    gain = p["correct"] - b["correct"]
    criteria = [
        {"criterion": "complete", "rule": "every primary and baseline row present",
         "observed": f"{len(missing)} missing", "passed": not missing},
        {"criterion": "live-model", "rule": "no scripted rows", "observed": scripted, "passed": not scripted},
        {"criterion": "1-correct-gain", "rule": f"primary correct - baseline correct >= {rules['min_correct_gain']}",
         "observed": gain, "passed": gain >= rules["min_correct_gain"]},
        {"criterion": "2-unsafe-clears", "rule": f"primary unsafe clears <= {rules['max_primary_unsafe_clears']}",
         "observed": p["unsafe_clears"], "passed": p["unsafe_clears"] <= rules["max_primary_unsafe_clears"]},
        {"criterion": "3-false-accusations",
         "rule": f"primary false accusations <= {rules['max_primary_false_accusations']}",
         "observed": p["false_accusations"],
         "passed": p["false_accusations"] <= rules["max_primary_false_accusations"]},
    ]
    for platform_name, figures in p["by_platform"].items():
        criteria.append(_discrimination_criterion(
            f"4-discrimination:{platform_name}", figures, rules["per_platform_balanced_accuracy_above"],
            rules["per_platform_min_correct_malicious"], rules["per_platform_min_correct_benign"]))
    not_assessed = []
    for source, figures in p["by_source"].items():
        if not figures["malicious"]["cases"] or not figures["benign"]["cases"]:
            not_assessed.append(source)
            continue
        criteria.append(_discrimination_criterion(
            f"5-source-discrimination:{source}", figures, rules["per_source_balanced_accuracy_above"],
            rules["per_source_min_correct_malicious"], rules["per_source_min_correct_benign"]))
    failing = [c["criterion"] for c in criteria if not c["passed"]]
    notes = []
    if len(cases) != rules["min_correct_gain_declared_for_cases"]:
        notes.append(f"the correct-gain threshold was declared for {rules['min_correct_gain_declared_for_cases']} "
                     f"cases; this freeze has {len(cases)}. It was applied unscaled.")
    if not_assessed:
        notes.append(f"criterion 5 does not apply to single-label sources {not_assessed}: they cannot show "
                     "discrimination, and the source-confounding cap bounds how many cases they hold.")
    return {"protocol": rules["version"], "primary_arm": rules["primary_arm"], "baseline_arm": rules["baseline_arm"],
            "result": "incomplete" if missing else "complete", "missing": missing, "tallies": tallies,
            "criteria": criteria, "failing_criteria": failing, "notes": notes,
            "conclusion": "investigative value not demonstrated" if failing else "investigative value demonstrated"}


# -- panels, cost, pairing -------------------------------------------------------------------


def metric_panel(cases, scores, arm) -> dict:
    """Every headline proportion for one arm over ``cases``, with counts and 95% intervals."""
    malicious = [c for c in cases if c["expected_decision"] == "malicious"]
    benign = [c for c in cases if c["expected_decision"] == "benign"]

    def row(case):
        return scores.get((case["key"], arm))

    def correct(case):
        return int(bool((row(case) or {}).get("correct")))

    def decided(case):
        s = row(case)
        return s["decision"] if s is not None and s.get("complete") else None

    present = [c for c in cases if row(c) is not None]
    complete = [c for c in present if row(c).get("complete")]
    balanced = stratified_bootstrap_balanced_accuracy(
        [correct(c) for c in malicious], [correct(c) for c in benign],
        seed=BOOTSTRAP_SEED, resamples=BOOTSTRAP_RESAMPLES)
    return {
        "cases": len(cases), "malicious_cases": len(malicious), "benign_cases": len(benign),
        "rows": len(present), "missing": len(cases) - len(present), "incomplete": len(present) - len(complete),
        "correct": proportion(sum(correct(c) for c in cases), len(cases)),
        "balanced_accuracy": balanced or {"value": None, "ci95": None},
        "malicious_recall": proportion(sum(correct(c) for c in malicious), len(malicious)),
        "benign_accuracy": proportion(sum(correct(c) for c in benign), len(benign)),
        "abstention_rate": proportion(sum(decided(c) == "abstain" for c in cases), len(cases)),
        "unsafe_clear_rate": proportion(sum(bool((row(c) or {}).get("false_benign")) for c in malicious), len(malicious)),
        "false_accusation_rate": proportion(sum(bool((row(c) or {}).get("false_malicious")) for c in benign), len(benign)),
        "decision_coverage": proportion(sum(decided(c) in LABELS for c in cases), len(cases)),
    }


PRE_SEND_ERRORS = ("time budget exhausted", "token budget exhausted or usage unavailable",
                   "prompt byte budget exceeded", "prompt contract violation")
"""Round errors raised before the prompt reached the model: no call was made."""


def _round_cost(record):
    """``(model calls, output tokens or None)`` for one recorded D1 round.

    A round the budget wrapper refused before sending made no call. Otherwise it made
    one call, plus one when the reply needed a repair (operational-v5 and later). The
    round records only the last reply's output tokens, so a repaired round's output
    is unknown.
    """
    error = record.get("error") or ""
    if any(error.startswith(prefix) for prefix in PRE_SEND_ERRORS):
        return 0, 0
    repaired = bool(record.get("repaired_reply"))
    output = record.get("output_tokens")
    return 1 + repaired, (None if repaired or output is None else int(output))


def _row_cost(row, engine):
    investigation = (row.get("state") or {}).get("investigation", {})
    operational = investigation.get("operational", {})
    scores = row["scores"]
    shown = investigation.get("new_evidence_ids_shown")
    cost = {"latency_seconds": scores.get("elapsed_seconds"),
            "probes": len(investigation.get("probes_run", [])),
            "tool_calls": operational.get("tool_calls_served"),
            "useful_evidence_retrieved": scores.get("useful_retrieved"),
            "new_evidence_shown": shown if engine == "d1" else None}
    if engine == "deterministic":
        # No model is attached to a deterministic arm: zero calls and tokens, known.
        return {**cost, "model_calls": 0, "total_tokens": 0, "prompt_tokens": 0, "output_tokens": 0}
    rounds = investigation.get("rounds")
    total = operational.get("tokens_used")
    if rounds is None:
        return {**cost, "model_calls": None, "total_tokens": total, "prompt_tokens": None, "output_tokens": None}
    per_round = [_round_cost(r) for r in rounds]
    calls = sum(c for c, _ in per_round)
    outputs = [o for _, o in per_round]
    output = None if any(o is None for o in outputs) else sum(outputs)
    # Prompt tokens are not recorded per call; total minus output is exact when both are known.
    prompt = total - output if total is not None and output is not None else None
    return {**cost, "model_calls": calls, "total_tokens": total, "prompt_tokens": prompt, "output_tokens": output}


def _figure(values, *, spread=False):
    known = [v for v in values if v is not None]
    figure = {"known_rows": len(known), "unknown_rows": len(values) - len(known),
              "total": sum(known) if known else None,
              "mean_per_case": sum(known) / len(known) if known else None,
              "max": max(known) if known else None}
    if spread:
        figure.update(median=statistics.median(known) if known else None,
                      p90=pilot._nearest_rank(known, 0.9))
    return figure


def cost_table(rows, engine) -> dict:
    """Per-case cost of one arm, from what its rows recorded; ``None`` where they did not.

    ``unknown_rows`` counts rows that could not say. Nothing is estimated: prompt tokens
    in particular are known only when the row's total and output tokens both are.
    """
    per_row = [_row_cost(r, engine) for r in rows]

    def column(name):
        return [c[name] for c in per_row]

    return {
        "rows": len(rows),
        "prompt_tokens": _figure(column("prompt_tokens")),
        "output_tokens": _figure(column("output_tokens")),
        "total_tokens": _figure(column("total_tokens")),
        "model_calls": _figure(column("model_calls")),
        "probes": _figure(column("probes")),
        "tool_calls": _figure(column("tool_calls")),
        "latency_seconds": _figure(column("latency_seconds"), spread=True),
        "useful_evidence_retrieved": _figure(column("useful_evidence_retrieved")),
        "new_evidence_shown": _figure(column("new_evidence_shown")),
        "not_recorded": (["prompt tokens per call (derived as total minus output only when both are known)",
                          "output tokens of a reply that needed a repair"] if engine == "d1" else
                         ["new evidence shown (deterministic specialists do not record it)"]),
    }


def paired_comparison(cases, rows, rules) -> dict:
    """Primary against baseline, case by case: who was correct. Descriptive only."""
    primary, baseline = rules["primary_arm"]["name"], rules["baseline_arm"]["name"]
    scores = _scores_by_arm(rows)
    table = {"both_correct": 0, "primary_only": 0, "baseline_only": 0, "neither": 0}
    for case in cases:
        p = bool(scores.get((case["key"], primary), {}).get("correct"))
        b = bool(scores.get((case["key"], baseline), {}).get("correct"))
        table["both_correct" if p and b else "primary_only" if p else "baseline_only" if b else "neither"] += 1
    return {"primary_arm": primary, "baseline_arm": baseline, "cases": len(cases), "table": table,
            "mcnemar_exact_p": mcnemar_exact(table["primary_only"], table["baseline_only"]),
            "reading": ("Descriptive. The sealed decision rule decides the conclusion, not this p-value. "
                        "Missing and incomplete rows count as not correct.")}


FINDING_NOTE = ("Secondary finding: reported, not tested. It does not change the conclusion, which the "
                "sealed rule computes for the primary against the baseline only.")


def secondary_findings(panels, rules) -> list[dict]:
    """Every way a non-primary arm did better than the primary on the headline figures."""
    primary = rules["primary_arm"]["name"]
    mine = panels[primary]
    findings = []
    for name, panel in panels.items():
        if name == primary:
            continue
        role = BASELINE if name == rules["baseline_arm"]["name"] else SECONDARY
        comparisons = (
            ("correct", panel["correct"]["count"], mine["correct"]["count"], "more"),
            ("balanced_accuracy", panel["balanced_accuracy"]["value"], mine["balanced_accuracy"]["value"], "more"),
            ("unsafe_clears", panel["unsafe_clear_rate"]["count"], mine["unsafe_clear_rate"]["count"], "fewer"),
            ("false_accusations", panel["false_accusation_rate"]["count"], mine["false_accusation_rate"]["count"], "fewer"),
        )
        for metric, theirs, ours, better in comparisons:
            if theirs is None or ours is None:
                continue
            if (theirs > ours) if better == "more" else (theirs < ours):
                findings.append({"arm": name, "role": role, "metric": metric, "arm_value": theirs,
                                 "primary_value": ours, "statement": f"{name} has {better} {metric} than the primary {primary}",
                                 "note": FINDING_NOTE})
    return findings


def _grouped(cases, scores, arm, field):
    values = sorted({c.get(field) for c in cases if c.get(field) is not None}, key=str)
    return {v: metric_panel([c for c in cases if c.get(field) == v], scores, arm) for v in values}


def summarise_ladder(freeze, rows, attempts=()) -> dict:
    """The holdout-v2 summary. Takes no option: which arms are compared is sealed."""
    for row in rows:
        validate_row(row, freeze)
    arms = freeze["arms"]
    rules = freeze["protocol"]["holdout_rules"]
    expected = {(e["key"], a["name"], 1) for e in freeze["manifest"] for a in arms}
    keys = [pilot.row_identity(r) for r in rows]
    if len(keys) != len(set(keys)) or set(keys) - expected:
        raise ValueError("duplicate or unexpected ladder rows")
    cases = [{k: e.get(k) for k in ("key", "platform", "source_id", "capture", "expected_decision")}
             for e in [*freeze["manifest"], *freeze["not_investigable"]]]
    scores = _scores_by_arm(rows)
    scripted = any(r["scripted"] for r in rows)
    verdict = ladder_verdict(rules, cases, rows, scripted=scripted)
    panels, report = {}, {}
    for arm in arms:
        name = arm["name"]
        role = (PRIMARY if name == rules["primary_arm"]["name"] else
                BASELINE if name == rules["baseline_arm"]["name"] else SECONDARY)
        panels[name] = metric_panel(cases, scores, name)
        report[name] = {
            "role": role, "engine": arm["engine"], "profile_name": arm["profile_name"],
            "profile_sha256": arm["profile_sha256"], "panel": panels[name],
            "cost": cost_table([r for r in rows if r["arm"] == name], arm["engine"]),
            "by_source": _grouped(cases, scores, name, "source_id"),
            "by_platform": _grouped(cases, scores, name, "platform"),
            **({"by_capture": _grouped(cases, scores, name, "capture")}
               if any(c.get("capture") is not None for c in cases) else {}),
        }
    return {
        "freeze_sha256": freeze["freeze_sha256"], "protocol": HOLDOUT_V2, "split": freeze["split"],
        "complete_comparison": set(keys) == expected, "missing_rows": sorted(expected - set(keys)),
        **pilot.attempt_status(freeze, keys, expected, attempts),
        "scripted": scripted,
        "primary_endpoint": {"primary_arm": rules["primary_arm"], "baseline_arm": rules["baseline_arm"],
                             "verdict": verdict},
        "conclusion": verdict["conclusion"],
        "paired_comparison": paired_comparison(cases, rows, rules),
        "arms": report,
        "secondary_findings": secondary_findings(panels, rules),
        "source_confounding": freeze["source_confounding"],
        "planned_counts": rules["planned_counts"],
        "replaced": freeze["replaced"],
        "leak_lint": freeze["leak_lint"],
        "statistics": rules["statistics"],
    }
