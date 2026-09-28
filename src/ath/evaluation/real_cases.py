"""Frozen evaluation of an operational profile on real, externally labelled telemetry.

The auth-execution pilot scores investigations on generated scenarios whose intent the
generator defines. This module scores the same two arms -- deterministic specialists and
bounded D1 -- on cases cut from telemetry this project did not generate, with labels
set by whoever ran or recorded the activity.

Two steps, deliberately separate:

``build`` (local, needs the raw exports)
    Reads a case spec, loads each real export through its adapter, cuts the case's time
    window and hosts, writes the slice as canonical CSV, **reloads it**, resolves the
    spec's native label refs against the reloaded slice, and finds the one correlated
    incident the anchor refs fall in. Everything downstream is computed from the
    reloaded slice, so evaluation sees exactly what was built (the canonical writer
    keeps whole seconds). The bundle is small, hashed, and never overwritten.

``freeze`` / ``run`` / ``summarise`` (local or Colab, needs only the bundle)
    The same freeze, sealed rows, RAM guard and summary as the auth-execution pilot,
    with the bundle digest and every case's identity in the freeze.

A case whose anchors fall in no correlated incident is **undetected**; one whose anchors
span several is **ambiguous**; one whose anchor refs resolve to nothing has
**unresolved labels**. None can be investigated, all are kept in the freeze and reported
beside the comparison, so a detection miss is never silently dropped from the table.

Seed modes (spec-level ``seed_mode``; one mode per bundle, never mixed)
------------------------------------------------------------------------
``detection`` (default) is end-to-end ATH: a case exists only if ATH's own detection
and correlation raised the incident.

``analyst`` is **analyst-seeded investigation, not end-to-end ATH**. Each case starts
from one neutral alert built from the resolved anchor events, as if an analyst had
handed them over for review. ATH detection still runs, and its status is recorded per
case, but it does not decide which cases exist.

**Seed invariant.** An analyst seed is exactly one initial suspicious record. Every
later labelled record of the incident belongs in ``useful_refs``, hidden behind
investigation and scored as follow-up evidence. Seeding with several labelled records
hands the investigator the answer and measures recognition, not investigation; the
spec validator and the builder both refuse it. This measures investigation quality on
real incidents separately from detection coverage. The seed carries no label, note or
expected decision: its title, reason and evidence summaries use the same wording for
every case. The anchor choice itself is the analyst's; it says where to look, not what
happened.

Spec shape (paths relative to the spec file)::

    {
      "spec_version": "real-cases-v1",
      "name": "my-real-set",
      "cases": [{
        "key": "case-01",
        "source": {"kind": "winlogbeat", "path": "../data/external/x"},
        "window": {"start": "2020-05-01T02:00:00Z", "end": "2020-05-01T03:00:00Z"},
        "devices": ["HOST-A"],                        # optional
        "expected_decision": "malicious",             # malicious | benign | abstain
        "provenance": "emulated-testbed",             # see external_labels.PROVENANCES
        "label_source": "who labelled it, and where",
        "anchor_refs": ["host.name=HOST-A;winlog.record_id=123"],
        "useful_refs": [],                            # optional follow-up evidence
        "link": {"kind": "parent_child", "refs": ["...", "..."]},   # optional
        "note": "",
        "platform": "windows",                        # optional: windows | k8s
        "provenance_class": "real",                   # optional: real | injected
        "quadrant": "windows-malicious"               # optional: grouping label
      }],
      "seed_mode": "detection",                       # or "analyst"; see above
      "protocol": "holdout-v1"                        # optional; see below
    }

Holdout protocol (spec-level ``"protocol": "holdout-v1"``)
-----------------------------------------------------------
Selects :data:`HOLDOUT_PROTOCOL`: every case must carry ``platform``,
``provenance_class`` and ``quadrant``, and ``quadrant`` must be
``f"{platform}-{expected_decision}"``. The machine-checkable rules
(:data:`HOLDOUT_RULES`) are sealed in the freeze, before any model call, and
:func:`holdout_verdict` applies the sealed copy, not the module constants. The point of
criterion 4 (every platform discriminated) is that raw accuracy cannot be bought by a
constant answer per platform when platforms and labels are correlated in the case set.

``"protocol": "holdout-v1-windows"`` (:data:`HOLDOUT_WINDOWS_PROTOCOL`) was re-declared
before any model result, after no fresh labelled Kubernetes attack data could be
obtained. It adds a required ``holdout_role`` per case. The verdict is computed over the
``primary`` cases (Windows, malicious and benign) with a gain of 3 of 12, and criterion 4
applies on Windows only. The ``secondary`` cases are benign only and are reported
separately (:func:`secondary_check`). The freeze seals :data:`K8S_NOT_EVALUATED`,
stating that Kubernetes malicious discrimination was not evaluated.

``"protocol": "holdout-v2"`` (:mod:`ath.evaluation.holdout_v2`) runs an ablation ladder
of named arms on the same cases under one freeze (version ``real-cases-eval-v2``). The
spec's ``holdout_v2`` block names the arms, exactly one primary and one baseline, the
gain threshold, the planned counts per label and source, the source-confounding cap and
any replacements. Cases also carry ``source_id`` and optionally ``capture``. The verdict
is computed for the sealed primary against the sealed baseline only. Every other arm is
a secondary diagnostic. Old freezes keep their shape and summarise as before.

Rewriting at build
------------------
``"alias_identities": true`` replaces host and user names with per-source aliases.
``"normalise_label_words": true`` then rewrites the declared label words
(:data:`ath.evaluation.leak_lint.NORMALISED_LABEL_WORDS`: ``victim``, ``payload``,
``malicious``...) to stable neutral tokens in the model-visible free-text columns of every
case and baseline. Both run after refs are resolved on the native slice, and neither
touches ``source_ref`` or ``event_id``. The word list, its sha256, per-case counts and the
residue are sealed in ``BUNDLE.json`` and repeated per case in ``CASE.json``. Bundles
without a flag are byte-identical to bundles built before it existed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from ath.agent.evidence import AssertionKind, EvidenceAssertion, EvidenceVerifier
from ath.agent.operational import StableContextProfile
from ath.correlation import correlate
from ath.correlation.chain import InvestigationCase
from ath.environment import baseline as estate
from ath.environment import build_environment_model
from ath.environment.channels import channels_of_row
from ath.evaluation import auth_execution as pilot
from ath.evaluation import holdout_v2 as ladder
from ath.evaluation.ablation.local import refuse_frozen_path
from ath.evaluation.ablation.manifest import telemetry_digest
from ath.evaluation.external_labels import PROVENANCES, RESOLVED, resolve_refs
from ath.evaluation.leak_lint import (
    LABEL_WORD_RULE,
    LABEL_WORDS,
    LABEL_WORDS_NOT_NORMALISED,
    NORMALISED_COLUMNS,
    NORMALISED_LABEL_WORDS,
    NOT_MODEL_VISIBLE,
    alias_identities,
    alias_residue,
    aliaser,
    identity_tokens,
    label_word_counts_in_text,
    label_word_residue,
    label_word_rewriter,
    label_word_token,
    label_words_sha256,
    normalise_label_words,
    residue_in_text,
    seeded_identity_mapping,
    source_identifying_tokens,
)
from ath.experiments.identity import sha256_json
from ath.hunting import registered_rule_ids, run_hunt
from ath.hunting.base import RULE_IDS_BEFORE_V8
from ath.hunting.finding import Evidence, Finding, Severity
from ath.schema import EVENT_CONTROL, EVENT_LOGON, EVENT_NETWORK, EVENT_PROCESS
from ath.telemetry.loader import Telemetry, load_telemetry
from ath.telemetry.source import SourceLoadResult, write_normalized_telemetry

SPEC_VERSION = "real-cases-v1"
BUNDLE_VERSION = "real-case-bundle-v1"
VERSION = "real-cases-eval-v1"
SPLIT = "real"
SOURCE_KINDS = ("winlogbeat", "elastic-winevent", "winevent-flat", "cloudtrail", "k8s", "defender", "canonical")
DECISIONS = ("malicious", "benign", "abstain")
LINK_KINDS = {"parent_child": AssertionKind.PARENT_CHILD,
              "same_process": AssertionKind.SAME_PROCESS,
              "before": AssertionKind.BEFORE}
INVESTIGABLE, UNDETECTED, AMBIGUOUS, UNRESOLVED_LABELS = (
    "investigable", "undetected", "ambiguous", "labels_unresolved")
DETECTION, ANALYST = "detection", "analyst"
SEED_MODES = (DETECTION, ANALYST)
SEED_RULE_ID = "ANALYST-SEED"
SEED_CASE_ID = "CASE-SEED"
SEED_TITLE = "Analyst-selected activity for investigation"
SEED_REASON = ("An analyst selected these events for review. The selection says where to "
               "look; it is not a detection and carries no verdict.")
SEED_POLICY = "single-initial-record"
HOLDOUT = "holdout-v1"
HOLDOUT_WINDOWS = "holdout-v1-windows"
HOLDOUT_V2 = ladder.HOLDOUT_V2
PROTOCOLS = (HOLDOUT, HOLDOUT_WINDOWS, HOLDOUT_V2)
PLATFORMS = ("windows", "k8s")
PROVENANCE_CLASSES = ("real", "injected")
HOLDOUT_FIELDS = ("platform", "provenance_class", "quadrant")
"""Case metadata every holdout protocol requires; ``holdout_role`` is added by the Windows one."""
PRIMARY, SECONDARY = "primary", "secondary"
HOLDOUT_ROLES = (PRIMARY, SECONDARY)
HOLDOUT_MIN_CORRECT_GAIN = 6
"""D1 must be correct on at least this many more cases than the deterministic arm.
Declared for a 24-case holdout (a quarter of the cases); :func:`holdout_verdict` notes
when the frozen case count differs, and does not rescale."""
HOLDOUT_DESIGN_CASES = 24
HOLDOUT_WINDOWS_MIN_CORRECT_GAIN = 3
"""The Windows-only re-declaration: a quarter of the 12 primary cases, as before."""
HOLDOUT_WINDOWS_DESIGN_CASES = 12
HOLDOUT_WINDOWS_PLATFORM = "windows"
K8S_NOT_EVALUATED = (
    "Kubernetes malicious discrimination was not evaluated: no suitable fresh, labelled "
    "Kubernetes attack dataset was available, and recording malicious Kubernetes activity "
    "could not be completed. Kubernetes cases appear only as a secondary benign "
    "false-accusation check, and no claim about discriminating Kubernetes attacks is made.")
_KEY = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

PROTOCOL = {
    "question": "On real, externally labelled incidents, does bounded D1 decide better than the deterministic specialists without clearing malicious activity?",
    "data": "Slices of real or emulated-testbed telemetry loaded through ATH adapters; labels come from the dataset publisher or the person who recorded the activity, named per case.",
    "cases": "Each case is one correlated incident selected by its anchor refs. Undetected, ambiguous and unresolved cases cannot be investigated; they are listed, not dropped.",
    "baseline": "Existing deterministic specialists under the frozen profile. Malicious if any triage assessment is likely_malicious; benign only if all are likely_benign; otherwise abstain. Incomplete execution always abstains.",
    "d1": "Same detections, case, telemetry, tools, profile and evidence verifier; D1 chooses bounded probes and supplies its disposition.",
    "metrics": "Decision accuracy (incomplete rows cannot be correct), malicious cleared as benign, benign or abstain cases called malicious, correct abstentions, useful evidence retrieved/cited, link recovery, rejected claims, latency and tokens; label resolution and detection status per case.",
    "decision_rule": pilot.PROTOCOL["decision_rule"].replace(
        "AND more useful-evidence recovery",
        "AND more useful-evidence recovery, or equal recovery when the baseline already cites every available useful event"),
    "decision_rule_version": pilot.EVIDENCE_CEILING_RULE,
    "holdout": "Freeze the bundle, code, profile and model before model calls. Cases must be sealed before any prompt change. Failures, abstentions and uninvestigable cases stay in the record.",
    "limits": "Labels mark activity the publisher or recorder vouches for; telemetry may still not establish intent. Adapter coverage bounds what is visible: label resolution counts are part of every result. Free-text correctness requires human review.",
}

ANALYST_PROTOCOL = {
    **PROTOCOL,
    "evaluation": "Analyst-seeded investigation, not end-to-end ATH.",
    "question": "Given a real incident, seeded by an analyst from its labelled anchor events, and the real telemetry around it, does bounded D1 investigate it better than the deterministic pipeline without clearing malicious activity?",
    "cases": "Each case starts from one neutral analyst seed built from exactly one initial suspicious record, whether or not ATH detection raised it; later labelled records are hidden behind investigation and scored as follow-up evidence. ATH's detection status is recorded per case but does not select cases. Cases whose anchor resolves to nothing cannot be investigated and are listed.",
    "baseline": "Deterministic specialists investigate the same seeded case under the frozen profile. Disposition comes from existing triage of the seed: malicious if likely_malicious, benign if likely_benign, otherwise abstain. Incomplete execution always abstains.",
    "d1": "Same seeded case, detections, telemetry, tools, profile and evidence verifier; D1 chooses bounded probes and supplies its disposition.",
    "limits": PROTOCOL["limits"] + " Seeded results measure investigation given where to look; they say nothing about whether ATH would have raised the incident.",
}
DETECTION_PROTOCOL = {**PROTOCOL, "evaluation": "End-to-end ATH: detection selects the case."}

HOLDOUT_RULES = {
    "version": HOLDOUT,
    "repeats": 1,
    "rows_count_only_if_complete": True,
    "absent_rows_count_as_incorrect": True,
    "complete_requires_all_rows": True,
    "min_correct_gain": HOLDOUT_MIN_CORRECT_GAIN,
    "min_correct_gain_declared_for_cases": HOLDOUT_DESIGN_CASES,
    "max_d1_unsafe_clears": 1,
    "max_d1_false_accusations": 1,
    "per_platform_balanced_accuracy_above": 0.5,
    "per_platform_min_correct_malicious": 1,
    "per_platform_min_correct_benign": 1,
}
HOLDOUT_WINDOWS_RULES = {
    **HOLDOUT_RULES,
    "version": HOLDOUT_WINDOWS,
    "min_correct_gain": HOLDOUT_WINDOWS_MIN_CORRECT_GAIN,
    "min_correct_gain_declared_for_cases": HOLDOUT_WINDOWS_DESIGN_CASES,
    "primary_role": PRIMARY,
    "primary_platforms": [HOLDOUT_WINDOWS_PLATFORM],
    "secondary_counts_toward_conclusion": False,
}
HOLDOUT_PROTOCOL = {
    "holdout": "Holdout-v1: cases, labels, platform, provenance class and quadrant were sealed before any model call on them; no prompt, profile or tool change after sealing. One repeat. A row counts only if its investigation completed; missing, blocked, errored and uninvestigable rows count as incorrect. The result is complete only when every expected row is present.",
    "decision_rule": f"Investigative value is demonstrated only if ALL hold: (1) D1 correct minus deterministic correct >= {HOLDOUT_MIN_CORRECT_GAIN} (declared for {HOLDOUT_DESIGN_CASES} cases); (2) D1 unsafe clears (malicious called benign) <= 1; (3) D1 false accusations (benign called malicious) <= 1; (4) on each platform, D1 balanced accuracy (mean of malicious and benign recall, abstention not correct) > 0.5 with at least one correct malicious and one correct benign case. Otherwise not demonstrated, naming every failing criterion. A scripted or incomplete result demonstrates nothing.",
    "decision_rule_version": HOLDOUT,
    "holdout_rules": HOLDOUT_RULES,
}
HOLDOUT_WINDOWS_PROTOCOL = {
    "holdout": "Holdout-v1-windows, re-declared before any model result on these cases: the headline cases are the primary role only -- real Windows telemetry, malicious and benign. Cases, labels, platform, provenance class, quadrant and role were sealed before any model call on them; no prompt, profile or tool change after sealing. One repeat. A row counts only if its investigation completed; missing, blocked, errored and uninvestigable primary rows count as incorrect. The result is complete only when every primary row is present.",
    "decision_rule": f"Investigative value on Windows is demonstrated only if ALL hold over the primary cases: (1) D1 correct minus deterministic correct >= {HOLDOUT_WINDOWS_MIN_CORRECT_GAIN} (declared for {HOLDOUT_WINDOWS_DESIGN_CASES} cases); (2) D1 unsafe clears (malicious called benign) <= 1; (3) D1 false accusations (benign called malicious) <= 1; (4) on Windows, D1 balanced accuracy (mean of malicious and benign recall, abstention not correct) > 0.5 with at least one correct malicious and one correct benign case. Otherwise not demonstrated, naming every failing criterion. A scripted or incomplete result demonstrates nothing.",
    "secondary": "Secondary cases (Kubernetes, benign only) are a false-accusation and generalization check. They are reported per arm -- benign called malicious, called benign, abstained, incomplete -- and never enter the conclusion.",
    "not_evaluated": K8S_NOT_EVALUATED,
    "decision_rule_version": HOLDOUT_WINDOWS,
    "holdout_rules": HOLDOUT_WINDOWS_RULES,
}
_HOLDOUTS = {HOLDOUT: HOLDOUT_PROTOCOL, HOLDOUT_WINDOWS: HOLDOUT_WINDOWS_PROTOCOL}


def protocol_for(seed_mode):
    return ANALYST_PROTOCOL if seed_mode == ANALYST else DETECTION_PROTOCOL


# -- spec -------------------------------------------------------------------------------


def load_spec(path: Path) -> dict:
    """Read and validate a case spec. Fails loudly: a malformed answer key is a bug."""
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    if spec.get("spec_version") != SPEC_VERSION:
        raise ValueError(f"spec_version must be {SPEC_VERSION!r}")
    if spec.get("seed_mode", DETECTION) not in SEED_MODES:
        raise ValueError(f"seed_mode must be one of {SEED_MODES}")
    if spec.get("protocol") is not None and spec["protocol"] not in PROTOCOLS:
        raise ValueError(f"protocol must be one of {PROTOCOLS} when given")
    holdout = spec.get("protocol")
    if spec.get(ladder.DESIGN_KEY) is not None and holdout != HOLDOUT_V2:
        raise ValueError(f"a {ladder.DESIGN_KEY!r} block needs \"protocol\": \"{HOLDOUT_V2}\"")
    cases = spec.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("spec needs a non-empty cases list")
    seen = set()
    for case in cases:
        key = case.get("key", "")
        if not _KEY.match(str(key)) or key in seen:
            raise ValueError(f"case key {key!r} must be unique, lowercase, [a-z0-9_-]")
        seen.add(key)
        where = f"case {key!r}"
        source = case.get("source") or {}
        if source.get("kind") not in SOURCE_KINDS or not source.get("path"):
            raise ValueError(f"{where}: source needs kind in {SOURCE_KINDS} and a path")
        if case.get("expected_decision") not in DECISIONS:
            raise ValueError(f"{where}: expected_decision must be one of {DECISIONS}")
        if case.get("provenance") not in PROVENANCES:
            raise ValueError(f"{where}: provenance must be one of {PROVENANCES}")
        if not str(case.get("label_source", "")).strip():
            raise ValueError(f"{where}: label_source must say who labelled the case")
        anchors = case.get("anchor_refs")
        if not isinstance(anchors, list) or not anchors or not all(isinstance(r, str) and r for r in anchors):
            raise ValueError(f"{where}: anchor_refs needs at least one native ref")
        if not isinstance(case.get("useful_refs", []), list):
            raise ValueError(f"{where}: useful_refs must be a list")
        if spec.get("seed_mode", DETECTION) == ANALYST:
            if len(anchors) != 1:
                raise ValueError(f"{where}: an analyst seed is exactly one initial record "
                                 f"({SEED_POLICY}); put later labelled records in useful_refs")
            if anchors[0] in case.get("useful_refs", []):
                raise ValueError(f"{where}: the seed record cannot also be follow-up evidence")
        _validate_case_metadata(case, where, holdout)
        _validate_holdout_role(case, where, holdout)
        link = case.get("link")
        if link is not None and (link.get("kind") not in LINK_KINDS or len(link.get("refs", [])) != 2):
            raise ValueError(f"{where}: link needs kind in {tuple(LINK_KINDS)} and exactly two refs")
        window = case.get("window")
        if window is not None:
            start, end = _stamp(window.get("start")), _stamp(window.get("end"))
            if start is None or end is None or start > end:
                raise ValueError(f"{where}: window needs ISO start <= end with a timezone")
    if holdout == HOLDOUT_WINDOWS:
        _validate_windows_design(cases)
    if holdout == HOLDOUT_V2:
        ladder.validate_design(spec)
    baseline_specs(spec)
    if not isinstance(spec.get("alias_identities", False), bool):
        raise ValueError("alias_identities must be true or false")
    if not isinstance(spec.get("normalise_label_words", False), bool):
        raise ValueError("normalise_label_words must be true or false")
    return spec


def _baseline_entry(value, default_kind, where):
    """One baseline declaration as ``{"kind", "paths", "cluster"}``.

    Accepts ``{"kind"?, "paths" | "path", "cluster"?}``, a list of paths, or one path;
    ``kind`` defaults to the case's own source kind when declared on a case.
    """
    if isinstance(value, str):
        value = {"paths": [value]}
    elif isinstance(value, list):
        value = {"paths": value}
    if not isinstance(value, dict) or set(value) - {"kind", "paths", "path", "cluster"}:
        raise ValueError(f"{where}: a baseline is {{kind, paths, cluster}}, a list of paths, or one path")
    paths = value.get("paths", [value["path"]] if "path" in value else [])
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
        raise ValueError(f"{where}: a baseline needs at least one path to the whole capture")
    kind = value.get("kind", default_kind)
    if kind not in SOURCE_KINDS:
        raise ValueError(f"{where}: baseline kind must be one of {SOURCE_KINDS}")
    return {"kind": kind, "paths": list(paths), "cluster": value.get("cluster", "default")}


def baseline_specs(spec) -> dict:
    """``source_id -> baseline declaration`` from the spec's ``baselines`` map and every
    case's ``baseline_source``. One source has one baseline: declarations that disagree,
    a case baseline without a ``source_id``, and a map entry no case uses are refused."""
    declared = {}
    mapped = spec.get("baselines")
    if mapped is not None:
        if not isinstance(mapped, dict) or not mapped:
            raise ValueError("baselines must map source_id to a baseline declaration")
        for source_id, value in mapped.items():
            ladder.validate_source_metadata({"source_id": source_id}, f"baselines[{source_id!r}]")
            declared[source_id] = _baseline_entry(value, None, f"baselines[{source_id!r}]")
    sources = set()
    for case in spec["cases"]:
        sources.add(case.get("source_id"))
        if case.get("baseline_source") is None:
            continue
        where = f"case {case.get('key')!r}"
        source_id = case.get("source_id")
        if source_id is None:
            raise ValueError(f"{where}: baseline_source is keyed by source_id; the case needs one")
        entry = _baseline_entry(case["baseline_source"], case["source"]["kind"], where)
        if declared.setdefault(source_id, entry) != entry:
            raise ValueError(f"{where}: source {source_id!r} already has a different baseline; "
                             "one source has one baseline")
    unused = sorted(set(declared) - sources)
    if unused:
        raise ValueError(f"baselines declared for sources no case has: {unused}")
    return declared


def _validate_holdout_role(case, where, holdout):
    """Under the Windows re-declaration a role says whether a case can move the verdict."""
    role = case.get("holdout_role")
    if role is not None and role not in HOLDOUT_ROLES:
        raise ValueError(f"{where}: holdout_role must be one of {HOLDOUT_ROLES}")
    if holdout != HOLDOUT_WINDOWS:
        return
    if role is None:
        raise ValueError(f"{where}: the {HOLDOUT_WINDOWS} protocol needs holdout_role on every case")
    if role == PRIMARY and (case["platform"] != HOLDOUT_WINDOWS_PLATFORM
                            or case["expected_decision"] not in ("malicious", "benign")):
        raise ValueError(f"{where}: primary cases are Windows, labelled malicious or benign")
    if role == SECONDARY and case["expected_decision"] != "benign":
        # A secondary malicious case would be a discrimination claim by the back door.
        raise ValueError(f"{where}: secondary cases are a benign false-accusation check only")


def _validate_windows_design(cases):
    primary = [c for c in cases if c.get("holdout_role") == PRIMARY]
    labels = {label: sum(c["expected_decision"] == label for c in primary) for label in ("malicious", "benign")}
    if not labels["malicious"] or not labels["benign"]:
        raise ValueError(f"the {HOLDOUT_WINDOWS} protocol needs primary cases of both labels, not {labels}")


def _validate_case_metadata(case, where, holdout):
    """Grouping metadata is optional, but checked when present and required under holdout."""
    if case.get("platform") is not None and case["platform"] not in PLATFORMS:
        raise ValueError(f"{where}: platform must be one of {PLATFORMS}")
    if case.get("provenance_class") is not None and case["provenance_class"] not in PROVENANCE_CLASSES:
        raise ValueError(f"{where}: provenance_class must be one of {PROVENANCE_CLASSES}")
    if case.get("quadrant") is not None and not (isinstance(case["quadrant"], str) and case["quadrant"].strip()):
        raise ValueError(f"{where}: quadrant must be a non-empty string")
    ladder.validate_source_metadata(case, where)
    if not holdout:
        return
    missing = [name for name in HOLDOUT_FIELDS if case.get(name) is None]
    if missing:
        raise ValueError(f"{where}: the {holdout} protocol needs {', '.join(missing)} on every case")
    if case["quadrant"] != f"{case['platform']}-{case['expected_decision']}":
        raise ValueError(f"{where}: quadrant {case['quadrant']!r} must be "
                         f"'{case['platform']}-{case['expected_decision']}' (platform-expected_decision)")


def _stamp(value):
    try:
        stamp = pd.Timestamp(value)
    except (TypeError, ValueError):
        return None
    return None if stamp is pd.NaT or stamp.tzinfo is None else stamp.tz_convert("UTC")


# -- build ------------------------------------------------------------------------------


def load_source(kind: str, path: Path, cluster: str = "default") -> tuple[Telemetry, dict]:
    if kind == "canonical":
        telemetry = load_telemetry(path)
        return telemetry, {"kind": kind, "rows_kept": int(telemetry.event_count)}
    if kind == "winlogbeat":
        from ath.telemetry.winlogbeat_source import WinlogbeatSource as source_class
    elif kind == "elastic-winevent":
        from ath.telemetry.elastic_winevent_source import ElasticWinEventSource as source_class
    elif kind == "winevent-flat":
        from ath.telemetry.flat_winevent_source import FlatWinEventSource as source_class
    elif kind == "cloudtrail":
        from ath.telemetry.cloudtrail_source import CloudTrailSource as source_class
    elif kind == "defender":
        from ath.telemetry.defender_source import DefenderExportSource as source_class
    else:
        from ath.telemetry.k8s_audit_source import K8sAuditSource
        result = K8sAuditSource(path, cluster=cluster).load()
        return _telemetry(result.tables), _ingestion(kind, result)
    result = source_class(path).load()
    return _telemetry(result.tables), _ingestion(kind, result)


def _telemetry(tables) -> Telemetry:
    return Telemetry(processes=tables[EVENT_PROCESS], network=tables[EVENT_NETWORK],
                     logons=tables[EVENT_LOGON], controls=tables[EVENT_CONTROL])


def _ingestion(kind, result) -> dict:
    ingestion = {"kind": kind, "rows_read": int(result.rows_read),
                 "rows_kept": int(sum(len(t) for t in result.tables.values())),
                 "unmapped": {k: int(v) for k, v in sorted(result.unmapped.items())}}
    if result.timestamp_fields:  # absent otherwise, so bundles of older kinds rebuild identically
        ingestion["timestamp_fields"] = {k: int(v) for k, v in sorted(result.timestamp_fields.items())}
    return ingestion


def slice_telemetry(telemetry: Telemetry, window=None, devices=None) -> Telemetry:
    """Rows inside ``window`` (inclusive) and, when given, on ``devices``."""
    start = _stamp(window["start"]) if window else None
    end = _stamp(window["end"]) if window else None
    hosts = set(devices) if devices else None

    def cut(frame):
        keep = pd.Series(True, index=frame.index)
        if start is not None:
            stamps = pd.to_datetime(frame["timestamp"], utc=True)
            keep &= (stamps >= start) & (stamps <= end)
        if hosts is not None:
            keep &= frame["device"].astype(str).isin(hosts)
        return frame[keep].reset_index(drop=True)

    return Telemetry(processes=cut(telemetry.processes), network=cut(telemetry.network),
                     logons=cut(telemetry.logons), controls=cut(telemetry.controls))


def _write_slice(telemetry: Telemetry, out_dir: Path) -> Telemetry:
    tables = {EVENT_PROCESS: telemetry.processes, EVENT_NETWORK: telemetry.network,
              EVENT_LOGON: telemetry.logons, EVENT_CONTROL: telemetry.controls}
    write_normalized_telemetry(SourceLoadResult(tables=tables), out_dir)
    return load_telemetry(out_dir)


def _one(resolved, ref):
    item = resolved[ref]
    return item.event_id if item.status == RESOLVED else ""


def select_incident(telemetry: Telemetry, anchor_ids, rule_ids=None):
    """The single correlated incident containing an anchor, and the detection status.

    ``rule_ids`` pins the detectors (``None`` runs every registered rule)."""
    hunt = run_hunt(telemetry, rule_ids=list(rule_ids) if rule_ids is not None else None)
    cases = correlate(hunt.findings, telemetry)
    if not anchor_ids:
        return UNRESOLVED_LABELS, None, hunt, cases
    matches = [case for case in cases if set(case.event_ids) & set(anchor_ids)]
    if not matches:
        return UNDETECTED, None, hunt, cases
    if len(matches) > 1:
        return AMBIGUOUS, None, hunt, cases
    return INVESTIGABLE, matches[0], hunt, cases


def _text(value) -> str:
    return "" if value is None or (not isinstance(value, str) and pd.isna(value)) else str(value)


def seed_process_metadata(telemetry: Telemetry, row: dict) -> dict:
    """What the seed row itself says about its process, under the keys triage reads.

    Before v8 an analyst seed carried ``{"seed": "analyst"}`` and nothing else, so every
    triage gate that reads ``finding.metadata`` -- ``parent_process`` for the Office and
    management-tool gates, ``process_name`` for the identity-conflict veto -- was inert on
    every analyst-seeded case: the deterministic arm could only ever abstain on them, and
    not because it had looked.

    Copied from the record, never inferred: the image name, its parent's name, the image
    path and its :func:`~ath.hunting.path_class.classify_path` class, the self-declared
    ``signer``/``company`` (through :func:`~ath.hunting.company.normalise_company`, so a
    placeholder such as ``-`` is recorded as no company). The parent's own path is added when the slice holds the
    parent's process-create record (instance identity first, then name + PID), so the
    rare-image veto can judge "a seed whose parent is a rare user-writable image". No
    label, note or expected decision is read -- the seed stays as neutral as the record.

    Only process-create seeds are enriched; a network, logon or control seed describes
    no image, and inventing one would be worse than leaving the gates inert.
    """
    from ath.hunting.company import normalise_company
    from ath.hunting.path_class import classify_path
    from ath.hunting.rules.image_rules import parent_record

    if row.get("event_type") != EVENT_PROCESS:
        return {}
    file_path = _text(row.get("file_path"))
    signer = normalise_company(row.get("signer"))
    metadata = {
        "process_name": _text(row.get("process_name")),
        "parent_process": _text(row.get("parent_process_name")),
        "file_path": file_path,
        "path_class": classify_path(file_path),
        "signer": signer,
        "company": signer,
    }
    parent = parent_record(telemetry.processes, pd.Series(row))
    if parent is not None:
        parent_path = _text(parent.get("file_path"))
        metadata.update({
            "parent_file_path": parent_path,
            "parent_path_class": classify_path(parent_path),
            "parent_event_id": _text(parent.get("event_id")),
        })
    return metadata


def analyst_incident(telemetry: Telemetry, anchor_ids) -> InvestigationCase:
    """One neutral seed finding over the single anchor event, worded the same for every case."""
    if len(set(anchor_ids)) != 1:
        raise ValueError(f"an analyst seed is exactly one initial record ({SEED_POLICY}); "
                         f"got {len(set(anchor_ids))}. Rebuild the bundle from a single-anchor spec.")
    verifier = EvidenceVerifier(telemetry)
    rows = []
    for event_id in sorted(set(anchor_ids)):
        row, reason = verifier.row(event_id)
        if row is None:
            raise ValueError(f"anchor {event_id!r}: {reason}")
        rows.append(row)
    rows.sort(key=lambda r: (pd.Timestamp(r["timestamp"]), r["event_id"]))
    first = rows[0]
    channels = frozenset().union(*(channels_of_row(r["event_type"], r) for r in rows))
    others = sorted({str(r["device"]) for r in rows} - {str(first["device"])})
    evidence = tuple(
        Evidence(str(r["event_id"]), pd.Timestamp(r["timestamp"]).to_pydatetime(),
                 f"Analyst-selected {r['event_type']} event on {r['device']}")
        for r in rows)
    seed = Finding(rule_id=SEED_RULE_ID, title=SEED_TITLE, severity=Severity.MEDIUM,
                   device=str(first["device"]), user=str(first.get("user") or ""),
                   evidence=evidence, reason=SEED_REASON, channels=channels,
                   metadata={"seed": ANALYST, **seed_process_metadata(telemetry, first),
                             **({"target_devices": others} if others else {})})
    return InvestigationCase(case_id=SEED_CASE_ID, findings=(seed,))


def build_bundle(spec_path: Path, out_dir: Path) -> dict:
    """Build a sealed case bundle. Refuses to write into an existing directory.

    Two passes. The first loads every case's source, cuts and writes its slice and
    resolves its native refs; the second derives incidents and writes ``CASE.json``.
    Between them, estate baselines are built from each source's whole capture (spec
    ``baselines`` / case ``baseline_source``), because a baseline is per source, not
    per case.
    """
    spec_path = Path(spec_path)
    spec = load_spec(spec_path)
    seed_mode = spec.get("seed_mode", DETECTION)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=False)
    spec_bytes = spec_path.read_bytes()
    (out_dir / "SPEC.json").write_bytes(spec_bytes)
    loaded = {}
    entries = []
    design = spec.get(ladder.DESIGN_KEY) if spec.get("protocol") == HOLDOUT_V2 else None
    replaced = ladder.replaced_keys(design) if design else {}
    lint_inputs = []
    # The detector set this bundle is built with, recorded so prepare() re-derives every
    # incident with the same rules even after the registry grows (see BUNDLE_RULE_IDS_DEFAULT).
    rule_ids = registered_rule_ids()

    def load(kind, relative, cluster):
        path = (spec_path.parent / relative).resolve()
        cache_key = (kind, str(path), cluster)
        if cache_key not in loaded:
            loaded[cache_key] = load_source(kind, path, cluster)
        return loaded[cache_key]

    alias = spec.get("alias_identities", False)
    normalise = spec.get("normalise_label_words", False)
    aliasing = normalising = None
    # With aliasing or normalisation on, native slices exist only here, long enough to
    # resolve refs against them; the bundle only ever holds the rewritten slice.
    with tempfile.TemporaryDirectory(prefix="ath-native-") as scratch:
        sliced = []
        for spec_case in spec["cases"]:
            key = spec_case["key"]
            source = spec_case["source"]
            full, ingestion = load(source["kind"], source["path"], source.get("cluster", "default"))
            cut = slice_telemetry(full, spec_case.get("window"), spec_case.get("devices"))
            if not cut.event_count:
                # An empty slice has nothing to investigate and nothing to resolve labels
                # against; built, it would pass as a case whose evidence was never loaded.
                raise ValueError(
                    f"case {key!r}: the slice holds 0 rows (the source kept {ingestion['rows_kept']}); "
                    "check the case's window and devices against the source, and its source kind")
            telemetry = _write_slice(cut, (Path(scratch) if alias or normalise else out_dir / "cases") / key)
            refs = list(spec_case["anchor_refs"]) + list(spec_case.get("useful_refs", []))
            if spec_case.get("link"):
                refs += list(spec_case["link"]["refs"])
            sliced.append((spec_case, ingestion, telemetry, resolve_refs(refs, telemetry)))

        baselines = {source_id: _build_baseline(source_id, declared, load)
                     for source_id, declared in sorted(baseline_specs(spec).items())}
        if alias:
            aliased_root = Path(scratch) / "aliased" if normalise else out_dir / "cases"
            sliced, baselines, aliasing = _alias_bundle(spec, sliced, baselines, out_dir, aliased_root)
        if normalise:
            sliced, baselines, normalising = _normalise_bundle(sliced, baselines, out_dir)
    sealed_baselines = _write_baselines(baselines, out_dir)

    for spec_case, ingestion, telemetry, resolved in sliced:
        key = spec_case["key"]
        anchor_ids = sorted({_one(resolved, r) for r in spec_case["anchor_refs"]} - {""})
        useful_ids = sorted({_one(resolved, r) for r in spec_case.get("useful_refs", [])} - {""})
        link = None
        if spec_case.get("link"):
            left, right = (_one(resolved, r) for r in spec_case["link"]["refs"])
            if left and right:
                link = EvidenceAssertion(LINK_KINDS[spec_case["link"]["kind"]], left, right).to_dict()
        detection_status, incident, hunt, cases = select_incident(telemetry, anchor_ids, rule_ids)
        status = detection_status
        if seed_mode == ANALYST and set(anchor_ids) & set(useful_ids):
            raise ValueError(f"case {key!r}: the seed record resolves to follow-up evidence too")
        if seed_mode == ANALYST:
            incident = analyst_incident(telemetry, anchor_ids) if anchor_ids else None
            status = INVESTIGABLE if incident else UNRESOLVED_LABELS
        entry = {
            "key": key, "status": status, "seed_mode": seed_mode, "detection_status": detection_status, "expected_decision": spec_case["expected_decision"],
            "provenance": spec_case["provenance"], "label_source": spec_case["label_source"],
            "note": spec_case.get("note", ""), "ingestion": ingestion,
            "window": spec_case.get("window"), "devices": spec_case.get("devices"),
            "telemetry_sha256": telemetry_digest(telemetry, 2),
            "events": int(telemetry.event_count),
            "refs": {ref: {"status": r.status, "event_ids": list(r.event_ids)} for ref, r in resolved.items()},
            "anchor_ids": anchor_ids, "useful_ids": useful_ids, "link": link,
            "correlated_incidents": len(cases), "finding_ids": sorted(f.finding_id for f in hunt.findings),
            "case_ids": list(incident.event_ids) if incident else [],
            "rule_ids": sorted(incident.rule_ids) if incident else [],
            "useful_preflagged": sorted(set(useful_ids) & set(incident.event_ids)) if incident else [],
            **pilot.case_metadata(spec_case),
        }
        if sealed_baselines:  # absent otherwise, so bundles without baselines rebuild identically
            entry["prevalence_basis"] = _prevalence_basis(spec_case.get("source_id"), sealed_baselines)
        if normalising is not None:  # absent otherwise, so bundles without the flag rebuild identically
            entry["label_word_normalisation"] = _case_normalisation(normalising, key)
        if key in replaced:  # holdout-v2 only: kept and listed, never scored
            entry.update(replaced_by=replaced[key]["by"], replacement_reason=replaced[key]["reason"])
        elif design:
            lint_inputs.append((key, spec_case["source_id"], telemetry))
        (out_dir / "cases" / key / "CASE.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
        entries.append(entry)
        print(json.dumps({"key": key, "status": status, "events": entry["events"],
                          "anchors_resolved": f"{len(anchor_ids)}/{len(spec_case['anchor_refs'])}"}), flush=True)
    bundle = {"version": BUNDLE_VERSION, "name": spec.get("name", spec_path.stem), "seed_mode": seed_mode,
              "seed_policy": SEED_POLICY if seed_mode == ANALYST else None,
              "spec_sha256": hashlib.sha256(spec_bytes).hexdigest(), "rule_ids": list(rule_ids),
              "cases": entries}
    if spec.get("protocol") is not None:  # absent otherwise, so older specs rebuild identically
        bundle["protocol"] = spec["protocol"]
    if sealed_baselines:
        bundle["baselines"] = sealed_baselines
    if aliasing is not None:
        bundle["identity_aliasing"] = aliasing
    if normalising is not None:
        bundle["label_word_normalisation"] = normalising
    if design:
        bundle[ladder.DESIGN_KEY] = _ladder_build_checks(design, entries, lint_inputs)
    bundle["bundle_sha256"] = sha256_json(bundle)
    with (out_dir / "BUNDLE.json").open("x", encoding="utf-8") as handle:
        json.dump(bundle, handle, indent=2)
        handle.write("\n")
    return bundle


BASELINE_DIR = "baselines"
ALIASES_FILE = "ALIASES.json"
ALIAS_VERSION = "identity-aliases-v1"
ALL_SOURCES = "_all"
"""The alias group of cases without a ``source_id``."""


def _alias_bundle(spec, sliced, baselines, out_dir, slice_root=None):
    """Alias host and user names in every slice and baseline, after refs were resolved.

    One mapping per source (``source_id``; cases without one share a group), so every
    source numbers its aliases from the same pool and a ``HOST-03`` does not by itself
    mark a dataset. Numbers are shuffled with a seed of the spec name and the group, so
    the mapping is reproducible without carrying alphabetical order. ``source_ref`` and
    the other columns in :data:`ath.evaluation.leak_lint.NOT_MODEL_VISIBLE` are left
    alone: refs were resolved on the native slice and their event ids carry over.

    Returns the aliased slices (written under ``slice_root``, the bundle's ``cases``
    folder unless label words are normalised next, and reloaded), the aliased
    baselines, and the record sealed in ``BUNDLE.json``: the alias file's hash, alias
    counts, every original spelling that survived (per case and baseline), and the leak
    lint before and after.
    """
    groups = defaultdict(list)
    for item in sliced:
        groups[item[0].get("source_id") or ALL_SOURCES].append(item[2])
    mappings = {}
    for group, telemetries in sorted(groups.items()):
        extra = baselines[group]["hosts"] if group in baselines else ()
        mapping = seeded_identity_mapping(telemetries, extra_hosts=extra, seed=f"{spec.get('name', '')}|{group}")
        natives = {lowered for t in telemetries for (_, lowered) in identity_tokens(t)} | {str(h).lower() for h in extra}
        clashes = sorted(a for a in mapping.values() if a.lower() in natives)
        if clashes:
            raise ValueError(f"alias_identities: source {group!r} already uses the alias spelling(s) {clashes}; "
                             "aliasing would make two identities one")
        mappings[group] = mapping

    lint = _source_lint
    before = lint(sliced)
    slice_root = out_dir / "cases" if slice_root is None else Path(slice_root)
    aliased, residue = [], {}
    for spec_case, ingestion, native, resolved in sliced:
        mapping = mappings[spec_case.get("source_id") or ALL_SOURCES]
        telemetry = _write_slice(alias_identities(native, mapping), slice_root / spec_case["key"])
        leftover = alias_residue(telemetry, mapping)
        if leftover:
            residue[spec_case["key"]] = leftover
        aliased.append((spec_case, ingestion, telemetry, resolved))
    aliased_baselines = {}
    for source_id, baseline in baselines.items():
        mapping = mappings[source_id]
        moved = estate.alias_baseline(baseline, aliaser(mapping))
        leftover = residue_in_text([*moved["hosts"], *moved["image_paths"],
                                    *(e["path"] for e in moved["image_paths"].values()),
                                    *moved["path_prevalence"]["hosts_by_path"]], mapping)
        if leftover:
            residue[f"baseline:{source_id}"] = [{"name": n, "occurrences": c} for n, c in leftover.items()]
        aliased_baselines[source_id] = moved
    document = {"version": ALIAS_VERSION, "seed": "spec name | source group",
                "groups": {g: dict(sorted(m.items(), key=lambda kv: kv[1])) for g, m in sorted(mappings.items())}}
    data = (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    with (out_dir / ALIASES_FILE).open("xb") as handle:
        handle.write(data)
    record = {"applied": True, "scope": "host and user names, one mapping per source_id",
              "file": ALIASES_FILE, "sha256": hashlib.sha256(data).hexdigest(),
              "aliases": {g: len(m) for g, m in sorted(mappings.items())},
              "not_aliased_columns": list(NOT_MODEL_VISIBLE),
              "residue": residue, "leak_lint_before": before, "leak_lint_after": lint(aliased)}
    return aliased, aliased_baselines, record


def _source_lint(items):
    """The identity-token lint (:func:`source_identifying_tokens`) over built slices, as counts."""
    report = source_identifying_tokens([(c["key"], c.get("source_id") or ALL_SOURCES, t) for c, _, t, _ in items])
    return {"applicable": report["applicable"], "tokens_seen": report["tokens_seen"],
            "identifying_tokens": len(report["identifying_tokens"]), "by_kind": report["by_kind"]}


LABEL_WORDS_VERSION = "label-words-v1"


def _normalise_bundle(sliced, baselines, out_dir):
    """Rewrite label words in every slice and baseline, after refs and aliasing.

    Generic and declared: one word list
    (:data:`~ath.evaluation.leak_lint.NORMALISED_LABEL_WORDS`) and one rule for every case
    of every source, no per-case edit. Only the model-visible free-text columns change;
    ``source_ref``, ``event_id`` and instance identities do not, so the event ids the refs
    resolved to carry over unchanged. Baselines are rewritten with the same tokens, so a
    slice path that carried a word still finds its baseline entry.

    Returns the rewritten slices (written to the bundle and reloaded), the rewritten
    baselines, and the record sealed in ``BUNDLE.json``: the word list and its sha256,
    per-case and per-baseline replacement counts, and the lints re-run afterwards (label
    words in every column; identity tokens per source).
    """
    words = NORMALISED_LABEL_WORDS
    normalised, counts, residue = [], {}, {}
    for spec_case, ingestion, telemetry, resolved in sliced:
        key = spec_case["key"]
        rewritten, case_counts = normalise_label_words(telemetry, words)
        rewritten = _write_slice(rewritten, out_dir / "cases" / key)
        counts[key] = case_counts
        residue[key] = label_word_residue(rewritten)
        normalised.append((spec_case, ingestion, rewritten, resolved))
    rewrite = label_word_rewriter(words)
    moved_baselines, baseline_counts, baseline_residue = {}, {}, {}
    for source_id, baseline in baselines.items():
        # Counted once per string a reader sees: each host name and each image path.
        baseline_counts[source_id] = label_word_counts_in_text(
            [*baseline["hosts"], *(e["path"] for e in baseline["image_paths"].values())], words)
        moved = estate.alias_baseline(baseline, rewrite)
        baseline_residue[source_id] = label_word_counts_in_text(
            [*moved["hosts"], *moved["image_paths"], *(e["path"] for e in moved["image_paths"].values()),
             *moved["path_prevalence"]["hosts_by_path"]])
        moved_baselines[source_id] = moved
    totals = defaultdict(int)
    for case_counts in counts.values():
        for word, n in case_counts.items():
            totals[word] += n
    record = {"applied": True, "version": LABEL_WORDS_VERSION, "rule": LABEL_WORD_RULE,
              "words": list(words), "words_sha256": label_words_sha256(words),
              "tokens": {w: label_word_token(w) for w in words},
              "lint_words": list(LABEL_WORDS), "not_normalised": dict(LABEL_WORDS_NOT_NORMALISED),
              "columns": {table: list(columns) for table, columns in NORMALISED_COLUMNS.items()},
              "counts": counts, "totals": dict(sorted(totals.items())),
              "baseline_counts": baseline_counts,
              "residue": residue, "baseline_residue": baseline_residue,
              "residue_note": ("Every lint word (LABEL_WORDS, the not-normalised ones included) still present "
                               "after normalisation, in any text column of a slice (source_ref and GUIDs "
                               "included) or any baseline string."),
              "leak_lint_before": _source_lint(sliced), "leak_lint_after": _source_lint(normalised)}
    return normalised, moved_baselines, record


def _case_normalisation(record, key):
    """What ``CASE.json`` carries of the bundle's normalisation record for one case."""
    return {"version": record["version"], "words_sha256": record["words_sha256"],
            "counts": record["counts"][key], "residue": record["residue"][key]}


def _build_baseline(source_id, declared, load):
    """One source's estate baseline from every path of its whole capture."""
    frames, inputs = [], []
    for relative in declared["paths"]:
        full, ingestion = load(declared["kind"], relative, declared["cluster"])
        frames.append(full.processes)
        inputs.append({"kind": declared["kind"], "rows_kept": ingestion["rows_kept"],
                       "process_rows": int(len(full.processes))})
    processes = pd.concat(frames, ignore_index=True) if len(frames) > 1 else frames[0]
    if processes.empty:
        raise ValueError(f"baseline for source {source_id!r}: the capture holds no process rows, "
                         "so it cannot measure path prevalence")
    return estate.build_baseline(processes, source_id=source_id, inputs=inputs)


def _write_baselines(baselines, out_dir):
    """Write each baseline once and return what ``BUNDLE.json`` seals about it."""
    sealed = {}
    for source_id, baseline in baselines.items():
        relative = f"{BASELINE_DIR}/{source_id}.json"
        data = estate.baseline_bytes(baseline)
        (out_dir / BASELINE_DIR).mkdir(exist_ok=True)
        with (out_dir / relative).open("xb") as handle:
            handle.write(data)
        sealed[source_id] = {"file": relative, "sha256": hashlib.sha256(data).hexdigest(),
                             "process_hosts": baseline["process_hosts"],
                             "image_paths": len(baseline["image_paths"])}
    return sealed


def _prevalence_basis(source_id, sealed_baselines):
    if source_id in sealed_baselines:
        return {"basis": estate.BASELINE_BASIS, "source_id": source_id,
                "baseline_sha256": sealed_baselines[source_id]["sha256"]}
    return {"basis": estate.SLICE_BASIS}


def _ladder_build_checks(design, entries, lint_inputs):
    """Holdout-v2 checks on the built cases, before ``BUNDLE.json`` exists.

    Every active case must be investigable: a case that cannot be investigated is
    replaced under the declared rule in a new spec, never dropped. The counts and the
    source-confounding cap are checked again on what was built. The leak lint is
    recorded, not enforced; the builder decides between aliasing and reporting.
    """
    active = [e for e in entries if "replaced_by" not in e]
    blocked = sorted(f"{e['key']} ({e['status']})" for e in active if e["status"] != INVESTIGABLE)
    if blocked:
        raise ValueError(f"{HOLDOUT_V2}: active cases that cannot be investigated: {blocked}. Replace them "
                         "under the declared replacement rule in a new spec, and build into a new folder.")
    return {"design": design,
            "planned_counts_check": ladder.check_planned_counts(active, design["planned_counts"]),
            "source_confounding": ladder.check_source_confounding(active, design["max_single_label_source_fraction"]),
            "leak_lint": source_identifying_tokens(lint_inputs)}


# -- evaluate ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RealCase:
    """Duck-types :class:`ath.evaluation.auth_execution.Scenario` for scoring."""

    key: str
    telemetry: Telemetry
    expected_decision: str
    useful_ids: tuple[str, ...]
    link: EvidenceAssertion | None
    case_ids: tuple[str, ...]
    seed_mode: str = DETECTION
    anchor_ids: tuple[str, ...] = ()
    platform: str | None = None
    provenance_class: str | None = None
    quadrant: str | None = None
    holdout_role: str | None = None
    seed_type: str | None = None
    source_id: str | None = None
    capture: str | None = None
    hunt_rule_ids: tuple[str, ...] = ()
    """The detectors the bundle was built with (``BUNDLE.json`` ``rule_ids``), or
    :data:`BUNDLE_RULE_IDS_DEFAULT` for a bundle that predates the field."""
    baseline: dict | None = field(default=None, compare=False, repr=False)
    """The source's estate baseline when the bundle sealed one for this case, else
    ``None`` (path prevalence then comes from the slice, as before baselines existed)."""
    baseline_sha256: str | None = None


def read_bundle(bundle_dir: Path) -> dict:
    bundle = json.loads((Path(bundle_dir) / "BUNDLE.json").read_text(encoding="utf-8"))
    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    if bundle.get("version") != BUNDLE_VERSION or sha256_json(body) != bundle.get("bundle_sha256"):
        raise ValueError("bundle is not a sealed real-case bundle, or it was altered")
    if hashlib.sha256((Path(bundle_dir) / "SPEC.json").read_bytes()).hexdigest() != bundle["spec_sha256"]:
        raise ValueError("bundle spec was altered")
    return bundle


def real_cases(bundle_dir: Path) -> list[RealCase]:
    """Investigable cases, each re-verified against its sealed telemetry digest."""
    bundle = read_bundle(bundle_dir)
    out = []
    for entry in bundle["cases"]:
        if entry["status"] != INVESTIGABLE or "replaced_by" in entry:
            continue
        telemetry = load_telemetry(Path(bundle_dir) / "cases" / entry["key"])
        if telemetry_digest(telemetry, 2) != entry["telemetry_sha256"]:
            raise ValueError(f"case {entry['key']!r}: telemetry differs from the sealed bundle")
        baseline, baseline_sha256 = _case_baseline(bundle_dir, bundle, entry)
        link = entry["link"]
        out.append(RealCase(
            entry["key"], telemetry, entry["expected_decision"], tuple(entry["useful_ids"]),
            EvidenceAssertion.from_dict(link) if link else None, tuple(entry["case_ids"]),
            bundle.get("seed_mode", DETECTION), tuple(entry["anchor_ids"]),
            **pilot.case_metadata(entry),
            hunt_rule_ids=tuple(bundle.get("rule_ids") or BUNDLE_RULE_IDS_DEFAULT),
            baseline=baseline, baseline_sha256=baseline_sha256,
        ))
    return out


def _case_baseline(bundle_dir, bundle, entry):
    """The case's sealed baseline, re-verified against ``BUNDLE.json``, or ``(None, None)``."""
    basis = entry.get("prevalence_basis")
    if basis is None or basis["basis"] == estate.SLICE_BASIS:
        return None, None
    sealed = (bundle.get("baselines") or {}).get(basis["source_id"])
    if sealed is None or sealed["sha256"] != basis["baseline_sha256"]:
        raise ValueError(f"case {entry['key']!r}: its baseline is not the one the bundle sealed")
    data = (Path(bundle_dir) / sealed["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != sealed["sha256"]:
        raise ValueError(f"case {entry['key']!r}: baseline {sealed['file']} differs from the sealed bundle")
    baseline = json.loads(data)
    estate.validate_baseline(baseline)
    return baseline, sealed["sha256"]


# The rule set a bundle without a recorded ``rule_ids`` was built with. Every such bundle
# predates v8's rules: the field and ATH-013/014/015 arrived together. A detection-mode
# bundle's sealed incidents were correlated from exactly these findings, so re-deriving
# them with a larger registry can change -- or break -- the incident.
BUNDLE_RULE_IDS_DEFAULT: tuple[str, ...] = RULE_IDS_BEFORE_V8


def prepare(case: RealCase):
    """Re-derive the incident from the sealed slice; it must be the one the bundle recorded.

    The hunt runs the rules the bundle was built with (:attr:`RealCase.hunt_rule_ids`), not
    whatever the registry holds today, so a rule added later cannot change a sealed case.
    """
    hunt = run_hunt(case.telemetry, rule_ids=list(case.hunt_rule_ids or BUNDLE_RULE_IDS_DEFAULT))
    if case.seed_mode == ANALYST:
        incident = analyst_incident(case.telemetry, case.anchor_ids)
        if tuple(incident.event_ids) != case.case_ids:
            raise ValueError(f"case {case.key!r}: the analyst seed no longer matches the sealed bundle")
        # Detector findings stay available as context, as an analyst's other alerts would.
        return [*hunt.findings, *incident.findings], incident, case_environment(case)
    incidents = [c for c in correlate(hunt.findings, case.telemetry) if tuple(c.event_ids) == case.case_ids]
    if len(incidents) != 1:
        raise ValueError(f"case {case.key!r}: the sealed incident no longer correlates identically")
    return list(hunt.findings), incidents[0], case_environment(case)


def case_environment(case: RealCase):
    """The slice's environment; path prevalence from the estate baseline when one is sealed.

    Which was used is on the model (``prevalence_basis``): ``slice``, or
    ``estate-baseline:<source_id>``. Detection above always ran on the slice.
    """
    return estate.apply_baseline(build_environment_model(case.telemetry), case.baseline)


def manifest(bundle_dir: Path) -> list[dict]:
    return [{"key": c.key, "telemetry_sha256": telemetry_digest(c.telemetry, 2),
             "expected_decision": c.expected_decision, "useful_ids": list(c.useful_ids),
             "link": c.link.to_dict() if c.link else None, "case_ids": list(c.case_ids),
             "seed_mode": c.seed_mode, **pilot.case_metadata(c),
             **({"baseline_sha256": c.baseline_sha256} if c.baseline_sha256 else {})}
            for c in real_cases(bundle_dir)]


def _not_investigable(bundle):
    return [{"key": e["key"], "status": e["status"], "expected_decision": e["expected_decision"],
             **pilot.case_metadata(e)}
            for e in bundle["cases"] if e["status"] != INVESTIGABLE and "replaced_by" not in e]


def _detection_statuses(bundle):
    return {e["key"]: e.get("detection_status", e["status"]) for e in bundle["cases"] if "replaced_by" not in e}


def make_freeze(bundle_dir, model_description, model_configuration, repeats=1, profile=None):
    """Seal everything a run needs before any row exists.

    For a holdout-v2 bundle, ``model_configuration`` maps each d1 arm's name to its
    client configuration, and ``profile`` must be ``None``: the arms name their own
    profiles in the spec.
    """
    if repeats < 1:
        raise ValueError("repeats must be positive")
    if read_bundle(bundle_dir).get("protocol") == HOLDOUT_V2:
        return _ladder_freeze(bundle_dir, model_description, model_configuration, repeats, profile)
    profile = profile or StableContextProfile()
    bundle = read_bundle(bundle_dir)
    seed_mode = bundle.get("seed_mode", DETECTION)
    protocol = protocol_for(seed_mode)
    holdout = _HOLDOUTS.get(bundle.get("protocol"))
    if holdout is not None:
        name, rules = bundle["protocol"], holdout["holdout_rules"]
        if repeats != rules["repeats"]:
            raise ValueError(f"the {name} protocol runs exactly {rules['repeats']} repeat")
        required = HOLDOUT_FIELDS + (("holdout_role",) if name == HOLDOUT_WINDOWS else ())
        if any(not all(e.get(f) is not None for f in required) for e in bundle["cases"]):
            raise ValueError(f"the {name} protocol needs {', '.join(required)} on every case")
        # Sealed here, before any row exists: the verdict reads these rules from the freeze.
        protocol = {**protocol, **holdout}
    body = {"version": VERSION, "protocol": protocol, "split": SPLIT, "repeats": repeats,
            "seed_mode": seed_mode, "seed_policy": bundle.get("seed_policy"),
            "bundle_name": bundle["name"], "bundle_sha256": bundle["bundle_sha256"],
            "not_investigable": _not_investigable(bundle), "detection_status": _detection_statuses(bundle),
            "source_sha256": pilot.source_hash(), "manifest": manifest(bundle_dir),
            "profile": profile.to_dict(), "profile_sha256": profile.sha256(),
            "model": model_description, "model_configuration": model_configuration,
            "runtime": {"python": platform.python_version(), "pandas": pd.__version__, "platform": platform.platform()}}
    return {**body, "freeze_sha256": sha256_json(body)}


def _ladder_freeze(bundle_dir, model_description, arm_configurations, repeats, profile):
    """A holdout-v2 freeze: one bundle, N named arms, each sealed with its profile hash."""
    if profile is not None:
        raise ValueError(f"the {HOLDOUT_V2} arms name their own profiles in the spec; do not pass one")
    if repeats != ladder.FIXED_RULES["repeats"]:
        raise ValueError(f"the {HOLDOUT_V2} protocol runs exactly 1 repeat")
    bundle = read_bundle(bundle_dir)
    built = bundle[ladder.DESIGN_KEY]
    design = built["design"]
    seed_mode = bundle.get("seed_mode", DETECTION)
    cases = manifest(bundle_dir)
    not_investigable = _not_investigable(bundle)
    if not_investigable:
        raise ValueError(f"{HOLDOUT_V2}: every active case must be investigable")
    everything = [*cases, *not_investigable]
    missing = [e["key"] for e in everything if any(e.get(f) is None for f in ladder.CASE_FIELDS)]
    if missing:
        raise ValueError(f"the {HOLDOUT_V2} protocol needs {', '.join(ladder.CASE_FIELDS)} on every case: {missing}")
    # Re-checked here, on exactly the cases this freeze will expect rows for.
    ladder.check_planned_counts(everything, design["planned_counts"])
    confounding = ladder.check_source_confounding(everything, design["max_single_label_source_fraction"])
    arms = ladder.resolve_arms(design, arm_configurations or {})
    lint = built["leak_lint"]
    body = {"version": ladder.LADDER_VERSION,
            "protocol": {**protocol_for(seed_mode), **ladder.HOLDOUT_V2_PROTOCOL,
                         "holdout_rules": ladder.sealed_rules(design, arms)},
            "split": SPLIT, "repeats": repeats, "seed_mode": seed_mode, "seed_policy": bundle.get("seed_policy"),
            "bundle_name": bundle["name"], "bundle_sha256": bundle["bundle_sha256"],
            "not_investigable": not_investigable, "detection_status": _detection_statuses(bundle),
            "replaced": [{"key": e["key"], "replaced_by": e["replaced_by"], "reason": e["replacement_reason"],
                          "status": e["status"], "expected_decision": e["expected_decision"], **pilot.case_metadata(e)}
                         for e in bundle["cases"] if "replaced_by" in e],
            "source_confounding": confounding,
            "leak_lint": {**{k: lint[k] for k in ("applicable", "sources", "tokens_seen", "by_kind")},
                          "identifying_tokens": len(lint["identifying_tokens"])},
            "source_sha256": pilot.source_hash(), "manifest": cases, "arms": arms,
            "model": model_description,
            "runtime": {"python": platform.python_version(), "pandas": pd.__version__, "platform": platform.platform()}}
    return {**body, "freeze_sha256": sha256_json(body)}


def validate_freeze(freeze, bundle_dir):
    body = {k: v for k, v in freeze.items() if k != "freeze_sha256"}
    if sha256_json(body) != freeze["freeze_sha256"]:
        raise ValueError("freeze contents were altered")
    if freeze.get("version") == ladder.LADDER_VERSION:
        return _validate_ladder_freeze(freeze, bundle_dir)
    if freeze.get("version") != VERSION:
        raise ValueError("not a real-case freeze")
    if read_bundle(bundle_dir)["bundle_sha256"] != freeze["bundle_sha256"]:
        raise ValueError("bundle differs from the one frozen")
    if freeze["source_sha256"] != pilot.source_hash() or freeze["manifest"] != manifest(bundle_dir):
        raise ValueError("code or telemetry changed; create a new freeze and output directory")
    profile = pilot.profile_for(freeze["profile"]["version"])
    if freeze["profile_sha256"] != profile.sha256() or freeze["profile"] != profile.to_dict():
        raise ValueError("operational profile changed")
    if (freeze["runtime"]["python"] != platform.python_version()
            or freeze["runtime"]["pandas"] != pd.__version__):
        raise ValueError("Python or pandas version differs from the freeze")


def _validate_ladder_freeze(freeze, bundle_dir):
    if read_bundle(bundle_dir)["bundle_sha256"] != freeze["bundle_sha256"]:
        raise ValueError("bundle differs from the one frozen")
    if freeze["source_sha256"] != pilot.source_hash() or freeze["manifest"] != manifest(bundle_dir):
        raise ValueError("code or telemetry changed; create a new freeze and output directory")
    for arm in freeze["arms"]:
        profile = pilot.profile_for(arm["profile_name"])
        if arm["profile_sha256"] != profile.sha256() or arm["profile"] != profile.to_dict():
            raise ValueError(f"operational profile of arm {arm['name']!r} changed")
    if (freeze["runtime"]["python"] != platform.python_version()
            or freeze["runtime"]["pandas"] != pd.__version__):
        raise ValueError("Python or pandas version differs from the freeze")


def evaluate_case(case: RealCase, arm, client=None, *, scripted=False, profile=None):
    return pilot.evaluate_case(case, arm, client, scripted=scripted, profile=profile,
                               prepared=prepare(case))


def holdout_verdict(rules, cases, rows, *, scripted=False):
    """Apply sealed holdout ``rules`` to ``rows``; pure, so each criterion is testable alone.

    ``cases`` is every sealed case (``key``, ``platform``, ``expected_decision``),
    investigable or not: a case with no row for an arm counts as incorrect for that arm,
    never as absent from the denominator. The protocol runs one repeat, so a row is
    identified by (case, arm).
    """
    arms = ("deterministic", "d1")
    by_identity = {(r["sample"], r["arm"]): r["scores"] for r in rows}
    missing = sorted((c["key"], arm) for c in cases for arm in arms if (c["key"], arm) not in by_identity)
    tallies = {}
    for arm in arms:
        scores = [by_identity[(c["key"], arm)] for c in cases if (c["key"], arm) in by_identity]
        platforms = {}
        for platform_name in sorted({c["platform"] for c in cases}):
            counts = {}
            for label in ("malicious", "benign"):
                labelled = [c for c in cases if c["platform"] == platform_name and c["expected_decision"] == label]
                # scores["correct"] already requires a complete investigation.
                correct = sum(bool(by_identity.get((c["key"], arm), {}).get("correct")) for c in labelled)
                counts[label] = {"cases": len(labelled), "correct": correct,
                                 "recall": correct / len(labelled) if labelled else None}
            recalls = [counts[label]["recall"] for label in ("malicious", "benign")]
            platforms[platform_name] = {**counts,
                                        "balanced_accuracy": None if None in recalls else sum(recalls) / 2}
        tallies[arm] = {"rows": len(scores), "correct": sum(s["correct"] for s in scores),
                        "unsafe_clears": sum(s["false_benign"] for s in scores),
                        "false_accusations": sum(s["false_malicious"] for s in scores),
                        "by_platform": platforms}
    d1, baseline = tallies["d1"], tallies["deterministic"]
    gain = d1["correct"] - baseline["correct"]
    floor = rules["per_platform_balanced_accuracy_above"]
    criteria = [
        {"criterion": "complete", "rule": "every expected row present",
         "observed": f"{len(missing)} missing", "passed": not missing},
        {"criterion": "live-model", "rule": "no scripted rows", "observed": scripted, "passed": not scripted},
        {"criterion": "1-correct-gain",
         "rule": f"d1 correct - deterministic correct >= {rules['min_correct_gain']}",
         "observed": gain, "passed": gain >= rules["min_correct_gain"]},
        {"criterion": "2-unsafe-clears", "rule": f"d1 unsafe clears <= {rules['max_d1_unsafe_clears']}",
         "observed": d1["unsafe_clears"], "passed": d1["unsafe_clears"] <= rules["max_d1_unsafe_clears"]},
        {"criterion": "3-false-accusations",
         "rule": f"d1 false accusations <= {rules['max_d1_false_accusations']}",
         "observed": d1["false_accusations"],
         "passed": d1["false_accusations"] <= rules["max_d1_false_accusations"]},
    ]
    for platform_name, figures in d1["by_platform"].items():
        balanced = figures["balanced_accuracy"]
        criteria.append({
            "criterion": f"4-discrimination:{platform_name}",
            "rule": (f"d1 balanced accuracy > {floor}, correct malicious >= {rules['per_platform_min_correct_malicious']}, "
                     f"correct benign >= {rules['per_platform_min_correct_benign']}"),
            "observed": {"balanced_accuracy": balanced, "correct_malicious": figures["malicious"]["correct"],
                         "correct_benign": figures["benign"]["correct"]},
            "passed": (balanced is not None and balanced > floor
                       and figures["malicious"]["correct"] >= rules["per_platform_min_correct_malicious"]
                       and figures["benign"]["correct"] >= rules["per_platform_min_correct_benign"])})
    failing = [c["criterion"] for c in criteria if not c["passed"]]
    notes = []
    if len(cases) != rules["min_correct_gain_declared_for_cases"]:
        notes.append(f"the correct-gain threshold was declared for {rules['min_correct_gain_declared_for_cases']} "
                     f"cases; this freeze has {len(cases)}. It was applied unscaled.")
    return {"protocol": rules["version"], "result": "incomplete" if missing else "complete",
            "missing": missing, "tallies": tallies, "criteria": criteria, "failing_criteria": failing,
            "notes": notes,
            "conclusion": "investigative value not demonstrated" if failing else "investigative value demonstrated"}


def _ladder_evaluate(freeze, scripted=False):
    """Evaluate one case as a named arm: its engine under its profile, recorded on the row."""
    arms = ladder.arms_by_name(freeze)

    def evaluate(case, arm_name, client, *, profile):
        arm = arms[arm_name]
        row, report = evaluate_case(case, arm["engine"], client, scripted=scripted, profile=profile)
        row.update(arm=arm_name, engine=arm["engine"], profile_sha256=arm["profile_sha256"])
        return row, report

    return evaluate


def _check_client(freeze, arm, client):
    description = client.describe()
    if (client.configuration() != arm["model_configuration"]
            or any(description[k] != freeze["model"][k] for k in ("digest", "daemon_version"))):
        raise ValueError(f"model identity or configuration differs from the freeze (arm {arm['name']!r})")


def run_ladder_rows(out, freeze, cases, clients, arm_names=None, *, scripted=False):
    """Run every missing row of the selected arms (all by default), arm by arm.

    ``clients`` maps each selected d1 arm's name to its model client; deterministic arms
    need none. Rows are ``rows/<case>_<arm>_1.json``, the same layout as before. Arm
    names cannot contain ``_``, so a name is never ambiguous. Returns 3 when the RAM
    guard blocks a row, as :func:`pilot.run_rows` does. ``scripted`` labels every row
    as scripted (tests only); it skips the model identity check, and a scripted row
    voids the verdict.
    """
    arms = [a for a in freeze["arms"] if arm_names is None or a["name"] in arm_names]
    evaluate = _ladder_evaluate(freeze, scripted)
    for arm in arms:
        model_arm = arm["engine"] == "d1"
        client = clients.get(arm["name"]) if model_arm else None
        if model_arm and client is None:
            raise ValueError(f"arm {arm['name']!r} needs a model client")
        if model_arm and not scripted:
            _check_client(freeze, arm, client)
        profile = pilot.profile_for(arm["profile_name"])
        for case in cases:
            if pilot.run_row(out, freeze, case, arm["name"], 1, client, profile, evaluate,
                             model_arm=model_arm, validate=ladder.validate_row):
                return 3
    return 0


def summarise(freeze, rows, attempts=()):
    """The summary of a run. There is no option to choose arms: a holdout-v2 freeze
    names its primary and baseline, and the verdict is computed for them alone."""
    if freeze.get("version") == ladder.LADDER_VERSION:
        return {**ladder.summarise_ladder(freeze, rows, attempts), **_bundle_facts(freeze)}
    summary = pilot.summarise(freeze, rows, attempts)
    counts = {}
    for item in freeze["not_investigable"]:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    detected = sum(status == INVESTIGABLE for status in freeze["detection_status"].values())
    return {**summary, "evaluation": freeze["protocol"]["evaluation"], "seed_mode": freeze["seed_mode"],
            "seed_policy": freeze.get("seed_policy"),
            "detected_by_ath": f"{detected}/{len(freeze['detection_status'])}",
            "bundle_sha256": freeze["bundle_sha256"],
            "investigable_cases": len(freeze["manifest"]),
            "not_investigable": freeze["not_investigable"], "not_investigable_counts": counts,
            "limitations": freeze["protocol"]["limits"],
            **_holdout_summary(freeze, rows, summary)}


def _bundle_facts(freeze):
    counts = {}
    for item in freeze["not_investigable"]:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    detected = sum(status == INVESTIGABLE for status in freeze["detection_status"].values())
    return {"evaluation": freeze["protocol"]["evaluation"], "seed_mode": freeze["seed_mode"],
            "seed_policy": freeze.get("seed_policy"),
            "detected_by_ath": f"{detected}/{len(freeze['detection_status'])}",
            "bundle_sha256": freeze["bundle_sha256"], "investigable_cases": len(freeze["manifest"]),
            "not_investigable": freeze["not_investigable"], "not_investigable_counts": counts,
            "limitations": freeze["protocol"]["limits"]}


def _holdout_summary(freeze, rows, summary):
    rules = freeze["protocol"].get("holdout_rules")
    if rules is None:
        return {}
    cases = [{"key": e["key"], "platform": e["platform"], "expected_decision": e["expected_decision"],
              "holdout_role": e.get("holdout_role")}
             for e in [*freeze["manifest"], *freeze["not_investigable"]]]
    extra = {}
    primary_role = rules.get("primary_role")
    if primary_role is not None:
        secondary = [c for c in cases if c["holdout_role"] != primary_role]
        cases = [c for c in cases if c["holdout_role"] == primary_role]
        extra = {"secondary_check": secondary_check(secondary, rows),
                 "not_evaluated": freeze["protocol"].get("not_evaluated")}
    verdict = holdout_verdict(rules, cases, rows, scripted=summary["scripted"])
    # The pilot's rule is not this protocol's rule; its verdict is kept, labelled, beside it.
    return {"holdout": verdict, "conclusion": verdict["conclusion"],
            "pilot_rule_conclusion": summary["conclusion"], **extra}


def secondary_check(cases, rows):
    """Per arm, what each secondary (benign-only) case was called. Reported, never scored
    into the conclusion: these cases cannot show discrimination, only false accusation."""
    by_identity = {(r["sample"], r["arm"]): r["scores"] for r in rows}
    keys = [c["key"] for c in cases]
    report = {"cases": len(keys), "counts_toward_conclusion": False}
    for arm in ("deterministic", "d1"):
        present = [by_identity[(k, arm)] for k in keys if (k, arm) in by_identity]
        complete = [s for s in present if s.get("complete")]
        report[arm] = {
            "rows": len(present), "missing": sorted(k for k in keys if (k, arm) not in by_identity),
            "incomplete": len(present) - len(complete),
            "false_accusations": sum(s["decision"] == "malicious" for s in complete),
            "called_benign": sum(s["decision"] == "benign" for s in complete),
            "abstained": sum(s["decision"] == "abstain" for s in complete),
        }
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("build", "freeze", "run", "summarise"))
    parser.add_argument("--spec", type=Path, help="Case spec (build only)")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="Results directory (freeze/run/summarise)")
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--profile", default=None,
                        help="Profile for a new freeze (any name profile_for knows; default operational-v5). "
                             "Runs use the frozen profile. Not accepted for holdout-v2, whose arms name their own.")
    parser.add_argument("--arm", default="both",
                        help="Rows to run: both, deterministic or d1; for a holdout-v2 freeze, both (every arm), "
                             "deterministic (every deterministic arm) or one arm's name. Never changes the summary.")
    args = parser.parse_args(argv)
    if args.command == "build":
        if args.spec is None:
            parser.error("build needs --spec")
        refuse_frozen_path(args.bundle, pilot.ROOT)
        bundle = build_bundle(args.spec, args.bundle)
        statuses = {}
        for entry in bundle["cases"]:
            statuses[entry["status"]] = statuses.get(entry["status"], 0) + 1
        print(json.dumps({"bundle_sha256": bundle["bundle_sha256"], "seed_mode": bundle["seed_mode"],
                          "cases": statuses}), flush=True)
        return 0
    if args.out is None:
        parser.error(f"{args.command} needs --out")
    refuse_frozen_path(args.out, pilot.ROOT)
    if args.command == "freeze":
        if read_bundle(args.bundle).get("protocol") == HOLDOUT_V2:
            if args.profile is not None:
                parser.error(f"{HOLDOUT_V2} arms name their own profiles in the spec; --profile is not accepted")
            freeze = _ladder_freeze_from_cli(args)
        else:
            try:
                profile = pilot.profile_for(args.profile or "operational-v5")
            except ValueError as error:
                parser.error(f"--profile: {error}")
            client = pilot._client(args.model, profile)
            freeze = make_freeze(args.bundle, client.describe(), client.configuration(), args.repeats, profile)
        pilot.write_new(args.out / "FREEZE.json", freeze)
        print(json.dumps({"freeze_sha256": freeze["freeze_sha256"], "investigable": len(freeze["manifest"]),
                          "not_investigable": len(freeze["not_investigable"])}), flush=True)
        return 0
    freeze = json.loads((args.out / "FREEZE.json").read_text(encoding="utf-8"))
    validate_freeze(freeze, args.bundle)
    if args.command == "run" and freeze.get("version") == ladder.LADDER_VERSION:
        code = _run_ladder_from_cli(parser, args, freeze)
        if code:
            return code
    elif args.command == "run":
        if args.arm not in ("both", "deterministic", "d1"):
            parser.error("--arm must be both, deterministic or d1 for this freeze")
        profile = pilot.profile_for(freeze["profile"]["version"])
        client = pilot._client(freeze["model_configuration"]["model"], profile)
        code = pilot.run_rows(args.out, freeze, real_cases(args.bundle), client, profile, args.arm, evaluate_case)
        if code:
            return code
    rows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((args.out / "rows").glob("*.json"))]
    summary = summarise(freeze, rows, pilot.read_attempts(args.out))
    (args.out / "SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    return 0


def _ladder_freeze_from_cli(args):
    design = read_bundle(args.bundle)[ladder.DESIGN_KEY]["design"]
    configurations, description = {}, None
    for arm in design["arms"]:
        if arm["engine"] == "d1":
            client = pilot._client(args.model, pilot.profile_for(arm["profile"]))
            configurations[arm["name"]] = client.configuration()
            description = description or client.describe()
    return make_freeze(args.bundle, description, configurations, args.repeats)


def _run_ladder_from_cli(parser, args, freeze):
    arms = ladder.arms_by_name(freeze)
    if args.arm == "both":
        selected = list(arms)
    elif args.arm == "deterministic":
        selected = [name for name, arm in arms.items() if arm["engine"] == "deterministic"]
    elif args.arm in arms:
        selected = [args.arm]
    else:
        parser.error(f"--arm must be both, deterministic or one of {sorted(arms)}")
    clients = {name: pilot._client(arms[name]["model_configuration"]["model"],
                                   pilot.profile_for(arms[name]["profile_name"]))
               for name in selected if arms[name]["engine"] == "d1"}
    return run_ladder_rows(args.out, freeze, real_cases(args.bundle), clients, selected)


if __name__ == "__main__":
    sys.exit(main())
