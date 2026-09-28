r"""Build the holdout-v2 evaluation set: APT29 attacks, same-lab benign windows, VM benign.

What it builds
--------------
``"protocol": "holdout-v2"``: one bundle, a ladder of named arms, one pre-registered
primary endpoint (:mod:`ath.evaluation.holdout_v2`). Analyst-seeded, one initial record
per case. Every choice below is declared in :data:`SELECTION_RULES` before any build and
copied verbatim into the manifest.

* **otrf-apt29, malicious.** The APT29 evaluation (OTRF Security-Datasets, Day 1 and
  Day 2). Seeds are the resolved anchors M01..M11 (:data:`APT29_ANCHORS`), one per
  emulation-plan step, minus any without local data, then two declared diversity caps.
  Window = seed +/- 30 min on the seed's host, clipped to the capture.
* **otrf-apt29, benign.** Same-lab windows on hosts or periods with no attack activity:
  the notes' candidates B01..B09 (:data:`APT29_BENIGN_CANDIDATES`). A benign window must
  END before the first attack activity on its host (:data:`APT29_ONSETS`); this is
  **label-dependent clipping** and is declared as such.
* **vm-<name>, benign** (and optionally malicious): the user's own VM recordings under
  ``data/external/vm/<name>/`` (layout and ``labels.json`` format:
  :data:`VM_LAYOUT`). A seeded sampler draws process-creation seeds from sessions the
  recorder declared attack-free. Atomic tests listed in ``labels.json`` become
  malicious VM cases.

Record pointers, host names and step descriptions below come from OTRF
Security-Datasets (APT29 evaluation), https://github.com/OTRF/Security-Datasets,
MIT License, Copyright (c) 2021 Open Threat Research Forge.

DRAFT and FINAL
---------------
A FINAL spec needs the VM recordings. Without them, or with an incomplete
``labels.json``, the builder refuses to write a FINAL spec. It writes
``spec-holdout-v2.DRAFT.json`` and ``HOLDOUT-V2-MANIFEST.DRAFT.json`` with
``"final": false`` and a ``missing_for_final`` list saying exactly what is absent. A
draft proves the pipeline; it is never frozen or run.

Blindness: this builder never reads the investigator, its prompts or any model output.
Cases are chosen by the declared rules and the dataset's own labels.

Usage::

    $env:PYTHONPATH = "src"
    .\.venv\Scripts\python.exe scripts\build_holdout_v2.py --out C:\path\ath-holdout-v2 `
        --data-external C:\path\agentic-threat-hunter\data\external

``--no-build`` writes the spec and manifest only; otherwise the builder also runs
``real_cases build`` into ``<out>/bundle-draft-1`` (or ``bundle-final-1``) and records the
bundle's statuses, baselines, aliasing residue, label-word counts and residue and the
dataset-token scan in the manifest. ``--build N`` (N > 1) writes ``bundle-draft-N`` and
suffixes the spec and manifest names with ``-N``, so an earlier build and its spec and
manifest are left as they were.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

import pandas as pd

from ath.evaluation import holdout_v2 as ladder
from ath.evaluation.auth_execution import profile_for
from ath.evaluation.external_labels import RESOLVED, resolve_refs
from ath.evaluation.leak_lint import (
    LABEL_WORD_RULE,
    LABEL_WORDS_NOT_NORMALISED,
    NORMALISED_COLUMNS,
    NORMALISED_LABEL_WORDS,
    label_words_sha256,
)
from ath.evaluation.real_cases import load_source
from ath.telemetry.flat_winevent_source import file_token

SEED = 20260928
PROTOCOL = ladder.HOLDOUT_V2
SPEC_VERSION = "real-cases-v1"
SPEC_NAME = "holdout-v2"
KIND = "winevent-flat"
WINDOW_PAD = pd.Timedelta(minutes=30)
ONSET_MARGIN = pd.Timedelta(minutes=2)
PATTERN_CAP = 2
HOST_CAPTURE_CAP = 4
USEFUL_CAP = 25
APT29_SOURCE = "otrf-apt29"
APT29_DIR = Path("otrf/repo/datasets/compound/apt29")
APT29_CAPTURES = ("day1", "day2")
VM_DIR = "vm"
VM_PREFIX = "vm-"
VM_BENIGN_PLANNED = 10
VM_MALICIOUS_MAX = 6
VM_MIN_SEED_GAP = pd.Timedelta(minutes=45)
VM_ADMIN_PICKS = 3
MAX_SINGLE_LABEL_SOURCE_FRACTION = 0.40
DEFAULT_EXTERNAL = Path(__file__).resolve().parents[1] / "data" / "external"

# -- declared inputs (from the OTRF research notes; native refs only, no telemetry) ------------

APT29_ANCHORS = [
    # key, capture, host, native ref, plan step, plan techniques, seed technique (ATT&CK)
    ("M01", "day1", "scranton", "host=scranton;channel=sysmon;record=346422", "1.A",
     "User Execution, Masquerading", "T1204.002 / T1036.002"),
    ("M02", "day1", "scranton", "host=scranton;channel=sysmon;record=348722", "3.B",
     "Component Object Model Hijacking, Bypass User Account Control", "T1548.002"),
    ("M03", "day1", "scranton", "host=scranton;channel=sysmon;record=361496", "4.B",
     "Process Discovery, File Deletion", "T1070.004"),
    ("M04", "day1", "nashua", "host=nashua;channel=sysmon;record=347548", "8.C",
     "Windows Admin Shares, Service Execution, Valid Accounts", "T1569.002 / T1021.002"),
    ("M05", "day1", "scranton", "host=scranton;channel=sysmon;record=395652", "10.A",
     "Service Execution, Registry Run Keys / Startup Folder", "T1543.003"),
    ("M06", "day1", "scranton", "host=scranton;channel=sysmon;record=437281", "10.B",
     "Registry Run Keys / Startup Folder", "T1547.001"),
    ("M07", "day2", "utica", "host=utica;channel=sysmon;record=773228", "11.A",
     "User Execution, NTFS File Attributes, Virtualization/Sandbox Evasion", "T1140"),
    ("M08", "day2", "newyork", "host=newyork;channel=sysmon;record=318482", "16.D",
     "Remote File Copy, Credential Dumping", "T1003"),
    ("M09", "day2", "utica", "host=utica;channel=sysmon;record=944053", "18.A",
     "Web Service, Exfiltration Over Alternative Protocol", "T1567 / T1048"),
    ("M10", "day2", "utica", "host=utica;channel=sysmon;record=1000064", "20.A",
     "Rundll32, Windows Management Instrumentation Event Subscription", "T1218.011"),
    ("M11", "day2", "scranton", "host=scranton;channel=sysmon;record=343984", "20.B",
     "Pass the Ticket, Windows Remote Management, Create Account", "T1136.001"),
]
APT29_BENIGN_CANDIDATES = [
    ("B01", "day1", "newyork", "host=newyork;channel=sysmon;record=256489"),
    ("B02", "day1", "newyork", "host=newyork;channel=sysmon;record=256662"),
    ("B03", "day1", "utica", "host=utica;channel=sysmon;record=147605"),
    ("B04", "day1", "nashua", "host=nashua;channel=sysmon;record=344231"),
    ("B05", "day2", "nashua", "host=nashua;channel=sysmon;record=152550"),
    ("B06", "day2", "scranton", "host=scranton;channel=sysmon;record=307334"),
    ("B07", "day2", "scranton", "host=scranton;channel=sysmon;record=340430"),
    ("B08", "day1", "scranton", "host=scranton;channel=sysmon;record=399791"),
    ("B09", "day2", "utica", "host=utica;channel=sysmon;record=976548"),
]
APT29_DOMAIN_CONTROLLERS = ("newyork",)
APT29_ONSETS = {
    # (capture, host): the record of the first emulation-plan activity on that host.
    ("day1", "scranton"): ("host=scranton;channel=sysmon;record=346422",
                           "1.A: the user opens the RTLO .scr payload (the M01 anchor)"),
    ("day1", "nashua"): ("host=nashua;channel=sysmon;record=346370",
                         "8.A-8.C: the first WinRM session (wsmprovhost.exe) from the compromised host"),
    ("day2", "utica"): ("host=utica;channel=sysmon;record=772422",
                        "11.A: the user's explorer.exe starts the payload's powershell.exe"),
    ("day2", "scranton"): ("host=scranton;channel=sysmon;record=343422",
                           "20.B: the first WinRM session (wsmprovhost.exe) as the stolen account"),
}
"""Hosts not listed (and not domain controllers) are named by no plan step in that
capture (one host per day). A domain controller authenticates every step run
under a domain account, so its onset is the capture's first attack activity."""

SEED_FAMILIES = {
    "explorer.exe": "user-shell-launch",
    "cmd.exe": "shell-child", "powershell.exe": "shell-child", "pwsh.exe": "shell-child",
    "wsmprovhost.exe": "winrm-remote",
    "psexesvc.exe": "psexec-service",
    "services.exe": "service-start",
    "svchost.exe": "svchost-child",
    "wmiprvse.exe": "wmi-child",
}
OTHER_FAMILY = "other-parent"
_ADMIN_RE = re.compile(
    r"powershell|cmd\.exe|\bsc\.exe|schtasks|msiexec|wmic|\breg\.exe|\bnet1?\.exe|rundll32|whoami|ipconfig|tasklist|winget",
    re.I)

DATASET_TOKENS = ("mordor", "apt29", "dmevals", "victim", "otrf", "securitydatasets")
_FILE_NAME_RE = re.compile(r"(?i)\.(?:zip|jsonl?|ndjson|tar\.gz|tgz)\b")
PROVENANCE_COLUMNS = ("source_ref", "source", "event_id")
"""Where a loader could leave a data file's name. Command lines are not checked for file
names: they name files as part of the activity (``Draft.zip``), not the dataset's files."""

ARMS = [
    {"name": "d1-v8.1", "engine": "d1", "profile": "operational-v8.1", "role": "primary"},
    {"name": "det-v8.1", "engine": "deterministic", "profile": "operational-v8.1", "role": "baseline"},
    {"name": "d1-v6", "engine": "d1", "profile": "operational-v6"},
    {"name": "d1-v8a", "engine": "d1", "profile": "operational-v8a"},
    {"name": "d1-v8b", "engine": "d1", "profile": "operational-v8b"},
    {"name": "d1-v8c", "engine": "d1", "profile": "operational-v8c"},
    {"name": "d1-v8d", "engine": "d1", "profile": "operational-v8d"},
    {"name": "d1-v8", "engine": "d1", "profile": "operational-v8"},
]
PINNED_ROLES = ("primary", "baseline")

VM_LAYOUT = {
    "directory": "data/external/vm/<name>/ -- one directory per VM; source_id is 'vm-<name>' (lower-cased, [a-z0-9._-])",
    "sessions": "data/external/vm/<name>/sessions/*.jsonl -- one file per recording session, written by scripts/export_sysmon_jsonl.ps1",
    "labels": "data/external/vm/<name>/labels.json -- the recorder's notes in machine-readable form, beside (not inside) sessions/",
    "labels_format": {
        "format": "ath-vm-labels-v1",
        "sessions": {
            "<session file name, e.g. ws01-session1.jsonl>": {
                "attack_activity": "false for an ordinary-use session; true for a session with Atomic tests",
                "notes": "free text: date, duration, what was done (never read by the model)",
                "attacks": [{
                    "test_id": "Atomic test id as run, e.g. T1003.001-2 or the test GUID",
                    "technique": "ATT&CK technique id, e.g. T1003.001",
                    "host": "the VM host name as Windows writes it",
                    "start": "UTC ISO 8601 with Z, when Invoke-AtomicTest started",
                    "end": "UTC ISO 8601 with Z, when it finished",
                    "anchor_contains": "a substring of the image path or command line of the test's first process",
                }],
            }
        },
    },
    "rule": "Every session file must be listed. A session with attack_activity true must list its attacks; "
            "one with false must list none.",
}

SELECTION_RULES = {
    "seed_mode": "analyst: one initial record per case (SEED_POLICY single-initial-record); later labelled records are useful_refs.",
    "malicious_seeds_apt29": (
        "The resolved anchors M01..M11 from the OTRF notes (APT29_ANCHORS), one per emulation-plan step, "
        "minus any whose capture is not on disk or whose ref does not resolve to exactly one ingested "
        "record. Each case records its plan step, the plan's technique column, the seed's own ATT&CK "
        "technique, its host, its seed_type and the parent_activity_solvable flag (null: the notes do "
        "not record it). The anchor choice is the analyst's; no hand-picking beyond the declared list."),
    "diversity": (
        f"Applied in order, each with a seeded draw (random.Random('{SEED}|<cap name>')) over the "
        f"candidates in anchor order: (1) at most {PATTERN_CAP} cases may share one parent->child "
        f"behaviour pattern (lower-cased parent image, child image); (2) at most {HOST_CAPTURE_CAP} cases "
        "may share one (capture, host), because the captures last 32-38 minutes and seeds on one host "
        "and capture share almost all of their telemetry. Dropped anchors are listed in exclusions."),
    "seed_type": (
        "The entry-chain family of the seed, from its parent image by the fixed table SEED_FAMILIES "
        f"(anything else is '{OTHER_FAMILY}'). The same rule is applied to benign seeds."),
    "malicious_window": (
        "The seed's host only (devices = [seed host]); seed time - 30 min to seed time + 30 min, "
        "clipped to the capture (first to last ingested record of that capture, all hosts and tables)."),
    "useful_refs": (
        f"Follow-up evidence: process-create records descending from the seed process (parent GUID "
        f"chain) inside the case window on the seed's host, in time order, at most {USEFUL_CAP}. "
        "Benign cases have none. Useful refs are scored as retrieved evidence only; they never "
        "decide the label."),
    "benign_apt29": (
        "The notes' same-lab candidates B01..B09 (APT29_BENIGN_CANDIDATES). A candidate is kept only "
        "if its seed lies before its host's attack onset minus the margin; its window must END by "
        f"that time. Onset = the first emulation-plan activity on the host in that capture "
        f"(APT29_ONSETS, resolved to ingested records); margin = {int(ONSET_MARGIN.total_seconds() // 60)} "
        "min. A domain controller's onset is the capture's first attack activity, because it "
        "authenticates every step run under a domain account. A host that no plan step names in "
        "that capture has no onset: the capture's end bounds it. This clipping depends on the "
        "labels and is declared as label-dependent."),
    "benign_vm": (
        f"Seeded sampler (random.Random({SEED})) over process-creation records of sessions the "
        "recorder declared attack_activity false in labels.json. Groups are (session, host); each "
        "pick prefers a group new on both axes; picks in one session are at least "
        f"{int(VM_MIN_SEED_GAP.total_seconds() // 60)} min apart; the first {VM_ADMIN_PICKS} picks "
        "that can be admin-looking (_ADMIN_RE) are. Planned: "
        f"{VM_BENIGN_PLANNED} benign VM cases in total, split evenly over the VMs found (remainder to "
        "the earlier name)."),
    "malicious_vm": (
        f"Optional. One case per attack listed in labels.json (at most {VM_MALICIOUS_MAX} per VM, in "
        "start order). Seed = the earliest process-create on the attack's host within [start, end] "
        "whose image path or command line contains anchor_contains (case-insensitive). Window, "
        "useful_refs and diversity caps as for APT29."),
    "window_matching": (
        "Duration first, as in holdout-v1. The malicious cases are shuffled with random.Random(SEED); "
        "benign case i takes the duration of malicious case i mod n, with its seed at that partner's "
        "relative offset. The window is then shifted (not shrunk) to lie inside the benign case's "
        "allowed span: the capture or session coverage, and for APT29 benign cases also the onset "
        "bound. Only a span shorter than the duration clips, recorded in 'clipped'. The seed must stay "
        "inside the window (asserted)."),
    "keys": "c01..cNN from random.Random(SEED).shuffle over the fixed case order (APT29 malicious, APT29 benign, VM malicious, VM benign); a key reveals neither source nor label.",
    "planned_counts": (
        "Declared per source before the build: otrf-apt29 = the anchors and candidates that survive "
        "the rules above (10 malicious, 5 benign on the current data); each vm-<name> = its share of "
        f"{VM_BENIGN_PLANNED} benign plus its labelled attacks (at most {VM_MALICIOUS_MAX})."),
    "min_correct_gain": "round(planned cases / 4), a quarter of the primary cases as in holdout-v1 (3 of 12).",
    "replacement_rule": None,  # filled from REPLACEMENT_RULE below
    "source_confounding_cap": (
        f"max_single_label_source_fraction = {MAX_SINGLE_LABEL_SOURCE_FRACTION}: with 15 APT29 cases and "
        f"{VM_BENIGN_PLANNED} benign-only VM cases, 10 of 25 cases (0.40) sit in a single-label source. "
        "A VM with labelled attacks holds both labels and brings the fraction to 0."),
    "leak_lint": (
        "Host and user names are aliased per source at build (alias_identities), then label words are "
        "normalised (label_words). After the build the builder scans every column of every case slice, "
        f"source_ref included, for the dataset tokens {list(DATASET_TOKENS)} and for data file names, and "
        "reports the residue. No per-case edit is applied: residue is reported, not hidden."),
    "label_words": (
        "Generic and declared, applied to every case and baseline of every source (normalise_label_words): "
        f"the words {list(NORMALISED_LABEL_WORDS)} (ath.evaluation.leak_lint.NORMALISED_LABEL_WORDS, "
        f"sha256 {label_words_sha256(NORMALISED_LABEL_WORDS)}) are rewritten in the columns "
        f"{ {t: list(c) for t, c in NORMALISED_COLUMNS.items()} }. {LABEL_WORD_RULE} Linted but never "
        f"rewritten: {sorted(LABEL_WORDS_NOT_NORMALISED)} (reasons in the bundle). source_ref, event_id and "
        "process GUIDs are not rewritten. The list is the shared leak-lint vocabulary, not tuned to these "
        "cases; per-case counts and every lint word left anywhere are sealed in the bundle and copied into "
        "the manifest."),
    "vm_layout": VM_LAYOUT,
}
REPLACEMENT_RULE = (
    "Declared before the build. An active case that cannot be investigated (its anchor no longer "
    "resolves, or its slice is empty) is replaced by the next candidate of the same source, label and "
    "platform in declared order: APT29 malicious by the anchors the diversity caps dropped, in draw "
    "order; VM benign by the sampler's next draw; APT29 benign and VM malicious have no reserve, so a "
    "loss there means a new registration. A replacement is declared in a new spec built into a new "
    "folder; the replaced case stays listed.")
SELECTION_RULES["replacement_rule"] = REPLACEMENT_RULE

LIMITATIONS = [
    "APT29 training exposure: the MITRE ATT&CK Evaluations APT29 emulation and the OTRF recordings of it are public since 2020 and widely written up; a model may have seen the plan, the payload names or these very logs. Malicious recall on otrf-apt29 may measure recall of a known scenario, not investigation.",
    "One lab: all APT29 cases come from one four-host lab over two sessions of 32 and 38 minutes. They are correlated, not independent samples; cases on the same host and capture share most of their telemetry.",
    "Label-dependent benign clipping: an APT29 benign window ends before its host's attack onset, which is known from the labels. Window end therefore carries label information that a label-blind rule would not; duration matching limits, but does not remove, that difference.",
    "@timestamp skew on Security logons: the flat loader stamps Sysmon records with UtcTime (the host clock) but Security 4624/4625 with the collector's @timestamp. On the Day 2 hosts the two clocks differ by up to about seven minutes, so logons sit minutes away from the processes they belong to.",
    "Quiet same-lab benign hosts: the two hosts no plan step names (one per day) carry very few records (9 and 6 process creations), so those benign windows are quieter than any attack window. The VM recordings exist to supply busy benign cases.",
    "Benign means 'no emulation-plan activity on this host before this time' (APT29) or 'no attack activity recorded in this session per the recorder's notes' (VM), not a publisher-verified benign label.",
    "Analyst-seeded: every case starts from one labelled or sampled record. Results say nothing about whether ATH detection would have raised the case.",
    "Source-only prediction is strong when the VM holds benign cases only: see source_confounding. Criterion 5 applies within otrf-apt29, which holds both labels.",
    "Event volume and window length: APT29 benign windows sit on quiet hosts or end before the host's onset, so they hold far fewer events and are often shorter than the attack windows. The manifest's shortcut_checks report, per source, whether one threshold on event count or window length separates the labels; within otrf-apt29 it may. Nothing is volume-matched.",
    "Shared slices: seeds on the same host and capture get the same whole-capture window, so several malicious cases can carry byte-identical telemetry and differ only in the seed (listed in shortcut_checks.identical_slices).",
    "Label-word normalisation is a declared generic list, not a guarantee: it rewrites whole words only, in the free-text columns only. A label word joined to letters or digits (victim1, c2server), a synonym not on the list, a word inside an encoded command line, and every word in source_ref or a process GUID survive; they are counted in leak_checks.label_words.residue. A rewritten token (word-1bdd) is itself distinctive, and where it occurs in one label only it still marks that label; the manifest's per-case counts show where it occurs.",
]
NOT_EVALUATED = {
    "end_to_end_detection": "Not evaluated: cases are analyst-seeded; detection status is recorded per case but selects nothing.",
    "kubernetes": "Not evaluated: holdout-v2 holds Windows cases only; no Kubernetes discrimination claim may be drawn.",
    "cloud": "Not evaluated: no cloud (CloudTrail) cases.",
    "unseen_attack_scenarios": "Not evaluated: the malicious APT29 side is a public, widely documented emulation (see limitations); performance on scenarios a model has never seen is not measured by it.",
    "vm_malicious": "Evaluated only if the VM recordings carry labelled Atomic tests; otherwise every VM case is benign and no discrimination claim can be made within the VM source.",
}
EXCLUDED = {
    "dedale": "All DEDALE material (every day file, every APT stage, the class-1 labels): used in M14-M19b and holdout-v1-windows.",
    "holdout_v1": "All holdout-v1-windows cases and sources: DEDALE stages 2025-01-07/08/10/11/12/13 (D16, D17, D19-D22), benign days D01, D06, D10, D13, D14, and the injected k8s_ingress cases.",
    "dev_seen": "The holdout-v1 bundle is DEV-SEEN (the v8 ladder was examined on it); nothing from it is reused.",
    "k8s_and_cloud_corpora": "k8s_ci, k8ntext, k8s_ingress, flaws_cloud, attack_data_aws, comiset: other platforms or earlier milestones.",
    "other_otrf_datasets": "Every OTRF dataset other than APT29 Day 1 and Day 2 (anchors M12, M13, A-M14, A-M15, B10, B11, A-B12, A-B13; the esentutl, lsass, schtasks, wdigest and CALDERA APT3 captures): outside the declared design, and several were used in earlier development.",
}


# -- small helpers ------------------------------------------------------------------------------


def _iso(ts) -> str:
    return pd.Timestamp(ts).tz_convert("UTC").strftime("%Y-%m-%dT%H:%M:%SZ")


def _hours(delta) -> float:
    return round(pd.Timedelta(delta).total_seconds() / 3600, 3)


def _s(value) -> str:
    """A cell as text; missing values (None, NaN, pd.NA) as ``""``."""
    return "" if value is None or (not isinstance(value, str) and pd.isna(value)) else str(value)


def _short(value) -> str:
    return _s(value).replace("/", "\\").rsplit("\\", 1)[-1].lower()


def seed_family(parent_image) -> str:
    """SELECTION_RULES['seed_type']: the entry-chain family of a seed, from its parent image."""
    return SEED_FAMILIES.get(_short(parent_image), OTHER_FAMILY)


def native_ref(source_ref) -> str:
    """A loader ``source_ref`` as a spec ref: every pair kept, the file token included."""
    return str(source_ref)


def gain_threshold(planned_cases: int) -> int:
    """SELECTION_RULES['min_correct_gain']: a quarter of the planned cases, at least 1."""
    return max(1, round(planned_cases / 4))


def coverage(telemetry) -> tuple[pd.Timestamp, pd.Timestamp]:
    """First and last ingested record of a capture, across every table and host."""
    stamps = pd.concat([pd.to_datetime(t["timestamp"], utc=True)
                        for t in (telemetry.processes, telemetry.network, telemetry.logons) if len(t)])
    return stamps.min(), stamps.max()


# -- pure selection rules -----------------------------------------------------------------------


def apply_cap(candidates: list[dict], key, cap: int, rng: random.Random, reason: str):
    """Keep at most ``cap`` candidates per ``key(candidate)``, chosen by a seeded draw.

    Order is preserved among the kept; dropped ones come back in draw order with ``reason``.
    """
    groups: dict = defaultdict(list)
    for index, candidate in enumerate(candidates):
        groups[key(candidate)].append(index)
    dropped_order: list[int] = []
    keep: set[int] = set()
    for group_key in sorted(groups, key=str):
        members = groups[group_key]
        if len(members) <= cap:
            keep.update(members)
            continue
        chosen = rng.sample(members, cap)
        keep.update(chosen)
        dropped_order.extend(i for i in members if i not in chosen)
    kept = [c for i, c in enumerate(candidates) if i in keep]
    dropped = [{**candidates[i], "_excluded": reason} for i in dropped_order]
    return kept, dropped


def diversity_select(candidates: list[dict], pattern_cap: int = PATTERN_CAP,
                     host_cap: int = HOST_CAPTURE_CAP, seed: int = SEED):
    """SELECTION_RULES['diversity'] over candidates carrying ``parent``, ``image``,
    ``capture`` and ``host``. Returns ``(kept, dropped)``."""
    kept, dropped_a = apply_cap(
        candidates, lambda c: (_short(c["parent"]), _short(c["image"])), pattern_cap,
        random.Random(f"{seed}|pattern"), f"more than {pattern_cap} cases share this parent->child pattern")
    kept, dropped_b = apply_cap(
        kept, lambda c: (c["capture"], c["host"]), host_cap,
        random.Random(f"{seed}|host-capture"), f"more than {host_cap} cases share this capture and host")
    return kept, dropped_a + dropped_b


def attack_onsets(onset_times: dict, dc_hosts=APT29_DOMAIN_CONTROLLERS, captures=APT29_CAPTURES) -> dict:
    """``{(capture, host): onset}`` with every domain controller set to its capture's
    earliest onset. ``onset_times`` maps ``(capture, host)`` to a resolved timestamp."""
    out = dict(onset_times)
    for capture in captures:
        times = [t for (c, _), t in onset_times.items() if c == capture]
        if times:
            for host in dc_hosts:
                out[(capture, host)] = min(times)
    return out


def allowed_span(capture_coverage, onset=None, margin=ONSET_MARGIN):
    """The span a benign window may occupy: the capture, ended by ``onset - margin``."""
    start, end = capture_coverage[0].floor("s"), capture_coverage[1].ceil("s")
    if onset is not None:
        end = min(end, (pd.Timestamp(onset) - margin).floor("s"))
    return start, end


def place_window(start, duration, span):
    """Shift a window of ``duration`` into ``span``; clip only if the span is shorter.

    Returns ``(start, end, shift, clipped)``; ``shift`` is how far the start moved.
    """
    lo, hi = span
    original = start
    if start < lo:
        start = lo
    if start + duration > hi:
        start = max(hi - duration, lo)
    end = start + duration
    clipped = []
    if end > hi:
        end, clipped = hi, ["end"]
    return start, end, start - original, clipped


def malicious_window(seed_ts, capture_coverage, pad=WINDOW_PAD):
    lo, hi = capture_coverage[0].floor("s"), capture_coverage[1].ceil("s")
    return max(seed_ts - pad, lo).floor("s"), min(seed_ts + pad, hi).ceil("s")


def match_windows(malicious: list[dict], benign: list[dict], seed: int = SEED) -> list[dict]:
    """SELECTION_RULES['window_matching'] in place; one pairing record per benign case.

    Each case carries ``_id``, ``_seed_ts`` and (benign) ``_span``; malicious cases carry
    ``window``. Benign case i takes malicious case i mod n (after a seeded shuffle).
    """
    if not malicious:
        raise ValueError("window matching needs at least one malicious case")
    partners = list(malicious)
    random.Random(seed).shuffle(partners)
    pairs = []
    for index, ben in enumerate(benign):
        mal = partners[index % len(partners)]
        m_start, m_end = pd.Timestamp(mal["window"]["start"]), pd.Timestamp(mal["window"]["end"])
        duration, offset = m_end - m_start, mal["_seed_ts"] - m_start
        seed_ts = ben["_seed_ts"]
        lo, hi = ben["_span"]
        if not lo <= seed_ts <= hi:
            raise ValueError(f"{ben['_id']}: seed lies outside its allowed span")
        start, end, shift, clipped = place_window(seed_ts - offset, duration, ben["_span"])
        if not start <= seed_ts <= end:
            raise ValueError(f"{ben['_id']}: seed falls outside its placed window")
        ben["window"] = {"start": _iso(start), "end": _iso(end)}
        ben["_paired_with"] = mal["_id"]
        ben["_clipped"] = clipped
        ben["_offset_shifted_hours"] = _hours(shift)
        pairs.append({"benign": ben["_id"], "malicious": mal["_id"], "duration_hours": _hours(duration),
                      "partner_seed_offset_hours": _hours(offset), "placed_hours": _hours(end - start),
                      "offset_shifted_hours": ben["_offset_shifted_hours"], "clipped": clipped})
    return pairs


def descendants(processes: pd.DataFrame, seed_row, window, cap: int = USEFUL_CAP) -> list[str]:
    """SELECTION_RULES['useful_refs']: refs of process creations descending from the seed."""
    procs = processes[processes["device"].astype(str) == str(seed_row["device"])]
    stamps = pd.to_datetime(procs["timestamp"], utc=True)
    procs = procs[(stamps >= pd.Timestamp(window["start"])) & (stamps <= pd.Timestamp(window["end"]))]
    children = defaultdict(list)
    for row in procs.itertuples(index=False):
        parent = _s(row.parent_process_guid)
        if parent:
            children[parent].append(row)
    found, frontier, seen = [], [_s(seed_row["process_guid"])], set()
    while frontier:
        guid = frontier.pop()
        if not guid or guid in seen:
            continue
        seen.add(guid)
        for child in children.get(guid, []):
            found.append(child)
            frontier.append(_s(child.process_guid))
    found.sort(key=lambda r: (pd.Timestamp(r.timestamp), str(r.event_id)))
    refs = [native_ref(r.source_ref) for r in found if r.event_id != seed_row["event_id"]]
    return list(dict.fromkeys(refs))[:cap]


def split_vm_benign(names: list[str], total: int = VM_BENIGN_PLANNED) -> dict:
    """SELECTION_RULES['benign_vm']: ``total`` split evenly over VMs, remainder to earlier names."""
    names = sorted(names)
    if not names:
        return {}
    base, extra = divmod(total, len(names))
    return {name: base + (1 if i < extra else 0) for i, name in enumerate(names)}


def sample_vm_benign(records: list[dict], count: int, seed: int = SEED,
                     min_gap=VM_MIN_SEED_GAP, admin_picks: int = VM_ADMIN_PICKS) -> list[dict]:
    """SELECTION_RULES['benign_vm'] over ``records`` (dicts with ``session``, ``host``,
    ``ts``, ``ref``, ``admin``). Returns the picks in draw order (possibly fewer than
    ``count`` when the rules cannot be met; the caller reports the shortfall)."""
    rng = random.Random(seed)
    groups: dict = defaultdict(list)
    for record in records:
        groups[(record["session"], record["host"])].append(record)
    for members in groups.values():
        members.sort(key=lambda r: (r["ts"], r["ref"]))
    keys = sorted(groups)
    rng.shuffle(keys)
    picks: list[dict] = []
    seen_sessions: set = set()
    seen_hosts: set = set()
    admin_done = 0
    while len(picks) < count:
        order = sorted(keys, key=lambda k: ((k[0] in seen_sessions) + (k[1] in seen_hosts), k[0] in seen_sessions))
        progressed = False
        for key in order:
            taken = [p["ts"] for p in picks if p["session"] == key[0]]
            eligible = [r for r in groups[key] if all(abs(r["ts"] - t) >= min_gap for t in taken)]
            if not eligible:
                continue
            admins = [r for r in eligible if r["admin"]]
            want_admin = admin_done < admin_picks and bool(admins)
            pick = rng.choice(admins if want_admin else eligible)
            admin_done += int(want_admin)
            picks.append(pick)
            seen_sessions.add(key[0])
            seen_hosts.add(key[1])
            progressed = True
            break
        if not progressed:
            break
    return picks


def validate_vm_labels(labels, session_files: list[str]) -> list[str]:
    """Problems with a VM's ``labels.json`` against its session files (empty = usable)."""
    if not isinstance(labels, dict) or labels.get("format") != "ath-vm-labels-v1":
        return ["labels.json must be an object with \"format\": \"ath-vm-labels-v1\""]
    sessions = labels.get("sessions")
    if not isinstance(sessions, dict):
        return ["labels.json needs a \"sessions\" object keyed by session file name"]
    problems = []
    for name in session_files:
        if name not in sessions:
            problems.append(f"session {name!r} is not declared in labels.json")
    for name, entry in sessions.items():
        if name not in session_files:
            problems.append(f"labels.json declares {name!r}, which is not a session file")
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("attack_activity"), bool):
            problems.append(f"session {name!r}: attack_activity must be true or false")
            continue
        attacks = entry.get("attacks", [])
        if not isinstance(attacks, list):
            problems.append(f"session {name!r}: attacks must be a list")
            continue
        if entry["attack_activity"] != bool(attacks):
            problems.append(f"session {name!r}: attack_activity is {entry['attack_activity']} but "
                            f"{len(attacks)} attack(s) are listed")
        for i, attack in enumerate(attacks):
            missing = [f for f in ("test_id", "technique", "host", "start", "end", "anchor_contains")
                       if not str((attack or {}).get(f, "")).strip()]
            if missing:
                problems.append(f"session {name!r} attack {i}: missing {missing}")
                continue
            start, end = _utc(attack["start"]), _utc(attack["end"])
            if start is None or end is None or start > end:
                problems.append(f"session {name!r} attack {i}: start/end must be UTC ISO times, start <= end")
    return problems


def _utc(value):
    try:
        stamp = pd.Timestamp(value)
    except (TypeError, ValueError):
        return None
    return None if stamp is pd.NaT or stamp.tzinfo is None else stamp.tz_convert("UTC")


def vm_source_id(name: str) -> str:
    return VM_PREFIX + re.sub(r"[^a-z0-9._-]", "-", name.lower()).strip("-")


def inventory_vm(external: Path) -> dict:
    """What the VM directory holds: per VM, its session files, labels and problems."""
    root = external / VM_DIR
    found = {}
    if not root.is_dir():
        return found
    for vm in sorted(p for p in root.iterdir() if p.is_dir()):
        sessions_dir = vm / "sessions"
        files = sorted(p.name for p in sessions_dir.glob("*.jsonl")) if sessions_dir.is_dir() else []
        labels_path = vm / "labels.json"
        labels, problems = None, []
        if not files:
            problems.append(f"{vm.name}: no sessions/*.jsonl recordings")
        if not labels_path.is_file():
            problems.append(f"{vm.name}: no labels.json beside sessions/ (the recorder's notes; format in VM_LAYOUT)")
        else:
            try:
                labels = json.loads(labels_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                problems.append(f"{vm.name}: labels.json is not valid JSON ({exc})")
            else:
                problems += [f"{vm.name}: {p}" for p in validate_vm_labels(labels, files)]
        found[vm.name] = {"source_id": vm_source_id(vm.name), "sessions_dir": sessions_dir,
                          "sessions": files, "labels": labels, "problems": problems}
    return found


def final_status(vm_inventory: dict) -> tuple[bool, list[str]]:
    """``(final, missing)``: a FINAL spec needs at least one VM with recordings and valid labels."""
    if not vm_inventory:
        return False, [f"no VM recordings: expected data/external/{VM_DIR}/<name>/sessions/*.jsonl "
                       "(docs/recording-benign-sysmon.md)",
                       "no labels.json for any VM: the recorder's notes in the format of VM_LAYOUT"]
    missing = [p for info in vm_inventory.values() for p in info["problems"]]
    return (not missing), missing


# -- APT29 ------------------------------------------------------------------------------------


def load_apt29(external: Path) -> dict:
    captures = {}
    for capture in APT29_CAPTURES:
        path = external / APT29_DIR / capture
        if not path.is_dir():
            continue
        telemetry, ingestion = load_source(KIND, path)
        captures[capture] = {"path": path.resolve(), "telemetry": telemetry, "ingestion": ingestion,
                             "coverage": coverage(telemetry),
                             "rows": {r.event_id: r for r in telemetry.processes.itertuples(index=False)}}
    return captures


def _resolve_one(capture, ref):
    item = resolve_refs([ref], capture["telemetry"])[ref]
    if item.status != RESOLVED or len(item.event_ids) != 1:
        return None
    return capture["rows"].get(item.event_ids[0])


def build_apt29_malicious(captures: dict):
    candidates, excluded = [], []
    for key, capture_name, host, ref, step, plan_techniques, technique in APT29_ANCHORS:
        capture = captures.get(capture_name)
        if capture is None:
            excluded.append({"id": key, "reason": f"capture {capture_name} not on disk"})
            continue
        row = _resolve_one(capture, ref)
        if row is None or str(row.device) != host:
            excluded.append({"id": key, "reason": "anchor ref does not resolve to one ingested record on its host"})
            continue
        candidates.append({"_id": key, "capture": capture_name, "host": host, "ref": ref, "row": row,
                           "parent": row.parent_process_name, "image": row.process_name,
                           "step": step, "plan_techniques": plan_techniques, "technique": technique})
    kept, dropped = diversity_select(candidates)
    excluded += [{"id": c["_id"], "reason": c["_excluded"], "capture": c["capture"], "host": c["host"],
                  "pattern": f"{_short(c['parent'])}->{_short(c['image'])}"} for c in dropped]
    cases = []
    for c in kept:
        capture = captures[c["capture"]]
        seed_ts = pd.Timestamp(c["row"].timestamp)
        start, end = malicious_window(seed_ts, capture["coverage"])
        window = {"start": _iso(start), "end": _iso(end)}
        useful = descendants(capture["telemetry"].processes, c["row"]._asdict(), window)
        cases.append({
            "_id": c["_id"], "_source": APT29_SOURCE, "_seed_ts": seed_ts,
            "_seed_image": str(c["row"].process_name), "_host": c["host"],
            "_rationale": (f"APT29 emulation-plan step {c['step']} ({c['plan_techniques']}); anchor {c['_id']} "
                           "from the OTRF notes, resolved to one ingested Sysmon process creation."),
            "_extra": {"plan_step": c["step"], "plan_techniques": c["plan_techniques"], "technique": c["technique"],
                       "parent_activity_solvable": None,
                       "parent_activity_solvable_note": "not recorded in the OTRF notes",
                       "pattern": f"{_short(c['parent'])}->{_short(c['image'])}"},
            "source": {"kind": KIND, "path": str(capture["path"])},
            "window": window, "devices": [c["host"]],
            "expected_decision": "malicious", "provenance": "emulated-testbed",
            "label_source": (f"OTRF Security-Datasets APT29 {c['capture']}: MITRE ATT&CK Evaluations APT29 "
                             f"emulation plan step {c['step']} ({c['plan_techniques']})"),
            "anchor_refs": [c["ref"]], "useful_refs": useful, "note": "",
            "platform": "windows", "provenance_class": "real", "quadrant": "windows-malicious",
            "source_id": APT29_SOURCE, "capture": c["capture"], "seed_type": seed_family(c["parent"]),
        })
    return cases, excluded


def resolve_onsets(captures: dict) -> tuple[dict, dict]:
    times, evidence = {}, {}
    for (capture_name, host), (ref, why) in APT29_ONSETS.items():
        capture = captures.get(capture_name)
        row = _resolve_one(capture, ref) if capture else None
        if row is None:
            raise ValueError(f"onset ref for {capture_name}/{host} does not resolve: {ref}")
        times[(capture_name, host)] = pd.Timestamp(row.timestamp)
        evidence[f"{capture_name}/{host}"] = {"ref": ref, "at": _iso(row.timestamp), "why": why}
    onsets = attack_onsets({k: v for k, v in times.items() if k[0] in captures},
                           captures=tuple(captures))
    for capture_name in captures:
        for host in APT29_DOMAIN_CONTROLLERS:
            if (capture_name, host) in onsets:
                evidence[f"{capture_name}/{host}"] = {"at": _iso(onsets[(capture_name, host)]),
                                                      "why": "domain controller: the capture's first attack activity"}
    return onsets, evidence


def build_apt29_benign(captures: dict, onsets: dict):
    cases, excluded = [], []
    for key, capture_name, host, ref in APT29_BENIGN_CANDIDATES:
        capture = captures.get(capture_name)
        if capture is None:
            excluded.append({"id": key, "reason": f"capture {capture_name} not on disk"})
            continue
        row = _resolve_one(capture, ref)
        if row is None or str(row.device) != host:
            excluded.append({"id": key, "reason": "candidate ref does not resolve to one ingested record on its host"})
            continue
        onset = onsets.get((capture_name, host))
        span = allowed_span(capture["coverage"], onset)
        seed_ts = pd.Timestamp(row.timestamp)
        if not span[0] <= seed_ts <= span[1]:
            excluded.append({"id": key, "capture": capture_name, "host": host,
                             "reason": (f"seed at {_iso(seed_ts)} is not before the host's attack onset "
                                        f"({_iso(onset)}) minus {int(ONSET_MARGIN.total_seconds() // 60)} min")})
            continue
        cases.append({
            "_id": key, "_source": APT29_SOURCE, "_seed_ts": seed_ts, "_span": span,
            "_seed_image": str(row.process_name), "_host": host,
            "_rationale": (f"Same-lab APT29 {capture_name} process creation on a host "
                           + ("no plan step names in this capture" if onset is None else
                              f"whose attack onset is {_iso(onset)}; the window ends by {_iso(span[1])}")),
            "_extra": {"onset": _iso(onset) if onset is not None else None, "span_end": _iso(span[1]),
                       "label_dependent_clipping": onset is not None},
            "source": {"kind": KIND, "path": str(capture["path"])},
            "devices": [host], "expected_decision": "benign", "provenance": "emulated-testbed",
            "label_source": (f"OTRF APT29 {capture_name}: no emulation-plan activity on this host "
                             + ("in this capture" if onset is None else "before the window's end (window clipped before the host's attack onset)")),
            "anchor_refs": [ref], "useful_refs": [], "note": "",
            "platform": "windows", "provenance_class": "real", "quadrant": "windows-benign",
            "source_id": APT29_SOURCE, "capture": capture_name, "seed_type": seed_family(row.parent_process_name),
        })
    return cases, excluded


# -- VM ---------------------------------------------------------------------------------------


def session_coverage(telemetry, session_of: dict) -> dict:
    """``{session file: (first, last)}`` over every table, by the ``file=`` token of each row."""
    frames = []
    for table in (telemetry.processes, telemetry.network, telemetry.logons):
        if len(table):
            frames.append(pd.DataFrame({
                "ts": pd.to_datetime(table["timestamp"], utc=True),
                "session": table["source_ref"].astype(str).str.extract(r"file=([0-9a-f]+)")[0].map(session_of)}))
    both = pd.concat(frames, ignore_index=True)
    return {f: (g["ts"].min(), g["ts"].max()) for f, g in both.groupby("session")}


def build_vm(inventory: dict, benign_split: dict):
    """VM malicious and benign cases, the shortfalls, and the per-source planned counts."""
    malicious, benign, notes, planned = [], [], [], {}
    for name, info in sorted(inventory.items()):
        source_id = info["source_id"]
        telemetry, _ = load_source(KIND, info["sessions_dir"])
        session_of = {file_token(f): f for f in info["sessions"]}
        procs = telemetry.processes.copy()
        procs["_ts"] = pd.to_datetime(procs["timestamp"], utc=True)
        procs["_session"] = procs["source_ref"].astype(str).str.extract(r"file=([0-9a-f]+)")[0].map(session_of)
        ordered_sessions = sorted(info["sessions"])
        capture_of = {f: f"session-{i}" for i, f in enumerate(ordered_sessions, 1)}
        cover = session_coverage(telemetry, session_of)
        sessions = info["labels"]["sessions"]
        # malicious: labelled Atomic tests, in start order
        attacks = sorted(((f, a) for f, e in sessions.items() for a in e.get("attacks", [])),
                         key=lambda fa: (_utc(fa[1]["start"]), fa[0]))[:VM_MALICIOUS_MAX]
        candidates = []
        for session, attack in attacks:
            host = str(attack["host"]).split(".", 1)[0].lower()
            lo, hi = _utc(attack["start"]), _utc(attack["end"])
            needle = str(attack["anchor_contains"]).lower()
            pool = procs[(procs["_session"] == session) & (procs["device"] == host)
                         & (procs["_ts"] >= lo) & (procs["_ts"] <= hi)]
            hits = pool[(pool["file_path"].astype(str).str.lower().str.contains(needle, regex=False))
                        | (pool["command_line"].astype(str).str.lower().str.contains(needle, regex=False))]
            if hits.empty:
                notes.append(f"{source_id}: attack {attack['test_id']} has no process creation matching "
                             f"{attack['anchor_contains']!r} on {host} in [start, end]")
                continue
            row = hits.sort_values(["_ts", "event_id"]).iloc[0]
            candidates.append({"_id": f"{source_id}:{attack['test_id']}", "capture": capture_of[session],
                               "host": host, "row": row, "parent": row["parent_process_name"],
                               "image": row["process_name"], "attack": attack, "session": session})
        kept, dropped = diversity_select(candidates)
        notes += [f"{c['_id']}: {c['_excluded']}" for c in dropped]
        for c in kept:
            seed_ts = pd.Timestamp(c["row"]["timestamp"])
            start, end = malicious_window(seed_ts, cover[c["session"]])
            window = {"start": _iso(start), "end": _iso(end)}
            malicious.append({
                "_id": c["_id"], "_source": source_id, "_seed_ts": seed_ts,
                "_seed_image": str(c["row"]["process_name"]), "_host": c["host"],
                "_rationale": f"Atomic test {c['attack']['test_id']} ({c['attack']['technique']}) listed in labels.json",
                "_extra": {"technique": c["attack"]["technique"], "test_id": c["attack"]["test_id"],
                           "pattern": f"{_short(c['parent'])}->{_short(c['image'])}"},
                "source": {"kind": KIND, "path": str(info["sessions_dir"].resolve())},
                "window": window, "devices": [c["host"]],
                "expected_decision": "malicious", "provenance": "emulated-testbed",
                "label_source": (f"Recorder's notes (labels.json): Atomic Red Team test {c['attack']['test_id']} "
                                 f"({c['attack']['technique']}) run in this session"),
                "anchor_refs": [native_ref(c["row"]["source_ref"])],
                "useful_refs": descendants(telemetry.processes, c["row"], window), "note": "",
                "platform": "windows", "provenance_class": "real", "quadrant": "windows-malicious",
                "source_id": source_id, "capture": c["capture"], "seed_type": seed_family(c["parent"]),
            })
        # benign: attack-free sessions only
        clean = {f for f, e in sessions.items() if e.get("attack_activity") is False}
        records = [{"session": r["_session"], "host": str(r["device"]), "ts": r["_ts"],
                    "ref": native_ref(r["source_ref"]), "row": r,
                    "admin": bool(_ADMIN_RE.search(f"{r['process_name']} {r['command_line']}"))}
                   for _, r in procs[procs["_session"].isin(clean)].iterrows()]
        want = benign_split.get(name, 0)
        picks = sample_vm_benign(records, want)
        if len(picks) < want:
            notes.append(f"{source_id}: the sampler found {len(picks)} of {want} benign seeds under the rules")
        for n, pick in enumerate(picks, 1):
            row = pick["row"]
            benign.append({
                "_id": f"{source_id}:benign-{n:02d}", "_source": source_id, "_seed_ts": pick["ts"],
                "_span": allowed_span(cover[pick["session"]]), "_seed_image": str(row["process_name"]),
                "_host": pick["host"],
                "_rationale": f"Sampled process creation in an attack-free session ({'admin-looking' if pick['admin'] else 'ordinary'})",
                "_extra": {"admin_looking": pick["admin"]},
                "source": {"kind": KIND, "path": str(info["sessions_dir"].resolve())},
                "devices": [pick["host"]], "expected_decision": "benign", "provenance": "real",
                "label_source": "no attack activity recorded in this session per the recorder's notes",
                "anchor_refs": [pick["ref"]], "useful_refs": [], "note": "",
                "platform": "windows", "provenance_class": "real", "quadrant": "windows-benign",
                "source_id": source_id, "capture": capture_of[pick["session"]],
                "seed_type": seed_family(row["parent_process_name"]),
            })
        planned[source_id] = {"malicious": sum(c["_source"] == source_id for c in malicious), "benign": want}
    return malicious, benign, notes, planned


# -- assembly ---------------------------------------------------------------------------------


def arms_with_pins() -> list[dict]:
    """ARMS with ``profile_sha256`` pinned from ``profile_for`` for the primary and baseline."""
    out = []
    for arm in ARMS:
        arm = dict(arm)
        if arm.get("role") in PINNED_ROLES:
            arm["profile_sha256"] = profile_for(arm["profile"]).sha256()
        out.append(arm)
    return out


def planned_counts(cases: list[dict], vm_planned: dict) -> dict:
    by_source = {APT29_SOURCE: {label: sum(c["source_id"] == APT29_SOURCE and c["expected_decision"] == label
                                           for c in cases) for label in ladder.LABELS}}
    by_source.update(vm_planned)
    return {"malicious": sum(s["malicious"] for s in by_source.values()),
            "benign": sum(s["benign"] for s in by_source.values()), "by_source": by_source}


def assemble(cases: list[dict], planned: dict, baselines: dict, final: bool, missing: list[str]):
    ordered = list(cases)
    random.Random(SEED).shuffle(ordered)
    key_of = {c["_id"]: f"c{i:02d}" for i, c in enumerate(ordered, 1)}
    spec_cases = []
    for case in ordered:
        spec_cases.append({"key": key_of[case["_id"]], **{k: v for k, v in case.items() if not k.startswith("_")}})
    total = planned["malicious"] + planned["benign"]
    spec = {
        "spec_version": SPEC_VERSION, "name": SPEC_NAME if final else f"{SPEC_NAME}-draft",
        "protocol": PROTOCOL, "seed_mode": "analyst", "final": final,
        "alias_identities": True, "normalise_label_words": True,
        "holdout_v2": {"arms": arms_with_pins(), "min_correct_gain": gain_threshold(total),
                       "planned_counts": planned,
                       "max_single_label_source_fraction": MAX_SINGLE_LABEL_SOURCE_FRACTION,
                       "replacement_rule": REPLACEMENT_RULE, "replacements": []},
        "baselines": baselines,
        "not_evaluated": NOT_EVALUATED, "limitations": LIMITATIONS,
        **({} if final else {"missing_for_final": missing}),
        "cases": spec_cases,
    }
    return spec, key_of


def manifest_cases(cases: list[dict], key_of: dict) -> list[dict]:
    rows = []
    for c in sorted(cases, key=lambda c: key_of[c["_id"]]):
        start, end = pd.Timestamp(c["window"]["start"]), pd.Timestamp(c["window"]["end"])
        rows.append({
            "key": key_of[c["_id"]], "id": c["_id"], "source_id": c["source_id"], "capture": c["capture"],
            "host": c["_host"], "expected_decision": c["expected_decision"], "quadrant": c["quadrant"],
            "seed_type": c["seed_type"], "seed_image": c["_seed_image"], "anchor_ref": c["anchor_refs"][0],
            "useful_refs": len(c["useful_refs"]), "window": c["window"], "window_hours": _hours(end - start),
            "seed_offset_hours": _hours(c["_seed_ts"] - start), "label_source": c["label_source"],
            "rationale": c["_rationale"], **c.get("_extra", {}),
            **({"paired_with": key_of[c["_paired_with"]], "clipped": c["_clipped"],
                "offset_shifted_hours": c["_offset_shifted_hours"]} if "_paired_with" in c else {}),
        })
    return rows


# -- post-build checks ------------------------------------------------------------------------


def scan_dataset_tokens(frames: dict, tokens=DATASET_TOKENS) -> dict:
    """``{token: {table.column: cells}}`` over every column of ``frames`` (name -> DataFrame),
    plus ``file_names`` for data-file names left in a provenance column. Pure."""
    found: dict = defaultdict(dict)
    for table, frame in frames.items():
        for column in frame.columns:
            values = frame[column].dropna().astype(str)
            if values.empty:
                continue
            lowered = values.str.lower()
            for token in tokens:
                hits = int(lowered.str.contains(token, regex=False).sum())
                if hits:
                    found[token][f"{table}.{column}"] = found[token].get(f"{table}.{column}", 0) + hits
            names = int(values.str.contains(_FILE_NAME_RE).sum()) if column in PROVENANCE_COLUMNS else 0
            if names:
                found["file_names"][f"{table}.{column}"] = found["file_names"].get(f"{table}.{column}", 0) + names
    return {k: dict(sorted(v.items())) for k, v in sorted(found.items())}


def label_separation(rows: list[dict], field: str) -> dict:
    """Per source, how ``field`` (events, window hours) is spread per label, and whether a
    single threshold on it would separate the labels. Pure; ``rows`` carry ``source_id``,
    ``expected_decision`` and ``field``."""
    out = {}
    for source in sorted({r["source_id"] for r in rows}):
        values = {label: sorted(r[field] for r in rows if r["source_id"] == source
                                and r["expected_decision"] == label) for label in ladder.LABELS}
        stats = {label: ({"min": v[0], "median": v[len(v) // 2], "max": v[-1], "n": len(v)} if v else None)
                 for label, v in values.items()}
        both = all(values.values())
        separable = both and (max(values["benign"]) < min(values["malicious"])
                              or max(values["malicious"]) < min(values["benign"]))
        out[source] = {**stats, "one_threshold_separates_labels": bool(separable) if both else None}
    return out


def shared_slices(entries: list[dict]) -> list[list[str]]:
    """Groups of case keys whose sealed telemetry is identical (same ``telemetry_sha256``)."""
    groups = defaultdict(list)
    for entry in entries:
        groups[entry["telemetry_sha256"]].append(entry["key"])
    return sorted(sorted(keys) for keys in groups.values() if len(keys) > 1)


def _merge(total: dict, part: dict):
    for token, columns in part.items():
        for column, n in columns.items():
            total.setdefault(token, {})[column] = total.setdefault(token, {}).get(column, 0) + n


def suspect_aliases(groups: dict) -> list[dict]:
    """Aliased names that cannot be real host or user names: all digits, or shorter than 3
    characters. Aliasing one rewrites every standalone occurrence in a case (an IP's first
    octet, a version number), so a build with any must be fixed at the loader, not shipped."""
    return [{"source_id": group, "name": name, "alias": alias}
            for group, mapping in sorted(groups.items()) for name, alias in sorted(mapping.items())
            if name.isdigit() or len(name) < 3]


def post_build_checks(bundle_dir: Path, bundle: dict) -> dict:
    from ath.telemetry.loader import load_telemetry

    aliases = json.loads((bundle_dir / "ALIASES.json").read_text(encoding="utf-8"))
    originals = sorted({name for group in aliases["groups"].values() for name in group}, key=str.lower)
    pattern = re.compile("|".join(rf"(?<![A-Za-z0-9_-]){re.escape(n)}(?![A-Za-z0-9_-])" for n in originals),
                         re.IGNORECASE) if originals else None
    per_case, totals, source_ref_names = {}, {}, defaultdict(int)
    for entry in bundle["cases"]:
        telemetry = load_telemetry(bundle_dir / "cases" / entry["key"])
        frames = {"process": telemetry.processes, "network": telemetry.network, "logon": telemetry.logons}
        found = scan_dataset_tokens(frames)
        if found:
            per_case[entry["key"]] = found
            _merge(totals, found)
        if pattern is not None:
            for frame in frames.values():
                for ref in frame["source_ref"].dropna().astype(str):
                    for match in pattern.finditer(ref):
                        source_ref_names[match.group(0).lower()] += 1
    words = bundle.get("label_word_normalisation")
    label_words = None if words is None else {
        "words": words["words"], "words_sha256": words["words_sha256"], "tokens": words["tokens"],
        "counts_by_case": words["counts"], "totals": words["totals"], "baseline_counts": words["baseline_counts"],
        "residue": {key: rows for key, rows in words["residue"].items() if rows},
        "baseline_residue": words["baseline_residue"],
        "leak_lint_before": words["leak_lint_before"], "leak_lint_after": words["leak_lint_after"]}
    return {"suspect_aliases": suspect_aliases(aliases["groups"]),
            "label_words": label_words,
            "dataset_tokens": {"tokens": list(DATASET_TOKENS), "totals_by_column": totals, "by_case": per_case,
                               "note": "every column is scanned, source_ref and source included, because "
                                       "get_events returns every non-empty column to the model"},
            "native_names_in_source_ref": {"occurrences_by_name": dict(sorted(source_ref_names.items())),
                                           "note": "source_ref is not aliased (refs resolve against it); it is not rendered into model prompts (pinned by tests/test_operational_v8.py::test_provenance_columns_never_reach_the_model), so this counts provenance data kept in bundle files, not model-visible text"},
            "alias_residue": bundle.get("identity_aliasing", {}).get("residue"),
            "leak_lint_after_aliasing": bundle.get("identity_aliasing", {}).get("leak_lint_after"),
            "holdout_v2_leak_lint": {k: v for k, v in bundle[ladder.DESIGN_KEY]["leak_lint"].items()
                                     if k != "identifying_tokens"}
                                    | {"identifying_tokens": len(bundle[ladder.DESIGN_KEY]["leak_lint"]["identifying_tokens"])}}


# -- main -------------------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--data-external", type=Path, default=DEFAULT_EXTERNAL)
    parser.add_argument("--no-build", action="store_true", help="write the spec and manifest only")
    parser.add_argument("--build", type=int, default=1,
                        help="build number: N > 1 writes bundle-<draft|final>-N and suffixes the spec and manifest with -N")
    args = parser.parse_args(argv)
    if args.build < 1:
        parser.error("--build must be at least 1")
    external, out = args.data_external, args.out

    vm_inventory = inventory_vm(external)
    final, missing = final_status(vm_inventory)
    tag = ("" if final else ".DRAFT") + (f"-{args.build}" if args.build > 1 else "")
    bundle_dir = out / f"bundle-{'final' if final else 'draft'}-{args.build}"
    if not args.no_build and bundle_dir.exists():
        parser.error(f"{bundle_dir} exists; a bundle is never overwritten")
    out.mkdir(parents=True, exist_ok=True)

    captures = load_apt29(external)
    if not captures:
        parser.error(f"no APT29 capture under {external / APT29_DIR}")
    malicious, excluded_mal = build_apt29_malicious(captures)
    onsets, onset_evidence = resolve_onsets(captures)
    benign, excluded_ben = build_apt29_benign(captures, onsets)
    vm_notes, vm_planned = [], {}
    if final:
        split = split_vm_benign(list(vm_inventory))
        vm_mal, vm_ben, vm_notes, vm_planned = build_vm(vm_inventory, split)
        malicious += vm_mal
        benign += vm_ben
    pairs = match_windows(malicious, benign)
    cases = malicious + benign
    planned = planned_counts(cases, vm_planned)
    baselines = {APT29_SOURCE: {"kind": KIND, "paths": [str(captures[c]["path"]) for c in sorted(captures)]}}
    for info in vm_inventory.values() if final else ():
        baselines[info["source_id"]] = {"kind": KIND, "paths": [str(info["sessions_dir"].resolve())]}
    spec, key_of = assemble(cases, planned, baselines, final, missing)
    confounding = ladder.source_confounding(spec["cases"])

    spec_path = out / f"spec-holdout-v2{tag}.json"
    if args.build > 1 and spec_path.exists():
        parser.error(f"{spec_path} exists; build {args.build} never overwrites an earlier spec")
    spec_path.write_text(json.dumps(spec, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest = {
        "protocol": PROTOCOL, "final": final, "seed": SEED, "seed_mode": "analyst",
        **({} if final else {"missing_for_final": missing,
                             "draft_note": "DRAFT: proves the pipeline on APT29 only. Never freeze or run it."}),
        "spec": spec_path.name, "selection_rules": SELECTION_RULES, "limitations": LIMITATIONS,
        "not_evaluated": NOT_EVALUATED, "excluded": {"datasets": EXCLUDED,
                                                     "apt29_malicious": excluded_mal, "apt29_benign": excluded_ben},
        "arms": spec["holdout_v2"]["arms"], "min_correct_gain": spec["holdout_v2"]["min_correct_gain"],
        "planned_counts": planned, "max_single_label_source_fraction": MAX_SINGLE_LABEL_SOURCE_FRACTION,
        "source_confounding": confounding,
        "apt29": {"captures": {c: {"coverage": [_iso(v["coverage"][0]), _iso(v["coverage"][1])],
                                   "ingestion": v["ingestion"]} for c, v in sorted(captures.items())},
                  "attack_onsets": onset_evidence, "onset_margin_minutes": ONSET_MARGIN.total_seconds() / 60,
                  "domain_controllers": list(APT29_DOMAIN_CONTROLLERS)},
        "vm": {"inventory": {n: {"source_id": i["source_id"], "sessions": i["sessions"], "problems": i["problems"]}
                             for n, i in vm_inventory.items()}, "notes": vm_notes, "layout": VM_LAYOUT},
        "window_pairs": [{**p, "benign": key_of[p["benign"]], "malicious": key_of[p["malicious"]]} for p in pairs],
        "cases": manifest_cases(cases, key_of),
    }
    if not args.no_build:
        from ath.evaluation.real_cases import build_bundle

        bundle = build_bundle(spec_path, bundle_dir)
        statuses = defaultdict(int)
        for entry in bundle["cases"]:
            statuses[entry["status"]] += 1
        events = {e["key"]: e["events"] for e in bundle["cases"]}
        for row in manifest["cases"]:
            row["events"] = events[row["key"]]
        manifest["bundle"] = {"dir": bundle_dir.name, "bundle_sha256": bundle["bundle_sha256"],
                              "spec_sha256": bundle["spec_sha256"], "statuses": dict(statuses),
                              "baselines": bundle.get("baselines"),
                              "planned_counts_check": bundle[ladder.DESIGN_KEY]["planned_counts_check"],
                              "source_confounding": bundle[ladder.DESIGN_KEY]["source_confounding"],
                              "aliases": bundle.get("identity_aliasing", {}).get("aliases")}
        manifest["leak_checks"] = post_build_checks(bundle_dir, bundle)
        manifest["shortcut_checks"] = {
            "events_by_label": label_separation(manifest["cases"], "events"),
            "window_hours_by_label": label_separation(manifest["cases"], "window_hours"),
            "identical_slices": shared_slices(bundle["cases"]),
            "note": ("Reported, not enforced. A field whose single threshold separates the labels within a "
                     "source is a shortcut a model could use instead of investigating."),
        }
    manifest_path = out / f"HOLDOUT-V2-MANIFEST{tag}.json"
    manifest_path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"final": final, "spec": str(spec_path), "manifest": str(manifest_path),
                      "cases": len(spec["cases"]), "planned": planned, "missing_for_final": missing,
                      **({"bundle_sha256": manifest["bundle"]["bundle_sha256"],
                          "statuses": manifest["bundle"]["statuses"]} if "bundle" in manifest else {})}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
