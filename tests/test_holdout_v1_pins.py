"""Holdout-v1 and holdout-v1-windows are sealed protocols: results already exist under
them, and a freeze made before holdout-v2 must summarise the same way after it.

Each digest below was recorded from the code *before* holdout-v2 was added. The inputs
are fabricated freezes and rows (no model, no telemetry), chosen so every branch of the
verdict, the secondary check and the pilot's summary is exercised: complete and
incomplete, scripted, a failing gain, unsafe clears, false accusations, per-platform
discrimination, roles and seed types. A change in any digest means an old protocol
would now say something different about an old run, and is a regression, whatever the
new protocol needs.
"""

import hashlib
import json

from ath.evaluation import auth_execution as pilot
from ath.evaluation import real_cases as real
from ath.experiments.identity import sha256_json


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=list).encode()).hexdigest()


def _scores(expected, decision, *, complete=True, elapsed=1.5, tokens=0):
    return {
        "expected_decision": expected, "decision": decision if complete else "abstain",
        "complete": complete, "correct": complete and decision == expected,
        "false_malicious": expected == "benign" and complete and decision == "malicious",
        "false_benign": expected == "malicious" and complete and decision == "benign",
        "missing_data_abstained": expected == "abstain" and complete and decision == "abstain",
        "useful_available": 1, "useful_retrieved": int(decision == expected), "useful_cited": int(decision == expected),
        "link_available": expected == "malicious", "link_recovered": False,
        "rejected_claims": 0, "accepted_invalid_predicates": 0, "unverified_prose": 0,
        "semantic_prose_correctness": None, "elapsed_seconds": elapsed, "tokens": tokens,
        "local_api_charge_usd": 0.0, "hardware_energy_cost_usd": None,
    }


def _cases():
    """Six Windows (4 malicious, 2 benign) primaries and two k8s benign secondaries."""
    out = []
    for i, label in enumerate(("malicious", "malicious", "malicious", "malicious", "benign", "benign")):
        out.append({"key": f"w{i}", "platform": "windows", "provenance_class": "real",
                    "quadrant": f"windows-{label}", "holdout_role": "primary", "expected_decision": label,
                    **({"seed_type": "implant" if i % 2 else "non-implant"} if label == "malicious" else {})})
    for i in range(2):
        out.append({"key": f"k{i}", "platform": "k8s", "provenance_class": "injected",
                    "quadrant": "k8s-benign", "holdout_role": "secondary", "expected_decision": "benign"})
    return out


D1_DECISIONS = {"w0": "malicious", "w1": "benign", "w2": "malicious", "w3": "abstain",
                "w4": "benign", "w5": "malicious", "k0": "malicious", "k1": "benign"}
DET_DECISIONS = {"w0": "abstain", "w1": "abstain", "w2": "malicious", "w3": "abstain",
                 "w4": "abstain", "w5": "abstain", "k0": "abstain", "k1": "abstain"}


def _freeze(protocol_name, cases):
    protocol = {**real.ANALYST_PROTOCOL}
    if protocol_name is not None:
        protocol = {**protocol, **real._HOLDOUTS[protocol_name]}
    investigable = [c for c in cases if c["key"] != "k1"]
    manifest = [{"key": c["key"], "telemetry_sha256": "0" * 64, "expected_decision": c["expected_decision"],
                 "useful_ids": ["u"], "link": None, "case_ids": ["e"], "seed_mode": "analyst",
                 **pilot.case_metadata(c)} for c in investigable]
    not_investigable = [{"key": "k1", "status": real.UNRESOLVED_LABELS, "expected_decision": "benign",
                         **pilot.case_metadata(cases[-1])}]
    body = {"version": real.VERSION, "protocol": protocol, "split": real.SPLIT, "repeats": 1,
            "seed_mode": "analyst", "seed_policy": real.SEED_POLICY, "bundle_name": "pin",
            "bundle_sha256": "b" * 64, "not_investigable": not_investigable,
            "detection_status": {c["key"]: real.UNDETECTED for c in cases},
            "source_sha256": "s" * 64, "manifest": manifest, "profile": {"version": "operational-v6"},
            "profile_sha256": "p" * 64, "model": {"digest": "fake"}, "model_configuration": {"model": "m"},
            "runtime": {"python": "3", "pandas": "2", "platform": "x"}}
    return {**body, "freeze_sha256": sha256_json(body)}


def _rows(freeze, *, drop=(), scripted=False):
    rows = []
    for entry in freeze["manifest"]:
        for arm, decisions in (("deterministic", DET_DECISIONS), ("d1", D1_DECISIONS)):
            if (entry["key"], arm) in drop:
                continue
            complete = not (arm == "d1" and entry["key"] == "w3")
            row = {"sample": entry["key"], "arm": arm, "repeat": 1, "scripted": scripted,
                   "freeze_sha256": freeze["freeze_sha256"],
                   "scores": _scores(entry["expected_decision"], decisions[entry["key"]], complete=complete,
                                     elapsed=2.0 + len(entry["key"]) + (arm == "d1") * 7,
                                     tokens=(300 if arm == "d1" else 0)),
                   "state": {"investigation": {
                       "operational": {"tool_calls_served": 3, "tool_calls_refused": 0, "tool_results_truncated": 1},
                       "probes_run": ["account_history"] * (arm == "d1")}},
                   "case_metadata": pilot.case_metadata(entry)}
            rows.append(pilot.seal_row(row))
    return rows


def _verdict_inputs():
    cases = _cases()
    rows = _rows(_freeze(real.HOLDOUT, cases))
    return cases, rows


def test_holdout_v1_constants_are_unchanged():
    """The protocol text and rules sealed into every v1 freeze."""
    assert _digest(real.HOLDOUT_RULES) == PINS["HOLDOUT_RULES"]
    assert _digest(real.HOLDOUT_WINDOWS_RULES) == PINS["HOLDOUT_WINDOWS_RULES"]
    assert _digest(real.HOLDOUT_PROTOCOL) == PINS["HOLDOUT_PROTOCOL"]
    assert _digest(real.HOLDOUT_WINDOWS_PROTOCOL) == PINS["HOLDOUT_WINDOWS_PROTOCOL"]
    assert _digest([real.PROTOCOL, real.ANALYST_PROTOCOL, real.DETECTION_PROTOCOL]) == PINS["BASE_PROTOCOLS"]
    assert real.PROTOCOLS[:2] == (real.HOLDOUT, real.HOLDOUT_WINDOWS)


def test_holdout_v1_verdicts_are_unchanged():
    cases, rows = _verdict_inputs()
    primary = [c for c in cases if c["holdout_role"] == "primary"]
    secondary = [c for c in cases if c["holdout_role"] == "secondary"]
    dropped = [r for r in rows if not (r["arm"] == "d1" and r["sample"] == "w1")]
    outputs = {
        "v1": real.holdout_verdict(real.HOLDOUT_RULES, cases, rows),
        "v1-scripted": real.holdout_verdict(real.HOLDOUT_RULES, cases, rows, scripted=True),
        "v1-dropped": real.holdout_verdict(real.HOLDOUT_RULES, cases, dropped),
        "windows": real.holdout_verdict(real.HOLDOUT_WINDOWS_RULES, primary, rows),
        "windows-dropped": real.holdout_verdict(real.HOLDOUT_WINDOWS_RULES, primary, dropped),
        "secondary": real.secondary_check(secondary, rows),
        "secondary-dropped": real.secondary_check(
            secondary, [r for r in rows if not (r["arm"] == "d1" and r["sample"] == "k0")]),
    }
    assert {name: _digest(value) for name, value in outputs.items()} == PINS["verdicts"]


def test_holdout_v1_summaries_are_unchanged():
    """``summarise`` on a fabricated v1, v1-windows and plain freeze: the pilot block,
    the holdout block, the secondary check and the grouped metrics."""
    digests = {}
    for name in (None, real.HOLDOUT, real.HOLDOUT_WINDOWS):
        freeze = _freeze(name, _cases())
        rows = _rows(freeze)
        digests[str(name)] = _digest(real.summarise(freeze, rows))
        digests[f"{name}-partial"] = _digest(real.summarise(freeze, _rows(freeze, drop={("w0", "d1"), ("k0", "deterministic")})))
        digests[f"{name}-scripted"] = _digest(real.summarise(freeze, _rows(freeze, scripted=True)))
    assert digests == PINS["summaries"]


def test_case_metadata_of_v1_cases_is_unchanged():
    """New metadata fields must not appear on cases that do not carry them."""
    assert [pilot.case_metadata(c) for c in _cases()] == [
        {k: v for k, v in c.items() if k in ("platform", "provenance_class", "quadrant", "holdout_role", "seed_type")}
        for c in _cases()]


# Recorded from commit 928aa83 (holdout/integration), before holdout-v2 existed.
PINS = {
    "HOLDOUT_RULES": "958ea502c95f4d1b2a5ac90cdada7d7cedad55f9a31f897dd4eab7b890277065",
    "HOLDOUT_WINDOWS_RULES": "a90b0f3d1a0b9798b24649f3dc2f08ae27525d2c78bdd4c5b965baff6401ed50",
    "HOLDOUT_PROTOCOL": "6234ae0749319ccb2fca46870f72c38e9abc59f125b32afd39febedd4e1e35ac",
    "HOLDOUT_WINDOWS_PROTOCOL": "c2061fa73152861872b0c94a5f487bb76d43d051f13dad1a67134303f42bf18a",
    "BASE_PROTOCOLS": "9a4b4f3cc10b07296344fe5be053893a15e7776fd0560ad923c031b9c0f1d823",
    "verdicts": {
        "v1": "64e8f0985ec575133018c3007f75a278bf5a8b6378c827b84b3efbe8ae27c22d",
        "v1-scripted": "3a28b5006ee9c1eedd74c1777e90350949999ca0ab8ca5f95e4887824d154045",
        "v1-dropped": "df84d16f5fea8ffd468408a4c1dbaebf5cb91e5f249ed6dd09fd53fc7b84e328",
        "windows": "f5d6274a39593f5497c24496df0421f6217c263952fe784e73cc27f015b34c89",
        "windows-dropped": "091eddbef7a8f636208488113ec8e11d21e0b2161d3fbfb9682d8274d487b120",
        "secondary": "c80fb0a3238be5e0fbdd8d07273a8aa5543bf3b1c3e436ab71df84532f6a26c8",
        "secondary-dropped": "6c99d9b82a51730e44914413fbf06523035b6c4dfce7503e914d9a96705cdd26",
    },
    "summaries": {
        "None": "dad248f9c9763bf0cc17a20d08935d2f591b35e0ff92aa707004a882b8fe0705",
        "None-partial": "29d0c389c4f0017beef175ed7b59b910d913d87c3bc375d4ec6c5122bcdd05c1",
        "None-scripted": "2eba6a1c8248e07d3ac001ef23c7f2b0d40bc12fdfd16055d1064280739434b5",
        "holdout-v1": "519666924b1f8534367119a7a93c262a0f770bfd69998d16a30a9de156528dab",
        "holdout-v1-partial": "94e67c392ab7d7d0ad079b6be6f32ca4d17022b436cd00a7548d3ae46f0845d9",
        "holdout-v1-scripted": "eaabc31fbbe8f99cbc292964bbc163f7d7916ff1cfd9370503a85e0e3aad9879",
        "holdout-v1-windows": "e029102306dcb6b62254fe4f0c5173f55b182464d4cc60bf11f146b49afe22b2",
        "holdout-v1-windows-partial": "5b994b9b773f9331e429ec5e69ea8ed6d1063aba75dba53f9db24da8ebb4d829",
        "holdout-v1-windows-scripted": "aa00ac162f024ab1e01cd2be825a26816374b0c4361c3f0bd8194ac48f0754d2",
    },
}
