r"""``"normalise_label_words": true``: declared label words rewritten at build.

A lab that names a directory ``C:\ProgramData\victim\`` or a file ``payload.exe`` writes
the label into the telemetry the model reads. The builder can rewrite a declared, generic
word list -- the same list the holdout-v1 injected-record lint uses -- to stable neutral
tokens, in every case of every source. What must hold:

* whole words only: ``victim`` in ``\victim\``, ``victim.dll`` and ``victim-01`` is a
  word; in ``victimization`` it is not, and ``c2`` is not a word inside ``c2c``;
* identifiers are untouched: ``source_ref``, ``event_id`` and GUIDs keep the native text,
  so refs resolve on the normalised slice to the same event ids;
* the word list, its sha256 and per-word counts are sealed in ``BUNDLE.json`` and repeated
  in ``CASE.json``; the residue (every lint word left anywhere) is recorded;
* without the flag nothing changes (the pinned holdout-v1 bundle digest is held by
  ``tests/test_estate_baseline.py::test_holdout_v1_bundle_and_prepared_environments_are_unchanged``);
* the word list is one declaration, shared with the lint.

Records are invented (hosts ``victim-01``, ``ws-02``, ``pc-01``, ``pc-02``; users
``jdoe``, ``asmith``; domains ``example.test``, ``other.test``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from ath.evaluation import leak_lint as lint
from ath.evaluation import real_cases as real
from ath.evaluation.external_labels import resolve_refs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import holdout_scenarios  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PAYLOAD = "C:\\ProgramData\\victim\\Payload.exe"
VICTIM = lint.label_word_token("victim")
TOKEN = {w: lint.label_word_token(w) for w in lint.NORMALISED_LABEL_WORDS}


def _process(host, domain, user, record, image, minute, command=None):
    return {"Hostname": f"{host}.{domain}", "Channel": SYSMON, "EventID": 1, "RecordNumber": record,
            "UtcTime": f"2021-03-04 05:{minute:02d}:00.000", "Image": image,
            "CommandLine": command if command is not None else f"\"{image}\" --user {user}",
            "ProcessGuid": f"{{0000{record:04d}-0000-0000-0000-000000000000}}", "ProcessId": str(record),
            "ParentImage": "C:\\Windows\\explorer.exe", "User": f"CORP\\{user}", "Company": "-"}


def _capture(directory, hosts, domain, user, image, command):
    records, number = [], 0
    for host in hosts:
        for common in ("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\cmd.exe"):
            number += 1
            records.append(_process(host, domain, user, number, common, number))
    records.append(_process(hosts[0], domain, user, 99, image, 59, command))
    directory.mkdir(parents=True)
    (directory / "capture.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


@pytest.fixture(scope="module")
def two_sources(tmp_path_factory):
    root = tmp_path_factory.mktemp("labelwords")
    # Source a: the label word sits in a host name, a directory, a file name and a command line,
    # next to words that merely contain it or look like it.
    _capture(root / "a", ("victim-01", "ws-02"), "example.test", "jdoe", PAYLOAD,
             f"\"{PAYLOAD}\" --c2 10.0.0.5 --out C:\\victimization\\c2c.log victim.dll /test")
    # Source b: the same word in a different source gets the same token.
    _capture(root / "b", ("pc-01", "pc-02"), "other.test", "asmith", "C:\\Tools\\VICTIM\\agent.exe",
             "\"C:\\Tools\\VICTIM\\agent.exe\" --mode benign")
    return root


def _case(key, path, host, source_id, decision):
    return {"key": key, "source": {"kind": "winevent-flat", "path": path}, "devices": [host],
            "expected_decision": decision, "provenance": "synthetic", "label_source": "test fixture",
            "anchor_refs": [f"host={host};channel=sysmon;record=99"], "source_id": source_id,
            "baseline_source": [path]}


def _spec(root, name, *, normalise=True, alias=False):
    spec = {"spec_version": real.SPEC_VERSION, "name": name, "seed_mode": real.ANALYST,
            "cases": [_case("a1", "a", "victim-01", "lab-a", "malicious"),
                      _case("b1", "b", "pc-01", "lab-b", "benign")]}
    if alias:
        spec["alias_identities"] = True
    if normalise is not None:
        spec["normalise_label_words"] = normalise
    path = root / f"{name}.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def built(two_sources):
    bundle_dir = two_sources / "normalised"
    return {"dir": bundle_dir, "bundle": real.build_bundle(_spec(two_sources, "normalised"), bundle_dir)}


def _cases(bundle_dir):
    return {c.key: c for c in real.real_cases(bundle_dir)}


def _anchor(case):
    return case.telemetry.processes.set_index("event_id").loc[case.anchor_ids[0]]


# -- whole words ------------------------------------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("C:\\ProgramData\\victim\\a.exe", f"C:\\ProgramData\\{VICTIM}\\a.exe"),
    ("victim.dll", f"{VICTIM}.dll"),
    ("VICTIM", VICTIM),
    ("victim-dc", f"{VICTIM}-dc"),
    ("victim_share", f"{VICTIM}_share"),
    ("/home/x/victim/y", f"/home/x/{VICTIM}/y"),
    ("\"victim\",", f"\"{VICTIM}\","),
    ("--c2 host", f"--{TOKEN['c2']} host"),
    ("compromised and compromise", f"{TOKEN['compromised']} and {TOKEN['compromise']}"),
    ("red-team", TOKEN["red-team"]),
])
def test_whole_words_are_rewritten(text, expected):
    assert lint.label_word_rewriter()(text) == expected


@pytest.mark.parametrize("text", [
    "victimization", "victims", "c2c", "0xc2", "c2a", "hacker", "exploitguard", "payloads",
    "attacks", "e2e.test", "test-lb-rolling", "pytest", "Windows Defender Advanced Threat Protection",
])
def test_words_inside_other_words_and_not_normalised_words_are_left(text):
    assert lint.label_word_rewriter()(text) == text


def test_tokens_are_stable_distinct_and_carry_no_label_word():
    tokens = [lint.label_word_token(w) for w in lint.NORMALISED_LABEL_WORDS]
    assert len(set(tokens)) == len(tokens)
    assert lint.label_word_token("Victim") == lint.label_word_token("victim") == "word-1bdd"
    assert all(lint.label_word_rewriter()(t) == t for t in tokens)
    assert lint.label_word_counts_in_text(tokens) == {}


# -- the built bundle -------------------------------------------------------------------


def test_label_words_are_rewritten_in_model_visible_columns(built):
    cases = _cases(built["dir"])
    row = _anchor(cases["a1"])
    assert row["file_path"] == f"C:\\ProgramData\\{VICTIM}\\{TOKEN['payload']}.exe"
    assert row["process_name"].lower() == f"{TOKEN['payload']}.exe"
    assert row["device"] == f"{VICTIM}-01"
    command = row["command_line"]
    assert f"--{TOKEN['c2']} 10.0.0.5" in command and f"{VICTIM}.dll" in command
    assert "C:\\victimization\\c2c.log" in command and "/test" in command  # not words, or not normalised
    # The same word in another source gets the same token.
    other = _anchor(cases["b1"])
    assert other["file_path"] == f"C:\\Tools\\{VICTIM}\\agent.exe" and TOKEN["benign"] in other["command_line"]


def test_identifiers_are_untouched_and_refs_still_resolve(built):
    for entry in built["bundle"]["cases"]:
        assert entry["status"] == real.INVESTIGABLE and len(entry["anchor_ids"]) == 1
    cases = _cases(built["dir"])
    for key, host in (("a1", "victim-01"), ("b1", "pc-01")):
        case = cases[key]
        ref = f"host={host};channel=sysmon;record=99"
        resolved = resolve_refs([ref], case.telemetry)[ref]
        assert list(resolved.event_ids) == list(case.anchor_ids)
    row = _anchor(cases["a1"])
    assert row["source_ref"].startswith("host=victim-01;channel=sysmon;record=99")
    assert row.name == cases["a1"].anchor_ids[0] and row["process_guid"].startswith("sysmon:")


def test_the_baseline_uses_the_same_tokens(built):
    case = _cases(built["dir"])["a1"]
    env = real.prepare(case)[2]
    reach = env.path_reach(_anchor(case)["file_path"])
    assert reach is not None and reach.render() == "seen on 1 of 2 hosts"
    text = json.dumps(case.baseline).lower()
    assert "victim" not in text and "payload" not in text
    record = built["bundle"]["label_word_normalisation"]
    assert record["baseline_counts"]["lab-a"] == {"payload": 1, "victim": 2}
    assert record["baseline_residue"] == {"lab-a": {}, "lab-b": {}}


def test_word_list_and_counts_are_sealed_in_bundle_and_case(built):
    bundle = real.read_bundle(built["dir"])
    record = bundle["label_word_normalisation"]
    assert record["words"] == list(lint.NORMALISED_LABEL_WORDS)
    assert record["words_sha256"] == lint.label_words_sha256(lint.NORMALISED_LABEL_WORDS)
    assert record["not_normalised"] == lint.LABEL_WORDS_NOT_NORMALISED
    # a1 slices victim-01's three rows: the device on each (3), the anchor's path (1) and
    # command line (2) for "victim"; path, image name and command line for "payload".
    assert record["counts"]["a1"] == {"c2": 1, "payload": 3, "victim": 6}
    assert record["counts"]["b1"] == {"benign": 1, "victim": 2}
    assert record["totals"] == {"benign": 1, "c2": 1, "payload": 3, "victim": 8}
    for entry in bundle["cases"]:
        per_case = entry["label_word_normalisation"]
        assert per_case["words_sha256"] == record["words_sha256"]
        assert per_case["counts"] == record["counts"][entry["key"]]
        on_disk = json.loads((built["dir"] / "cases" / entry["key"] / "CASE.json").read_text(encoding="utf-8"))
        assert on_disk["label_word_normalisation"] == per_case
    # Sealed: a changed count is refused.
    path = built["dir"] / "BUNDLE.json"
    original = path.read_bytes()
    try:
        tampered = json.loads(original)
        tampered["label_word_normalisation"]["counts"]["a1"]["victim"] = 0
        path.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(ValueError):
            real.read_bundle(built["dir"])
    finally:
        path.write_bytes(original)


def test_residue_lists_what_is_left_anywhere(built):
    """source_ref keeps the native host name; "test" is linted, never rewritten."""
    residue = {(r["word"], r["table"], r["column"]): r["occurrences"]
               for r in built["bundle"]["label_word_normalisation"]["residue"]["a1"]}
    assert residue[("victim", "process", "source_ref")] == 3
    assert residue[("test", "process", "command_line")] == 1
    assert not any(column in ("file_path", "process_name", "device") for _, _, column in residue)
    assert built["bundle"]["label_word_normalisation"]["residue"]["b1"] == []


def test_the_build_is_deterministic(built, two_sources):
    again = real.build_bundle(_spec(two_sources, "normalised"), two_sources / "normalised-again")
    assert again["bundle_sha256"] == built["bundle"]["bundle_sha256"]


def test_normalisation_runs_after_aliasing(two_sources):
    bundle = real.build_bundle(_spec(two_sources, "both", alias=True), two_sources / "both")
    assert "identity_aliasing" in bundle and "label_word_normalisation" in bundle
    case = _cases(two_sources / "both")["a1"]
    row = _anchor(case)
    assert row["device"].startswith("HOST-")  # the host name was aliased whole first
    assert row["file_path"] == f"C:\\ProgramData\\{VICTIM}\\{TOKEN['payload']}.exe"
    assert list(case.anchor_ids) == next(e for e in bundle["cases"] if e["key"] == "a1")["anchor_ids"]
    assert bundle["label_word_normalisation"]["leak_lint_after"]["applicable"] is True


# -- without the flag -------------------------------------------------------------------


@pytest.mark.parametrize("flag", [None, False])
def test_without_the_flag_nothing_is_rewritten(two_sources, flag):
    name = f"plain-{flag}"
    bundle = real.build_bundle(_spec(two_sources, name, normalise=flag), two_sources / name)
    assert "label_word_normalisation" not in bundle
    assert all("label_word_normalisation" not in e for e in bundle["cases"])
    assert _anchor(_cases(two_sources / name)["a1"])["file_path"] == PAYLOAD


def test_the_flag_must_be_a_boolean(two_sources, tmp_path):
    spec = json.loads(_spec(two_sources, "flag").read_text(encoding="utf-8"))
    spec["normalise_label_words"] = "yes"
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match="normalise_label_words must be true or false"):
        real.load_spec(path)


# -- one declared list ------------------------------------------------------------------


def test_the_word_list_is_shared_with_the_lint():
    assert set(holdout_scenarios.LEAK_TOKENS) | {"test"} == set(lint.LABEL_WORDS)
    assert set(lint.NORMALISED_LABEL_WORDS) == set(lint.LABEL_WORDS) - set(lint.LABEL_WORDS_NOT_NORMALISED)
    assert "test" in lint.LABEL_WORDS_NOT_NORMALISED
    for word in ("victim", "payload", "implant", "adversary", "compromise", "compromised", "infected", "beacon"):
        assert word in lint.NORMALISED_LABEL_WORDS
    assert not {"dmevals", "otrf", "mordor", "apt29"} & set(lint.LABEL_WORDS)
    # A word added to the shared list is caught by the holdout-v1 lint too.
    with pytest.raises(ValueError, match="label-leak"):
        holdout_scenarios.assert_no_leaks([{"auditID": "a", "objectRef": {"name": "beacon-sa"}}])
