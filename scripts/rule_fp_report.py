"""Per-rule firing counts on benign data (false positives) and on malicious slices.

Written for v8, when ATH-013/014/015 were added after the holdout-v1 Windows cases went
undetected. A rule added because of one attack has to be priced on everything else
before anyone trusts it, so this runs ``run_hunt`` over four kinds of data and prints,
per rule, how many findings it raised on each:

(a) ``synthetic``      the shipped demo estate (``data/raw``). Mixed: findings are split
                       into those citing a labelled attack event and those that do not.
    ``lookalikes``     a small invented benign corpus built here: per-user updaters, a
                       portable tool, dev tooling, a backup hive save of SOFTWARE, a
                       RunMRU write, a System32 scheduled task, a bare shadow copy, a
                       hash-less pdbedit listing. Every finding on it is a false positive.
(b) ``dedale:<day>``   the local DEDALE Winlogbeat days that carry no attack labels
                       (D01, D06, D10, D13, D14) -- benign days, every finding a false
                       positive. Skipped with a note when the directory is absent.
(c) ``holdout:<key>``  the holdout-v1 bundle's Windows cases (SEEN; dev use only), split
                       by their sealed expected decision into malicious and benign slices.
(d) ``dedale-attack:<day>``  the full-estate DEDALE days that *carry* the APT campaign
                       (D15-D19, D22), when present. Reported because the holdout slices
                       are one or two hosts each, where ATH-013 cannot measure rarity at
                       all; on the full estate it can. Counts are not split by label here
                       -- the ATH-013 image paths are printed instead, so what fired can
                       be read directly. Also SEEN data; dev only.

``--ratio`` overrides ``HuntConfig.rare_image_median_ratio`` so ATH-013's relative
threshold can be priced before and after a change on identical data.

Usage::

    python scripts/rule_fp_report.py
    python scripts/rule_fp_report.py --ratio 1.0 --json out.json

Nothing here reads a label to decide whether a rule fires. Labels are read only to split
the counts afterwards: DEDALE days are chosen because they have none, and the holdout
split uses the bundle's sealed expected decision.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ath.config import RAW_DATA_DIR  # noqa: E402
from ath.evaluation.evaluator import ATTACK_SCENARIOS  # noqa: E402
from ath.hunting import HuntConfig, run_hunt  # noqa: E402
from ath.telemetry.loader import Telemetry, load_ground_truth, load_telemetry  # noqa: E402

NEW_RULES = ("ATH-013", "ATH-014", "ATH-015")
DEDALE_BENIGN_DAYS = ("D01", "D06", "D10", "D13", "D14")
DEDALE_ATTACK_DAYS = ("D15", "D16", "D17", "D18", "D19", "D22")
DEFAULT_DEDALE = ROOT.parent / "agentic-threat-hunter" / "data" / "external" / "dedale" / "winlogbeat"
DEFAULT_HOLDOUT = ROOT.parent.parent / "ath-holdout-v1" / "bundle"


def lookalike_corpus() -> Telemetry:
    """Benign activity shaped like what the three v8 rules look for. Invented names."""
    import pandas as pd

    from ath.schema import EVENT_CONTROL, EVENT_LOGON, EVENT_NETWORK, EVENT_PROCESS, TABLE_COLUMNS
    from ath.telemetry.normalize import coerce_and_validate

    t0 = pd.Timestamp("2026-09-01T09:00:00Z")
    rows: list[dict] = []

    def proc(n, device, user, name, path, cmd, parent, signer="", minute=0):
        rows.append({
            "event_id": f"lk-{len(rows):05d}", "timestamp": t0 + pd.Timedelta(minutes=minute),
            "event_type": EVENT_PROCESS, "device": device, "user": user, "source": "lookalike",
            "source_ref": "", "process_name": name, "process_id": 5000 + n,
            "command_line": cmd, "parent_process_name": parent, "parent_process_id": 1000,
            "file_path": path, "sha256": "", "signer": signer, "signature_status": "unknown",
            "process_guid": "", "parent_process_guid": "",
        })

    hosts = [(f"LK{i:02d}", f"lkuser{i:02d}") for i in range(1, 11)]
    for n, (device, user) in enumerate(hosts):
        proc(n, device, user, "explorer.exe", r"C:\Windows\explorer.exe", "explorer.exe", "userinit.exe", "Microsoft Corporation")
        proc(n, device, "SYSTEM", "svchost.exe", r"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs", "services.exe", "Microsoft Corporation")
        # A per-user sync client and its updater on every host: common, user-writable.
        proc(n, device, user, "SyncClient.exe", rf"C:\Users\{user}\AppData\Local\ExampleSync\SyncClient.exe",
             "SyncClient.exe /background", "explorer.exe", "Example Sync Ltd", 1)
        # A per-user updater mid-rollout: on 8 of 10 hosts.
        if n < 8:
            proc(n, device, user, "SyncClientUpdater.exe",
                 rf"C:\Users\{user}\AppData\Local\Microsoft\OneDrive\Update\SyncClientUpdater.exe",
                 "SyncClientUpdater.exe /silent", "SyncClient.exe", "Microsoft Corporation", 2)
    # One-host benign activity.
    proc(90, "LK01", "lkuser01", "procviewer64.exe", r"C:\Users\lkuser01\Downloads\procviewer64.exe",
         "procviewer64.exe -accepteula", "explorer.exe", "Sysinternals - www.sysinternals.com", 5)
    proc(91, "LK02", "lkuser02", "Code.exe", r"C:\Users\lkuser02\AppData\Local\Programs\Microsoft VS Code\Code.exe",
         "Code.exe", "explorer.exe", "Microsoft Corporation", 5)
    proc(92, "LK03", "svc_backup", "reg.exe", r"C:\Windows\System32\reg.exe",
         r"reg.exe save HKLM\SOFTWARE D:\Backups\software.hiv /y", "BackupAgent.exe", "Microsoft Corporation", 6)
    proc(93, "LK04", "lkuser04", "reg.exe", r"C:\Windows\System32\reg.exe",
         r'reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" /v a /d notepad /f',
         "explorer.exe", "Microsoft Corporation", 6)
    proc(94, "LK05", "lkuser05", "schtasks.exe", r"C:\Windows\System32\schtasks.exe",
         r"schtasks.exe /create /tn Defrag /sc weekly /tr C:\Windows\System32\defrag.exe /f",
         "cmd.exe", "Microsoft Corporation", 6)
    proc(95, "LK06", "lkuser06", "vssadmin.exe", r"C:\Windows\System32\vssadmin.exe",
         r"vssadmin.exe create shadow /for=C:", "BackupAgent.exe", "Microsoft Corporation", 7)
    proc(96, "LK07", "lkuser07", "ssh.exe", r"C:\Windows\System32\OpenSSH\ssh.exe",
         'ssh admin@files01 "pdbedit -L -v"', "cmd.exe", "Microsoft Corporation", 7)
    frames = {
        kind: coerce_and_validate(
            pd.DataFrame(rows if kind == EVENT_PROCESS else [], columns=list(TABLE_COLUMNS[kind])), kind)
        for kind in (EVENT_PROCESS, EVENT_NETWORK, EVENT_LOGON, EVENT_CONTROL)
    }
    return Telemetry(frames[EVENT_PROCESS], frames[EVENT_NETWORK], frames[EVENT_LOGON], frames[EVENT_CONTROL])


def _winlogbeat(directory: Path) -> Telemetry:
    from ath.schema import EVENT_CONTROL, EVENT_LOGON, EVENT_NETWORK, EVENT_PROCESS
    from ath.telemetry.winlogbeat_source import WinlogbeatSource

    tables = WinlogbeatSource(directory).load().tables
    return Telemetry(tables[EVENT_PROCESS], tables[EVENT_NETWORK], tables[EVENT_LOGON], tables[EVENT_CONTROL])


def _hosts(telemetry: Telemetry) -> int:
    return int(telemetry.processes["device"].nunique()) if not telemetry.processes.empty else 0


def count(telemetry: Telemetry, config: HuntConfig, attack_ids: set[str] | None = None) -> dict:
    """Findings per rule; with ``attack_ids``, split into cites-attack / does-not."""
    hunt = run_hunt(telemetry, config=config)
    per_rule: Counter = Counter()
    on_attack: Counter = Counter()
    severities: dict[str, Counter] = {}
    paths: Counter = Counter()
    for finding in hunt.findings:
        per_rule[finding.rule_id] += 1
        if finding.rule_id == "ATH-013":
            paths[f"{finding.metadata['image_path_key']} [{finding.severity.value}]"] += 1
        severities.setdefault(finding.rule_id, Counter())[finding.severity.value] += 1
        if attack_ids is not None and set(finding.event_ids) & attack_ids:
            on_attack[finding.rule_id] += 1
    return {"hosts": _hosts(telemetry), "labelled": attack_ids is not None, "process_rows": int(len(telemetry.processes)),
            "findings": dict(per_rule), "citing_attack": dict(on_attack),
            "severities": {k: dict(v) for k, v in severities.items()}, "errors": dict(hunt.errors),
            "ath013_paths": dict(paths)}


def run(args) -> dict:
    config = dataclasses.replace(HuntConfig(), **(
        {"rare_image_median_ratio": args.ratio} if args.ratio is not None else {}))
    slices: dict[str, dict] = {}

    truth = load_ground_truth(RAW_DATA_DIR)
    scenarios = truth.get("scenarios", {})
    attack = {e for name in ATTACK_SCENARIOS for e in scenarios.get(name, {}).get("event_ids", [])}
    slices["synthetic"] = {"kind": "mixed", **count(load_telemetry(RAW_DATA_DIR), config, attack)}
    slices["lookalikes"] = {"kind": "benign", **count(lookalike_corpus(), config)}

    notes = []
    dedale = Path(args.dedale)
    for day in DEDALE_BENIGN_DAYS:
        if (dedale / day).is_dir():
            slices[f"dedale:{day}"] = {"kind": "benign", **count(_winlogbeat(dedale / day), config)}
        else:
            notes.append(f"dedale:{day} absent under {dedale}; skipped")

    if not args.skip_attack_days:
        for day in DEDALE_ATTACK_DAYS:
            if (dedale / day).is_dir():
                slices[f"dedale-attack:{day}"] = {"kind": "attack-day", **count(_winlogbeat(dedale / day), config)}

    bundle = Path(args.holdout)
    if (bundle / "BUNDLE.json").is_file():
        from ath.evaluation.real_cases import real_cases

        for case in real_cases(bundle):
            if case.platform != "windows":
                continue
            relevant = set(case.anchor_ids) | set(case.useful_ids)
            kind = "malicious" if case.expected_decision == "malicious" else "benign"
            slices[f"holdout:{case.key}"] = {"kind": kind, **count(case.telemetry, config, relevant)}
    else:
        notes.append(f"holdout bundle absent at {bundle}; skipped")

    return {"rare_image_median_ratio": config.rare_image_median_ratio, "slices": slices, "notes": notes}


def _table(report: dict, rules: tuple[str, ...]) -> str:
    head = "| slice | kind | hosts | " + " | ".join(rules) + " | other rules |"
    lines = [head, "|" + "---|" * (len(rules) + 4)]
    totals = {"benign": Counter(), "malicious": Counter(), "attack-day": Counter()}
    for name, s in report["slices"].items():
        cells = []
        for rule in rules:
            n = s["findings"].get(rule, 0)
            hit = s["citing_attack"].get(rule, 0)
            cells.append(f"{n}" + (f" ({hit} cite labelled)" if s["labelled"] and n else ""))
            if s["kind"] in totals:
                totals[s["kind"]][rule] += n
        other = sum(v for k, v in s["findings"].items() if k not in rules)
        lines.append(f"| {name} | {s['kind']} | {s['hosts']} | " + " | ".join(cells) + f" | {other} |")
    for kind, counter in totals.items():
        lines.append(f"| **total {kind}** | | | " + " | ".join(str(counter[r]) for r in rules) + " | |")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--ratio", type=float, default=None,
                        help="override HuntConfig.rare_image_median_ratio (ATH-013)")
    parser.add_argument("--dedale", default=str(DEFAULT_DEDALE))
    parser.add_argument("--holdout", default=str(DEFAULT_HOLDOUT))
    parser.add_argument("--json", default=None, help="also write the full report here")
    parser.add_argument("--skip-attack-days", action="store_true",
                        help="do not load the DEDALE APT days (slice d)")
    args = parser.parse_args(argv)
    report = run(args)
    print(f"rare_image_median_ratio = {report['rare_image_median_ratio']}\n")
    print(_table(report, NEW_RULES))
    severities = {
        name: {r: s["severities"].get(r, {}) for r in NEW_RULES if s["severities"].get(r)}
        for name, s in report["slices"].items()
    }
    print("\nseverities (new rules):")
    for name, by_rule in severities.items():
        if by_rule:
            print(f"  {name}: {by_rule}")
    print("\nATH-013 image paths (profile-neutral) [severity] -> findings:")
    for name, s in report["slices"].items():
        for path, n in sorted(s["ath013_paths"].items()):
            print(f"  {name}: {path} -> {n}")
    for note in report["notes"]:
        print("note:", note)
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
