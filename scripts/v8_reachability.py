"""Offline reachability of labelled useful evidence: operational-v8 menus versus v6's.

SEEN CASES -- dev only. Run over a real-case bundle whose cases have already been read
(by default the holdout-v1 bundle, whose rows are published). Nothing here is a result
about any model and nothing here may be cited as held-out evidence.

What it measures
----------------
For each Windows case, the investigator's *own* deterministic menu is enumerated round by
round -- every probe the menu offers, every order, stopping at any point, up to the
profile's ``max_probes`` -- and each probe is executed through the same ToolBox the live
path uses. No model is called. For every reachable probe sequence it computes:

* ``retrieved``: labelled useful ids in the set the scorer calls ``useful_retrieved``
  (``shown_ids(state)``: every id a tool call handed over, seed included);
* ``shown``: labelled useful ids the model's observations actually rendered, which is the
  set the catalog may cite.

and reports the best achievable value of each, with a sequence that achieves it. This is
an upper bound on what *any* model could retrieve under that menu and probe budget; it
says nothing about what a given model will choose.

Rows compared: operational-v6 (its menu, 2 probes), operational-v8b (the v8 menu, 2
probes) and operational-v8c (the v8 menu, 3 probes), so the menu's effect and the extra
probe's effect are separable.

Usage::

    PYTHONPATH=src python scripts/v8_reachability.py [--bundle DIR] [--json OUT]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ath.agent.benign_guard import retrieved_event_ids  # noqa: E402
from ath.agent.claims import ClaimVerifier  # noqa: E402
from ath.agent.investigator import InvestigatorConfig, ObservationLog  # noqa: E402
from ath.agent.llm import NullLLM  # noqa: E402
from ath.agent.operational import ControlPlaneProfile, V8DepthProfile, V8ProbeProfile  # noqa: E402
from ath.agent.references import ControlPlaneInvestigator  # noqa: E402
from ath.agent.state import InvestigationState  # noqa: E402
from ath.agent.tools import ToolBox  # noqa: E402
from ath.agent.v8 import V8Investigator  # noqa: E402
from ath.evaluation import real_cases as real  # noqa: E402

LABEL = "SEEN CASES \u2014 dev only"
DEFAULT_BUNDLE = ROOT.parent.parent / "ath-holdout-v1" / "bundle"
PROFILES = (ControlPlaneProfile, V8ProbeProfile, V8DepthProfile)


def _engine(profile, tools, verifier, environment):
    config = InvestigatorConfig(max_steps=profile.max_steps, max_probes=profile.max_probes,
                                max_tokens=profile.max_output_tokens, reject_unretrieved=True,
                                prompt_contract=True)
    if isinstance(profile, V8ProbeProfile):
        return V8Investigator(tools, verifier, NullLLM(), config, profile=profile, environment=environment)
    return ControlPlaneInvestigator(tools, verifier, NullLLM(), config)


def reachability(case, profile) -> dict:
    """Best achievable useful ids under ``profile``'s menu and probe budget, deterministically."""
    findings, incident, environment = real.prepare(case)
    # No call budget: every distinct probe runs once and is cached. A path is at most
    # max_probes probes after the seed, far inside the profile's 64-call budget.
    tools = ToolBox(case.telemetry, findings, [incident], tool_call_budget=None,
                    max_rows=profile.tool_max_rows, max_chars=profile.tool_max_chars, ledger=True)
    engine = _engine(profile, tools, ClaimVerifier(case.telemetry), environment)
    state = InvestigationState(case=incident, max_steps=profile.max_steps)
    log = ObservationLog()
    process_rows, _ = engine._seed(state, log)
    useful = set(case.useful_ids)
    cache: dict[str, tuple] = {}

    def run(probe):
        if probe.key not in cache:
            first, probe_log = len(tools.calls), ObservationLog()
            _, kids, dests, _ = engine._run_probe(state, probe, probe_log, "reachability")
            cache[probe.key] = (retrieved_event_ids(tools.calls[first:]), probe_log.shown_ids, kids, dests)
        return cache[probe.key]

    best = {"retrieved": (-1, []), "shown": (-1, [])}
    sequences = 0

    def visit(depth, already_run, children, destinations, retrieved, shown, path):
        nonlocal sequences
        sequences += 1
        for name, ids in (("retrieved", retrieved), ("shown", shown)):
            score = len(useful & ids)
            if score > best[name][0] or (score == best[name][0] and len(path) < len(best[name][1])):
                best[name] = (score, list(path))
        if depth >= profile.max_probes:
            return
        menu = engine._menu(state, incident, process_rows, children, destinations, already_run)
        for probe in menu:
            got, seen, kids, dests = run(probe)
            visit(depth + 1, already_run | {probe.key},
                  [c for c in children + kids if c.get("event_id")],
                  destinations + [d for d in dests if d not in destinations],
                  retrieved | got, shown | seen,
                  path + [f"{probe.tool}({', '.join(f'{k}={v}' for k, v in probe.arguments.items() if v not in (None, '') and k != 'process_guid')})"])

    seed_calls = retrieved_event_ids(tools.calls)
    visit(0, frozenset(), [], [], set(seed_calls), set(log.shown_ids), [])
    return {"profile": profile.version, "max_probes": profile.max_probes,
            "useful_available": len(useful),
            "best_retrieved": best["retrieved"][0], "best_retrieved_path": best["retrieved"][1],
            "best_shown": best["shown"][0], "best_shown_path": best["shown"][1],
            "sequences": sequences, "distinct_probes": len(cache)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument("--json", type=Path, help="Also write the table as JSON here.")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # the label's em dash, on a Windows console
    cases = [c for c in real.real_cases(args.bundle) if c.platform == "windows"]
    rows = []
    for case in cases:
        entry = {"key": case.key, "quadrant": case.quadrant, "expected": case.expected_decision,
                 "useful_available": len(case.useful_ids)}
        for profile_class in PROFILES:
            entry[profile_class.version] = reachability(case, profile_class())
        rows.append(entry)
        print(f"{case.key}: done", file=sys.stderr, flush=True)
    names = [p.version for p in PROFILES]
    print(f"# v8 reachability -- {LABEL}\n")
    print(f"Bundle: `{args.bundle}`. Deterministic; no model call. Best achievable labelled useful ids "
          "over every probe sequence each menu offers. Upper bounds, not model results.\n")
    print("| Case | Quadrant | Useful | " + " | ".join(f"{n} retrieved / shown" for n in names) + " |")
    print("|---|---|---|" + "---|" * len(names))
    for entry in rows:
        print(f"| {entry['key']} | {entry['quadrant']} | {entry['useful_available']} | " + " | ".join(
            f"{entry[n]['best_retrieved']} / {entry[n]['best_shown']}" for n in names) + " |")
    totals = {n: (sum(e[n]["best_retrieved"] for e in rows), sum(e[n]["best_shown"] for e in rows)) for n in names}
    print(f"| **total** | | {sum(e['useful_available'] for e in rows)} | "
          + " | ".join(f"{r} / {s}" for r, s in totals.values()) + " |")
    print("\nBest paths (retrieved):")
    for entry in rows:
        for n in names:
            if entry[n]["best_retrieved"] > 0:
                print(f"- {entry['key']} {n}: {' -> '.join(entry[n]['best_retrieved_path']) or 'seed only'}"
                      f" ({entry[n]['sequences']} sequences, {entry[n]['distinct_probes']} distinct probes)")
    print(f"\n_{LABEL}. These cases are seen; nothing here is held-out evidence._")
    if args.json:
        args.json.write_text(json.dumps({"label": LABEL, "bundle": str(args.bundle), "rows": rows}, indent=2) + "\n",
                             encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
