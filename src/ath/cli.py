"""Command-line interface for Agentic Threat Hunter.

Commands:

    generate  -- build the synthetic telemetry dataset
    stats     -- print a summary of what is in the dataset
    peek      -- show a slice of the unified timeline
    rules     -- list the registered detection rules
    hunt      -- run detections and print findings with their evidence
    evaluate  -- measure detector quality against ground truth
    chains    -- correlate findings into investigation cases and print timelines
    investigate -- run the autonomous investigation agent over a case
    report      -- render a calibrated, evidence-cited investigation report
    engineer    -- run the detection-engineering loop: propose, evaluate, iterate
    workflow run -- checkpointed telemetry -> seed -> investigation -> report run
    demo        -- offline two-minute demo written to one folder with a landing page
    import-defender -- normalize a real Microsoft Defender advanced-hunting export Keeping a single entry point
means the README has one obvious "how do I run this" story.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from ath.agent import (
    ClaimType,
    ClaimVerifier,
    InvestigationConfig,
    InvestigationOrchestrator,
    NullLLM,
    ToolBox,
    build_llm,
)
from ath.agent.operational import (
    V8_PROFILES,
    AncestryGuardProfile,
    ContextProfile,
    ControlPlaneProfile,
    EvidenceProfile,
    OperationalProfile,
    ReferenceProfile,
    StableContextProfile,
    investigate_operational,
)
from ath.capabilities import CAPABILITY_REGISTRY, assemble_crew
from ath.config import PROJECT_ROOT, Settings, load_settings
from ath.correlation import CorrelationConfig, correlate
from ath.engineering import propose_and_iterate
from ath.environment import (
    ChannelState,
    CoverageState,
    RuleVerdict,
    assess_coverage,
    build_environment_model,
)
from ath.evaluation import UNCOVERED_STAGES, evaluate
from ath.evaluation.incidents import run_benchmark
from ath.evaluation.suite import standard_suite
from ath.hunting import (
    HuntConfig,
    Severity,
    all_detectors,
    findings_to_frame,
    run_hunt,
)
from ath.logging_setup import get_logger, setup_logging
from ath.mitre import ATTACK_VERSION, map_finding
from ath.persistence import (
    Executor,
    InMemoryStore,
    InvestigationStore,
    JobStatus,
    NotFound,
    StoreError,
    Worker,
    derive_footing,
    submit_investigations,
)
from ath.reporting import audit_calibration, build_report, render_markdown
from ath.schema import EVENT_LOGON, EVENT_NETWORK, EVENT_PROCESS
from ath.telemetry import (
    DefenderExportSource,
    GeneratorConfig,
    generate_telemetry,
    load_telemetry,
    write_normalized_telemetry,
    write_telemetry,
)
from ath.telemetry.cloudtrail_source import CloudTrailSource
from ath.telemetry.k8s_audit_source import K8sAuditSource
from ath.telemetry.loader import Telemetry, merge_telemetry
from ath.telemetry.source import SourceLoadResult
from ath.triage import (
    BENIGN_THRESHOLD,
    FEEDBACK_FILENAME,
    FeedbackStore,
    Verdict,
    assess_findings,
    score_feedback,
    set_aside_ids,
    triage_summary,
    verdict_from_assessment,
)

logger = get_logger(__name__)

_OPERATIONAL_PROFILES = {
    profile.version: profile for profile in (
        OperationalProfile, EvidenceProfile, ReferenceProfile, ContextProfile,
        StableContextProfile, ControlPlaneProfile, AncestryGuardProfile, *V8_PROFILES)
}
"""Every operational profile ``investigate --profile`` accepts, by version."""

# ANSI colours, disabled automatically when output is piped to a file.
_COLOURS = {
    "CRITICAL": "\033[1;91m",
    "HIGH": "\033[1;31m",
    "MEDIUM": "\033[1;33m",
    "LOW": "\033[0;36m",
    "INFO": "\033[0;37m",
    "RESET": "\033[0m",
    "DIM": "\033[2m",
    "BOLD": "\033[1m",
}


def _c(text: str, key: str) -> str:
    """Colourise ``text`` when stdout is a terminal."""
    if not sys.stdout.isatty():
        return text
    return f"{_COLOURS.get(key, '')}{text}{_COLOURS['RESET']}"


def _print_table(df: pd.DataFrame, max_rows: int = 40) -> None:
    """Print a DataFrame without pandas truncating the interesting columns."""
    with pd.option_context(
        "display.max_rows", max_rows,
        "display.max_columns", None,
        "display.width", 200,
        "display.max_colwidth", 90,
    ):
        print(df.to_string(index=False))


def cmd_generate(args: argparse.Namespace, settings: Settings) -> int:
    """Generate the synthetic telemetry dataset."""
    cfg = GeneratorConfig(seed=args.seed)
    tables, ground_truth = generate_telemetry(cfg)
    written = write_telemetry(tables, ground_truth, settings.raw_data_dir)

    print(f"\nWrote {len(written)} files to {settings.raw_data_dir}:")
    for path in written:
        print(f"  - {path.name}")

    total = sum(len(df) for df in tables.values())
    print(f"\nTotal events: {total}")
    for event_type, df in tables.items():
        print(f"  {event_type:<8} {len(df):>5}")
    return 0


def cmd_stats(args: argparse.Namespace, settings: Settings) -> int:
    """Print a descriptive summary of the loaded telemetry."""
    telemetry = load_telemetry(settings.raw_data_dir)
    start, end = telemetry.time_range

    print("\n=== Telemetry summary ===")
    print(f"Events      : {telemetry.event_count}")
    print(f"Time range  : {start.isoformat()}  ->  {end.isoformat()}")
    print(f"Devices     : {sorted(telemetry.unified()['device'].unique())}")
    print(f"Users       : {sorted(telemetry.unified()['user'].unique())}")

    print("\n--- Events per table ---")
    for label, df in (
        (EVENT_PROCESS, telemetry.processes),
        (EVENT_NETWORK, telemetry.network),
        (EVENT_LOGON, telemetry.logons),
    ):
        print(f"  {label:<8} {len(df):>5}")

    print("\n--- Top 10 process names ---")
    _print_table(
        telemetry.processes["process_name"]
        .value_counts()
        .head(10)
        .rename_axis("process_name")
        .reset_index(name="count")
    )

    print("\n--- Logon outcomes by device ---")
    _print_table(
        telemetry.logons.groupby(["device", "action"])
        .size()
        .reset_index(name="count")
        .sort_values(["device", "action"])
    )
    return 0


def cmd_peek(args: argparse.Namespace, settings: Settings) -> int:
    """Show a slice of the unified, chronological event timeline."""
    telemetry = load_telemetry(settings.raw_data_dir)
    unified = telemetry.unified()

    if args.device:
        unified = unified[unified["device"] == args.device]
    if args.user:
        unified = unified[unified["user"] == args.user]
    if args.event_type:
        unified = unified[unified["event_type"] == args.event_type]

    if unified.empty:
        print("No events matched those filters.")
        return 1

    print(f"\n=== Timeline ({len(unified)} matching events, showing {args.limit}) ===")
    view = unified.head(args.limit).copy()
    view["timestamp"] = view["timestamp"].dt.strftime("%H:%M:%S")
    _print_table(view, max_rows=args.limit)
    return 0


# ======================================================================================
# Milestone 2 commands
# ======================================================================================


def cmd_rules(args: argparse.Namespace, settings: Settings) -> int:
    """List every registered detection rule and its declared caveats."""
    detectors = all_detectors()
    print(f"\n=== {len(detectors)} registered detection rules ===\n")
    for det in detectors:
        print(
            f"{_c(det.rule_id, 'BOLD')}  "
            f"[{_c(det.severity.value, det.severity.value)}]  {det.title}"
        )
        print(f"  {det.description}")
        if args.verbose:
            print(f"  {_c('fields:', 'DIM')} {', '.join(det.fields_used)}")
            print(f"  {_c('known false positives:', 'DIM')}")
            for fp in det.false_positives:
                print(f"    - {fp}")
        print()
    return 0


def _print_finding(
    finding, show_evidence: bool = True, show_mitre: bool = False
) -> None:
    """Render one finding, with its evidence, in analyst-readable form."""
    sev = finding.severity.value
    print(_c(f"[{sev}] {finding.rule_id}  {finding.title}", sev))
    print(f"  device     : {finding.device}")
    print(f"  user       : {finding.user}")
    if finding.first_seen == finding.last_seen:
        print(f"  observed   : {finding.first_seen.isoformat()}")
    else:
        span = int((finding.last_seen - finding.first_seen).total_seconds())
        print(
            f"  window     : {finding.first_seen.isoformat()} -> "
            f"{finding.last_seen.isoformat()}  ({span}s)"
        )
    print(f"  event_ids  : {', '.join(finding.event_ids)}")
    print(f"  reason     : {finding.reason}")

    if show_evidence:
        print(f"  {_c('evidence:', 'DIM')}")
        for ev in finding.evidence:
            print(
                f"    {ev.timestamp.strftime('%H:%M:%S')}  "
                f"{_c(ev.event_id, 'BOLD')}  {ev.summary}"
            )

    decoded = finding.metadata.get("decoded_command")
    if decoded:
        print(f"  {_c('decoded payload:', 'DIM')} {decoded}")

    if show_mitre:
        mappings = map_finding(finding)
        print(f"  {_c('ATT&CK (candidate interpretations):', 'DIM')}")
        for m in mappings or []:
            print(f"    {m.display}  [{m.tactic}]  confidence={m.confidence}")
        if not mappings:
            print("    (no mapping justified by the available evidence)")

    if finding.false_positives:
        print(f"  {_c('false positives to rule out:', 'DIM')}")
        for fp in finding.false_positives[:3]:
            print(f"    - {fp}")
    print()


def cmd_hunt(args: argparse.Namespace, settings: Settings) -> int:
    """Run detection rules over the telemetry and print findings."""
    telemetry = load_telemetry(settings.raw_data_dir)

    min_severity = Severity(args.min_severity.upper()) if args.min_severity else None
    rule_ids = [r.upper() for r in args.rule] if args.rule else None

    result = run_hunt(
        telemetry, rule_ids=rule_ids, config=HuntConfig(), min_severity=min_severity
    )

    findings = result.findings
    if args.device:
        findings = [f for f in findings if f.device == args.device]
    if args.user:
        findings = [f for f in findings if f.user == args.user]

    # Triage annotates; it never filters. A finding assessed as likely benign is still
    # printed, still counted, and still carries all its evidence -- what changes is that
    # the analyst is handed the counter-case instead of having to reconstruct it.
    triage = None
    if args.triage:
        triage = assess_findings(findings, build_environment_model(telemetry))

    if args.json:
        payload = dict(result.to_dict(), findings=[f.to_dict() for f in findings])
        if triage is not None:
            payload["triage"] = {
                "summary": triage_summary(triage),
                "assessments": [a.to_dict() for a in triage.values()],
            }
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote {len(findings)} findings -> {out}")
        return 0

    print(f"\n{_c('=== HUNT RESULTS ===', 'BOLD')}")
    print(f"Rules run  : {len(result.rules_run)} ({', '.join(result.rules_run)})")
    if result.errors:
        print(_c(f"Rule errors: {result.errors}", "HIGH"))
    print(f"Findings   : {len(findings)}")

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    if counts:
        ordered = sorted(counts.items(), key=lambda kv: -Severity(kv[0]).rank)
        print("Severity   : " + "  ".join(f"{_c(k, k)}={v}" for k, v in ordered))

    if triage is not None:
        summary = triage_summary(triage)
        print(
            "Triage     : "
            + f"{_c('likely malicious', 'HIGH')}={summary['likely_malicious']}  "
            + f"{_c('needs review', 'MEDIUM')}={summary['needs_review']}  "
            + f"{_c('likely benign', 'LOW')}={summary['likely_benign']}"
        )

    if not findings:
        print(
            "\nNo findings. (This is a valid result -- absence of alerts is not "
            "absence of compromise.)"
        )
        return 0

    if args.summary:
        print()
        _print_table(findings_to_frame(findings))
        return 0

    print()
    for finding in findings:
        _print_finding(
            finding,
            show_evidence=not args.no_evidence,
            show_mitre=getattr(args, "mitre", False),
        )
        if triage is not None:
            assessment = triage[finding.finding_id]
            colour = {
                "likely_malicious": "HIGH",
                "needs_review": "MEDIUM",
                "likely_benign": "LOW",
            }[assessment.disposition.value]
            label = assessment.disposition.value.replace("_", " ")
            print(f"  triage     : {_c(label, colour)}  (benign score "
                  f"{assessment.score}/{BENIGN_THRESHOLD})")
            for line in _wrap(assessment.explanation, width=86):
                print(f"    {line}")
            print()
    return 0


def _wrap(text: str, width: int = 86) -> list[str]:
    """Wrap a long explanation so it stays readable in a terminal."""
    import textwrap

    return textwrap.wrap(text, width=width) or [""]


# ======================================================================================
# Parser
# ======================================================================================


# ======================================================================================
# Milestone 3 commands
# ======================================================================================


def cmd_evaluate(args: argparse.Namespace, settings: Settings) -> int:
    """Measure detector quality against ground truth labels."""
    telemetry = load_telemetry(settings.raw_data_dir)
    result = run_hunt(telemetry, config=HuntConfig())
    report = evaluate(result, settings.raw_data_dir, total_events=telemetry.event_count)

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote evaluation -> {out}")
        return 0

    print(f"\n{_c('=== DETECTOR EVALUATION ===', 'BOLD')}")
    print(f"{telemetry.event_count} events | ground truth used for scoring only\n")
    print(f"{'Rule':<10}{'TP':>4}{'FP':>4}{'FN':>4}{'Precision':>11}{'Recall':>9}{'F1':>7}   Notes")
    print("-" * 88)
    for ev in report.rules:
        notes = []
        if ev.fp_benign_lookalike:
            notes.append(f"{ev.fp_benign_lookalike} FP = benign look-alike")
        if ev.fp_unexplained:
            notes.append(_c(f"{ev.fp_unexplained} FP unexplained", "HIGH"))
        if ev.missed_stages:
            notes.append(f"missed: {', '.join(ev.missed_stages)}")
        print(
            f"{ev.rule_id:<10}{ev.true_positives:>4}{ev.false_positives:>4}"
            f"{ev.false_negatives:>4}{ev.precision:>11.2f}{ev.recall:>9.2f}"
            f"{ev.f1:>7.2f}   {'; '.join(notes)}"
        )

    print("-" * 88)
    print(
        f"{'OVERALL':<10}{report.total_true_positives:>4}"
        f"{report.total_false_positives:>4}{'':>4}{report.overall_precision:>11.2f}"
    )
    print(
        f"\nAttack-stage coverage: {len(report.covered_stages)}/"
        f"{len(report.covered_stages) + len(report.uncovered_stages)} "
        f"({report.stage_coverage:.0%})"
    )
    if report.uncovered_stages:
        print(f"  Not detected by any rule: {', '.join(report.uncovered_stages)}")
        for stage in report.uncovered_stages:
            if stage in UNCOVERED_STAGES:
                print(f"    - {stage}: no rule targets this stage (by design)")
            else:
                print(_c(f"    - {stage}: a rule targets this but MISSED it", "HIGH"))

    print(
        "\nPrecision is finding-level (one alert = one triage). Recall is "
        "opportunity-level\n(declared attack stages detected). See "
        "src/ath/evaluation/evaluator.py for why."
    )
    return 0


def _print_case(case, show_links: bool = False) -> None:
    """Render one investigation case as an analyst-readable timeline."""
    print(
        _c(f"{case.case_id}", "BOLD")
        + f"  [{_c(case.severity.value, case.severity.value)}]  "
        f"confidence={case.confidence}"
    )
    print(f"  window   : {case.start_time.isoformat()} -> {case.end_time.isoformat()} "
          f"({case.duration_seconds}s)")
    print(f"  hosts    : {', '.join(case.devices)}")
    print(f"  accounts : {', '.join(case.users)}")
    print(f"  tactics  : {' -> '.join(case.tactics) if case.tactics else '(none)'}")
    print(f"  events   : {len(case.event_ids)} telemetry events")
    print()
    header = (
        f"  {'time':<9}{'rule':<9}{'severity':<10}{'user':<11}"
        f"{'host / movement':<20}{'technique':<26}events"
    )
    print(_c(header, "DIM"))
    for entry in case.timeline():
        where = entry.movement or entry.device
        techniques = ",".join(entry.techniques) or "-"
        events = entry.event_ids[0] + (
            f" (+{len(entry.event_ids) - 1})" if len(entry.event_ids) > 1 else ""
        )
        print(
            f"  {entry.timestamp.strftime('%H:%M:%S'):<9}{entry.rule_id:<9}"
            f"{_c(entry.severity.value, entry.severity.value):<10}{entry.user:<11}"
            f"{where:<20}{techniques:<26}{events}"
        )

    if show_links:
        print(f"\n  {_c('why these findings were linked:', 'DIM')}")
        for link in case.links:
            marker = "structural" if link.structural else _c("circumstantial", "MEDIUM")
            print(f"    {link.left_id} -> {link.right_id}  [{marker}] "
                  f"score={link.score}: {', '.join(link.signals)}")

    print(f"\n  {_c('summary:', 'DIM')} {case.explain()}")
    print()


def cmd_chains(args: argparse.Namespace, settings: Settings) -> int:
    """Correlate findings into investigation cases and print their timelines."""
    telemetry = load_telemetry(settings.raw_data_dir)
    result = run_hunt(telemetry, config=HuntConfig())

    config = CorrelationConfig(
        min_score=args.min_score,
        require_structural=not args.allow_circumstantial,
    )
    # Findings triage explained still print under `hunt --triage`; they do not raise a
    # case on their own (M15-4).
    assessments = assess_findings(result.findings, build_environment_model(telemetry))
    cases = correlate(result.findings, telemetry, config, set_aside=set_aside_ids(assessments))

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps([c.to_dict() for c in cases], indent=2), encoding="utf-8"
        )
        print(f"Wrote {len(cases)} case(s) -> {out}")
        return 0

    correlated = sum(len(c.findings) for c in cases)
    print(f"\n{_c('=== INVESTIGATION CASES ===', 'BOLD')}")
    print(
        f"{len(cases)} case(s) from {result.finding_count} findings "
        f"({correlated} correlated, {result.finding_count - correlated} isolated)"
    )
    print(f"ATT&CK {ATTACK_VERSION}\n")

    if not cases:
        print("No findings correlated into a chain.")
        return 0

    for case in cases:
        if args.case and case.case_id.upper() != args.case.upper():
            continue
        _print_case(case, show_links=args.explain)
    return 0


# ======================================================================================
# Parser
# ======================================================================================


# ======================================================================================
# Milestone 4 commands
# ======================================================================================


def _print_investigation(state, verbose: bool = False) -> None:
    """Render an investigation as an analyst-readable report."""
    status_colour = {
        "complete": "MEDIUM", "exhausted": "LOW", "step_limit": "HIGH",
        "incomplete": "HIGH", "budget_limit": "HIGH",
    }.get(state.status.value, "DIM")

    print(_c(f"=== INVESTIGATION: {state.case.case_id} ===", "BOLD"))
    print(f"status     : {_c(state.status.value, status_colour)}")
    operational = state.investigation.get("operational")
    if operational:
        print(f"profile    : {operational['profile']['version']} ({operational['engine']})")
        for reason in operational["reasons"]:
            print(f"incomplete : {reason}")
    print(f"steps      : {state.step}  |  agents run: {', '.join(state.agents_run) or '(none)'}")
    print(
        f"claims     : {len(state.facts)} facts, {len(state.inferences)} inferences, "
        f"{len(state.hypotheses)} hypotheses"
    )
    if state.rejected_claims:
        print(_c(
            f"rejected   : {len(state.rejected_claims)} claim(s) failed verification "
            "(see --verbose)", "HIGH",
        ))
    print(f"tool calls : {len(state.tool_calls)}")
    if state.llm_degraded:
        # Loud, because the alternative is a run that looks exactly like a healthy
        # deterministic one while silently having lost the model it was configured
        # to use.
        print(_c(f"llm        : {state.llm_status}", "HIGH"))
    print()

    print(_c("-- investigation path --", "DIM"))
    for line in state.plan_log:
        print(f"  {line}")
    print()

    for claim_type, label, colour in (
        (ClaimType.FACT, "FACTS (from telemetry / deterministic detection)", "LOW"),
        (ClaimType.INFERENCE, "INFERENCES (evidence-supported conclusions)", "MEDIUM"),
        (ClaimType.HYPOTHESIS, "HYPOTHESES (unverified, flagged as such)", "HIGH"),
    ):
        claims = state.claims_of(claim_type)
        if not claims:
            continue
        print(_c(f"-- {label} ({len(claims)}) --", "BOLD"))
        for claim in claims:
            evidence = f"  [{', '.join(claim.evidence_ids)}]" if claim.evidence_ids else ""
            conf = f"  (confidence {claim.confidence:.2f})" if claim.confidence is not None else ""
            print(f"  {_c(claim_type.value, colour)}: {claim.statement}{conf}")
            if evidence:
                print(f"    {_c('evidence:', 'DIM')}{evidence}")
        print()

    if verbose and state.rejected_claims:
        print(_c("-- rejected claims (verification failures) --", "HIGH"))
        for rejected in state.rejected_claims:
            print(f"  {rejected.claim}")
            print(f"    reason: {rejected.reason}")
        print()

    if verbose:
        print(_c("-- tool calls --", "DIM"))
        for call in state.tool_calls:
            print(f"  {call}")
        print()


def cmd_investigate(args: argparse.Namespace, settings: Settings) -> int:
    """Run the autonomous investigation agent over one or all correlated cases."""
    telemetry = load_telemetry(settings.raw_data_dir)
    result = run_hunt(telemetry, config=HuntConfig())
    environment = build_environment_model(telemetry)
    assessments = assess_findings(result.findings, environment)
    cases = correlate(result.findings, telemetry, set_aside=set_aside_ids(assessments))

    if not cases:
        print("No correlated cases to investigate. Run `python main.py chains` first.")
        return 0

    if args.case:
        cases = [c for c in cases if c.case_id.upper() == args.case.upper()]
        if not cases:
            print(f"No such case {args.case!r}.")
            return 2

    profile_name = getattr(args, "profile", "legacy")
    operational = profile_name in _OPERATIONAL_PROFILES
    try:
        profile = _OPERATIONAL_PROFILES[profile_name](max_steps=args.max_steps) if operational else None
    except ValueError as exc:
        print(f"Invalid operational profile: {exc}")
        return 2
    llm = NullLLM() if args.no_llm else build_llm()
    if llm.available:
        print(f"Using LLM: {llm.name}")
    elif operational:
        print("No LLM configured (or --no-llm passed) -- running deterministic investigation with operational safeguards.")
    else:
        print("No LLM configured (or --no-llm passed) -- running in deterministic mode. "
              "The investigation still completes; see README for what this means.")

    if not operational:
        tools = ToolBox(telemetry, result.findings, cases)
        verifier = ClaimVerifier(telemetry)
        config = InvestigationConfig(
            max_steps=args.max_steps,
            use_llm_planner=not args.no_llm,
            use_llm_synthesis=not args.no_llm,
        )
        # Environment gates distinguish absent telemetry from observed inactivity.
        orchestrator = InvestigationOrchestrator(
            tools, verifier, llm=llm, config=config, environment=environment,
        )

    all_states = []
    for case in cases:
        state = (
            investigate_operational(
                case, telemetry, result.findings, llm=llm, profile=profile,
                environment=environment,
            ) if operational else orchestrator.investigate(case)
        )
        all_states.append(state)

    exit_code = 3 if operational and any(s.status.value == "incomplete" for s in all_states) else 0

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps([s.to_dict() for s in all_states], indent=2), encoding="utf-8"
        )
        print(f"Wrote {len(all_states)} investigation(s) -> {out}")
        return exit_code

    for state in all_states:
        _print_investigation(state, verbose=args.verbose)
    return exit_code


# ======================================================================================
# Parser
# ======================================================================================


# ======================================================================================
# Milestone 5 commands
# ======================================================================================


def cmd_report(args: argparse.Namespace, settings: Settings) -> int:
    """Investigate case(s) and render a calibrated Markdown report for each."""
    telemetry = load_telemetry(settings.raw_data_dir)
    result = run_hunt(telemetry, config=HuntConfig())
    environment = build_environment_model(telemetry)
    assessments = assess_findings(result.findings, environment)
    cases = correlate(result.findings, telemetry, set_aside=set_aside_ids(assessments))

    if not cases:
        print("No correlated cases to report on. Run `python main.py chains` first.")
        return 0

    if args.case:
        cases = [c for c in cases if c.case_id.upper() == args.case.upper()]
        if not cases:
            print(f"No such case {args.case!r}.")
            return 2

    tools = ToolBox(telemetry, result.findings, cases)
    verifier = ClaimVerifier(telemetry)
    llm = NullLLM() if args.no_llm else build_llm()
    config = InvestigationConfig(
        max_steps=args.max_steps,
        use_llm_planner=not args.no_llm,
        use_llm_synthesis=not args.no_llm,
    )
    # Deriving the environment lets a specialist decline because the telemetry it needs
    # is absent, rather than run and report nothing -- the distinction between "nothing
    # happened" and "we cannot see", carried into the investigation layer.
    orchestrator = InvestigationOrchestrator(
        tools, verifier, llm=llm, config=config, environment=environment,
    )

    out_dir = Path(args.out_dir) if args.out_dir else settings.reports_dir
    written: list[Path] = []

    for case in cases:
        state = orchestrator.investigate(case)
        report = build_report(state, telemetry)

        # Calibration is checked at generation time, not just in tests: if a claim's
        # own wording ever slipped past the lint (e.g. a future specialist added
        # careless phrasing), the report says so loudly rather than shipping silently.
        issues = audit_calibration(list(report.all_claims))
        if issues:
            print(_c(
                f"WARNING: {len(issues)} claim(s) in {case.case_id} failed the "
                "calibration check (overclaiming/underclaiming language). See "
                "src/ath/reporting/language.py.", "HIGH",
            ))
            for statement, found in issues.items():
                print(f"  - {statement[:100]}...  [{', '.join(found)}]")

        markdown = render_markdown(report)

        if args.stdout or not out_dir:
            print(markdown)
            continue

        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{case.case_id}.md"
        path.write_text(markdown, encoding="utf-8")
        written.append(path)

        if args.json:
            json_path = out_dir / f"{case.case_id}.json"
            json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
            written.append(json_path)

    for path in written:
        print(f"Wrote {path}")
    return 0


# ======================================================================================
# Parser
# ======================================================================================


# ======================================================================================
# Milestone 6 commands
# ======================================================================================


def cmd_engineer(args: argparse.Namespace, settings: Settings) -> int:
    """Run the detection-engineering loop: propose candidate rules, evaluate, iterate."""
    telemetry = load_telemetry(settings.raw_data_dir)
    reports = propose_and_iterate(telemetry, settings.raw_data_dir)

    if not reports:
        print("No candidate rules to propose.")
        return 0

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps([r.to_dict() for r in reports], indent=2), encoding="utf-8"
        )
        print(f"Wrote {len(reports)} iteration report(s) -> {out}")
        return 0

    print(f"\n{_c('=== DETECTION ENGINEERING: propose -> evaluate -> iterate ===', 'BOLD')}")
    print(
        "Ground truth is used here ONLY to score candidates -- never to generate them. "
        "See src/ath/engineering/candidates.py.\n"
    )

    for report in reports:
        print(_c(f"--- Gap: {report.target_stage} ---", "BOLD"))
        for label, result in (("v1", report.v1), ("v2", report.v2)):
            ev = result.evaluation
            print(
                f"  {label} [{result.candidate.candidate_id}] {result.candidate.title}"
            )
            print(
                f"      TP={ev.true_positives}  FP={ev.false_positives}  "
                f"precision={ev.precision:.2f}  stage_covered="
                f"{report.target_stage in ev.detected_stages}"
            )
            if result.false_positive_examples:
                print(f"      {_c('false positive examples:', 'DIM')}")
                for example in result.false_positive_examples[:3]:
                    print(f"        - {example}")
        print(f"  {_c('verdict:', 'DIM')} {report.verdict}")
        if report.promoted:
            print(f"  {_c('status:', 'DIM')} promoted to permanent rule {report.promoted_as}")
        print()

    return 0


# ======================================================================================
# Parser
# ======================================================================================


# ======================================================================================
# Telemetry ingestion commands
# ======================================================================================


def _print_field_gaps(result: SourceLoadResult) -> None:
    """Print the fields an adapter could not fill on rows it kept, with the reason.

    A different statement from the two above it, and the one an import could not make
    before: these rows are in the tables, complete but for one column, and until the
    adapter said why that column is empty the only evidence of it downstream was a
    population fraction -- which cannot separate a value this project dropped from one
    the record never carried. Printed with the reasons rather than as a total, because
    the reasons are the whole content.
    """
    if not result.field_gaps:
        return
    total = sum(result.field_gaps.values())
    print(f"\n  {total} field gap(s) on rows that were kept:")
    for key, count in sorted(result.field_gaps.items(), key=lambda kv: -kv[1]):
        print(f"    {count:>8,}  {key}")


def _print_admission(result: SourceLoadResult) -> None:
    """Print which candidate files the adapter vouched for, and which it refused.

    Printed *before* the row counts, because it is what those counts are counts of: a
    refused file contributes no rows read and no normalisation issues, so an import that
    silently skipped half a directory would otherwise look like a clean, small import.
    """
    if not result.admitted_files:
        return
    refused = result.rejected_files
    admitted = len(result.admitted_files) - len(refused)
    print(f"  files    {admitted} admitted, {len(refused)} rejected")
    for refusal in refused[:20]:
        print(
            f"    {_c('x', 'HIGH')} {refusal.path}: {refusal.reason} "
            f"({refusal.line_or_record_count} record(s) not read)"
        )
    if len(refused) > 20:
        print(f"    ... and {len(refused) - 20} more")


def cmd_import_defender(args: argparse.Namespace, settings: Settings) -> int:
    """Normalize a real Microsoft Defender advanced-hunting export into canonical telemetry."""
    directory = Path(args.directory) if args.directory else None
    source = DefenderExportSource(
        directory=directory,
        process_path=Path(args.process) if args.process else None,
        network_path=Path(args.network) if args.network else None,
        logon_path=Path(args.logon) if args.logon else None,
    )
    result = source.load()

    out_dir = Path(args.out_dir) if args.out_dir else settings.raw_data_dir
    written = write_normalized_telemetry(result, out_dir)

    print(f"\n{_c('=== DEFENDER EXPORT IMPORT ===', 'BOLD')}")
    print(result.summary())
    _print_admission(result)
    for event_type in ("process", "network", "logon"):
        df = result.tables.get(event_type)
        print(f"  {event_type:<8} {len(df) if df is not None else 0:>5} row(s)")
    _print_field_gaps(result)

    if result.issues:
        print(f"\n{_c(f'{len(result.issues)} row(s) dropped during normalization:', 'HIGH')}")
        for issue in result.issues[:20]:
            print(f"  - {issue}")
        if len(result.issues) > 20:
            print(f"  ... and {len(result.issues) - 20} more")

    print(f"\nWrote {len(written)} file(s) -> {out_dir}")
    print(
        "\nNote: real imports carry no ground-truth labels, so `python main.py "
        "evaluate` cannot score this dataset -- hunt/chains/investigate/report all "
        "work normally."
    )
    return 0


# ======================================================================================
# Parser
# ======================================================================================


def cmd_import_cloudtrail(args: argparse.Namespace, settings: Settings) -> int:
    """Normalize an AWS CloudTrail export into canonical telemetry."""
    result = CloudTrailSource(directory=Path(args.directory)).load()

    out_dir = Path(args.out_dir) if args.out_dir else settings.raw_data_dir
    written = write_normalized_telemetry(result, out_dir)

    print(f"\n{_c('=== CLOUDTRAIL IMPORT ===', 'BOLD')}")
    print(result.summary())
    _print_admission(result)
    for event_type in ("process", "network", "logon", "control"):
        df = result.tables.get(event_type)
        print(f"  {event_type:<8} {len(df) if df is not None else 0:>5} row(s)")
    _print_field_gaps(result)

    if result.issues:
        # Headed "unmapped", not "dropped": most of these are events the canonical
        # schema has no representation for, which is a fact about the schema rather
        # than a defect in the export. Reporting them as errors would be misleading.
        print(f"\n{_c(f'{len(result.issues)} record(s) not mapped:', 'MEDIUM')}")
        for issue in result.issues[:20]:
            print(f"  - {issue}")
        if len(result.issues) > 20:
            print(f"  ... and {len(result.issues) - 20} more")

    print(f"\nWrote {len(written)} file(s) -> {out_dir}")
    print(
        "\nNote: authentication maps to logon events; every other management-API call "
        "maps to a control event, with its verb and resource type read from the call's "
        "own name and service rather than from a list of names. What is reported above "
        "is the remainder nothing could use. Run `python main.py visibility` to see "
        "the resulting posture."
    )
    return 0


def cmd_import_k8s_audit(args: argparse.Namespace, settings: Settings) -> int:
    """Normalize a Kubernetes API server audit log into canonical telemetry."""
    result = K8sAuditSource(directory=Path(args.directory), cluster=args.cluster).load()

    out_dir = Path(args.out_dir) if args.out_dir else settings.raw_data_dir
    written = write_normalized_telemetry(result, out_dir)

    print(f"\n{_c('=== KUBERNETES AUDIT IMPORT ===', 'BOLD')}")
    print(result.summary())
    _print_admission(result)
    for event_type in ("process", "network", "logon", "control"):
        df = result.tables.get(event_type)
        print(f"  {event_type:<8} {len(df) if df is not None else 0:>5} row(s)")
    _print_field_gaps(result)

    if result.issues:
        print(f"\n{_c(f'{len(result.issues)} record(s) not mapped:', 'MEDIUM')}")
        for issue in result.issues[:20]:
            print(f"  - {issue}")
        if len(result.issues) > 20:
            print(f"  ... and {len(result.issues) - 20} more")

    print(f"\nWrote {len(written)} file(s) -> {out_dir}")
    print(
        "\nNote: only RBAC-binding creation and pod-exec map to control events -- "
        "everything else is reported above rather than coerced. Run `python main.py "
        "visibility` to see the resulting posture."
    )
    return 0


def _feedback_store(settings: Settings, override: str | None = None) -> FeedbackStore:
    path = Path(override) if override else settings.raw_data_dir / FEEDBACK_FILENAME
    return FeedbackStore(path)


def cmd_feedback(args: argparse.Namespace, settings: Settings) -> int:
    """Record an analyst verdict, or report how well triage matched past verdicts."""
    store = _feedback_store(settings, args.store)

    if args.finding_id:
        # Recording a verdict re-derives what triage currently says, so agreement is
        # scored against a real disposition rather than an assumed one.
        telemetry = load_telemetry(settings.raw_data_dir)
        findings = run_hunt(telemetry, config=HuntConfig()).findings
        assessments = assess_findings(findings, build_environment_model(telemetry))
        assessment = assessments.get(args.finding_id)
        if assessment is None:
            print(_c(f"No such finding {args.finding_id!r}.", "HIGH"))
            print("Run `python main.py hunt --triage` to list current finding ids.")
            return 2
        store.record(verdict_from_assessment(
            assessment, Verdict(args.verdict), args.analyst, args.note or ""
        ))
        print(
            f"Recorded {_c(args.verdict, 'BOLD')} for {args.finding_id} "
            f"(triage said: {assessment.disposition.value}) -> {store.path}"
        )
        return 0

    verdicts = store.current()
    if not verdicts:
        print(f"No analyst feedback recorded yet ({store.path}).")
        print(
            "Record one with:  python main.py feedback --finding-id <id> "
            "--verdict false_positive --analyst <name>"
        )
        return 0

    metrics = score_feedback(verdicts.values())
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(metrics.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote feedback metrics -> {out}")
        return 0

    print(f"\n{_c('=== ANALYST FEEDBACK ===', 'BOLD')}")
    print(f"  verdicts recorded : {metrics.total}")
    for name, count in sorted(metrics.by_verdict.items()):
        print(f"    {name:<22} {count}")
    print()
    # Reported together on purpose: a layer that abstains from everything scores a
    # perfect agreement rate while being useless.
    print(
        f"  agreement         : {metrics.agreement_rate:.0%} "
        f"({metrics.agreed}/{metrics.scored} where triage took a position)"
    )
    print(
        f"  opinion rate      : {metrics.opinion_rate:.0%} "
        f"({metrics.scored}/{metrics.total}; "
        f"{metrics.system_had_no_opinion} left as needs-review)"
    )

    if metrics.dangerous_disagreements:
        print()
        print(_c(
            f"  {len(metrics.dangerous_disagreements)} finding(s) called BENIGN that an "
            "analyst confirmed as real threats:", "HIGH",
        ))
        for finding_id in metrics.dangerous_disagreements:
            print(_c(f"    - {finding_id}", "HIGH"))

    if metrics.noisiest_rules:
        print()
        print(_c("  measured false-positive cost by rule:", "DIM"))
        for rule_id, count in metrics.noisiest_rules:
            print(f"    {rule_id}  {count} analyst-confirmed false positive(s)")
    return 0


def cmd_benchmark(args: argparse.Namespace, settings: Settings) -> int:
    """Run the incident suite end to end and report what an analyst would receive."""
    cloudtrail = Path(args.cloudtrail) if args.cloudtrail else (
        PROJECT_ROOT / "tests" / "fixtures" / "cloudtrail"
    )
    k8s_audit = Path(args.k8s_audit) if args.k8s_audit else (
        PROJECT_ROOT / "tests" / "fixtures" / "k8s_audit"
    )
    incidents = standard_suite(settings.raw_data_dir, cloudtrail, k8s_audit)
    llm = build_llm() if getattr(args, "llm", False) else NullLLM()
    if getattr(args, "llm", False) and not llm.available:
        print(_c(
            "--llm requested but no LLM is configured (set ATH_LLM_API_KEY); "
            "running the deterministic arm and labelling it as such.", "HIGH",
        ))
    result = run_benchmark(incidents, llm=llm)

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote benchmark -> {out}")
        return 0

    print(f"\n{_c('=== INCIDENT BENCHMARK ===', 'BOLD')}\n")
    for outcome in result.outcomes:
        incident = outcome.incident
        verdict = _c("PASS", "LOW") if outcome.passed else _c("FAIL", "HIGH")
        arm = outcome.configuration + (" (DEGRADED)" if outcome.llm_degraded else "")
        print(f"{_c(incident.incident_id, 'BOLD')}  {incident.name}   [{verdict}]  arm={arm}")
        print(f"  {_c(incident.description, 'DIM')}")

        if incident.is_benign:
            print(
                f"  expected silence; produced {outcome.findings} finding(s) "
                f"in {outcome.cases} case(s), "
                f"{outcome.findings_after_triage} left after triage"
            )
        else:
            print(
                f"  detection : {'yes' if outcome.detected else 'NO'}  |  "
                f"event recall {outcome.event_recall:.0%} "
                f"({outcome.malicious_events_surfaced}/"
                f"{outcome.malicious_events_total})"
            )
            print(
                f"  chain     : the incident landed in one case at "
                f"{outcome.primary_case_recall:.0%} recall, "
                f"{outcome.primary_case_purity:.0%} purity"
            )
        print(
            f"  load      : {outcome.findings} finding(s) -> {outcome.cases} case(s)"
            f"  (triage reduction {outcome.triage_reduction:.0%}, "
            f"{outcome.noise_cases} noise case(s), "
            f"case precision {outcome.case_precision:.0%})"
        )
        print(
            f"  claims    : {outcome.facts} fact, {outcome.inferences} inference, "
            f"{outcome.hypotheses} hypothesis  |  "
            f"{outcome.tool_calls} tool call(s), {outcome.runtime_seconds:.2f}s"
        )
        if outcome.benign_findings_total or outcome.malicious_findings_called_benign:
            wrong = outcome.malicious_findings_called_benign
            print(
                f"  triage    : {outcome.benign_findings_identified}/"
                f"{outcome.benign_findings_total} false positive(s) explained as benign"
                f"  ({outcome.findings} -> {outcome.findings_after_triage} to review)"
                + (_c(f"  [{wrong} TRUE POSITIVE CALLED BENIGN]", "HIGH") if wrong else "")
            )
        trust = "clean" if outcome.trustworthy else "PROBLEM"
        print(
            f"  trust     : {trust} -- {outcome.hallucinated_citations} fabricated "
            f"citation(s), {outcome.calibration_warnings} calibration warning(s), "
            f"{len(outcome.overclaimed_as_fact)} overclaim(s)"
        )
        if outcome.techniques_missing:
            print(_c(f"  missing   : {', '.join(outcome.techniques_missing)}", "HIGH"))
        if outcome.conclusions_missed:
            print(_c(
                f"  not concluded: {', '.join(outcome.conclusions_missed)}", "HIGH"
            ))
        for note in outcome.notes:
            print(_c(f"  note      : {note}", "MEDIUM"))
        print()

    print(_c(
        f"{result.passed}/{result.total} incident(s) met their success condition; "
        f"{result.total_noise_cases} noise case(s) across the suite",
        "BOLD",
    ))
    return 0 if args.no_fail else (0 if result.all_passed else 1)


# ======================================================================================
# Milestone 8 commands: environment understanding and visibility
# ======================================================================================


def cmd_environment(args: argparse.Namespace, settings: Settings) -> int:
    """Describe the environment, including what could not be determined."""
    telemetry = load_telemetry(settings.raw_data_dir)
    env = build_environment_model(telemetry)

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(env.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote environment model -> {out}")
        return 0

    print(_c("=== ENVIRONMENT MODEL ===", "BOLD"))
    print(f"platform    : {env.platform}  ({env.platform_reason})")
    if env.platforms:
        print(f"platforms   : {', '.join(sorted(env.platforms))}")
    print(f"sources     : {', '.join(env.data_sources) or 'unknown'}")
    print(
        f"observed    : {env.event_count} events over "
        f"{env.observation_hours:.1f}h"
    )
    print(f"hosts       : {len(env.hosts)}   identities: {len(env.identities)}")
    print()

    print(_c("-- hosts --", "DIM"))
    for host in env.hosts.values():
        print(f"  {host.name:<8} {_c(host.role, 'MEDIUM'):<24} {host.role_reason}")
    print()

    print(_c("-- identities --", "DIM"))
    for identity in env.identities.values():
        print(f"  {identity.name:<12} {identity.kind:<12} {identity.kind_reason}")
        for signal in identity.privileged_signals:
            print(f"    {_c('privilege signal:', 'HIGH')} {signal}")
    print()

    if env.security_controls:
        print(_c("-- security controls observed --", "DIM"))
        for image, product in sorted(env.security_controls.items()):
            print(f"  {product}  ({image})")
        print()

    # The most important section: printed last so it is what the reader leaves with.
    print(_c("-- NOT determinable from this telemetry --", "HIGH"))
    for unknown in env.undetermined:
        print(f"  - {unknown}")
    return 0


def cmd_crew(args: argparse.Namespace, settings: Settings) -> int:
    """Assemble the specialist crew for an environment, and show what got excluded.

    The visible artifact for Milestone 13's central claim: run this against a
    Windows-only environment, a cloud/Kubernetes-only one, and a hybrid of all three
    (by passing more than one telemetry flag at once), and see three different,
    capability-derived crews -- not the same roster relabeled.
    """
    sets: list[Telemetry] = []
    sources_described: list[str] = []

    if not args.no_windows:
        try:
            sets.append(load_telemetry(settings.raw_data_dir))
            sources_described.append(f"windows synthetic/imported ({settings.raw_data_dir})")
        except FileNotFoundError:
            if not (args.cloudtrail or args.k8s_audit):
                raise

    if args.cloudtrail:
        result = CloudTrailSource(Path(args.cloudtrail)).load()
        sets.append(Telemetry(
            processes=result.tables["process"], network=result.tables["network"],
            logons=result.tables["logon"], controls=result.tables["control"],
        ))
        sources_described.append(f"cloudtrail ({args.cloudtrail})")

    if args.k8s_audit:
        result = K8sAuditSource(Path(args.k8s_audit), cluster=args.cluster).load()
        sets.append(Telemetry(
            processes=result.tables["process"], network=result.tables["network"],
            logons=result.tables["logon"], controls=result.tables["control"],
        ))
        sources_described.append(f"k8s-audit ({args.k8s_audit}, cluster={args.cluster})")

    if not sets:
        print(_c(
            "No telemetry sources selected. Pass --cloudtrail/--k8s-audit, or drop "
            "--no-windows to use the local dataset.", "HIGH",
        ))
        return 1

    telemetry = sets[0] if len(sets) == 1 else merge_telemetry(sets)
    environment = build_environment_model(telemetry)
    tools = ToolBox(telemetry, findings=[], cases=[])
    crew = assemble_crew(environment, tools)

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(crew.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote crew -> {out}")
        return 0

    print(_c("=== ASSEMBLED CREW ===", "BOLD"))
    print(f"sources    : {', '.join(sources_described)}")
    print(f"platforms  : {', '.join(sorted(environment.platforms)) or 'unknown'}")
    by_id = {spec.id: spec for spec in CAPABILITY_REGISTRY}
    print(f"\nstanding up ({len(crew.specialists)}):")
    for specialist in crew.specialists:
        print(f"  {_c('+', 'LOW')} {specialist.name:<14} {by_id[specialist.name].description}")
    print(f"\nexcluded ({len(crew.excluded)}):")
    for spec, reason in crew.excluded:
        print(f"  {_c('-', 'HIGH')} {spec.id:<14} {reason}")
    return 0


def cmd_visibility(args: argparse.Namespace, settings: Settings) -> int:
    """Report telemetry channel availability and the four-state ATT&CK coverage split."""
    telemetry = load_telemetry(settings.raw_data_dir)
    env = build_environment_model(telemetry)
    report = assess_coverage(env)

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"Wrote coverage report -> {out}")
        return 0

    provenance = report.provenance
    print(_c("=== ASSESSED ENVIRONMENT ===", "BOLD"))
    print(
        f"  sources: {', '.join(provenance['data_sources']) or 'unknown'}  |  "
        f"platform: {provenance['platform']}  |  "
        f"{provenance['hosts']} host(s), {provenance['identities']} identity(ies)"
    )
    print(
        f"  {provenance['event_count']} events over "
        f"{provenance['observation_hours']}h  |  "
        f"{provenance['rules_assessed']} rule(s), "
        f"{provenance['techniques_assessed']} technique(s) assessed"
    )
    print()

    print(_c("=== TELEMETRY CHANNELS ===", "BOLD"))
    colours = {
        ChannelState.AVAILABLE: "LOW",
        ChannelState.PARTIAL: "MEDIUM",
        ChannelState.ABSENT_IN_DATA: "HIGH",
        ChannelState.ABSENT_BY_SCHEMA: "HIGH",
    }
    for assessment in env.channels.values():
        state = _c(assessment.state.value, colours[assessment.state])
        print(f"  {assessment.channel.value:<26} {state:<28} {assessment.detail}")
    print()

    print(_c("=== DETECTION SUPPORT ===", "BOLD"))
    # Three separate measurements, printed as three separate things: eligibility (are
    # there rows at all), usability (are the fields this rule filters on populated),
    # and the channel verdict. A rule whose required field is empty is reported here,
    # never as a silent zero in the hunt output.
    verdict_colours = {
        RuleVerdict.USABLE: "LOW",
        RuleVerdict.DEGRADED: "MEDIUM",
        RuleVerdict.UNUSABLE: "HIGH",
        RuleVerdict.NOT_ELIGIBLE: "MEDIUM",
    }
    for rule in report.rules:
        if rule.verdict is RuleVerdict.USABLE and not args.all:
            continue
        verdict = _c(rule.verdict.value, verdict_colours[rule.verdict])
        print(
            f"  {rule.rule_id}  {verdict} "
            f"[channels: {rule.support.value}, {rule.eligible_rows} eligible row(s)]: "
            f"{rule.detail}"
        )
        # Four lists, not one: starved, sparse, "evidence detail reduced" (an optional
        # field too sparse to phrase a finding with, which changes no verdict), and
        # "the question does not arise in this data". The last two are printed whenever
        # they are non-empty, because a reader who sees a rule declare a field and never
        # sees it again cannot tell whether it was measured and passed or skipped.
        named = (
            set(rule.sparse_fields)
            | set(rule.sparse_optional_fields)
            | set(rule.not_applicable_fields)
        )
        for usability in rule.fields:
            if usability.column not in named and not args.all:
                continue
            requirement = "required" if usability.required else "optional"
            population = usability.population
            if not usability.applicable:
                print(
                    f"      {usability.column:<22} "
                    f"{'not applicable':>21}  in "
                    f"{population.rows:<9,} {usability.table} row(s)  "
                    f"{'--':>8}  ({requirement})  "
                    f"[{population.applicability_reason}]"
                )
                continue
            # The applicable fraction is what the verdict reads, so it is the one in
            # the column the eye lands on; the whole-table fraction follows it, and is
            # printed only where the two differ -- an unconditional field has one
            # number and printing it twice would suggest otherwise.
            raw = (
                f"  [{population.raw_fraction:.2%} of all {population.rows:,}]"
                if population.applicable_rows is not None else ""
            )
            print(
                f"      {usability.column:<22} "
                f"{population.measured_populated:>9,} of "
                f"{population.measured_rows:<9,} applicable {usability.table} row(s)  "
                f"{usability.fraction:>8.2%}  ({requirement}){raw}"
            )
    if all(r.verdict is RuleVerdict.USABLE for r in report.rules) and not args.all:
        print("  every rule's declared fields are populated "
              "(use --all to list per-rule detail)")
    print()

    counts = report.counts
    print(_c("=== ATT&CK COVERAGE ===", "BOLD"))
    print(
        f"  detectable {counts['detectable']}  |  "
        f"observable but undetected {counts['observable_undetected']}  |  "
        f"unverifiable {counts['unverifiable']}  |  "
        f"unobservable {counts['unobservable']}"
    )
    print()

    for state, colour, heading in (
        (CoverageState.OBSERVABLE_UNDETECTED, "MEDIUM",
         "OBSERVABLE BUT UNDETECTED -- the data is already here; write a rule"),
        (CoverageState.UNVERIFIABLE, "HIGH",
         "UNVERIFIABLE -- a rule exists but its telemetry does not"),
        (CoverageState.UNOBSERVABLE, "HIGH",
         "UNOBSERVABLE -- no rule can close these; onboard telemetry"),
        (CoverageState.DETECTABLE, "LOW", "DETECTABLE -- covered"),
    ):
        entries = report.in_state(state)
        if not entries or (state is CoverageState.DETECTABLE and not args.all):
            continue
        print(_c(f"-- {heading} ({len(entries)}) --", colour))
        for coverage in entries:
            entry = coverage.entry
            line = f"  {entry.technique_id:<24} {entry.name}  [{entry.tactic}]"
            if coverage.missing_channels:
                line += f"\n      needs: {', '.join(c.value for c in coverage.missing_channels)}"
            if coverage.covering_rules:
                line += f"\n      rules: {', '.join(coverage.covering_rules)}"
            if coverage.degraded_rules:
                line += f"  ({_c('degraded', 'MEDIUM')}: "
                line += f"{', '.join(coverage.degraded_rules)})"
            print(line)
            if entry.note:
                print(f"      {_c(entry.note, 'DIM')}")
        print()
    return 0


# ======================================================================================
# Persistence: durable investigation jobs
# ======================================================================================


def _open_store(settings: Settings, *, allow_memory: bool = False) -> InvestigationStore | None:
    """The configured PostgreSQL store, or an in-memory one when the command allows it."""
    url = getattr(settings, "database_url", None)
    if url:
        from ath.persistence.postgres import PostgresStore

        try:
            return PostgresStore(url)
        except StoreError as exc:  # the driver is an optional extra
            print(str(exc))
            return None
    if allow_memory:
        print("No ATH_DATABASE_URL configured -- using an in-memory store for this process only.")
        return InMemoryStore()
    print(
        "No ATH_DATABASE_URL configured. Durable jobs need PostgreSQL: set ATH_DATABASE_URL "
        "(see .env.example), run `ath jobs migrate`, then retry. `ath jobs run` works "
        "without a database, in a single process."
    )
    return None


def _print_job(store: InvestigationStore, job) -> None:
    case_id = store.get_incident(job.incident_id).case_id
    lease = f"  lease {job.lease_owner}" if job.lease_owner else ""
    error = f"  last error: {job.last_error}" if job.last_error else ""
    print(f"{job.job_id}  {case_id:<10} {job.status.value:<10} "
          f"attempts {job.attempts_made}/{job.max_attempts}{lease}{error}")


def _job_payload(store: InvestigationStore, job) -> dict:
    latest = store.latest_report(job.job_id)
    return {
        "job": job.to_dict(),
        "incident": store.get_incident(job.incident_id).to_dict(),
        "attempts": [a.to_dict() for a in store.list_attempts(job.job_id)],
        "report_revisions": len(store.list_report_revisions(job.job_id)),
        "latest_report": None if latest is None else latest.report,
    }


def _jobs_migrate(args: argparse.Namespace, settings: Settings) -> int:
    store = _open_store(settings)
    if store is None:
        return 2
    print(f"schema version {store.migrate()}")
    return 0


def _jobs_submit(args: argparse.Namespace, settings: Settings, store: InvestigationStore | None = None,
                 *, footing=None) -> tuple[int, list, object]:
    store = store or _open_store(settings)
    if store is None:
        return 2, [], None
    try:
        profile_type = {OperationalProfile.version: OperationalProfile, EvidenceProfile.version: EvidenceProfile}[args.profile]
        profile = profile_type(max_steps=args.max_steps)
    except ValueError as exc:
        print(f"Invalid operational profile: {exc}")
        return 2, [], None
    llm = NullLLM() if args.no_llm else build_llm()
    telemetry = load_telemetry(settings.raw_data_dir)
    footing = footing or derive_footing(telemetry)
    if not footing.cases:
        print("No correlated cases to investigate. Run `python main.py chains` first.")
        return 0, [], footing
    jobs = submit_investigations(
        store, telemetry, settings.raw_data_dir, case_ids=[args.case] if args.case else None,
        profile=profile, model_requested=llm.available, max_attempts=args.max_attempts,
        retry_incomplete=args.retry_incomplete, footing=footing,
    )
    engine = f"model {llm.name}" if llm.available else "deterministic"
    print(f"Queued {len(jobs)} job(s) ({engine}, {profile.version}):")
    for job in jobs:
        _print_job(store, job)
    return 0, jobs, footing


def _jobs_work(args: argparse.Namespace, settings: Settings) -> int:
    store = _open_store(settings)
    if store is None:
        return 2
    worker = Worker(
        store, Executor(store, llm_factory=build_llm), worker_id=args.worker_id,
        lease_seconds=args.lease_seconds,
    )
    print(f"{worker.worker_id}: polling for jobs (Ctrl-C to stop)")
    try:
        processed = worker.run(max_jobs=1 if args.once else args.max_jobs, drain=args.drain,
                               idle_seconds=args.poll_seconds)
    except KeyboardInterrupt:
        print("stopping; a running attempt's lease lapses on its own")
        return 130
    print(f"{worker.worker_id}: processed {processed} job(s)")
    return 0


def _jobs_status(args: argparse.Namespace, settings: Settings) -> int:
    store = _open_store(settings)
    if store is None:
        return 2
    if args.job_id:
        try:
            jobs = [store.get_job(args.job_id)]
        except NotFound:
            print(f"No such job {args.job_id!r}.")
            return 2
    else:
        jobs = store.list_jobs(JobStatus(args.status) if args.status else None)
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps([_job_payload(store, j) for j in jobs], indent=2), encoding="utf-8")
        print(f"Wrote {len(jobs)} job(s) -> {out}")
        return 0
    if not jobs:
        print("No jobs.")
        return 0
    for job in jobs:
        _print_job(store, job)
        if args.job_id:
            for attempt in store.list_attempts(job.job_id):
                print(f"  attempt {attempt.number}  {attempt.outcome.value:<10} worker {attempt.worker_id}"
                      f"  started {attempt.started_at.isoformat(timespec='seconds')}"
                      + (f"  error: {attempt.error}" if attempt.error else ""))
            for revision in store.list_report_revisions(job.job_id):
                print(f"  report revision {revision.revision}  sha256 {revision.sha256[:16]}  "
                      f"{revision.created_at.isoformat(timespec='seconds')}")
    return 0


def _jobs_cancel(args: argparse.Namespace, settings: Settings) -> int:
    store = _open_store(settings)
    if store is None:
        return 2
    try:
        job = store.cancel_job(args.job_id)
    except NotFound:
        print(f"No such job {args.job_id!r}.")
        return 2
    _print_job(store, job)
    return 0


def _jobs_report(args: argparse.Namespace, settings: Settings) -> int:
    store = _open_store(settings)
    if store is None:
        return 2
    try:
        store.get_job(args.job_id)
    except NotFound:
        print(f"No such job {args.job_id!r}.")
        return 2
    revision = store.latest_report(args.job_id)
    if revision is None:
        print("No report revision recorded for this job yet.")
        return 2
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(revision.markdown, encoding="utf-8")
        print(f"Wrote revision {revision.revision} -> {out}")
    else:
        print(revision.markdown)
    return 0


def _jobs_run(args: argparse.Namespace, settings: Settings) -> int:
    """Submit and execute in this process: the lifecycle end to end, database optional."""
    store = _open_store(settings, allow_memory=True)
    code, jobs, footing = _jobs_submit(args, settings, store, footing=None)
    if code or not jobs:
        return code
    llm_factory = None if args.no_llm else build_llm
    executor = Executor(store, llm_factory=llm_factory)
    executor.remember(store.get_incident(jobs[0].incident_id).telemetry_id, footing)
    worker = Worker(store, executor, worker_id=args.worker_id, lease_seconds=args.lease_seconds)
    worker.run(max_jobs=len(jobs), drain=True)
    jobs = [store.get_job(j.job_id) for j in jobs]
    print()
    for job in jobs:
        _print_job(store, job)
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps([_job_payload(store, j) for j in jobs], indent=2), encoding="utf-8")
        print(f"Wrote {len(jobs)} job(s) -> {out}")
    return 0 if all(j.status is JobStatus.COMPLETE for j in jobs) else 3


def cmd_workflow(args: argparse.Namespace, settings: Settings) -> int:
    """Run or resume a checkpointed investigation workflow (see ath.workflow)."""
    from ath import workflow
    from ath.agent.ollama_llm import OllamaUnavailable
    from ath.evaluation import real_cases

    if args.batch is not None:
        if args.telemetry or args.seed_ref or args.detect or args.window_start or args.window_end or args.device:
            print("--batch takes its cases from the spec; drop --telemetry/--seed-ref/--detect/--window/--device.")
            return 2
    else:
        if not args.telemetry or not args.kind:
            print("A single case needs --telemetry and --kind (or use --batch SPEC.json).")
            return 2
        if bool(args.seed_ref) == bool(args.detect):
            print("Choose exactly one of --seed-ref REF (analyst seed, one record) or --detect.")
            return 2
        if (args.window_start is None) != (args.window_end is None):
            print("--window-start and --window-end go together.")
            return 2
    try:
        session = None
        if args.engine == "d1":
            session = workflow.OllamaSession(args.model, workflow.pilot.profile_for(args.profile))
        flow = workflow.Workflow(args.engine, args.profile, session)
        if args.batch is not None:
            index = flow.run_batch(args.batch, args.out)
            print(json.dumps({"counts": index["counts"], "index": str(Path(args.out) / workflow.INDEX)}))
            return 3 if index["counts"].get(workflow.BLOCKED) else 0
        inputs = workflow.CaseInputs(
            key=Path(args.out).name, telemetry=str(Path(args.telemetry).resolve()), kind=args.kind,
            seed_mode=real_cases.ANALYST if args.seed_ref else real_cases.DETECTION,
            anchor_refs=(args.seed_ref,) if args.seed_ref else (),
            window={"start": args.window_start, "end": args.window_end} if args.window_start else None,
            devices=tuple(args.device) if args.device else None, cluster=args.cluster)
        outcome = flow.run_case(args.out, inputs)
    except (workflow.WorkflowRefused, OllamaUnavailable, workflow.ModelNotResident, ValueError) as exc:
        print(f"Refused: {exc}")
        return 2
    print(json.dumps(outcome, indent=2))
    if outcome["status"] == workflow.BLOCKED:
        return 3
    return 0 if outcome["status"] == workflow.COMPLETE else 4


def cmd_demo(args: argparse.Namespace, settings: Settings) -> int:
    """Build the offline demo folder: detection, correlation, investigations, recorded runs."""
    import webbrowser

    from ath.demo import DemoRefused, run_demo

    if args.log_level is None:
        setup_logging("WARNING")  # the per-rule INFO log would bury the summary; --log-level restores it
    try:
        result = run_demo(Path(args.out))
    except DemoRefused as exc:
        logger.error("%s", exc)
        return 2
    detection, inv = result["detection"], result["investigations"]
    print(f"\n{_c('=== ATH OFFLINE DEMO ===', 'BOLD')}  ({result['seconds']}s, no network, no model)")
    print(f"Detect      : {detection['events']} events, {len(detection['findings'])} findings "
          f"({detection['true_positives']} TP / {detection['false_positives']} FP)")
    print(f"Correlate   : {len(detection['cases'])} case(s)")
    print(f"Investigate : {len(inv['rows'])} synthetic scenarios, deterministic engine, "
          f"{inv['correct']}/{len(inv['rows'])} correct")
    print(f"Recorded    : {len(result['recorded']['rows'])} recorded model/deterministic reports"
          if result["recorded"]["available"] else "Recorded    : gallery not present in this installation")
    index = Path(result["index"])
    print(f"\nOpen: {index.as_uri()}")
    if args.open:
        webbrowser.open(index.as_uri())
    return 0


def cmd_jobs(args: argparse.Namespace, settings: Settings) -> int:
    handlers = {
        "migrate": _jobs_migrate, "submit": lambda a, s: _jobs_submit(a, s)[0], "work": _jobs_work,
        "status": _jobs_status, "cancel": _jobs_cancel, "report": _jobs_report, "run": _jobs_run,
    }
    return handlers[args.jobs_command](args, settings)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ath",
        description="Agentic Threat Hunter -- telemetry, hunting and AI investigation.",
    )
    parser.add_argument(
        "--log-level", default=None,
        help="Override log level (DEBUG, INFO, WARNING, ERROR).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate the synthetic telemetry dataset.")
    p_gen.add_argument("--seed", type=int, default=1337, help="RNG seed (default: 1337).")
    p_gen.set_defaults(func=cmd_generate)

    p_stats = sub.add_parser("stats", help="Summarise the generated telemetry.")
    p_stats.set_defaults(func=cmd_stats)

    p_peek = sub.add_parser("peek", help="Show a slice of the unified event timeline.")
    p_peek.add_argument("--device", help="Filter by device, e.g. PC01.")
    p_peek.add_argument("--user", help="Filter by user, e.g. jdoe.")
    p_peek.add_argument(
        "--event-type", choices=[EVENT_PROCESS, EVENT_NETWORK, EVENT_LOGON],
        help="Filter by event type.",
    )
    p_peek.add_argument("--limit", type=int, default=25, help="Rows to display.")
    p_peek.set_defaults(func=cmd_peek)

    p_rules = sub.add_parser("rules", help="List registered detection rules.")
    p_rules.add_argument(
        "-v", "--verbose", action="store_true",
        help="Also show required fields and known false positives.",
    )
    p_rules.set_defaults(func=cmd_rules)

    p_hunt = sub.add_parser("hunt", help="Run detections over the telemetry.")
    p_hunt.add_argument(
        "--rule", action="append",
        help="Run only this rule, e.g. --rule ATH-001. Repeatable.",
    )
    p_hunt.add_argument("--device", help="Show only findings for this device.")
    p_hunt.add_argument("--user", help="Show only findings for this user.")
    p_hunt.add_argument(
        "--min-severity", choices=[s.value.lower() for s in Severity],
        help="Drop findings below this severity.",
    )
    p_hunt.add_argument(
        "--summary", action="store_true",
        help="Print a compact table instead of full detail.",
    )
    p_hunt.add_argument(
        "--no-evidence", action="store_true",
        help="Hide the per-event evidence lines.",
    )
    p_hunt.add_argument(
        "--mitre", action="store_true",
        help="Show candidate MITRE ATT&CK mappings for each finding.",
    )
    p_hunt.add_argument("--json", metavar="PATH", help="Write findings to a JSON file.")
    p_hunt.add_argument(
        "--triage", action="store_true",
        help="Assess each finding for evidence of legitimate activity (never filters).",
    )
    p_hunt.set_defaults(func=cmd_hunt)

    p_eval = sub.add_parser("evaluate", help="Measure detectors against ground truth.")
    p_eval.add_argument("--json", metavar="PATH", help="Write the report as JSON.")
    p_eval.set_defaults(func=cmd_evaluate)

    p_chains = sub.add_parser(
        "chains", help="Correlate findings into investigation cases."
    )
    p_chains.add_argument("--case", help="Show only this case, e.g. CASE-001.")
    p_chains.add_argument(
        "--explain", action="store_true",
        help="Show why each pair of findings was linked.",
    )
    p_chains.add_argument(
        "--min-score", type=int, default=5,
        help="Link score threshold (default: 5).",
    )
    p_chains.add_argument(
        "--allow-circumstantial", action="store_true",
        help="Permit links with no structural evidence -- demonstrates the naive "
             "time-based behaviour this correlator exists to avoid.",
    )
    p_chains.add_argument("--json", metavar="PATH", help="Write cases as JSON.")
    p_chains.set_defaults(func=cmd_chains)

    p_inv = sub.add_parser(
        "investigate", help="Run the autonomous investigation agent over case(s)."
    )
    p_inv.add_argument("--case", help="Investigate only this case, e.g. CASE-001.")
    p_inv.add_argument(
        "--profile", choices=("legacy", *_OPERATIONAL_PROFILES), default="legacy",
        help="operational-v1 enables safeguards; operational-v2 also checks typed evidence assertions; "
             "v3-v6 add checked observation references, context, stable references and control-plane "
             "evidence; operational-v7 adds a benign guard that needs the seed process's ancestry; "
             "operational-v8a..v8d and operational-v8 are the v8 ladder: image-path evidence, sibling "
             "and prevalence probes, a coverage-aware menu, three probes, the v8 prompt, and the "
             "no-probe rule; operational-v8.1 is v8 plus a valid-reference list in every round and in "
             "the repair request (see ath.agent.operational).",
    )
    p_inv.add_argument(
        "--no-llm", action="store_true",
        help="Force deterministic mode even if an API key is configured.",
    )
    p_inv.add_argument(
        "--max-steps", type=int, default=8, help="Specialist step budget (default: 8)."
    )
    p_inv.add_argument(
        "-v", "--verbose", action="store_true",
        help="Also show rejected claims and every tool call made.",
    )
    p_inv.add_argument("--json", metavar="PATH", help="Write investigations to JSON.")
    p_inv.set_defaults(func=cmd_investigate)

    p_report = sub.add_parser(
        "report", help="Investigate case(s) and render a calibrated Markdown report."
    )
    p_report.add_argument("--case", help="Report only this case, e.g. CASE-001.")
    p_report.add_argument(
        "--no-llm", action="store_true",
        help="Force deterministic mode even if an API key is configured.",
    )
    p_report.add_argument(
        "--max-steps", type=int, default=8, help="Specialist step budget (default: 8)."
    )
    p_report.add_argument(
        "--out-dir", metavar="DIR",
        help="Directory to write reports to (default: ./reports).",
    )
    p_report.add_argument(
        "--stdout", action="store_true", help="Print to stdout instead of writing files."
    )
    p_report.add_argument(
        "--json", action="store_true",
        help="Also write the structured report as JSON alongside the Markdown.",
    )
    p_report.set_defaults(func=cmd_report)

    p_engineer = sub.add_parser(
        "engineer", help="Run the detection-engineering loop (propose/evaluate/iterate)."
    )
    p_engineer.add_argument("--json", metavar="PATH", help="Write iteration reports as JSON.")
    p_engineer.set_defaults(func=cmd_engineer)

    p_import = sub.add_parser(
        "import-defender",
        help="Normalize a real Microsoft Defender advanced-hunting export.",
    )
    p_import.add_argument(
        "directory", nargs="?",
        help="Directory containing DeviceProcessEvents/DeviceNetworkEvents/"
             "DeviceLogonEvents export files (CSV or JSON, discovered by name).",
    )
    p_import.add_argument("--process", help="Explicit path to a DeviceProcessEvents export.")
    p_import.add_argument("--network", help="Explicit path to a DeviceNetworkEvents export.")
    p_import.add_argument("--logon", help="Explicit path to a DeviceLogonEvents export.")
    p_import.add_argument(
        "--out-dir", metavar="DIR",
        help="Where to write normalized telemetry (default: ./data/raw).",
    )
    p_import.set_defaults(func=cmd_import_defender)

    p_ct = sub.add_parser(
        "import-cloudtrail",
        help="Normalize an AWS CloudTrail export into canonical telemetry.",
    )
    p_ct.add_argument("directory", help="Directory of CloudTrail *.json files.")
    p_ct.add_argument("--out-dir", metavar="PATH", help="Where to write canonical CSVs.")
    p_ct.set_defaults(func=cmd_import_cloudtrail)

    p_k8s = sub.add_parser(
        "import-k8s-audit",
        help="Normalize a Kubernetes API server audit log into canonical telemetry.",
    )
    p_k8s.add_argument("directory", help="Directory of Kubernetes audit *.json files.")
    p_k8s.add_argument(
        "--cluster", default="default",
        help="Cluster identifier used to synthesise the device column (default: 'default').",
    )
    p_k8s.add_argument("--out-dir", metavar="PATH", help="Where to write canonical CSVs.")
    p_k8s.set_defaults(func=cmd_import_k8s_audit)

    p_env = sub.add_parser(
        "environment",
        help="Describe the environment this telemetry came from, and what it cannot show.",
    )
    p_env.add_argument("--json", metavar="PATH", help="Write the model as JSON.")
    p_env.set_defaults(func=cmd_environment)

    p_crew = sub.add_parser(
        "crew",
        help="Assemble the specialist crew for an environment, and show what got excluded.",
    )
    p_crew.add_argument(
        "--no-windows", action="store_true",
        help="Exclude the local Windows synthetic/imported dataset.",
    )
    p_crew.add_argument("--cloudtrail", metavar="PATH", help="Include a CloudTrail export.")
    p_crew.add_argument("--k8s-audit", metavar="PATH", help="Include a Kubernetes audit log.")
    p_crew.add_argument(
        "--cluster", default="default",
        help="Cluster identifier for --k8s-audit (default: 'default').",
    )
    p_crew.add_argument("--json", metavar="PATH", help="Write the assembled crew as JSON.")
    p_crew.set_defaults(func=cmd_crew)

    p_vis = sub.add_parser(
        "visibility",
        help="Telemetry channels and ATT&CK coverage: detectable / undetected / unobservable.",
    )
    p_vis.add_argument("--json", metavar="PATH", help="Write the coverage report as JSON.")
    p_vis.add_argument(
        "--all", action="store_true",
        help="List every assessed technique, not just gaps.",
    )
    p_vis.set_defaults(func=cmd_visibility)

    p_bench = sub.add_parser(
        "benchmark",
        help="Run the incident suite end to end and measure what an analyst receives.",
    )
    p_bench.add_argument("--json", metavar="PATH", help="Write results as JSON.")
    p_bench.add_argument("--cloudtrail", metavar="PATH",
                         help="Directory of CloudTrail JSON for the cloud incident.")
    p_bench.add_argument("--k8s-audit", metavar="PATH",
                         help="Directory of Kubernetes audit JSON for the K8s incident.")
    p_bench.add_argument("--no-fail", action="store_true",
                         help="Always exit 0, even when an incident misses its bar.")
    p_bench.add_argument("--llm", action="store_true",
                         help="Run the LLM arm: the identical pipeline with the configured "
                              "model planning and synthesising. Results are recorded, not "
                              "reproducible; see docs/m14-data-acquisition-plan.md 5.1.")
    p_bench.set_defaults(func=cmd_benchmark)

    p_fb = sub.add_parser(
        "feedback",
        help="Record an analyst verdict, or report triage agreement with past verdicts.",
    )
    p_fb.add_argument("--finding-id", help="Finding to record a verdict for.")
    p_fb.add_argument(
        "--verdict", choices=[v.value for v in Verdict],
        help="What the analyst concluded.",
    )
    p_fb.add_argument("--analyst", default="unknown", help="Who decided.")
    p_fb.add_argument("--note", help="Free-text rationale.")
    p_fb.add_argument("--store", metavar="PATH", help="Feedback log location.")
    p_fb.add_argument("--json", metavar="PATH", help="Write metrics as JSON.")
    p_fb.set_defaults(func=cmd_feedback)

    p_jobs = sub.add_parser(
        "jobs",
        help="Durable operational investigations: queue cases, run workers, read report revisions.",
    )
    jobs_sub = p_jobs.add_subparsers(dest="jobs_command", required=True)

    def _submit_options(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--profile", choices=(OperationalProfile.version, EvidenceProfile.version),
                            default=EvidenceProfile.version, help="Persisted investigation profile (default: operational-v2).")
        parser.add_argument("--case", help="Queue only this case id (default: every correlated case).")
        parser.add_argument("--no-llm", action="store_true",
                            help="Deterministic investigation even when a model is configured.")
        parser.add_argument("--max-steps", type=int, default=OperationalProfile.max_steps,
                            help="Operational step budget per case.")
        parser.add_argument("--max-attempts", type=int, default=3,
                            help="How many times a faulting attempt may be retried in total.")
        parser.add_argument("--retry-incomplete", action="store_true",
                            help="Also retry attempts that ended incomplete (a result, not a fault).")

    def _worker_options(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--worker-id", help="Name recorded on every attempt this worker makes.")
        parser.add_argument("--lease-seconds", type=float, default=60.0,
                            help="How long a claim stays valid without a heartbeat.")

    jobs_sub.add_parser("migrate", help="Create the PostgreSQL tables (safe to repeat).")
    p_submit = jobs_sub.add_parser("submit", help="Register the telemetry and queue investigation jobs.")
    _submit_options(p_submit)
    p_work = jobs_sub.add_parser("work", help="Claim and execute queued jobs.")
    _worker_options(p_work)
    p_work.add_argument("--once", action="store_true", help="Process at most one job, then exit.")
    p_work.add_argument("--max-jobs", type=int, help="Exit after this many jobs.")
    p_work.add_argument("--drain", action="store_true", help="Exit when the queue is empty.")
    p_work.add_argument("--poll-seconds", type=float, default=2.0, help="Idle poll interval.")
    p_status = jobs_sub.add_parser("status", help="List jobs, or show one job's attempts and revisions.")
    p_status.add_argument("job_id", nargs="?", help="A job id; omit to list jobs.")
    p_status.add_argument("--status", choices=[s.value for s in JobStatus], help="Filter the listing.")
    p_status.add_argument("--json", metavar="PATH", help="Write jobs, attempts and latest reports as JSON.")
    p_cancel = jobs_sub.add_parser("cancel", help="Cancel a queued or running job.")
    p_cancel.add_argument("job_id")
    p_report = jobs_sub.add_parser("report", help="Print or write a job's latest report revision.")
    p_report.add_argument("job_id")
    p_report.add_argument("--out", metavar="PATH", help="Write the Markdown here instead of printing.")
    p_run = jobs_sub.add_parser(
        "run", help="Submit and execute in this process (in-memory store when no database is set).",
    )
    _submit_options(p_run)
    _worker_options(p_run)
    p_run.add_argument("--json", metavar="PATH", help="Write jobs, attempts and reports as JSON.")
    p_jobs.set_defaults(func=cmd_jobs)

    p_demo = sub.add_parser(
        "demo", help="Offline two-minute demo: writes a browsable folder with a landing page.",
    )
    p_demo.add_argument("--out", default="ath-demo-output",
                        help="Output folder (default: ./ath-demo-output); rebuilt if a previous demo wrote it.")
    p_demo.add_argument("--open", action="store_true", help="Open the landing page in a browser.")
    p_demo.set_defaults(func=cmd_demo)

    p_flow = sub.add_parser(
        "workflow",
        help="Checkpointed telemetry -> seed -> investigation -> report runs (one case or a batch).",
    )
    flow_sub = p_flow.add_subparsers(dest="workflow_command", required=True)
    p_flow_run = flow_sub.add_parser(
        "run", help="Run or resume one case (--telemetry) or a batch (--batch); sealed stages are reused.",
    )
    p_flow_run.add_argument("--telemetry", type=Path, help="Telemetry export (file or directory).")
    p_flow_run.add_argument("--kind", choices=("winlogbeat", "elastic-winevent", "k8s", "cloudtrail",
                                               "defender", "canonical"), help="Telemetry adapter.")
    p_flow_run.add_argument("--cluster", default="default", help="Cluster name for k8s sources.")
    p_flow_run.add_argument("--seed-ref", help="Analyst seed: one native ref naming exactly one record.")
    p_flow_run.add_argument("--detect", action="store_true",
                            help="Detection mode: the slice must correlate to exactly one incident.")
    p_flow_run.add_argument("--window-start", help="ISO timestamp with timezone (inclusive).")
    p_flow_run.add_argument("--window-end", help="ISO timestamp with timezone (inclusive).")
    p_flow_run.add_argument("--device", action="append", help="Keep only this device. Repeatable.")
    p_flow_run.add_argument("--engine", choices=("deterministic", "d1"), default="deterministic")
    p_flow_run.add_argument("--profile", choices=tuple(v for v in _OPERATIONAL_PROFILES if v != "operational-v1"),
                            default="operational-v5")
    p_flow_run.add_argument("--model", default="qwen3.5:9b", help="Ollama model tag (d1 only).")
    p_flow_run.add_argument("--batch", type=Path, help="A real-cases spec (real-cases-v1) to run as a batch.")
    p_flow_run.add_argument("--out", type=Path, required=True,
                            help="Run directory (one case) or batch directory; resumed if it exists.")
    p_flow.set_defaults(func=cmd_workflow)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    settings = load_settings()
    setup_logging(args.log_level or settings.log_level)

    try:
        return int(args.func(args, settings))
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return 2
    except KeyError as exc:
        # Unknown rule id: a caller error, reported clearly rather than as a crash.
        logger.error("%s", exc)
        return 2
    except Exception:  # noqa: BLE001 -- top-level guard, full trace goes to the log
        logger.exception("Unhandled error while running %r", args.command)
        return 1


if __name__ == "__main__":
    sys.exit(main())
