"""Versioned operational policy beside, never inside, the frozen experiment arms.

This composes existing tools and investigators. It does not prove that a cited event
supports an interpretation; ClaimVerifier still checks references, not entailment.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import asdict, dataclass, replace
from typing import ClassVar
from uuid import uuid4

from ath.agent.benign_guard import (
    GUARD_V2_VERSION,
    GUARD_VERSION,
    benign_guard_decision,
    benign_guard_v2_decision,
    retrieved_event_ids,
    seed_ancestry,
)
from ath.agent.claims import ClaimVerifier
from ath.agent.investigator import RESPONSE_SCHEMA, D1Investigator, InvestigatorConfig
from ath.agent.llm import LLMClient, LLMResponse, NullLLM
from ath.agent.no_probe_rule import NO_PROBE_RULE_VERSION, no_probe_decision
from ath.agent.orchestrator import InvestigationConfig, InvestigationOrchestrator
from ath.agent.references import (
    CONTEXT_VERSION,
    CONTROL_VERSION,
    REFERENCE_SCHEMA,
    REFERENCE_VERSION,
    STABLE_SCHEMA,
    STABLE_VERSION,
    AncestryGuardInvestigator,
    ContextReferenceInvestigator,
    ControlPlaneInvestigator,
    ReferenceInvestigator,
    StableReferenceInvestigator,
)
from ath.agent.state import InvestigationState, InvestigationStatus
from ath.agent.structured import EvidenceInvestigator, finalise_evidence
from ath.agent.tools import ToolBox
from ath.agent.v8 import (
    CATALOG_DETAILS,
    REFERENCE_GUIDANCE_VERSION,
    V8_CATALOG_VERSION,
    V8Investigator,
    v8_system_text,
)
from ath.correlation.chain import InvestigationCase
from ath.environment.model import EnvironmentModel
from ath.hunting.finding import Finding
from ath.telemetry.loader import Telemetry


@dataclass(frozen=True)
class OperationalProfile:
    """Finite per-case limits; effective values and their hash accompany every run.

    Timeouts are cooperative, not process preemption. Token usage is checked between
    calls and after the final reply; an in-flight request can exceed the token budget.
    Missing usage stops the model path instead of silently treating it as free.
    """

    version: ClassVar[str] = "operational-v1"
    max_steps: int = 8
    max_probes: int = 2
    tool_call_budget: int = 64
    tool_max_rows: int = 100
    tool_max_chars: int = 2048
    time_budget_seconds: float = 120.0
    token_budget: int = 24000
    max_output_tokens: int = 768
    max_prompt_bytes: int = 65536

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if name == "time_budget_seconds":
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                    raise ValueError(f"{name} must be finite and positive")
            elif isinstance(value, bool) or not isinstance(value, int) or value < (0 if name == "max_probes" else 1):
                raise ValueError(f"{name} must be a {'nonnegative' if name == 'max_probes' else 'positive'} integer")
        # D1 records a seed and a conclusion in addition to each probe.
        if self.max_steps < self.max_probes + 2:
            raise ValueError("max_steps must accommodate seed, probes, and conclusion")

    def to_dict(self) -> dict:
        return {
            "version": self.version, **asdict(self),
            "reject_unretrieved": True, "prompt_contract": True, "ledger": True,
        }

    def sha256(self) -> str:
        body = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(body.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceProfile(OperationalProfile):
    """Version 2 adds typed predicates without changing version 1's prompt or policy."""

    version: ClassVar[str] = "operational-v2"
    max_output_tokens: int = 1536


@dataclass(frozen=True)
class ReferenceProfile(EvidenceProfile):
    """Checked observation references, with a GPU-friendly total case deadline."""

    version: ClassVar[str] = "operational-v3"
    time_budget_seconds: float = 300.0


@dataclass(frozen=True)
class ContextProfile(ReferenceProfile):
    """Operational-v3 references, with each event's recorded host, program and command shown."""

    version: ClassVar[str] = "operational-v4"


@dataclass(frozen=True)
class StableContextProfile(ContextProfile):
    """Operational-v4 with short stable references, one repair request and script wording."""

    version: ClassVar[str] = "operational-v5"


@dataclass(frozen=True)
class ControlPlaneProfile(StableContextProfile):
    """Operational-v5 plus citable control-plane actions and control-plane probes."""

    version: ClassVar[str] = "operational-v6"


@dataclass(frozen=True)
class AncestryGuardProfile(ControlPlaneProfile):
    """Operational-v6 plus the benign guard and the v7 prompt.

    A model ``benign`` on a case whose seed holds a process-creation record becomes
    ``abstain`` unless the run retrieved that process's parent (see
    :mod:`ath.agent.benign_guard`). The v7 prompt drops the v5 "signed ... supports benign"
    cue, says absence of evidence of harm is not evidence of benign intent, and asks for
    the ancestry before a benign. Limits are v6's; the guard is named in ``to_dict``.
    """

    version: ClassVar[str] = "operational-v7"

    def to_dict(self) -> dict:
        return {**super().to_dict(), "benign_guard": GUARD_VERSION}


# -- operational-v8: a ladder of switchable, frozen rungs over one code path -------------
# Motivated by the forensic replay of holdout-v1-windows (see ath.agent.v8). The cases
# are seen; every rung is development work and any claim about one needs a fresh holdout.


@dataclass(frozen=True)
class V8Profile(AncestryGuardProfile):
    """Operational-v8a and the base of the ladder: v7 plus the v8 evidence surface.

    Every rung runs :class:`~ath.agent.v8.V8Investigator`; what differs is only the
    switches below, ``max_probes`` and ``token_budget``. :meth:`to_dict` declares all of
    them under ``v8_switches`` (with ``catalog_details``, which no rung changes), so two
    rungs' ``to_dict`` differ exactly by what one switched on. ``system_prompt_sha256`` is
    the digest of the text actually sent (:func:`~ath.agent.v8.v8_system_text`), which
    states the no-probe rule where it is enforced.
    Switches are class attributes, not fields: a rung is a frozen, named configuration,
    not something a caller tunes per run.
    """

    version: ClassVar[str] = "operational-v8a"
    evidence_surface: ClassVar[bool] = True
    v8_probes: ClassVar[bool] = False
    coverage_aware_menu: ClassVar[bool] = False
    menu_wording: ClassVar[str] = "v7"
    system_prompt: ClassVar[str] = "v7"
    guard: ClassVar[str] = GUARD_VERSION
    no_probe_rule: ClassVar[bool] = False
    reference_guidance: ClassVar[str | None] = None

    def switches(self) -> dict:
        switches = {
            "evidence_surface": self.evidence_surface, "catalog_details": CATALOG_DETAILS,
            "v8_probes": self.v8_probes,
            "coverage_aware_menu": self.coverage_aware_menu, "menu_wording": self.menu_wording,
            "max_probes": self.max_probes, "token_budget": self.token_budget,
            "system_prompt": self.system_prompt,
            "system_prompt_sha256": hashlib.sha256(self.system_text().encode()).hexdigest(),
            "benign_guard": self.guard, "no_probe_rule": NO_PROBE_RULE_VERSION if self.no_probe_rule else None,
        }
        # Declared only where it is on: v8a..v8 predate it, and their frozen digests must not move.
        if self.reference_guidance is not None:
            switches["reference_guidance"] = self.reference_guidance
        return switches

    def system_text(self) -> str:
        """The system prompt this rung sends."""
        return v8_system_text(self.system_prompt, self.no_probe_rule)

    def to_dict(self) -> dict:
        return {**super().to_dict(), "benign_guard": self.guard, "v8_switches": self.switches()}


@dataclass(frozen=True)
class V8ProbeProfile(V8Profile):
    """Operational-v8b: v8a plus parent_activity, image_prevalence, the coverage-aware
    menu and the v8 menu wording. Two probes, as v7."""

    version: ClassVar[str] = "operational-v8b"
    v8_probes: ClassVar[bool] = True
    coverage_aware_menu: ClassVar[bool] = True
    menu_wording: ClassVar[str] = "v8"


@dataclass(frozen=True)
class V8DepthProfile(V8ProbeProfile):
    """Operational-v8c, the budget rung: v8b with a third probe and a token budget sized
    for it -- the two change together.

    v7's 24,000 tokens was sized for two probes (three model calls). A third probe adds a
    fourth call, and the budget counts every call's prompt and reply: on the seen
    holdout-v1 bundle a scripted three-probe walk estimates up to ~22k prompt tokens per
    case at 3 characters per token (system prompts included), ~25k with four full
    replies -- over 24,000. 32,000 keeps v7's 8,000 per call for four calls.
    A case that exceeds it is recorded as incomplete with "token budget exhausted",
    never cut silently.
    """

    version: ClassVar[str] = "operational-v8c"
    max_probes: int = 3
    token_budget: int = 32000


@dataclass(frozen=True)
class V8PromptProfile(V8DepthProfile):
    """Operational-v8d, the prompt rung: v8c with the v8 system prompt (see ath.agent.v8)."""

    version: ClassVar[str] = "operational-v8d"
    system_prompt: ClassVar[str] = "v8"


@dataclass(frozen=True)
class OperationalV8Profile(V8PromptProfile):
    """Operational-v8: v8d with guard v2 (see benign_guard) and the no-probe rule, which
    its system prompt states in one added sentence (so ``system_prompt_sha256`` moves too)."""

    version: ClassVar[str] = "operational-v8"
    guard: ClassVar[str] = GUARD_V2_VERSION
    no_probe_rule: ClassVar[bool] = True


V8_LADDER = (V8Profile, V8ProbeProfile, V8DepthProfile, V8PromptProfile, OperationalV8Profile)
"""The rungs in order; each adds exactly the switches its docstring names."""


@dataclass(frozen=True)
class OperationalV81Profile(OperationalV8Profile):
    """Operational-v8.1: operational-v8 plus the valid-reference guidance
    (:data:`~ath.agent.v8.REFERENCE_GUIDANCE_VERSION`).

    Each round's prompt lists the references valid in that round and says that facts
    shown inside a record's line have no reference of their own; the repair request names
    the invalid references and lists the valid ones. Validation and fail-closed are v8's:
    an unknown reference still rejects a reply. Its ``to_dict`` differs from
    operational-v8's only by ``version`` and ``v8_switches.reference_guidance``.
    Motivated by the DEV-SEEN ladder run (docs/v8-dev-seen-ladder.md); development work.
    """

    version: ClassVar[str] = "operational-v8.1"
    reference_guidance: ClassVar[str | None] = REFERENCE_GUIDANCE_VERSION


V8_PROFILES = (*V8_LADDER, OperationalV81Profile)
"""Every profile :class:`~ath.agent.v8.V8Investigator` runs: the frozen ladder, then the
rungs added after it was recorded."""


class _OperationalLLM:
    """Per-investigation accounting and bounded calls around an existing client."""

    def __init__(self, client: LLMClient, profile: OperationalProfile, started: float):
        self.client = client
        self.profile = profile
        self.started = started
        self.name = client.name
        self.available = client.available
        self.tokens_used = 0
        self.usage_unknown = False

    def complete(self, system, prompt, max_tokens=1024, timeout_seconds=None) -> LLMResponse:
        remaining = self.profile.time_budget_seconds - (time.perf_counter() - self.started)
        if remaining <= 0:
            return LLMResponse(error="time budget exhausted", model=self.name)
        if self.tokens_used >= self.profile.token_budget or self.usage_unknown:
            return LLMResponse(error="token budget exhausted or usage unavailable", model=self.name)
        if len(system.encode("utf-8")) + len(prompt.encode("utf-8")) > self.profile.max_prompt_bytes:
            return LLMResponse(error="prompt byte budget exceeded", model=self.name)
        timeout = min(remaining, timeout_seconds) if timeout_seconds is not None else remaining
        try:
            response = self.client.complete(
                system, prompt,
                max_tokens=min(max_tokens, self.profile.max_output_tokens,
                               self.profile.token_budget - self.tokens_used),
                timeout_seconds=timeout,
            )
        except Exception as exc:
            # Do not persist arbitrary transport exception text, which can contain secrets.
            self.usage_unknown = True
            return LLMResponse(error=f"model client raised {type(exc).__name__}", model=self.name)
        self.tokens_used += response.total_tokens or 0
        self.usage_unknown |= response.input_tokens is None or response.output_tokens is None
        if response.ok and response.truncated:
            return replace(response, error="model reply truncated")
        if response.ok and self.usage_unknown:
            return replace(response, error="model token usage unavailable")
        # The frozen parser deliberately tolerates missing fields. Operational replies
        # must at least carry the required shape before that parser is invoked.
        if response.ok and not _reply_shape_valid(response.parsed):
            return replace(response, error="invalid investigation response shape")
        return response


def _reply_shape_valid(payload: object) -> bool:
    if not isinstance(payload, dict) or not set(RESPONSE_SCHEMA["required"]) <= payload.keys():
        return False
    if any(not isinstance(payload[key], str) for key in (
        "evidence_gap", "next_probe", "probe_reason", "disposition",
    )):
        return False
    explanations = payload["explanations"]
    probe = payload["next_probe"].strip().lower()
    if probe != "none" and re.fullmatch(r"p[1-9][0-9]*", probe) is None:
        return False
    return isinstance(explanations, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("label"), str)
        and isinstance(item.get("statement"), str)
        and isinstance(item.get("evidence"), list)
        and all(isinstance(event_id, str) for event_id in item["evidence"])
        for item in explanations
    )


def investigate_operational(
    case: InvestigationCase,
    telemetry: Telemetry,
    findings: list[Finding],
    *,
    llm: LLMClient | None = None,
    profile: OperationalProfile | None = None,
    environment: EnvironmentModel | None = None,
) -> InvestigationState:
    """Run D1 with a model, or deterministic specialists when none is requested.

    Each invocation owns its tools, counters and run ID, even if a caller reuses the
    model client. A configured but unavailable model produces an incomplete result.
    Partial model conclusions remain in the audit results, but are withheld from the
    reportable claims and final disposition when execution cannot complete reliably.
    """
    profile = profile or OperationalProfile()
    started = time.perf_counter()
    tools = ToolBox(
        telemetry, findings, [case], tool_call_budget=profile.tool_call_budget,
        max_rows=profile.tool_max_rows, max_chars=profile.tool_max_chars, ledger=True,
    )
    verifier = ClaimVerifier(telemetry)
    model_requested = llm is not None and not isinstance(llm, NullLLM)
    guarded = _OperationalLLM(llm, profile, started) if model_requested else None
    v8 = isinstance(profile, V8Profile)
    environment_note = ""
    if v8 and environment is None:
        # Prevalence needs an environment; build it from the case telemetry and say so.
        from ath.environment.model import build_environment_model
        environment = build_environment_model(telemetry)
        environment_note = "built by the operational layer from the case telemetry (none was supplied)"
    if guarded is not None and v8:
        engine = V8Investigator(
            tools, verifier, llm=guarded,
            config=InvestigatorConfig(
                max_steps=profile.max_steps, max_probes=profile.max_probes,
                max_tokens=profile.max_output_tokens,
                time_budget_seconds=profile.time_budget_seconds,
                token_budget=profile.token_budget, reject_unretrieved=True, prompt_contract=True,
            ),
            profile=profile, environment=environment,
        )
    elif guarded is not None:
        investigator = (AncestryGuardInvestigator if isinstance(profile, AncestryGuardProfile) else
                        ControlPlaneInvestigator if isinstance(profile, ControlPlaneProfile) else
                        StableReferenceInvestigator if isinstance(profile, StableContextProfile) else
                        ContextReferenceInvestigator if isinstance(profile, ContextProfile) else
                        ReferenceInvestigator if isinstance(profile, ReferenceProfile) else
                        EvidenceInvestigator if isinstance(profile, EvidenceProfile) else D1Investigator)
        engine = investigator(
            tools, verifier, llm=guarded,
            config=InvestigatorConfig(
                max_steps=profile.max_steps, max_probes=profile.max_probes,
                max_tokens=profile.max_output_tokens,
                time_budget_seconds=profile.time_budget_seconds,
                token_budget=profile.token_budget, reject_unretrieved=True, prompt_contract=True,
            ),
        )
    else:
        engine = InvestigationOrchestrator(
            tools, verifier, llm=NullLLM(), environment=environment,
            config=InvestigationConfig(
                max_steps=profile.max_steps, use_llm_planner=False, use_llm_synthesis=False,
                tool_output_budget=4096, time_budget_seconds=profile.time_budget_seconds,
                token_budget=profile.token_budget, reject_unretrieved=True, prompt_contract=True,
            ),
        )
    state = engine.investigate(case)
    if isinstance(profile, EvidenceProfile):
        finalise_evidence(state, telemetry, verifier, profile.tool_max_rows)
        if isinstance(profile, ReferenceProfile):
            state.investigation["evidence_verification"].update({
                "version": (V8_CATALOG_VERSION if v8 else
                            CONTROL_VERSION if isinstance(profile, ControlPlaneProfile) else
                            STABLE_VERSION if isinstance(profile, StableContextProfile) else
                            CONTEXT_VERSION if isinstance(profile, ContextProfile) else REFERENCE_VERSION),
                "schema_sha256": hashlib.sha256(json.dumps(
                    STABLE_SCHEMA if isinstance(profile, StableContextProfile) else REFERENCE_SCHEMA,
                    sort_keys=True).encode()).hexdigest(),
            })
    state.environment = environment
    state.run_id = str(uuid4())
    state.llm_requested = model_requested
    elapsed = time.perf_counter() - started
    reasons = list(state.llm_errors)
    if model_requested and not guarded.available:
        reasons.append("configured model unavailable")
        state.llm_errors.append("configured model unavailable")
    if state.llm_unparseable_responses:
        reasons.append("unparseable model reply")
    if state.status in (InvestigationStatus.STEP_LIMIT, InvestigationStatus.BUDGET_LIMIT):
        reasons.append(state.status.value)
    stop = state.investigation.get("stop_reason", "")
    if model_requested and stop != "model chose no probe":
        reasons.append(stop or "model investigation did not conclude")
    if tools.budget_hits:
        reasons.append("tool budget exhausted")
    if elapsed >= profile.time_budget_seconds:
        reasons.append("time budget exhausted")
    if guarded is not None and guarded.tokens_used >= profile.token_budget:
        reasons.append("token budget exhausted")
    if state.rejected_claims:
        reasons.append("claims failed evidence verification")
    rounds = state.investigation.get("rounds", [])
    if any(r.get("invalid_probe") or any(r.get("dropped", {}).values()) for r in rounds):
        reasons.append("model reply contained invalid or over-limit decisions")
    if model_requested and state.investigation.get("final_disposition") in ("benign", "malicious"):
        if not any(c.source == "llm" and c.evidence_ids for c in state.claims):
            reasons.append("model disposition has no accepted cited explanation")
    reasons = list(dict.fromkeys(reasons))
    original_status = state.status.value
    original_disposition = state.investigation.get("final_disposition")
    if reasons:
        state.status = InvestigationStatus.INCOMPLETE
        state.claims = [claim for claim in state.claims if claim.source != "llm"]
        if model_requested:
            state.investigation["final_disposition"] = "abstain"
            state.investigation["abstained"] = True
            # Keep provisional results for audit, explicitly labelled when the report
            # builder incorporates their notes into its limitations.
            state.results = [
                replace(result, notes=tuple("Provisional model output (incomplete): " + n for n in result.notes))
                if result.agent == "investigator:conclude" else result
                for result in state.results
            ]
        state.plan_log.append("operational result incomplete: " + "; ".join(reasons))
    no_probe = None
    if v8 and profile.no_probe_rule:
        # Before the guard: a verdict on the seed alone is withheld whichever way it went.
        no_probe = no_probe_decision(
            original_disposition if model_requested else None,
            state.investigation.get("probes_run", []), complete=not reasons,
            engine="d1" if model_requested else "deterministic",
        )
        if no_probe["applied"]:
            state.investigation["final_disposition"] = "abstain"
            state.investigation["abstained"] = True
            state.plan_log.append("no-probe rule: " + no_probe["reason"])
    guard = None
    if isinstance(profile, AncestryGuardProfile):
        # Decided on what the run recorded; the same pure function drives the offline replay.
        decide = (benign_guard_v2_decision if v8 and profile.guard == GUARD_V2_VERSION
                  else benign_guard_decision)
        guard = decide(
            original_disposition if model_requested else None,
            seed_ancestry(telemetry, case.event_ids), retrieved_event_ids(state.tool_calls),
            complete=not reasons,
            **({"telemetry": telemetry, "case": case, "tool_calls": state.tool_calls,
                "environment": environment} if decide is benign_guard_v2_decision else {}),
        )
        if guard["applied"]:
            state.investigation["final_disposition"] = "abstain"
            state.investigation["abstained"] = True
            state.plan_log.append("benign guard: " + guard["reason"])
    state.investigation["operational"] = {
        "profile": profile.to_dict(), "profile_sha256": profile.sha256(),
        "engine": "d1" if model_requested else "deterministic",
        "outcome": "incomplete" if reasons else "complete", "reasons": reasons,
        "engine_status": original_status, "model_disposition": original_disposition,
        "elapsed_seconds": elapsed,
        "tokens_used": guarded.tokens_used if guarded is not None and not guarded.usage_unknown else None,
        "tool_calls_served": tools.calls_served, "tool_calls_refused": tools.budget_hits,
        "tool_results_truncated": tools.truncations,
    }
    if guard is not None:
        state.investigation["operational"]["benign_guard"] = guard
    if no_probe is not None:
        state.investigation["operational"]["no_probe_rule"] = no_probe
    if v8:
        state.investigation["operational"]["v8"] = {
            "switches": profile.switches(),
            "network_coverage": getattr(engine, "coverage", None) or {
                "network_rows": int(len(telemetry.network)),
                "note": "deterministic engine: no probe menu was built"},
            **({"environment": environment_note} if environment_note else {}),
        }
    return state
