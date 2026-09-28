# Holdout-v2: pre-registration (DRAFT TEMPLATE)

> Attack telemetry from OTRF Security-Datasets (APT29 evaluation), https://github.com/OTRF/Security-Datasets, MIT License, Copyright (c) 2021 Open Threat Research Forge.

> **DRAFT. Nothing below is sealed.** Every `«…»` is filled at freeze time, from the FINAL
> spec, `HOLDOUT-V2-MANIFEST.json` and `FREEZE.json`, **before any model call on these
> cases**. Until then this file registers nothing and no run under holdout-v2 counts.
>
> Telemetry excerpts, if any are later quoted here, come from OTRF Security-Datasets
> (APT29 evaluation, Day 1 and Day 2), https://github.com/OTRF/Security-Datasets, and
> from the maintainer's own VM recordings. Neither is committed.

Recorded on «date», **before any model call on these cases**. After this record the
cases, labels, arms, profiles, rules and source must not change until the results are
in. Any change means a new holdout.

## What is sealed

| Item | Value |
|---|---|
| Protocol | `holdout-v2` (`HOLDOUT_V2_PROTOCOL` in `src/ath/evaluation/holdout_v2.py`) |
| ATH source hash (`source_hash()`) | «sha256» |
| FINAL spec (`spec-holdout-v2.json`, sha256) | «sha256» |
| Case bundle (`bundle_sha256`) | «sha256» |
| Upload ZIP of the bundle (sha256) | «sha256» |
| Aliases file (`ALIASES.json`, sha256) | «sha256» |
| Estate baselines | `otrf-apt29` «sha256»; `vm-«name»` «sha256» |
| Freeze (`freeze_sha256`) | «sha256» |
| Colab notebook source bundle | «sha256» (`notebooks/ath_holdout_v2_gpu.ipynb`, built by `scripts/build_real_cases_notebook.py --holdout-v2`) |
| Builder | `scripts/build_holdout_v2.py` at commit «commit», seed 20260928 |
| Model | qwen3.5:9b, temperature 0, 1 repeat |
| Seed mode | analyst-seeded investigation, not end-to-end ATH; one initial record per case |

### Arms

| Arm | Engine | Profile | Role | Profile sha256 |
|---|---|---|---|---|
| `d1-v8.1` | d1 | operational-v8.1 | **primary** | «sha256; pinned in the spec from `profile_for`» |
| `det-v8.1` | deterministic | operational-v8.1 | **baseline** | «sha256; pinned in the spec» |
| `d1-v6` | d1 | operational-v6 | secondary diagnostic | «sha256 from the freeze» |
| `d1-v8a` | d1 | operational-v8a | secondary diagnostic | «sha256» |
| `d1-v8b` | d1 | operational-v8b | secondary diagnostic | «sha256» |
| `d1-v8c` | d1 | operational-v8c | secondary diagnostic | «sha256» |
| `d1-v8d` | d1 | operational-v8d | secondary diagnostic | «sha256» |
| `d1-v8` | d1 | operational-v8 | secondary diagnostic | «sha256» |

The verdict is computed for `d1-v8.1` against `det-v8.1` and no other pair. No
argument, summary option or CLI flag can move it. Every other arm is a secondary
diagnostic: its full panel and cost are reported, and wherever it beats the primary
that is listed in `secondary_findings`. A finding never changes the conclusion.

## Decision rule

Investigative value counts as **demonstrated** only if all of these hold, for the
primary against the baseline:

1. Primary correct minus baseline correct is at least **«gain»** (declared as
   round(«N» planned cases / 4)).
2. The primary makes at most 1 unsafe clear (a malicious case called benign).
3. The primary makes at most 1 false accusation (a benign case called malicious).
4. On Windows, the primary's balanced accuracy is above 0.5, with at least one correct
   malicious and at least one correct benign case.
5. The same within every source that holds both labels («otrf-apt29», «vm-name if it
   carries attacks»). Single-label sources are named in the verdict's notes as not
   assessed.

If any fails, the result is **not demonstrated**, and every failing criterion is named.
Only completed rows can be correct. Missing, blocked, errored or uninvestigable primary
or baseline rows count as incorrect. The result is complete only when every primary
and baseline row is present. Any scripted row voids it.

**Reported alongside the verdict, not used to decide it:** every arm's panel (correct,
malicious recall, benign accuracy, abstention, unsafe-clear and false-accusation rates,
decision coverage), each with a 95% Wilson interval; balanced accuracy with a stratified
bootstrap interval (2000 resamples, seed 20260927); the same panel per source, per
platform and per capture; the paired primary-against-baseline table with an exact
McNemar p-value (descriptive); the cost table per arm (tokens, model calls, probes, tool
calls, latency median/p90/max, useful evidence retrieved, new evidence shown), each with
its count of rows that could not say.

## Cases and planned counts

Planned counts, declared before the FINAL build:

| Source | Malicious | Benign |
|---|---|---|
| `otrf-apt29` | «10» | «5» |
| `vm-«name»` | «0, or the number of labelled Atomic tests (at most 6)» | «10» |
| **Total** | «…» | «…» |

`max_single_label_source_fraction` = 0.40. Replacement rule: «copy
`REPLACEMENT_RULE` from the builder». Replacements declared: «none».

Case table (keys from a seeded shuffle; "Events" is the size of the sealed slice):

| Key | Source | Capture | Host alias | Label | Technique or seed image | Seed type | Window (h) | Events |
|---|---|---|---|---|---|---|---|---|
| «c01» | «…» | «…» | «HOST-nn» | «…» | «…» | «…» | «…» | «…» |

## Source confounding (sealed before any model call)

| Source | Malicious | Benign | Single-label |
|---|---|---|---|
| «otrf-apt29» | «…» | «…» | «no» |
| «vm-name» | «…» | «…» | «yes/no» |

Single-label fraction «…» (cap 0.40). Source-only accuracy «…», source-only balanced
accuracy «…». «If the VM holds benign cases only: a model answering "VM = benign,
APT29 = majority label" scores the source-only figures above without investigating.
Criterion 5 is the guard within otrf-apt29.»

## Selection rules (declared before the FINAL build)

«Copy `SELECTION_RULES` from `HOLDOUT-V2-MANIFEST.json`.» In short:

- **Malicious APT29 seeds.** The resolved anchors M01..M11 from the OTRF notes, one per
  emulation-plan step, minus any without local data; at most 2 per parent→child pattern;
  at most 4 per (capture, host), by seeded draw. «M02 was dropped by the host cap on the
  current data.»
- **Windows.** Malicious: seed ±30 min on the seed's host, clipped to the capture.
  Benign: duration matched to a partner (seeded), shifted inside the allowed span,
  clipped only when the span is shorter.
- **APT29 benign.** The notes' candidates B01..B09; a window must end before its host's
  attack onset minus 2 min. «B01, B02, B08, B09 excluded by that rule.»
- **VM benign.** Seeded sampler over process creations in sessions `labels.json`
  declares attack-free; ≥45 min between picks in one session; the first 3 picks that can
  be admin-looking are.
- **VM malicious (if any).** One case per Atomic test in `labels.json`.

## Leak lint and shortcut checks (after aliasing)

| Check | Result |
|---|---|
| Alias residue (original host/user spellings left in model-visible columns) | «…» |
| Source-identifying tokens after aliasing | «…» |
| Dataset tokens (`mordor`, `apt29`, `dmevals`, `victim`, `otrf`, `securitydatasets`) in any column | «…: e.g. the lab's domain token in command lines; label words such as `victim` are rewritten by the label-word normaliser, other tokens reported» |
| Data file names in provenance columns | «0 expected: the loader hashes file names» |
| Native host names in `source_ref` (not aliased; kept in bundle files, never rendered into prompts, pinned by a test) | «…» |
| One threshold on event count separates labels, per source | «…» |
| One threshold on window length separates labels, per source | «…» |
| Cases with byte-identical slices | «…» |

## Known limitations (declared now, not discovered later)

- **APT29 training exposure.** The ATT&CK Evaluations APT29 emulation and these OTRF
  recordings have been public since 2020 and widely written up. A model may have seen
  the plan, the payload names or these logs. Malicious recall on `otrf-apt29` may
  measure recall of a known scenario rather than investigation.
- **One lab.** All APT29 cases come from one four-host lab over two sessions of 32 and
  38 minutes; they are correlated, not independent. Seeds on the same host and capture
  share almost all of their telemetry («n» cases with byte-identical slices).
- **Label-dependent benign clipping.** An APT29 benign window ends before its host's
  attack onset, which is known from the labels. Window end, and so window length and
  event count, carry label information a label-blind rule would not.
- **@timestamp skew on Security logons.** Sysmon records are stamped with UtcTime (the
  host clock), Security 4624/4625 with the collector's @timestamp; on the Day 2 hosts the
  two differ by up to about seven minutes.
- **Quiet same-lab benign hosts.** The two hosts no plan step names (one per day) carry very few records,
  so those benign windows are quieter than any attack window. The VM recordings exist to
  supply busy benign cases.
- **Benign is not publisher-verified.** APT29: no emulation-plan activity on that host
  before the window's end. VM: no attack activity recorded in the session per the
  recorder's notes.
- **Analyst-seeded.** Results say nothing about whether ATH detection would have raised
  the case.
- «With «N» cases, one decision moves accuracy by «100/N» points. The result is a
  measurement with the stated intervals, not a precise estimate.»

## Not evaluated

«Copy `not_evaluated` from the spec verbatim; every report of this holdout quotes it.»

- End-to-end detection (cases are analyst-seeded).
- Kubernetes and cloud discrimination (Windows cases only).
- Unseen attack scenarios (the malicious APT29 side is a public, widely documented emulation).
- VM discrimination, unless the VM recordings carry labelled Atomic tests.

## Exclusions

«Copy `excluded` from the manifest.» All DEDALE material; all holdout-v1-windows cases
and sources (DEV-SEEN); the k8s and cloud corpora; every OTRF dataset other than APT29
Day 1 and Day 2; the APT29 anchors and candidates dropped by the rules above, each with
its reason.

## Dry runs (disclosed)

«List any deterministic or pipeline dry run on the FINAL bundle before the Colab run,
with its folder. The DRAFT bundle (`bundle-draft-1`, APT29 only) was built to prove the
pipeline; it was never frozen or run.»
