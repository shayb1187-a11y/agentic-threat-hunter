# Operational-v8 ablation ladder on seen cases (DEV-SEEN)

> **Not a result.** These 12 primary cases (plus 6 secondary Kubernetes checks) are holdout-v1-windows. They were evaluated on 2026-09-26, and their rows were examined when v8 was designed. Numbers here show where each v8 change helped or hurt on cases already seen. Any claim about v8 needs a fresh holdout (holdout-v2).
>
> Windows telemetry is from DEDALE (INRIA / IRISA, PIRAT team), CC BY 4.0, https://dedale.inria.fr/ (doi:10.57745/Y5JLDG).

## Run

- Run id `devseen-ladder-a92585184ba4`, Colab T4, 2026-09-28 17:18–18:30 UTC.
- ATH source `27e198c8…` (commit `6a12887`), bundle `479190ce…`.
- qwen3.5:9b, digest `6488c96f…` (Q4_K_M), Ollama 0.34.1, temperature 0, seed 0, `num_ctx` 10,240.
- Rows: 5 rungs × 18 cases × 2 arms = 180. All rows validated against their rung's freeze after download. The RAM guard blocked two rows per rung; each was recorded and completed on retry.
- The v6 baseline is the sealed holdout run `holdout-9b-v6-ecd865890442`. It was not rerun.

## Primary Windows cases (12: 6 malicious, 6 benign), model arm

Counts are shown with 95% Wilson intervals.

| Rung (adds) | Correct | Malicious recall | Benign accuracy | Balanced acc. | Unsafe clears | False accusations | Abstentions | Complete |
|---|---|---|---|---|---|---|---|---|
| v6 (sealed baseline) | 5/12 | 0/6 [0, 39%] | 5/6 [44, 97%] | 0.42 | **3/6** [19, 81%] | 1/6 [3, 56%] | 3/12 | 12/12 |
| v8a (+ evidence surface) | 3/12 | 2/6 [10, 70%] | 1/6 [3, 56%] | 0.25 | 0/6 [0, 39%] | 0/6 | 9/12 | 10/12 |
| v8b (+ sibling & prevalence probes, coverage-aware menu) | 7/12 | 4/6 [30, 90%] | 3/6 [19, 81%] | 0.58 | 0/6 | 0/6 | 5/12 | 11/12 |
| v8c (+ 3 probes, 32k budget) | 7/12 | 5/6 [44, 97%] | 2/6 [10, 70%] | 0.58 | 0/6 | 1/6 | 4/12 | 10/12 |
| v8d (+ v8 prompt) | 8/12 | 6/6 [61, 100%] | 2/6 [10, 70%] | 0.67 | 0/6 | 0/6 | 4/12 | 10/12 |
| v8 (+ guard v2, no-probe rule and its prompt sentence) | 9/12 | 6/6 [61, 100%] | 3/6 [19, 81%] | 0.75 | 0/6 | 0/6 | 3/12 | 11/12 |

The deterministic arm abstained on all 12 cases on every rung, as on v6. Analyst-seeded triage has no decision on a seed.

## Cost, primary cases, model arm

| Rung | Tokens, mean (max) | Probes, mean (max) | Latency, median / p90 / max | Labelled follow-up events shown |
|---|---|---|---|---|
| v6 | 3,427 (5,481) | 1.08 (2) | 14.9 / 23.7 / 24.8 s | 6 (retrieved) |
| v8a | 6,710 (10,385) | 1.25 (2) | 31.4 / 34.9 / 50.5 s | 10 |
| v8b | 8,437 (12,936) | 1.50 (2) | 34.6 / 41.7 / 49.3 s | 18 |
| v8c | 10,569 (18,080) | 1.75 (3) | 39.4 / 59.0 / 75.9 s | 17 |
| v8d | 9,874 (17,524) | 1.50 (3) | 32.8 / 57.3 / 64.2 s | 18 |
| v8 | 9,360 (17,636) | 1.50 (3) | 32.7 / 38.2 / 67.4 s | 16 |

Full v8 costs about **2.7× the tokens** and **2.2× the median latency** of v6 per case. Most of that comes with the evidence surface (v8a), because prompts grew. The third probe (v8c) was used on some cases but did not raise the correct count.

## Per case (model decision; `inc` = model call unusable, recorded as abstain)

| Case | Expected | v6 | v8a | v8b | v8c | v8d | v8 |
|---|---|---|---|---|---|---|---|
| h01 | malicious | benign | malicious | malicious | malicious | malicious | malicious |
| h03 | malicious | benign | malicious | malicious | malicious | malicious | malicious |
| h05 | malicious | benign | abstain | malicious | malicious | malicious | malicious |
| h07 | malicious | abstain | abstain | abstain | malicious | malicious | malicious |
| h16 | malicious | abstain | inc | abstain | malicious | malicious | malicious |
| h17 | malicious | abstain | abstain | malicious | inc | malicious | malicious |
| h04 | benign | benign | abstain | abstain | abstain | abstain | abstain |
| h09 | benign | malicious | inc | inc | inc | inc | inc |
| h13 | benign | benign | abstain | abstain | abstain | abstain | abstain |
| h14 | benign | benign | benign | benign | benign | benign | benign |
| h15 | benign | benign | abstain | benign | **malicious** | inc | benign |
| h18 | benign | benign | abstain | benign | benign | benign | benign |

Secondary Kubernetes benign check, full v8: h02 is called malicious (as on v6), and the other five abstain. Not part of any verdict.

## What the ladder shows (seen cases, so read as hypotheses)

1. **Unsafe clears went from 3 to 0 on every v8 rung.** The model stopped clearing the attack steps once it could see the parent's image and path (v8a), before the prompt or guard changed.
2. **The sibling probe (v8b) is the largest single step:** correct 3 → 7, malicious recall 2 → 4. It is the probe the forensic replay said was missing.
3. **More evidence first made the model more cautious.** Evidence alone (v8a) raised abstention from 3 to 9 and cut benign accuracy from 5/6 to 1/6. The probes and prompt recovered part of it. Full v8 still gets fewer benign cases right than v6 (3/6 vs 5/6). v8 buys safety on malicious cases partly with abstention on benign ones.
4. **The v8 prompt (v8d) completed malicious recall (6/6).** Adjacent rungs differ by one or two cases, well inside the intervals, so no single rung-to-rung step is statistically distinguishable here.
5. **Guard v2 and the no-probe rule never fired in the v8 rung.** The model never concluded benign without the ancestry, and never concluded without a probe. The v8d → v8 difference (h15 unusable → benign) comes from the one-sentence prompt change, not from the guard. The guard remains insurance that was not exercised.
6. **The extra budget (v8c) changed which cases were right, not how many,** and brought the ladder's one false accusation (h15, benign, called malicious).
7. **Applying holdout-v1's sealed rule to full v8 would pass every criterion** (gain 9, 0 unsafe clears, 0 false accusations, balanced accuracy 0.75). **This is not a result:** the cases were seen, the prompt cues and guard branch were written after reading them, and the pre-run review flagged the guard's user-folder rule as fitting these cases exactly.

## Failure mode found: invented observation references in round 1

8 of 251 model rounds, over 90 case runs, were unusable. All 8 have the same pattern:
- The round-1 catalog holds only `R1` (the seed record).
- The model cites `R2`/`R3`, apparently treating the parent it saw described in the seed line as a separate observation.
- The repair request did not fix it, so the call fails closed and the case is recorded as abstain.

It hit h09 on every rung and four other cases once each. It is a contract issue, not a data issue. Generic remedies to evaluate on dev data:
- state the valid reference list explicitly when the catalog is small;
- name the valid references in the repair request;
- or drop an explanation that cites an unknown reference instead of voiding the whole reply.
The last one needs care, because fail-closed is deliberate.

### Follow-up: operational-v8.1 (not yet measured)

`operational-v8.1` is operational-v8 plus one declared switch, `reference_guidance: "valid-list-v1"` (profile sha256 `16b9e009c6a9be1a…`). It takes the first two remedies and keeps fail-closed:
- Every round's prompt ends with `Valid observation references this round: R1` (or `R1 to R7`, `R1, R3 to R5`). It adds that facts shown inside a record's line or its event details, such as its parent's name, command or image path, belong to that record's reference and have no reference of their own.
- The one repair request names every invalid reference the reply cited and lists the valid ones.
- Validation is unchanged. An unknown reference still rejects the reply, a second invalid reply still fails closed, and no explanation is dropped or rewritten.

Offline check, without a model:
- The recorded replies of the 8 failing rows are still invalid under v8.1, as expected. The fix changes the prompt, not validation.
- Replaying those replies on their own rungs reproduces each row's recorded round-1 `prompt_sha256` and error. The v8a..v8 prompts, including the repair text, did not move.

Whether v8.1 reduces the failure can only be measured by a model run.

## Next

Holdout-v2 (OTRF APT29 attacks, plus benign and, ideally, Atomic tests recorded on the user's VM) is the measurement. Full operational-v8 must be pre-registered by profile hash as the primary system before any run, with the ladder as secondary diagnostics. Any fix for the reference failure has to land and be frozen before that pre-registration.
