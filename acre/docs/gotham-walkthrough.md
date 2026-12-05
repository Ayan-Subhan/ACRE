# ACRE on Gotham: walkthrough for the meeting

A guided path through the work from dataset selection to the current rung, written to be presented
in order. Every section says what was done, how the code does it (file, function, and line), the
command that reproduces it, the result file to open, and the number to show. The short status is
in [`gotham-progress.md`](gotham-progress.md); the full reasoning and every table are in
[`gotham-implementation-plan.md`](gotham-implementation-plan.md), cited here as 'plan §n'.

This document is maintained: it is updated whenever a result or a code file it cites changes, and
the change log at the end records what moved. Line numbers are correct as of the last entry there.

All paths are relative to `acre/`. Commands run from `acre/` with `..\.venv\Scripts\python.exe`,
written below as `python`.

---

## 0. Map of the repository

| Kind | Where | What it holds |
| --- | --- | --- |
| Extractor | [`src/acre/extract/gotham.py`](../src/acre/extract/gotham.py) | PCAP to three views, labels, causal snapshots, `TRAIN_EXCLUDED` |
| Attack code | [`src/acre/attacks/`](../src/acre/attacks/) | ART wrappers and attack runner; `gotham.py` holds what the three Gotham views need (§16) |
| Shared evaluation | [`src/acre/evaluate.py`](../src/acre/evaluate.py) | metrics and the false-alarm-budget threshold, used by every rung |
| AAD's networks | [`src/acre/models/`](../src/acre/models/) | the MLP, CNN, and LSTM of the base paper, unchanged |
| Model settings | [`config/models.yaml`](../config/models.yaml) | architectures and the original training schedule |
| Pipeline scripts | `scripts/10` to `scripts/31` | one script per step, numbered in the order they run |
| Extracted data | `data/processed/gotham/` | flows, sequences, host windows, snapshots (gitignored, regenerates in about 8 minutes) |
| Result files | `artifacts/reports/gotham_*` | one Markdown table and one JSON per run, plus run logs |
| Saved scores | `artifacts/models/gotham_*` | per-fold, per-seed model outputs that later rungs reuse without retraining |

---

## 1. Dataset selection

**What and why.** M0 to M4 reproduced AAD (Verma et al., IEEE TCE 71(4), 2025) on CICIoT2023.
CICIoT2023 ships only window-mean features: no port, no MQTT or CoAP field, no packet order. A
defense split by what an attacker must pay to change each feature needs those, so on Oct 25 the
dataset was judged insufficient, and on Oct 28 three datasets were chosen, all to be re-extracted
from PCAPs by one extractor: Gotham 2025 first, then CICIoT2023 and IoT-23.

**Show.** [`ciciot2023-label-quality.md`](../../aad/docs/ciciot2023-label-quality.md) for why CICIoT2023 fell
short; plan §0 and §2 for Gotham's record: Zenodo 14502760, 110 PCAPs, 25.1 GB, 78 devices in 12
families, 6 scenarios.

**Issue to state.** Gotham's testbed needs Ubuntu with KVM, so the dataset is used first and new
attack traffic waits for a Linux host (plan §6).

---

## 2. The label join

**What.** Gotham labels packets in per-device CSVs, not in the PCAPs, so every packet has to be
matched to its CSV row.

**How the code works.** [`LabelIndex.lookup`](../src/acre/extract/gotham.py#L207) holds each CSV as
sorted arrays of timestamps and a hashed key of addresses and ports, and matches in two tiers: the
exact timestamp plus key first, then the timestamp alone
([gotham.py:209-212](../src/acre/extract/gotham.py#L209)). The CSV writes ports as floats and
reports the inner ports of GRE-tunnelled packets with the outer addresses, so
[`transport_ports`](../src/acre/extract/gotham.py#L139) parses through GRE and GRETAP the way
Tshark does ([gotham.py:150](../src/acre/extract/gotham.py#L150)). Before that fix 74% of packets
found a label; after it, 100%.

**Reproduce.** `python scripts/10_check_gotham_join.py` checks the join on a sample of packets
straight from the zip archive (it needs the original `GothamDataset2025.zip`).

**Show.** Plan §3.4 for the tiers and the GRE table.

---

## 3. Extraction: one pass, three views

**What.** Each PCAP is read once and written as three aligned views, split by what an attacker has
to pay to change them.

| View | Content | Unit | Rows | Attacker cost |
| --- | --- | --- | ---: | --- |
| A | 21 flow statistics and the protocol | flow | 14,008,716 | cheap |
| B | the first 32 packets as tokens (direction, size bin, TCP flags) | flow | 2,305,308 | medium |
| C | host behavior over a 60 s window | host window | 43,526 | expensive |

**How the code works.** [`DeviceExtractor.consume`](../src/acre/extract/gotham.py#L401) is the
single packet loop. For each packet it labels the packet
([gotham.py:437](../src/acre/extract/gotham.py#L437)), updates the host window that view C reads
([gotham.py:448](../src/acre/extract/gotham.py#L448)), and updates the flow that views A and B read
([gotham.py:456](../src/acre/extract/gotham.py#L456)). A flow is keyed order-independently, so both
directions land on one flow, while 'forward' means the direction of the first packet. A flow takes
an attack label over a benign one ([gotham.py:488](../src/acre/extract/gotham.py#L488)). A window's
label is the attack class holding the most packets in it, with the whole label distribution kept
beside it ([gotham.py:707](../src/acre/extract/gotham.py#L707)). Flow statistics are computed in
[`_stats`](../src/acre/extract/gotham.py#L341) and written by
[`_emit`](../src/acre/extract/gotham.py#L363). The causal records added for rung 3 are described
in §12.

[`scripts/11_extract_gotham.py`](../scripts/11_extract_gotham.py) runs one worker per device,
largest first. [`scripts/12_verify_gotham_extract.py`](../scripts/12_verify_gotham_extract.py)
checks the output: packet reconciliation, join keys between the views, the `ipt_n` identity, and
absence patterns, three of them as failing assertions.

**Reproduce.**

```
python scripts/11_extract_gotham.py --root <unzipped dataset> --out data/processed/gotham --workers 5
python scripts/12_verify_gotham_extract.py --out data/processed/gotham
```

**Show.** `data/processed/gotham/extract_summary.csv` (per device: packets, flows, sequences,
windows, label coverage); [`artifacts/reports/gotham_verify.log`](../artifacts/reports/gotham_verify.log)
for the verifier's output. Totals have been identical on 5 consecutive runs: 35,877,022 packets,
14,008,716 flows, 2,305,308 sequences, 43,526 windows.

**Fixes worth mentioning.** Flow direction was first taken from address order, leaving a third of
flows with no forward packet. View C first had no label column. Periodicity was first measured
from flow starts, which is undefined in 84% of windows. Unmeasurable values were first stored as
0.0, which made one feature appear to mean the opposite of what it means (+0.330 against a true
-0.089). Plan §3.3 and §3.7.

---

## 4. Decisions the data forced

**The unit is the host window.** Class balance inverts between units rather than shrinking: DDoS is
99.2% of flows and 0.3% of windows, benign 0.4% and 87.4%, and C2 rises from 67 flows to 690
windows. Plan §3.7.

**Three labels are excluded.** [`TRAIN_EXCLUDED`](../src/acre/extract/gotham.py#L125) removes
`Unlabelled` (890 windows, no CSV match), `Unknown` (129, the release's own label for the scanning
scenario), and `Amplification` (2 windows on 1 device), leaving 42,505 windows in 6 classes. The
extractor still writes them, so the gap stays visible. Plan §9.

**The architecture is a ladder.** Multi-view stacking with a learned fusion, compared rung by rung
with one variable changed at each step. Plan §5.

| Rung | Feature sets | Base models | Fusion | Section here |
| --- | --- | --- | --- | --- |
| 1 | one shared vector | AAD's 3 networks | OR | §7 |
| 2 | one shared vector | AAD's 3 networks | learned | §8 |
| 3 | 3 cost-split views | one model per view | learned | §9, §10, §12 |
| 4 | 3 cost-split views | one model per view | conformal | §13 |
| 5 | 3 cost-split views | one model per view | calibrated, learned | §14 |

---

## 5. Analyses that shaped the design

These scripts measure properties of the host-window table that every later rung depends on. Each
prints its tables; the logs are the result files.

| Script | Question | Headline | Result |
| --- | --- | --- | --- |
| [`13`](../scripts/13_gotham_cross_device_calibration.py) | Does a threshold calibrated on one device hold on another? | No: a 1% budget becomes 0% to 71% | `gotham_13_calibration.log`, plan §5.1 |
| [`14`](../scripts/14_gotham_zero_cell_mechanism.py) | Why do some transfer cells read exactly 0%? | The off-site scores sit just under the threshold, so 0% is fragile | `gotham_14_zero_cell.log`, plan §5.1 |
| [`15`](../scripts/15_gotham_overlap_predicts.py) | What predicts transfer, overlap or device family? | Traffic-shape overlap, rho -0.775; family does not | `gotham_15_overlap.log`, plan §5.1 |
| [`16`](../scripts/16_gotham_overlap_clusters.py) | Pooling unit for calibration | Overlap groups at tau 0.20 cover 77 devices, family 72 | `gotham_16_clusters.log`, plan §5.1 |
| [`17`](../scripts/17_gotham_c2_ablation.py) | Is C2 detection just packet volume? | No, but the margin is thin | `gotham_17_c2_ablation.log`, plan §3.3 |
| [`18`](../scripts/18_gotham_periodicity_per_device.py) | Do timing features hold per device? | For BruteForce yes (worst device 0.88 AUC); for C2 the direction flips | `gotham_18_periodicity.log`, plan §3.3 |
| [`19`](../scripts/19_gotham_independent_verification.py) | Re-derive the above with separate code | Reproduces them, with assertions | `gotham_19_verification.log` |

The logs are in `artifacts/reports/`, generated on Nov 15 from the current data. Script 19 is an independent second implementation, which is
how several of the claims above were corrected before they were written down.

---

## 6. Checks before training

**What.** Plan §3.5 requires four checks before any model is trained.

| Check | Script and function | Outcome |
| --- | --- | --- |
| Round trip against the released CSVs | [`20`](../scripts/20_gotham_precheck.py): [`round_trip`](../scripts/20_gotham_precheck.py#L80), with flows rebuilt from the CSV by separate code in [`rebuild_flows`](../scripts/20_gotham_precheck.py#L55) | Pass |
| Label sanity | [`20`](../scripts/20_gotham_precheck.py) `main`, packets per raw label per scenario | Pass |
| Join integrity between views | [`12`](../scripts/12_verify_gotham_extract.py) | Pass |
| Leakage probe | [`21`](../scripts/21_gotham_prepare_windows.py): [`probe`](../scripts/21_gotham_prepare_windows.py#L142) | Measured |

**How the window table and split are built.**
[`scripts/21_gotham_prepare_windows.py`](../scripts/21_gotham_prepare_windows.py)
[`build`](../scripts/21_gotham_prepare_windows.py#L99) makes one row per window with 56 columns:
11 host-window features, 25 averages over the flows the host started in the window, 17 averages
over those flows' first 8 tokens, and 3 absence indicators. The split is
[`ATTACK_FOLDS`](../scripts/21_gotham_prepare_windows.py#L65): four folds, each testing 2 of the 8
attack-bearing devices and a quarter of the 70 benign-only ones, so all five attack classes appear
in every test fold. The last 20% of each training capture, by time, is the validation slice
([21:131-134](../scripts/21_gotham_prepare_windows.py#L131)). The probe measures duplicates
([21:148](../scripts/21_gotham_prepare_windows.py#L148)), what one feature can do alone
([21:167](../scripts/21_gotham_prepare_windows.py#L167)), and overlap between train and test
([21:182](../scripts/21_gotham_prepare_windows.py#L182)).

**Reproduce.**

```
python scripts/20_gotham_precheck.py --root <unzipped dataset>
python scripts/21_gotham_prepare_windows.py
```

**Show.** [`gotham_20_precheck.log`](../artifacts/reports/gotham_20_precheck.log) and
[`gotham_leakage_probe.md`](../artifacts/reports/gotham_leakage_probe.md).

**Issues the checks found, worth saying aloud.**
- Four of the release's CSVs contain other devices' packets, from a filename prefix match in its
  pipeline. One case touches labels: 47 windows of `combined-cycle-1`.
- 39% of windows are exact duplicates, and 37% to 40% of test rows equal a training row.
- 96.5% to 100% of test attack windows come from a host that also attacks in training. The split
  holds out the victim, never the attacker, so every score is for a known attacker on a new link.

---

## 7. Rung 1: AAD's detector as published

**What.** AAD's MLP, CNN, and LSTM on the 56-column shared vector, joined by OR.

**How the code works.** [`scripts/22_gotham_rung1.py`](../scripts/22_gotham_rung1.py).
[`scale`](../scripts/22_gotham_rung1.py#L77) applies the M1 scaling, signed log on heavy-tailed
columns and MinMax fitted on training rows only. The models come unchanged from
[`mlp.py`](../src/acre/models/mlp.py#L14), [`cnn.py`](../src/acre/models/cnn.py#L16), and
[`lstm.py`](../src/acre/models/lstm.py#L17), compiled by
[`compile_model`](../src/acre/models/base.py#L55). Two operating points are scored: argmax per model
then OR ([22:220](../scripts/22_gotham_rung1.py#L220)), and a shared 1% false-alarm budget
([22:226](../scripts/22_gotham_rung1.py#L226)), where
[`budget_thresholds`](../scripts/22_gotham_rung1.py#L106) finds the largest per-model allowance
whose OR stays within 1% on validation benign windows, each threshold coming from
[`threshold_for_fpr`](../src/acre/evaluate.py#L108). Metrics are
[`binary_metrics`](../src/acre/evaluate.py#L39) via [`summarise`](../scripts/22_gotham_rung1.py#L96).

**Reproduce.**

```
python scripts/22_gotham_rung1.py
python scripts/22_gotham_rung1.py --batch-size 64 --max-epochs 200 --patience 15 --tag sched
```

The first is the repository's own schedule; the second is sized to the data.

**Show.** [`gotham_rung1.md`](../artifacts/reports/gotham_rung1.md) and
[`gotham_rung1_sched.md`](../artifacts/reports/gotham_rung1_sched.md).

| OR fusion at a 1% budget, pooled over 4 folds, 3 seeds | As configured | Sized to the data |
| --- | ---: | ---: |
| Balanced accuracy | 76.2% | **98.5%** |
| Worst fold | 63.8% | 96.2% |
| C2 recall, worst fold | | 69% |

**Points to make.** The original schedule (batch 1,024, patience 4) was tuned for millions of
CICIoT2023 rows and stops after a few hundred gradient steps on 25,000 windows, so the fair
baseline is the right-hand column. OR as published is worse than the MLP alone, because it
inherits the LSTM's false alarms. A Random Forest on the same table scores 99.7%. C2 is the weak
class.

---

## 8. Rung 2: a learned fusion rule on the same networks

**What.** The OR is replaced by a logistic regression on the three networks' outputs. Nothing is
retrained.

**How the code works.** [`scripts/23_gotham_rung2.py`](../scripts/23_gotham_rung2.py) reads rung
1's saved scores, turns them into [`logits`](../scripts/23_gotham_rung2.py#L58), and fits the
meta-learner in [`meta_fit_predict`](../scripts/23_gotham_rung2.py#L63). Its threshold comes from
cross-fitted scores ([23:67](../scripts/23_gotham_rung2.py#L67),
[23:125](../scripts/23_gotham_rung2.py#L125)), so it is never set on the rows the meta-learner was
fitted to. The meta-learner is fitted either on validation rows or, for nested stacking, on
predictions for devices the base models never saw
([23:105-107](../scripts/23_gotham_rung2.py#L105)); those predictions come from
`scripts/22 --inner-holdout`.

**Reproduce.**

```
python scripts/23_gotham_rung2.py --tag sched
python scripts/22_gotham_rung1.py --inner-holdout --batch-size 64 --max-epochs 200 --patience 15 --tag sched_inner
python scripts/23_gotham_rung2.py --tag sched --meta-source nested
```

**Show.** [`gotham_rung2_sched.md`](../artifacts/reports/gotham_rung2_sched.md) and
[`gotham_rung2_sched_nested.md`](../artifacts/reports/gotham_rung2_sched_nested.md).

| At a 1% budget | Validation fit | Nested stacking |
| --- | ---: | ---: |
| Rung 2, balanced accuracy | 98.3% | 98.1% |
| Rung 1, OR | 98.5% | 98.5% |

**Point to make.** The fusion rule does not matter when three networks read the same vector. The
meta-learner's weights moved from the MLP to the CNN between the two protocols, which is what
happens when its inputs are near copies with no real preference to find. That is the measured
reason for splitting the inputs at rung 3.

---

## 9. Rung 3, window-level form: split the columns

**What.** The same 56 columns, split into view A (25 flow statistics), B (17 sequence summaries),
and C (11 host-window features), one model per view, fused by the rung 2 meta-learner. It isolates
the split on identical rows.

**How the code works.** [`scripts/24_gotham_rung3.py`](../scripts/24_gotham_rung3.py) has two
model families, [`Hgb`](../scripts/24_gotham_rung3.py#L74) (gradient-boosted trees) and
[`Mlp`](../scripts/24_gotham_rung3.py#L88) (AAD's MLP), so the split is not confused with the
model. [`run`](../scripts/24_gotham_rung3.py#L138) trains one model per view and one on the shared
vector, then fuses ([24:179](../scripts/24_gotham_rung3.py#L179)). The robustness probe is
[`substitute`](../scripts/24_gotham_rung3.py#L126): on every attack window in the test set, one
view's columns are replaced with those of a random benign window with the same flow presence
([24:203](../scripts/24_gotham_rung3.py#L203)). That is perfect mimicry in one view and an upper
bound on what an attacker limited to it could do, not a realizable attack.

**Reproduce.**

```
python scripts/24_gotham_rung3.py --family hgb
python scripts/24_gotham_rung3.py --family mlp
```

**Show.** [`gotham_rung3_mlp.md`](../artifacts/reports/gotham_rung3_mlp.md) and
[`gotham_rung3_hgb.md`](../artifacts/reports/gotham_rung3_hgb.md).

| Recall on attack windows, MLP family | Shared MLP | Rung 3 |
| --- | ---: | ---: |
| Nothing faked | 97.3% | 96.2% |
| Views A and B faked | 87.2% | 96.0% |
| View C faked | 14.6% | 7.7% |

**Points to make.** View C alone is within 0.2 points of the full model: dropping every cheaply
changed feature costs almost nothing. With AAD's MLP, the split holds up when the flow views are
faked; with trees it does not. Views A and B are nearly silent at this unit, because they exist
only where a host opened a flow in the window (23.5% of windows, 14.5% of C2 windows).

---

## 10. Rung 3, per-flow form: each view at its own unit

**What.** View A becomes a model on every flow, view B a 1D-CNN on every flow's packet sequence,
and each flow's verdict is carried to the windows it spans.

**How the code works.** [`scripts/25_gotham_rung3_flows.py`](../scripts/25_gotham_rung3_flows.py).
[`prep`](../scripts/25_gotham_rung3_flows.py#L99) flattens 14.0 million flows and 2.3 million
sequences to arrays and builds 16.2 million flow-window pairs: every window between a flow's first
and last packet, for the initiator and for a responder that replied.
[`views`](../scripts/25_gotham_rung3_flows.py#L241) trains view A as trees and as AAD's MLP
([25:271](../scripts/25_gotham_rung3_flows.py#L271), [25:278](../scripts/25_gotham_rung3_flows.py#L278)),
view B as a 1D-CNN on [`encode_seq`](../scripts/25_gotham_rung3_flows.py#L205) tokens
([25:290](../scripts/25_gotham_rung3_flows.py#L290)), and view C as before
([25:311](../scripts/25_gotham_rung3_flows.py#L311)). The flood class is capped at 50,000 flows per
training fold by [`capped`](../scripts/25_gotham_rung3_flows.py#L184).
[`to_windows`](../scripts/25_gotham_rung3_flows.py#L231) reduces flow scores to each window's
maximum and mean, and [`meta_features`](../scripts/25_gotham_rung3_flows.py#L327) turns those into
the meta-learner's six inputs. [`fuse`](../scripts/25_gotham_rung3_flows.py#L339) fits it and runs
the probe on view verdicts.

**Reproduce.**

```
python scripts/25_gotham_rung3_flows.py --stage prep
python scripts/25_gotham_rung3_flows.py --stage views
python scripts/25_gotham_rung3_flows.py --stage fuse
```

**Show.** [`gotham_rung3_flows.md`](../artifacts/reports/gotham_rung3_flows.md).

| At a 1% budget, trees on A and C | Balanced accuracy |
| --- | ---: |
| Rung 3, per-flow views | 99.5% |
| Rung 3, window-level views | 98.8% |
| One model on the shared vector | 99.0% |

**Point to make, with its limits.** Each view became a detector in its own right, and faking view C
no longer defeated the design (98.2% recall with trees). But this form scores a window with a
flow's whole-life statistics and first 32 packets, which can include packets from after the window
closed. That is fixed in §12, and §12's numbers replace these: the result held.

---

## 11. Shared conventions every rung follows

| Convention | Where it is enforced |
| --- | --- |
| A 1% benign false-alarm budget, set on validation rows, never on test | [`threshold_for_fpr`](../src/acre/evaluate.py#L108) |
| Scores compared in float64 | the `predict` methods in scripts 22, 23, and 24 (a float32 comparison flagged every tied row) |
| Device-held-out folds, fixed for all rungs | [`ATTACK_FOLDS`](../scripts/21_gotham_prepare_windows.py#L65) |
| 3 seeds: 42, 7, and 2026 | each script's `--seeds` default |
| Results pooled over folds, with the worst fold and the seed spread | each script's `pooled` |
| Excluded labels read from one constant | [`TRAIN_EXCLUDED`](../src/acre/extract/gotham.py#L125) |

The five reporting rules in plan §4.4 (name the split axis; show the no-volume ablation; report
threshold margin, not just the rate; never support a per-device claim with a pooled figure; quote
an aggregate only when pooled and mean-of-folds agree) each exist because an earlier figure broke
one of them.

---

## 12. Rung 3, causal per-flow form: what a live detector would see

**What.** §10 scored a window with each flow's whole-life statistics and its first 32 packets,
which can include packets from after the window closed. This form gives views A and B only what a
detector deciding each window at its end would have.

**How the code works.** The extractor records it in the packet loop. When a flow's next packet
falls in a later window, [`_snapshot`](../src/acre/extract/gotham.py#L358) writes the flow as it
stood at the end of the window it is leaving ([gotham.py:474](../src/acre/extract/gotham.py#L474)),
with the packets each side sent in that window and the label as it stood then. The flow row is the
record for its last window, and each token carries its window offset.
[`snaps_frame`](../src/acre/extract/gotham.py#L757) writes the intermediate records to
`snaps/<device>.parquet`. Flows, host windows, and tokens are identical to the earlier output.

[`scripts/26_gotham_rung3_causal.py`](../scripts/26_gotham_rung3_causal.py)
[`prep`](../scripts/26_gotham_rung3_causal.py#L60) stacks the intermediate and final records into
14,170,241 causal rows, credits each row to a host's window only if that host sent a packet in it,
and computes for each row how many tokens had been seen by then.
[`views`](../scripts/26_gotham_rung3_causal.py#L176) trains view A on those rows and view B on
sequences cut by [`encode_cut`](../scripts/26_gotham_rung3_causal.py#L169); view C's scores are
reused from §10, so only A and B differ. [`evaluate`](../scripts/26_gotham_rung3_causal.py#L253)
is the same meta-learner and probe as §10, and [`fuse`](../scripts/26_gotham_rung3_causal.py#L312)
prints the two forms side by side.

**Reproduce.**

```
python scripts/26_gotham_rung3_causal.py --stage prep
python scripts/26_gotham_rung3_causal.py --stage views
python scripts/26_gotham_rung3_causal.py --stage fuse
```

**Show.** [`gotham_rung3_causal.md`](../artifacts/reports/gotham_rung3_causal.md).

| At a 1% budget | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| Rung 3, causal | **99.65%** | **99.24%** |
| Rung 3, with look-ahead (§10) | 99.47% | 98.93% |
| Recall with views A and B faked, causal (was) | 94.0% (85.9%) | 93.6% (85.9%) |
| C2 recall, every fold | 100% | 100% |

**Points to make.** The result did not come from looking ahead: with it removed the figures are
level or slightly higher. Only 62,112 of 14.0 million flows cross a window boundary, but they are
the long-lived ones, which is where the C2 beacons are, so this was the class at risk. What the
change cannot fix: C2 rests on 67 flows and ToolTransfer on 13, all from the same attacker tools,
and the split holds out the victim, not the attacker.

---

## 13. Rung 4: conformal fusion, three outcomes

**What.** The learned fusion rule is replaced by a fixed, calibrated one on the causal views of
§12. It uses no attack data, carries a stated false-alarm guarantee, and has a third outcome.

**How the code works.** [`scripts/27_gotham_rung4.py`](../scripts/27_gotham_rung4.py).
[`p_values`](../scripts/27_gotham_rung4.py#L95) turns a view's score into the share of benign
calibration windows scoring at least as high. [`decide`](../scripts/27_gotham_rung4.py#L102) flags
a view at p of one third of 1% or less and returns pass, alert, or suspected evasion (view C flags
while view A passes). In [`main`](../scripts/27_gotham_rung4.py#L111) the validation benign windows
are split in half: one half picks each flow view's score, maximum or mean, and the other half is
the calibration set. Two calibrations are compared, one pooled set and one per overlap group from
[`overlap_groups`](../scripts/27_gotham_rung4.py#L73), with a fallback to the pooled set for groups
under 299 calibration windows.

**Reproduce.** `python scripts/27_gotham_rung4.py` (under a minute; it reads §12's saved outputs).

**Show.** [`gotham_rung4.md`](../artifacts/reports/gotham_rung4.md).

| | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| Rung 3, learned fusion | 99.65% | 99.24% |
| **Rung 4, conformal fusion** | **99.49%** | **99.34%** |
| Achieved false-alarm rate (budget 1%) | 0.38% | 0.66% |
| Achieved rate per fold | 0.70 / 0.18 / 0.34 / 0.30 | 1.23 / 0.54 / 0.62 / 0.33 |

| Windows (trees) | Pass | Alert | Suspected evasion |
| --- | ---: | ---: | ---: |
| Benign | 99.62% | 0.30% | 0.08% |
| Attack, untouched | 0.64% | 90.19% | 9.17% |
| Attack, view A faked | 0.80% | 7.78% | **91.42%** |
| Attack, view C faked | 1.95% | 98.03% | 0.02% |

**Points to make.** A rule with no attack data matches the learned one within 0.2 points. The 1%
budget held on unseen devices in 7 of 8 fold-and-family cells. When the cheap view of an attack is
faked, the window is still caught 99% of the time and is labeled suspected evasion 91% of the time,
which no earlier rung can report.

**Issues to state.** The 1% holds on average, not per kind of device: combined-cycle devices get 5%
false alarms in view A and stream-consumer devices 13% in view C with the MLP. Per-group
calibration cannot fix it yet, because splitting the budget over three views needs 299 calibration
windows per group and only 1 of 5 groups has them; where it could be applied, the MLP family got
worse (3.8% overall). 9% of untouched attacks are also labeled suspected evasion, so the label
means the views disagree, not that evasion is proven.

---

## 14. Rung 5: a learned rule over p-values

**What.** The fusion rule goes back from fixed to learned, on rung 4's p-values, and is trained on
clean windows plus faked-view windows. Two decisions of Nov 16 shape it: that training set, and
keeping the view models of §12. The first plan's own models were run afterwards, in §15.

**How the code works.** [`scripts/28_gotham_rung5.py`](../scripts/28_gotham_rung5.py) reuses rung
4's functions, so its p-values are rung 4's. [`fake`](../scripts/28_gotham_rung5.py#L70) builds a
faked-view window by copying one view's columns from a benign window into an attack window.
[`TRAIN_PATTERNS`](../scripts/28_gotham_rung5.py#L59) are the patterns the rule trains on, view A
faked and view C faked; [`TEST_PATTERNS`](../scripts/28_gotham_rung5.py#L60) adds the held-out
ones, view B faked and the three two-view patterns. [`fit_rule`](../scripts/28_gotham_rung5.py#L77)
fits the rule and sets its 1% threshold on cross-fitted scores; it has a boosted-tree variant to
test whether the linear form is the limit. [`main`](../scripts/28_gotham_rung5.py#L90) runs a
two-by-two (raw scores or p-values, clean or clean-plus-faked training) and scores rung 4's fixed
rule on the same test windows and substitutions.

**Reproduce.** `python scripts/28_gotham_rung5.py` (about a minute; it reads §12's saved outputs).

**Show.** [`gotham_rung5.md`](../artifacts/reports/gotham_rung5.md).

| Rule | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| Rung 3, learned on raw scores | 99.64% | 99.23% |
| Rung 4, fixed conformal rule | **99.49%** | **99.34%** |
| Learned on p-values, clean training only | 99.31% | 99.03% |
| **Rung 5, learned on p-values, clean plus faked** | 98.91% | 98.80% |
| Rung 5, false-alarm rate (budget 1%) | 1.17% | 1.20% |
| Rung 5, false-alarm rate per fold | 2.15 / 1.63 / 0.64 / 0.33 | 1.38 / 1.70 / 0.48 / 1.14 |

Recall on attack windows by which views were faked, trees:

| Views faked | Rung 3 | Rung 4 | Rung 5 | Rung 5, worst fold | Rung 4, worst fold |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 99.8% | 99.4% | 98.9% | | |
| A (in rung 5's training) | 99.8% | 99.2% | 98.8% | 95.2% | 97.4% |
| C (in rung 5's training) | 98.2% | 98.1% | 98.4% | 95.1% | 95.2% |
| B (held out) | 95.1% | 95.1% | 96.7% | 91.8% | 91.8% |
| A and B (held out) | 94.0% | **91.7%** | 54.5% | 12.7% | 89.2% |
| A and C (held out) | 89.1% | **97.8%** | 65.1% | 31.2% | 94.8% |
| B and C (held out) | 34.3% | **85.9%** | 47.9% | 9.9% | 62.7% |

**Points to make.** Rung 5 does not beat rung 4. It learned the two patterns it was shown and fails
on the two-view patterns it was not, where the fixed rule holds. 'Any one view is enough' cannot be
outvoted by two benign-looking views; a rule that adds up evidence can. A boosted-tree rule on the
same inputs narrows the gap and still loses, so the result is not only the linear form.

**Issues to state.** This runs against the Nov 11 preference for a learned fusion: on this evidence
the calibrated fixed rule is the better fusion, and that is a decision to take with the supervisors.
The faked windows are idealised mimicry, so the figures bound a view-limited attacker and are not
attack success rates. The rule had about 266 real attack windows per fold to learn from. Rung 5
also overruns the 1% budget on two folds.

---

## 15. The first plan's view models, under rungs 3 to 5

**What.** Every rung so far ran on stand-ins: scikit-learn's boosted trees where the plan named
LightGBM, a 1D-CNN where it named a Transformer, and a tabular model on view C where it named a
graph neural network (plan §4.2). On Nov 17 the user asked for the plan's own models on all three
views and for rungs 4 and 5 to be rerun on them. The graph was the user's choice: one graph per
network minute, with each host also linked to itself one minute earlier.

**How the code works.** [`scripts/29_gotham_views_firstplan.py`](../scripts/29_gotham_views_firstplan.py) trains the three models on
exactly the rows, folds, seeds, DDoS cap, and early-stopping rows of §12, so the model is the only
thing that changes.

- **View A.** [`fit_lightgbm`](../scripts/29_gotham_views_firstplan.py#L70) is LightGBM 4.3.0 on the raw flow statistics, with the number
  of rounds set by early stopping on the late-in-capture rows (160 to 204 rounds, 10 s per run).
- **View B.** [`build_transformer`](../scripts/29_gotham_views_firstplan.py#L83) is a 2-layer Transformer encoder over the 32 packet
  tokens, 74,050 weights. The ninth input channel marks which packets exist; it is the attention
  mask, so padding is never attended to, and the pooled vector averages present packets only.
  [`score_sequences`](../scripts/29_gotham_views_firstplan.py#L294) scores each distinct (sequence, cut) pair once, since flood flows
  repeat a few patterns millions of times; it matches direct scoring exactly. Training took 25 to
  78 min per run.
- **View C.** [`build_graph`](../scripts/29_gotham_views_firstplan.py#L130) makes one node per decision window, the 42,505 windows every
  rung is scored on, with view C's 13 host inputs and nothing from views A or B. It adds three
  kinds of edge: 'talk' (two hosts in one capture that exchanged a packet that minute, 62,912
  edges), 'same' (the same address seen from another capture in the same minute, 906,020), and
  'prev' (the same host one minute earlier, 39,750, pointing forward in time so the graph stays
  causal). [`adjacency`](../scripts/29_gotham_views_firstplan.py#L180) drops every edge between a training and a test capture, so no
  message crosses the device split. [`build_gnn`](../scripts/29_gotham_views_firstplan.py#L190) is a 2-layer relational GraphSAGE with
  separate weights per kind of edge, 19,970 weights, trained full-batch by [`fit_gnn`](../scripts/29_gotham_views_firstplan.py#L216)
  with early stopping on the validation nodes. [`gnn_view`](../scripts/29_gotham_views_firstplan.py#L256) also trains it with kinds of
  edge removed, as ablations.
- **Plumbing.** [`merge`](../scripts/29_gotham_views_firstplan.py#L374) writes one file per run holding every view output, old and new,
  to `artifacts/models/gotham_views_firstplan/`. Scripts 26 to 28 read the families from
  [`FIRST_PLAN`](../scripts/25_gotham_rung3_flows.py#L84) and
  [`SWAP_CHAIN`](../scripts/25_gotham_rung3_flows.py#L95), which change one view's model at a
  time. The earlier 'plan' and 'network' families reproduce their old JSON results to the last
  digit when read from the new folder.

**Reproduce.** `python scripts/29_gotham_views_firstplan.py --stage graph`, then `--stage views`
(per view with `--views a`, `b`, or `c`; ablations with `--drop-relations`), `--stage merge`,
`--stage rung3`, and then scripts 27 and 28 as before.

**Show.** [`gotham_rung3_firstplan.md`](../artifacts/reports/gotham_rung3_firstplan.md),
[`gotham_rung4.md`](../artifacts/reports/gotham_rung4.md) and
[`gotham_rung5.md`](../artifacts/reports/gotham_rung5.md) (first table in each), and
[`gotham_gnn_same_edges.log`](../artifacts/reports/gotham_gnn_same_edges.log).

Each model on its own, 1% budget, pooled over 4 folds, mean of 3 seeds:

| View | Model | Balanced accuracy | False-alarm rate | Worst fold |
| --- | --- | ---: | ---: | ---: |
| A | LightGBM (first plan) | 98.69% | 0.75% | 98.02% |
| A | boosted trees (stand-in) | 98.74% | 0.74% | 97.76% |
| B | Transformer (first plan) | 97.94% | **2.30%** | 96.14% |
| B | 1D-CNN (stand-in) | 98.77% | 0.88% | 97.01% |
| C | GNN, all edges (first plan) | 94.99% | **4.02%** | 90.81% |
| C | GNN without 'same' edges | 94.20% | 1.14% | 90.65% |
| C | GNN without any edge | 97.88% | 0.73% | 95.34% |
| C | boosted trees (stand-in) | 98.77% | 0.40% | 96.68% |

The ladder with one model swapped at a time, pooled calibration for rung 4:

| Models | Rung 3 | Rung 4 | Rung 4 false alarms | Rung 5 | Rung 5 false alarms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stand-ins (§12 to §14) | 99.65% | **99.49%** | 0.38% | 98.91% | 1.17% |
| LightGBM on A | 99.64% | 99.48% | 0.41% | 98.90% | 1.04% |
| LightGBM on A, Transformer on B | 99.47% | 99.12% | 1.04% | 98.76% | 1.36% |
| **First plan: LightGBM, Transformer, GNN** | 98.22% | 98.14% | **3.22%** | 98.19% | 2.43% |
| First plan, GNN without 'same' edges | 98.98% | 98.76% | 1.52% | 98.77% | 1.22% |

Rung 4 against rung 5 on the first plan's models, recall on attack windows by which views were
faked (A and C in rung 5's training, the rest held out):

| Views faked | Rung 4 | Rung 4, worst fold | Rung 5 | Rung 5, worst fold |
| --- | ---: | ---: | ---: | ---: |
| None | 99.48% | | 98.75% | |
| A | 99.48% | 97.97% | 98.30% | 95.12% |
| C | 98.06% | 95.52% | 98.06% | 95.12% |
| B (held out) | **96.50%** | 93.74% | 77.81% | 16.24% |
| A and B (held out) | **90.16%** | 83.23% | 32.72% | 4.82% |
| A and C (held out) | **97.66%** | 94.96% | 63.86% | 47.10% |
| B and C (held out) | **92.35%** | 88.70% | 43.09% | 4.16% |

**Points to make.**
- **The plan's models do not beat the stand-ins on Gotham.** LightGBM ties the boosted trees, the
  Transformer is below the 1D-CNN, and the GNN is below every tabular model on view C. The plan's
  own words for view B were to start with the CNN, 'and if it matches the Transformer that is a
  finding worth reporting'; here the CNN is ahead.
- **The ranking of the fusion rules does not change.** On the first plan's models rung 4 again
  holds every held-out pattern far better than rung 5 (90% to 98% against 33% to 78%), with worst
  folds of 83% or more where rung 5 falls to 4% to 16% on three of the four.
- **LightGBM's one visible gain is under the probe.** With views B and C faked, view A must catch
  the window alone, and rung 4's recall on that pattern rises from 85.9% to 92.1%.
- **The GNN learned where a host was captured, not how it behaved.** In training a benign address
  is seen from about 17 captures each minute; in a test fold, built from about 20 devices, from
  about 5, and 44% of test benign windows have no same-address neighbor at all. Attack hosts are
  seen from far fewer captures (2.3 to 2.6 in training, 1.1 to 1.3 in test), so 'seen nowhere
  else' became a sign of attack: isolated benign test
  windows get 8.64% false alarms against 0.90% from AAD's MLP. With the 'same' edges removed the
  rate falls to 1.14%; with every edge removed the GNN matches AAD's MLP (97.88% against 97.86%),
  which is the check that the GNN code itself is sound.
- **This is also why rung 4 overruns its budget.** Its 1% guarantee assumes calibration windows
  and test windows are exchangeable. A test node's graph is smaller than a training node's by
  construction, so they are not, and the achieved rate is 3.22%.

**Issues to state.** None of the three models was tuned; each used one reasonable setting with
early stopping, as the stand-ins did. The Transformer's false-alarm rate is uneven across folds
(0.88% to 4.74% alone). The graph result is specific to device-held-out folds on a network where
78 capture points watch one address: any deployment that sees fewer capture points than training
did will shift the graph the same way. Making the graph fair needs training graphs built from as
many captures as a test fold has, or features that do not count capture points; that is not done
here.

---

## 16. ART attacks on rungs 4 and 5

**What.** Every robustness figure up to §15 comes from the substitution probe, which replaces one
view's score with a benign window's score. On Nov 17 the project owner asked for rungs 4 and 5 to
be tested against real adversarial examples made with ART 1.17.1. On Nov 19 three choices were
settled:

- attack only, with nothing adversarially trained;
- view A's LightGBM attacked by transfer from a surrogate;
- the same held-out split as rung 5. A and C alone count as patterns rung 5 was trained on; B, AB,
  AC, BC and ABC are held out.

The first plan's saved models from §15 are the ones attacked, because the stand-ins saved outputs
only.

**Every example here is feature-space.** Each attack edits a view model's input directly, one
feature at a time, and nothing checks that a real flow could produce the result. View B's
"projected" reading makes each packet token valid but not the flow as a whole. The attacks are
untargeted, bounded in L-inf, and not adaptive to the fusion rule. Realizable attacks are
START-HERE §5.2.

**How the code works.** The views read disjoint inputs, so each (view, attack) is run once and
gives adversarial window scores. A pattern such as AB then takes A's and B's adversarial scores
and leaves C clean.

The attacker edits only its own flows (`row_y == 1`) in the test fold's attack windows, and
windows are re-aggregated with the same max and mean as before. Flood traffic repeats a few inputs
millions of times. The attacks are deterministic per input, so
[`unique_rows`](../src/acre/attacks/gotham.py#L36) attacks each distinct input once and broadcasts
the result back, which is exact. For example, fold 3 has 2.14 million attack rows but 173,413
distinct ones.

- **View A, by transfer.** [`surrogate`](../scripts/30_gotham_art_views.py#L160) distils each
  LightGBM into AAD's MLP. It uses the same training rows as script 29, LightGBM's predicted labels,
  and the MinMax space of `scale_flows`. The surrogates agree with the LightGBM on 99.96% to 100%
  of the test attack rows.
  - [`view_a`](../scripts/30_gotham_art_views.py#L199) runs ART's FGSM, BIM, PGD and DeepFool on
    the surrogate, with the protocol one-hots frozen.
  - [`replay_raw`](../src/acre/attacks/gotham.py#L54) maps only the moved entries back to raw
    units, and the LightGBM scores them.
- **View B.** [`view_b`](../scripts/30_gotham_art_views.py#L259) wraps the Transformer at its
  (32, 9) input, through a new `input_shape` argument on
  [`wrap`](../src/acre/attacks/wrappers.py).
  - [`seq_mask`](../src/acre/attacks/gotham.py#L76) lets the attack move direction, size bin and,
    for TCP only, the flag bits of packets that exist. The presence channel and the padding stay
    fixed.
  - [`project_tokens`](../src/acre/attacks/gotham.py#L97) rounds the result to valid tokens. Below
    eps 0.5, rounding undoes any change to a 0/1 channel, so B is swept over eps 0.1, 0.3, 0.5
    and 1.0.
- **View C.** ART cannot wrap a model whose input is the whole graph.
  [`gnn_attack`](../src/acre/attacks/gotham.py#L128) is the same signed-gradient L-inf step, written
  on the full graph. It moves only the 11 host features of test attack nodes, with the two absence
  flags frozen.
  - FGSM is one step. BIM and PGD here are the same algorithm, ART's PGD without a random start.
  - DeepFool is not run on C.
- **Fusion.** [`scripts/31_gotham_art_rung45.py`](../scripts/31_gotham_art_rung45.py) rebuilds
  rung 3's rule, rung 4's calibration split and aggregation, and rung 5's rule exactly as scripts
  26 to 28 do ([`Rules`](../scripts/31_gotham_art_rung45.py#L110)). Calibration and validation
  windows are never touched.
  - Before reporting anything, it checks that with no attack every run's rung 3, 4 and 5 confusion
    counts equal the stored ones. All 12 runs pass.

The attack settings are those of CICIoT2023's phase 3
([`config/attacks_gotham.yaml`](../config/attacks_gotham.yaml)): eps 0.1; BIM 10 steps of 0.01;
PGD 40 steps of 0.01; DeepFool up to 50 iterations.

**Result: each view model on its own.** The share of the attacker's flows (A, B) or attack windows
(C) still called attack, mean of 12 runs:

| View model | Clean | FGSM | BIM | PGD | DeepFool |
| --- | ---: | ---: | ---: | ---: | ---: |
| A, LightGBM (transfer) | 99.98% | 59.20% | 56.44% | 56.48% | 18.40% |
| A, its surrogate | 100% | 90.91% | 90.24% | 87.69% | 90.12% |
| B, Transformer, eps 0.1 | 99.88% | 93.98% | 93.05% | 92.53% | 17.99% |
| B, eps 0.3 / 0.5 / 1.0, PGD |  |  |  | 43.03% / 25.42% / 16.24% |  |
| C, GNN | 86.54% | 67.93% | 61.34% | 56.16% | not run |

- The transfer to LightGBM varies across runs: residual detection under PGD ranges from 13% to
  93%. On the weak runs it is far below the surrogate's own, so the trees are more fragile than
  the network they were distilled into.
- DeepFool has no budget. Its largest move is 0.69 of a feature's range on A and the full range
  on B.
- Attacking view C changes benign test windows flagged by -0.09 points. Moving a node does move
  its neighbours, but here it moves them toward benign.

**Result: the rungs under attack, eps 0.1 on every view, view B feature-space, PGD.** Recall on
the test folds' attack windows, pooled over folds, mean of 3 seeds, with the worst fold in
brackets. Clean recall is rung 3 99.27%, rung 4 99.51% (98.00%) and rung 5 98.80% (95.12%):

| Attacked | Rung 5 trained on it? | Rung 3 | Rung 4 | Rung 5 | Rung 4 "suspected evasion" | Probe, rung 4 / rung 5 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| A | yes | 99.23% | 99.49% (97.93%) | 98.70% (95.12%) | 43.53% | 99.48% / 98.30% |
| C | yes | 98.88% | 98.59% (95.49%) | 98.66% (95.12%) | 1.28% | 98.06% / 98.06% |
| B | held out | 96.76% | 98.10% (96.06%) | 97.51% (89.92%) | 4.15% | 96.50% / 77.81% |
| AB | held out | 96.30% | 96.23% (90.05%) | 97.39% (89.86%) | 43.53% | 90.16% / 32.72% |
| AC | held out | 98.22% | 98.41% (94.96%) | 98.09% (95.12%) | 30.16% | 97.66% / 63.86% |
| BC | held out | 93.12% | 95.81% (92.82%) | 95.96% (89.86%) | 1.28% | 92.35% / 43.09% |
| ABC | held out | 91.30% | 91.80% (85.01%) | 94.45% (89.78%) | 30.16% | (no probe) |

**Result: view B's budget, PGD, feature-space reading:**

| B's eps | B alone, rung 4 | B alone, rung 5 | ABC, rung 4 | ABC, rung 5 |
| ---: | ---: | ---: | ---: | ---: |
| 0.1 | 98.10% | 97.51% | 91.80% | 94.45% |
| 0.3 | 96.89% | 87.24% | 81.94% | 77.12% |
| 0.5 | 96.98% | 76.32% | 80.89% | 63.23% |
| 1.0 | 96.95% | 77.87% | 81.59% | 66.24% |

The projected reading needs eps 0.5 to bite. At 0.5, ABC gives rung 4 84.49% and rung 5 73.67%.

**What it shows.**
- **At eps 0.1 the probe overstates the damage, and rung 5 is not broken.** The ART attacks move a
  view's score only part of the way: the Transformer still calls 92.5% of attack flows attack.
  Held-out patterns therefore stay close to what rung 5 was trained on. Rung 5 ties or beats rung 4
  on every multi-view pattern, for example ABC at 94.45% against 91.80%. The probe had rung 5 at
  32.72% on AB.
- **Once view B is really evaded, the probe's ordering returns.** From eps 0.3, attacking B alone
  takes rung 5 to 76% to 87%, while rung 4 stays at about 97%. Under ABC, rung 4 leads by 5 to 18
  points. Rung 4 is the more stable rule across budgets. Rung 5 is better only while the attack
  is weak.
- **Rung 4's third outcome fires on view A attacks.** 43.53% of attack windows are labelled
  "suspected evasion" under PGD on A, and 72.65% under DeepFool, against 4.15% clean. This is the
  design's intended behaviour, C flagging while A passes, seen here with real adversarial examples
  for the first time.
- **No attack raised false alarms.** Rung 4's rate goes from 3.22% to 3.08% under ABC. The 3.22%
  itself is the GNN's graph problem of §15, not the attack.
- **C2 is the weak class.** Under ABC with PGD, rung 4 keeps 58.74% of C2 windows and rung 5
  76.38%. DDoS keeps 86% to 88%, and BruteForce 100%.

**Issues to state.** All of this is feature-space and non-adaptive. An attacker who knew the
fusion rule would target it, and one who had to send real packets could not make most of these
edits. Eps is a fraction of each feature's scaled range, and for view A that range is
log-transformed, so 0.1 can be a large change in raw units. View A's figures depend on how well
the attack transfers, which varies sevenfold between runs. Only the first plan's models were
attacked; the stand-ins were not.

---

## 17. Result file index

Every result file behind this document. The `.md` file is the table to open; the `.json` beside it holds the same run per fold and per seed, for anyone who wants to recompute a figure. All are in `artifacts/reports/` except the first, which is in `data/processed/gotham/`.

| Section | Table or log | Per-run data | What it holds |
| --- | --- | --- | --- |
| §3 Extraction | [`extract_summary.csv`](../data/processed/gotham/extract_summary.csv) |  | Per device: packets, flows, sequences, snapshots, windows, label coverage, seconds |
| §3 Extraction | [`gotham_extract_causal.log`](../artifacts/reports/gotham_extract_causal.log) |  | Console output of the full extraction run |
| §3 Extraction | [`gotham_verify.log`](../artifacts/reports/gotham_verify.log) |  | Totals, labels at both units, and every structural check |
| §5 Analyses | [`gotham_13_calibration.log`](../artifacts/reports/gotham_13_calibration.log) |  | 7 by 7 table: threshold calibrated on one device, applied to another |
| §5 Analyses | [`gotham_14_zero_cell.log`](../artifacts/reports/gotham_14_zero_cell.log) |  | Why a transfer cell reads 0%, and how it moves with the budget |
| §5 Analyses | [`gotham_15_overlap.log`](../artifacts/reports/gotham_15_overlap.log) |  | Overlap against device family as predictors of transfer |
| §5 Analyses | [`gotham_16_clusters.log`](../artifacts/reports/gotham_16_clusters.log) |  | Overlap groups over all 78 devices, against family pooling |
| §5 Analyses | [`gotham_17_c2_ablation.log`](../artifacts/reports/gotham_17_c2_ablation.log) |  | C2 detection with and without volume features, per fold |
| §5 Analyses | [`gotham_18_periodicity.log`](../artifacts/reports/gotham_18_periodicity.log) |  | Timing features per device and per class |
| §5 Analyses | [`gotham_19_verification.log`](../artifacts/reports/gotham_19_verification.log) |  | Independent re-derivation of the above, with assertions |
| §6 Checks | [`gotham_20_precheck.log`](../artifacts/reports/gotham_20_precheck.log) |  | Round trip against the released CSVs, and label sanity |
| §6 Checks | [`gotham_leakage_probe.md`](../artifacts/reports/gotham_leakage_probe.md) | [`gotham_leakage_probe.json`](../artifacts/reports/gotham_leakage_probe.json) | Duplicates, single-feature separability, train and test overlap |
| §7 Rung 1 | [`gotham_rung1.md`](../artifacts/reports/gotham_rung1.md) | [`gotham_rung1.json`](../artifacts/reports/gotham_rung1.json) | AAD as published, repository schedule |
| §7 Rung 1 | [`gotham_rung1_sched.md`](../artifacts/reports/gotham_rung1_sched.md) | [`gotham_rung1_sched.json`](../artifacts/reports/gotham_rung1_sched.json) | AAD as published, schedule sized to the data (the baseline) |
| §8 Rung 2 | [`gotham_rung2.md`](../artifacts/reports/gotham_rung2.md) | [`gotham_rung2.json`](../artifacts/reports/gotham_rung2.json) | Learned fusion on the as-configured networks |
| §8 Rung 2 | [`gotham_rung2_sched.md`](../artifacts/reports/gotham_rung2_sched.md) | [`gotham_rung2_sched.json`](../artifacts/reports/gotham_rung2_sched.json) | Learned fusion, meta-learner fitted on validation rows |
| §8 Rung 2 | [`gotham_rung2_sched_nested.md`](../artifacts/reports/gotham_rung2_sched_nested.md) | [`gotham_rung2_sched_nested.json`](../artifacts/reports/gotham_rung2_sched_nested.json) | Learned fusion, nested stacking |
| §9 Rung 3, window-level | [`gotham_rung3_mlp.md`](../artifacts/reports/gotham_rung3_mlp.md) | [`gotham_rung3_mlp.json`](../artifacts/reports/gotham_rung3_mlp.json) | Cost-split columns, AAD's MLP per view, with the probe |
| §9 Rung 3, window-level | [`gotham_rung3_hgb.md`](../artifacts/reports/gotham_rung3_hgb.md) | [`gotham_rung3_hgb.json`](../artifacts/reports/gotham_rung3_hgb.json) | Cost-split columns, boosted trees per view, with the probe |
| §10 Rung 3, per-flow | [`gotham_rung3_flows.md`](../artifacts/reports/gotham_rung3_flows.md) | [`gotham_rung3_flows.json`](../artifacts/reports/gotham_rung3_flows.json) | Per-flow views with look-ahead, both families |
| §12 Rung 3, causal | [`gotham_rung3_causal.md`](../artifacts/reports/gotham_rung3_causal.md) | [`gotham_rung3_causal.json`](../artifacts/reports/gotham_rung3_causal.json) | Causal per-flow views against the look-ahead form |
| §13 Rung 4 | [`gotham_rung4.md`](../artifacts/reports/gotham_rung4.md) | [`gotham_rung4.json`](../artifacts/reports/gotham_rung4.json) | Conformal fusion, both calibrations, outcomes and probe; first table: one view model swapped at a time |
| §14 Rung 5 | [`gotham_rung5.md`](../artifacts/reports/gotham_rung5.md) | [`gotham_rung5.json`](../artifacts/reports/gotham_rung5.json) | Learned rule on p-values against rungs 3 and 4, on trained and held-out faked patterns; first table: one view model swapped at a time |
| §15 First plan's models | [`gotham_rung3_firstplan.md`](../artifacts/reports/gotham_rung3_firstplan.md) | [`gotham_rung3_firstplan.json`](../artifacts/reports/gotham_rung3_firstplan.json) | Each view model alone, old and new, GNN ablations, and rung 3 with one model swapped at a time |
| §15 First plan's models | [`gotham_gnn_same_edges.log`](../artifacts/reports/gotham_gnn_same_edges.log) |  | GNN false alarms by number of same-address neighbors, and neighbor counts per fold |
| §16 ART attacks | [`gotham_art_rung45.md`](../artifacts/reports/gotham_art_rung45.md) | [`gotham_art_rung45.json`](../artifacts/reports/gotham_art_rung45.json) | Each view model under attack, rungs 3 to 5 under every attacked-view pattern, view B's eps sweep, false alarms, per class |
| §16 ART attacks | [`gotham_art_rung45.log`](../artifacts/reports/gotham_art_rung45.log) |  | The reproduction check per run, and the console output of the fusion |

Run logs and partial outputs, kept so each run can be audited:

| Files | From |
| --- | --- |
| `gotham_rung1_run.log`, `gotham_rung1_sched.log`, `gotham_rung1_sched_f0` to `_f3` (`.log`, `.md`, `.json`) | rung 1, one process per fold, then merged |
| `gotham_rung1_sched_inner_f0.log` to `_f3.log`, `gotham_rung2_sched_nested.log` | the 36 inner-holdout trainings behind nested stacking |
| `gotham_rung3_mlp.log`, `gotham_rung3_mlp_f01` and `_f23` (`.log`, `.md`, `.json`) | rung 3 window-level, MLP family, two processes |
| `gotham_rung3_flows.log`, `gotham_rung3_flows_f0.log` to `_f3.log` | rung 3 per-flow |
| `gotham_rung3_causal.log`, `gotham_rung3_causal_f0.log` to `_f3.log` | rung 3 causal |
| `gotham_views_firstplan_a.log`, `_b_s42.log`, `_b_s7.log`, `_b_s2026.log`, `_c.log`, `_c_nosame.log`, `_c_noprev.log`, `_c_noedges.log` | the first plan's view models, per view and ablation (§15) |
| `gotham_rung3_firstplan.log`, `gotham_rung4.log`, `gotham_rung5.log` | console output of the rung 3, 4, and 5 runs on all families |
| `gotham_art_views_surrogate.log`, `_a.log`, `_b.log`, `_c.log` | the ART attacks per view: surrogate agreement, clean re-score check, and detection before and after each attack, per run (§16) |

Saved model outputs, in `artifacts/models/`, which let a later rung run without retraining:

| Folder | Holds | Read by |
| --- | --- | --- |
| `gotham_rung1/`, `gotham_rung1_sched_f0/` to `_f3/` | validation and test probabilities of the MLP, CNN, and LSTM per fold and seed | `scripts/23` |
| `gotham_rung1_sched_inner_f0/` to `_f3/` | the same for the inner-holdout models | `scripts/23 --meta-source nested` |
| `gotham_rung3_flows/` | window-level outputs of views A, B, and C, per-flow form | `scripts/25 --stage fuse`, `scripts/26` (view C) |
| `gotham_rung3_causal/` | window-level outputs of the causal views, stand-in models | `scripts/26 --stage fuse`, `scripts/29 --stage merge` |
| `gotham_views_firstplan/` | one file per run with every view output, old and new (`fold*_seed*.npz`); the per-view parts; the LightGBM models (`_a_lgbm.txt`) and network weights (`_b_transformer.weights.h5`, `_c_gnn.weights.h5`) | `scripts/27`, `scripts/28`, `scripts/29 --stage rung3` |
| `data/processed/gotham/graph_firstplan.npz` | the three edge lists of view C's graph | `scripts/29 --views c` |
| `adversarial_gotham/` (in `artifacts/`) | one file per (run, view, attack, eps): adversarial window scores and a `meta` record with the settings and per-view metrics, 240 files, 9 MB | `scripts/31` |
| `gotham_views_firstplan/fold*_seed*_a_surrogate.keras` and `_a_surrogate_scale.npz` | the MLP surrogates of view A's LightGBM and their scaling | `scripts/30 --stage a` |

---

## 18. Reproducing everything, in order

| Step | Command | Time on this machine |
| --- | --- | --- |
| Extract | `python scripts/11_extract_gotham.py --root <dataset> --out data/processed/gotham --workers 5` | about 8 min |
| Verify | `python scripts/12_verify_gotham_extract.py --out data/processed/gotham` | 1 min |
| Checks | `python scripts/20_gotham_precheck.py --root <dataset>` | 3 min |
| Window table and probe | `python scripts/21_gotham_prepare_windows.py` | 3 min |
| Rung 1 | `python scripts/22_gotham_rung1.py --batch-size 64 --max-epochs 200 --patience 15 --tag sched` | about 3 h, or 50 min with 4 folds in parallel |
| Rung 2 | `python scripts/23_gotham_rung2.py --tag sched` | 1 min |
| Rung 3, window-level | `python scripts/24_gotham_rung3.py --family mlp` and `--family hgb` | about 2 h and 20 min |
| Rung 3, per-flow | `python scripts/25_gotham_rung3_flows.py --stage prep`, then `views`, then `fuse` | about 30 min |
| Rung 3, causal | `python scripts/26_gotham_rung3_causal.py --stage prep`, then `views`, then `fuse` | about 30 min |
| First plan's views, graph | `python scripts/29_gotham_views_firstplan.py --stage graph` | 1 min |
| First plan's views, A | `python scripts/29_gotham_views_firstplan.py --stage views --views a --threads 12` | 2 min |
| First plan's views, B | `python scripts/29_gotham_views_firstplan.py --stage views --views b --seeds 42` (and `7`, `2026`, in parallel) | about 3.7 h with 3 processes |
| First plan's views, C | `python scripts/29_gotham_views_firstplan.py --stage views --views c`, plus `--drop-relations same`, `prev`, and `talk same prev` | about 1.5 h each, run together |
| Merge and rung 3 | `python scripts/29_gotham_views_firstplan.py --stage merge`, then `--stage rung3` | 2 min |
| Rung 4 | `python scripts/27_gotham_rung4.py` (after the merge; reads every family) | 2 min |
| Rung 5 | `python scripts/28_gotham_rung5.py` (after the merge) | 3 min |
| ART attacks, view C | `python scripts/30_gotham_art_views.py --stage c` | about 5 min |
| ART attacks, view B | `python scripts/30_gotham_art_views.py --stage b` | about 25 min |
| ART attacks, view A | `python scripts/30_gotham_art_views.py --stage surrogate`, then `--stage a` | about 20 min, then 80 min |
| Rungs under attack | `python scripts/31_gotham_art_rung45.py` | 1.5 min |

---

## 19. Change log

| Date | Change | Sections affected |
| --- | --- | --- |
| Nov 15, 2026 | Document created. Extractor gained causal per-window snapshots | all |
| Nov 15, 2026 | Causal rung 3 run (§12 filled in); rung 4 added (§13); logs for scripts 12 to 20 generated; empty snapshot files now carry their full columns | §3, §5, §10, §12, §13, §14 |
| Nov 15, 2026 | Result file index added (§14), listing every table, per-run JSON, log, and saved-output folder; replication bundle described in `REPLICATE.md` | §14 |
| Nov 16, 2026 | Rung 5 added (§14): learned rule on p-values, trained on clean plus faked-view windows, with rung 4 scored on the same test windows; later sections renumbered | §0, §4, §14 to §17 |
| Nov 18, 2026 | The first plan's view models added (§15): LightGBM on view A, a Transformer on view B, and a GNN on view C, with rungs 3 to 5 rerun on them one swap at a time; the earlier families reproduce exactly; line links for scripts 25 to 27 moved with the code; later sections renumbered | §0, §14 to §18 |
| Nov 19, 2026 | ART attacks on rungs 4 and 5 added (§16): feature-space FGSM, BIM, PGD, and DeepFool on the first plan's view models (view A by transfer from a surrogate), every attacked-view pattern scored by rungs 3 to 5 after the clean figures reproduce exactly; later sections renumbered | §0, §16 to §19 |
