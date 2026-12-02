# ACRE on Gotham: progress from dataset selection to the ladder

Last updated Nov 19, 2026. This is the short record of what was done, in order, what each step
changed, and what is still open. The full reasoning and every table are in
[`gotham-implementation-plan.md`](gotham-implementation-plan.md); section numbers below point there.

## Where we are in one screen

| Stage | State | Headline |
| --- | --- | --- |
| 1. Dataset selection | Done | CICIoT2023 alone cannot support the multi-view design. Gotham 2025 chosen as the first of three datasets |
| 2. Extraction | Done | 110 PCAPs to three views in 7 minutes, reproducible to the packet over 5 runs |
| 3. What the data forced | Done | Decision unit is the 60 s host window. 3 labels excluded. 42,505 windows, 6 classes |
| 4. Checks before training | Done | All 4 pass. They also showed the split holds out the victim, never the attacker |
| 5. Rung 1, AAD as published | Done | 98.5% balanced accuracy at a 1% false-alarm budget, once the training schedule fits the data |
| 6. Rung 2, learned fusion | Done, confirmed with nested stacking | Ties rung 1. Three networks on one vector give a fusion rule nothing to work with |
| 7. Rung 3, cost-split views | Done, now causal | 99.65% with views that see only what a live detector would. No single faked view takes recall below 95.9%. Evidence for C2 rests on 67 flows |
| 8. Rung 4, conformal fusion | Done | 99.49% with no attack data in the rule, the 1% budget held on unseen devices, and a faked cheap view is labeled suspected evasion 91% of the time |
| 9. Rung 5, learned rule on p-values | Done | Does not beat rung 4: 98.91% against 99.49%, and on faked-view patterns it was not trained on recall falls to 48% to 65% where rung 4 holds 86% to 98% |
| 10. The first plan's view models | Done | LightGBM, a Transformer, and a GNN do not beat the stand-ins: rung 4 falls from 99.49% to 98.14%, and the GNN breaks the 1% budget (3.22%) by learning how many capture points saw a host. Rung 4 still holds held-out evasion patterns far better than rung 5 |
| 11. ART attacks on rungs 4 and 5 | Done, feature-space | Under PGD at eps 0.1 on every view, rung 4 keeps 91.8% and rung 5 94.5%; once view B is evaded harder (eps 0.5) rung 4 keeps 80.9% and rung 5 63.2%. Attacks on view A trigger rung 4's 'suspected evasion' on 44% of attack windows |
| 12. Realizable attacks, cost of evasion | Not started | Needs the attack generator ported to Gotham |

Everything from stage 2 onward regenerates from `scripts/10` to `scripts/31`. Nothing is committed
yet on the branch `gotham-multiview`.

## 1. Dataset selection

**Starting point.** Milestones M0 to M4 reproduced AAD (Verma et al., IEEE TCE 2025) on CICIoT2023:
the three networks reached about 95% balanced accuracy, and realizable attackers got 39% (white
box) and 15% (black box) of detected attacks past the whole pipeline.

**Why CICIoT2023 was not enough (Oct 25).** It ships window-mean features only. There is no port,
no MQTT or CoAP field, and no packet order, so a pipeline that splits features by what an attacker
has to pay to change them has nothing to split. 39.8% of its rows are exact duplicates at model
precision.

**What was chosen (Oct 28).** Three datasets, all re-extracted from PCAPs with one extractor:
Gotham 2025 first, then CICIoT2023 and IoT-23. Gotham comes first because it releases raw PCAPs
per device with real IoT protocols (MQTT, CoAP, RTSP) and per-packet labels.

| Gotham Dataset 2025 | |
| --- | --- |
| Source | Zenodo record 14502760, CC BY 4.0 |
| Size | 110 PCAPs, 25.1 GB; 78 per-device CSVs, 35.1 million labeled packets |
| Devices | 78 simulated IoT devices in 12 families |
| Scenarios | benign, network scanning, CoAP amplification, Merlin C2, Mirai infection, Mirai DoS |

**Issues at this stage.**
- The testbed that produced Gotham needs Ubuntu with KVM. This machine is Windows, so the
  decision was dataset first, testbed later. Generating new attack traffic waits for a Linux host.
- The release's metadata files are missing from the archive, so labels are checked against the
  release's README and its CSVs.

## 2. Extraction

One extractor (`src/acre/extract/gotham.py`) turns every PCAP into three views, split by attacker
cost:

| View | Content | Unit | Rows |
| --- | --- | --- | ---: |
| A, cheap to change | flow statistics | flow | 14,008,716 |
| B, medium | first 32 packets as tokens | flow | 2,305,308 |
| C, expensive | host behavior over 60 s | host window | 43,526 |

35,877,022 packets in 7 minutes, 254 MB of output, identical totals on 4 consecutive runs.

**What had to be fixed to get there.**

| Problem | Effect before the fix | Fix |
| --- | --- | --- |
| GRE tunnels: the CSVs hold outer addresses with inner ports | Only 74% of packets found their label | Parse through the tunnel the way Tshark does: 100% |
| Flow direction taken from address order | A third of flows had no forward packet | Direction is the first packet's |
| View C had no label column | The view could not be trained | Full label distribution per window |
| Periodicity measured from flow starts | Undefined for 84% of windows, blind to a beacon | Added packet inter-arrival features |
| Unmeasurable values stored as 0.0 | One feature appeared to mean the opposite of what it means (+0.330 against a true -0.089) | Stored as missing |

## 3. What the data forced

**The unit.** Class balance inverts between units rather than shrinking: DDoS is 99.2% of flows
and 0.3% of windows, benign 0.4% and 87.4%. C2 goes up, from 67 flows to 690 windows, because a
beacon spans many windows. The decision unit is therefore the host window.

**Labels (decided Nov 11).** Three labels are excluded from training and reporting, recorded in
code as `TRAIN_EXCLUDED`:

| Excluded | Windows | Why |
| --- | ---: | --- |
| `Unlabelled` | 890 | No CSV row matches the packets. A hole in the release |
| `Unknown` | 129 | The release's own label for the scanning scenario's attack traffic |
| `Amplification` | 2 | 2 windows on 1 device cannot support any result |

That leaves 42,505 windows: Benign 38,028, Recon 3,288, C2 690, BruteForce 304, DDoS 144,
ToolTransfer 51.

**Architecture (decided Nov 11).** Multi-view stacking with a learned fusion rule, compared on a
ladder where each rung changes one thing:

| Rung | Feature sets | Base models | Fusion | State |
| --- | --- | --- | --- | --- |
| 1 | one shared vector | 3 architectures | OR, as AAD publishes | Done |
| 2 | one shared vector | 3 architectures | learned | Done |
| 3 | 3 cost-split sets | 3 views | learned | Done, in two forms |
| 4 | 3 cost-split sets | 3 views | conformal p-values | Done |
| 5 | 3 cost-split sets | 3 views | p-values, learned | Done |

**Findings from this stage that shape the rest (§3.3, §5.1).**
- Thresholds do not transfer between devices: calibrated on one, applied to another, a 1% budget
  becomes anything from 0% to 71%. Only 5 of 78 devices have enough benign windows to calibrate
  alone, so calibration has to pool devices, and pooling by measured traffic overlap covers 77
  devices where pooling by device family covers 72.
- The strongest single feature result is packet-timing irregularity against BruteForce: 0.88
  worst-device AUC from one raw feature.
- 'C2 beacons irregularly' holds only when devices are pooled. Per device the direction flips. The
  cost-of-evasion argument therefore moved from C2 to BruteForce, where evasion is paid in attempts
  per minute.

**Issues at this stage.**
- Both decisions of Nov 11 reached the working session second-hand and should be confirmed.
- Any figure pooled across devices can mislead on this dataset. §4.4 of the plan lists 5 reporting
  rules that came out of errors made and caught here.

## 4. Checks before training (§10.1)

| Check | Outcome |
| --- | --- |
| Round trip against the released CSVs | Pass: bytes exact, flow counts explained to the flow |
| Label sanity | Pass: all 18 raw labels present with plausible counts |
| Join integrity between the views | Pass |
| Leakage probe | Measured: see below |

**Issues the checks found.**
- **A defect in the release.** 4 CSVs also contain other devices' packets (a filename prefix match
  in the release's pipeline). `cooler-motor-1.csv` has 157,310 rows for a 22,479-packet capture.
  One case touches labels: 47 windows of `combined-cycle-1` may have borrowed a label.
- **39% of windows are exact duplicates**, close to CICIoT2023's 39.8%, and 37% to 40% of test
  rows equal a training row. Results are also reported on the non-duplicate rows.
- **The split holds out the victim, not the attacker.** 96.5% to 100% of test attack windows come
  from a host that also attacks in training. Gotham is one testbed run with one set of attackers.
  Every score below is a known attacker against an unseen link.
- No single feature separates the classes (best: 72% balanced accuracy), so nothing trivial leaks.

## 5. Rung 1: AAD's detector as published (§10.2)

**Setup.** One row per window, one shared vector of 56 features (11 host-window features, 25 flow
statistics, 17 sequence-token summaries, 3 absence indicators). AAD's MLP, CNN, and LSTM unchanged,
joined by OR. 4 device-held-out folds, each testing all 5 attack classes; 3 seeds.

| Pooled over 4 folds, mean of 3 seeds | Schedule as configured | Schedule sized to the data |
| --- | ---: | ---: |
| OR as published, balanced accuracy | 77.9% | 96.3% |
| OR as published, false-alarm rate | 27.8% | 5.1% |
| OR at a 1% budget, balanced accuracy | 76.2% | **98.5%** |
| OR at a 1% budget, recall | 53.7% | 97.8% |
| OR at a 1% budget, worst fold | 63.8% | 96.2% |
| Spread over seeds | 6.2 | 0.5 |

**What changed.** The repository's training schedule (batch 1,024, patience 4) was tuned for
millions of CICIoT2023 rows. On 25,000 windows the networks stopped after 225 to 500 gradient
steps. A schedule sized to the data (batch 64, patience 15) gives over 20,000 steps and is the
baseline for every later rung. Both are reported so the difference is visible.

**What it shows.**
- OR as published costs more than it buys: 96.3% against 98.0% for the MLP alone, because it
  inherits the LSTM's false alarms. It only helps once the three models share one budget.
- C2 is the weak class: 86.7% recall against 98.7% or better for the other four, and 69% on the
  worst fold.

**Issues.**
- A Random Forest on the same folds and features scores 99.7%. AAD's networks are not the
  strongest model for this table.
- Clean-traffic headroom is about 1.5 points, so later rungs cannot show much on clean accuracy.
  They have to be judged on C2 on unseen devices and on behavior under attack.
- AAD's validator and discriminator are not in this run. Both need adversarial examples.

## 6. Rung 2: the same networks, a learned fusion rule (§10.3)

**What changed.** Only the fusion rule. A logistic regression on the three models' outputs replaces
the OR. Nothing is retrained.

| At a 1% budget, pooled, mean of 3 seeds | Balanced accuracy |
| --- | ---: |
| Rung 2, learned meta-learner | 98.3% |
| Rung 1, OR | 98.5% |
| Mean of the three probabilities | 98.3% |
| MLP alone | 98.3% |

**What it shows.** The fusion rule does not matter: all four are within 0.2 points, less than the
spread over seeds (0.47). The meta-learner put a weight of 1.23 on the MLP, 0.19 on the CNN, and
-0.17 on the LSTM. Asked to learn a rule, it learned to listen to one model. Three networks reading
the same vector do not disagree in ways a rule can use, which is the measured reason for splitting
the inputs at rung 3.

**Issues.**
- The meta-learner above was fitted on validation rows from devices the base models trained on,
  where their outputs are more confident than on unseen devices (MLP recall 99.5% there, 96.1% on
  test). So it was rerun with nested stacking, the textbook protocol, in which the meta-learner
  learns only from devices the base models never saw (36 more trainings). The tie holds: 98.1%
  against 98.5% for OR, with the same spread over seeds.
- The one apparent gain did not survive the stricter protocol. Fitted on validation rows the
  learned rule lifted C2 on the worst fold from 69% to 78%; with nested stacking it is 67%.
- The learned weights are not stable either. They went from 1.23 on the MLP to 0.24, and from 0.19
  on the CNN to 0.60, between the two protocols. A rule that changes this much with where it was
  fitted is not finding a real preference among the models.

## 7. Rung 3: cost-split views, learned fusion

### 7.1 Window-level form

**What changes.** What each base model may read. The same 56 columns are split by attacker cost,
one model per view, and the same learned meta-learner fuses the three outputs. Rows, folds, seeds,
and budget are those of rungs 1 and 2, so the split is the only variable.

**Setup.** View A is the 25 flow-statistic columns (cheap for an attacker to change), view B the
17 sequence-summary columns (medium), view C the 11 host-window columns (expensive). It was run in
two model families so the split is not confused with the model: AAD's MLP on each view, which
compares directly with rung 2, and gradient-boosted trees on each view.

**Clean traffic, at a 1% budget, pooled over 4 folds, mean of 3 seeds.**

| | Network family (MLP) | Tree family |
| --- | ---: | ---: |
| One model on the shared vector | 98.31% | 98.96% |
| **Rung 3, three views with learned fusion** | 97.84% | 98.80% |
| View C alone, host behavior | 97.86% | 98.77% |
| View A alone, flow statistics | not reported | 56.76% |
| View B alone, sequence summary | not reported | 56.88% |

**A first look at robustness.** One view of every attack window in the test set was replaced with
the same view from a benign window. That is perfect mimicry in that view, so it is an upper bound
on what an attacker limited to it could do, and not a realizable attack. Recall on attack windows:

| View made to look benign | Shared MLP | Rung 3, MLP | Shared trees | Rung 3, trees |
| --- | ---: | ---: | ---: | ---: |
| None | 97.3% | 96.2% | 98.3% | 98.0% |
| A, cheap | 90.0% | 96.2% | 95.3% | 97.9% |
| B, medium | 96.5% | 96.2% | 98.1% | 91.4% |
| A and B together | **87.2%** | **96.0%** | 94.5% | 92.8% |
| C, expensive | 14.6% | 7.7% | 13.8% | 13.2% |

**What it shows.**
- **With AAD's own architecture, the split works.** It costs 0.5 points on clean traffic. When both
  flow views are faked, rung 3 loses 0.2 points of recall and the shared network loses 10. The
  shared network's BruteForce recall falls from 97% to 49%; rung 3's stays at 99%.
- **The gain depends on the model family.** With trees the two designs are level, because the tree
  meta-learner put its largest weight on view B and made B worth attacking.
- **The expensive view carries the detection in every variant.** View C alone is within 0.2 points
  of the full tree model, so dropping every feature an attacker can cheaply change costs almost
  nothing. Faking view C defeats every design, and rung 3 with the MLP falls furthest, because it
  leans on C the most. What it costs an attacker to fake view C is the question for the attack
  phase.
- **Views A and B are nearly silent at this unit.** Alone they detect 14% of attacks, since they
  exist only where a host opens a flow in the window: 23.5% of windows overall, 14.5% of C2
  windows, 11.4% of Recon windows.

**Issues.**
- **The robustness gain is family-dependent and measured with an upper-bound probe.** It should be
  shown as a first indication. Real numbers need the realizable-attack generator.
- **A meta-learner trained on clean traffic has no reason to distrust any view.** In the tree
  family it moved the weak point from view A to view B. It needs adversarial examples in its
  training, or a rule constrained by cost.
- **This is the window-level form of the split.** Views A and B are summaries of flows started in
  the window. The per-flow form, with models on flow rows and raw token sequences, is the next
  step, and it has to solve how a flow's verdict reaches windows the flow did not start in.
- **A bug found and fixed here.** Thresholds were compared against 32-bit scores, so a threshold
  set just above a tied score rounded back onto the tie. It matters only where many rows share one
  score, which is exactly views A and B alone in the network family (76% of windows have no flows
  and get one identical output), so those two cells are not reported. Rechecking rungs 1 and 2
  moved one figure by half a point (as-configured OR, 75.7% to 76.2%) and nothing else by more
  than 0.02.
- LightGBM was not installed at the time, so the trees are scikit-learn's implementation of the
  same algorithm. LightGBM itself was run on Nov 17 (§10) and ties it.

### 7.2 Per-flow form

**What changed.** Each view now works at its own unit. View A is a model on each of the 14.0
million flows, view B a 1D-CNN on each flow's first 32 packets (2.3 million sequences), view C the
window model as before. A flow's verdict is carried to every 60 s window between its first and
last packet, for the initiator and for a responder that replied: 16.2 million flow-window pairs.
Every window now gets a verdict from views A and B, where the window-level form covered 23.5%.
The meta-learner reads each flow view's maximum and mean score per window, and view C's score.

**Clean traffic, at a 1% budget, pooled over 4 folds, mean of 3 seeds.**

| | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| **Rung 3, per-flow views** | **99.47%** | **98.93%** |
| Rung 3, window-level views | 98.80% | 97.84% |
| One model on the shared vector | 98.96% | 98.31% |
| View A alone | 98.66% | 95.89% |
| View B alone (the same CNN in both) | 98.77% | 98.77% |
| View C alone | 98.78% | 97.86% |
| Rung 3 per-flow, worst fold | 98.69% | 96.57% |

With trees, recall is 100% for C2, BruteForce, DDoS, and ToolTransfer in every fold and 97.8% or
better for Recon. C2 on the worst fold was 69% at rung 1.

**The probe again: one view made to look benign.** Recall on attack windows:

| View faked | Per-flow, trees | Per-flow, MLP | Window-level, MLP | Shared MLP |
| --- | ---: | ---: | ---: | ---: |
| None | 99.6% | 98.6% | 96.2% | 97.3% |
| A, cheap | 95.7% | 98.4% | 96.2% | 90.0% |
| B, medium | 98.8% | 92.2% | 96.2% | 96.5% |
| A and B together | 85.9% | 85.9% | 96.0% | 87.2% |
| C, expensive | **98.2%** | **91.4%** | 7.7% | 14.6% |

**What it shows.**
- **Each view is now a detector in its own right**, at 96% to 99% alone, where views A and B were
  at 57% in the window-level form.
- **No single view is a single point of failure.** In the window-level form faking view C left 8%
  to 13% recall. Here it leaves 91% to 98%, and the worst any one faked view does is 95.7% with
  trees and 91.4% with the MLP. An attacker has to fake two views at once to do real damage, which
  is the claim the multi-view design exists to make.
- **Faking both flow views is the weak spot**, at 86%, and C2 takes most of it (65%), because C2
  is the class view C is weakest on.

**Checks made before believing it.** A jump from 69% to 100% on C2 called for them.
- No C2, BruteForce, or ToolTransfer flow appears in more than one capture, so the result is not
  the same flow on both sides of the split.
- False alarms are not concentrated on hosts that attack elsewhere in the same capture (0% to 2.1%
  of their benign windows), so the views are not flagging a host or a capture wholesale.
- View B on its own reaches 99.8% on C2 from a flow's first 32 packets. That turned out not to
  be a full answer, since those packets can arrive after the window, and §7.3 settles it properly.

**Issues.**
- **The evidence for C2 and ToolTransfer is thin at this unit.** The 690 C2 windows rest on 67
  flows and the 51 ToolTransfer windows on 13. '100% of C2 windows' means roughly 16 flows per test
  fold were recognized, all produced by the same attacker tools as the training flows.
- **This is the known-attacker caveat at its strongest.** A per-flow model recognizing the same
  tool's handshake on a new victim is close to signature matching. It says nothing about a tool it
  has not seen.
- **View A looks ahead.** A flow's statistics cover its whole life, so an early window is scored
  with packets that came later. View B looks ahead less, and not zero: it reads the first 32
  packets of a flow with no time limit, so for a slow flow some of those packets arrive after the
  window being scored. How many flows that affects has not been measured. Both views need inputs
  cut off at the end of each window before their numbers describe a live detector.
- **A flow counts for every window in its span**, whether or not it carried a packet that minute.
- **10.1% of Recon flows appear in two captures that sit in different folds** (a scan between two
  monitored devices is seen at both ends). That slightly flatters Recon, which was already at 99.8%.
- The flood class is capped at 50,000 flows per training fold, since 99.2% of flows are DDoS.

### 7.3 Causal per-flow form

**What changed.** The per-flow form of §7.2 scored a window with each flow's whole-life statistics
and its first 32 packets, both of which can include packets from after the window closed. The
extractor now also records every flow as it stood at the end of each window it was active in, and
the window each token was seen in. Views A and B are rebuilt on those records: 14,170,241 causal
rows, of which 161,525 are intermediate snapshots of the 62,112 flows that cross a window boundary.
A window is now credited only with flows its host sent packets in, which also removes the 'counts
for every window in its span' caveat. View C was always causal and is unchanged.

**Result, at a 1% budget, pooled over 4 folds, mean of 3 seeds.**

| | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| **Rung 3, causal** | **99.65%** | **99.24%** |
| Rung 3, with look-ahead (§7.2) | 99.47% | 98.93% |
| Worst fold, causal | 99.23% | 97.91% |
| C2 recall, every fold, causal | 100% | 100% |

| Recall when a view is faked | Causal, trees | Look-ahead, trees | Causal, MLP | Look-ahead, MLP |
| --- | ---: | ---: | ---: | ---: |
| A, cheap | 99.7% | 95.7% | 98.9% | 98.4% |
| B, medium | 95.9% | 98.8% | 96.7% | 92.2% |
| A and B together | 94.0% | 85.9% | 93.6% | 85.9% |
| C, expensive | 98.2% | 98.2% | 98.6% | 91.4% |

**What it shows.**
- **The result did not come from looking ahead.** Removing it left the figures slightly higher,
  not lower, and C2 is still caught in every window of every fold.
- **The worst case improved.** With both flow views faked, recall is 94% in either family, up from
  86%, and C2 under that probe is 77% to 80%, up from 65% to 67%.

**Issues.**
- The thin evidence for C2 and ToolTransfer (67 and 13 flows) and the known-attacker caveat are
  untouched by this change. They are properties of the dataset.
- The 10.1% of Recon flows seen in two folds is also still there.

## 8. Rung 4: conformal fusion, three outcomes (§10.7)

**What changed.** Only the fusion rule, from learned to calibrated and fixed. The view outputs are
those of §7.3. Each view's score for a window is turned into a p-value: the share of benign
calibration windows that score at least as high. A view flags at p of one third of 1% or less, so
the three together stay within the same 1% budget as every earlier rung. The rule has three
outcomes:

| Outcome | When |
| --- | --- |
| Pass | no view flags |
| Suspected evasion | the expensive view C flags and the cheap view A passes |
| Alert | any other flagged pattern |

**Result, pooled over 4 folds, mean of 3 seeds.**

| | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| Rung 3, learned fusion, balanced accuracy | 99.65% | 99.24% |
| **Rung 4, conformal fusion, balanced accuracy** | **99.49%** | **99.34%** |
| Rung 4, false-alarm rate (budget 1%) | 0.38% | 0.66% |
| Rung 4, false-alarm rate per fold | 0.70 / 0.18 / 0.34 / 0.30 | 1.23 / 0.54 / 0.62 / 0.33 |
| Rung 4, worst fold | 98.61% | 98.32% |

**What the third outcome does** (trees; the MLP family is within 4 points on every row):

| Windows | Pass | Alert | Suspected evasion |
| --- | ---: | ---: | ---: |
| Benign | 99.62% | 0.30% | 0.08% |
| Attack, untouched | 0.64% | 90.19% | 9.17% |
| Attack, view A faked | 0.80% | 7.78% | **91.42%** |
| Attack, views A and B faked | 8.36% | 0.12% | **91.52%** |
| Attack, view C faked | 1.95% | 98.03% | 0.02% |

**What it shows.**
- **A fixed, calibrated rule matches the learned one** on clean traffic, within 0.2 points, with no
  attack data used to set it.
- **The budget held on unseen devices** in 7 of the 8 fold-and-family cells. The exception is one
  fold of the MLP family at 1.23%.
- **The rule names the evasion.** When the cheap view of an attack is made to look benign, 99% of
  those windows are still caught and 91% are labeled suspected evasion. That is something neither
  the OR nor the learned rule can report.

**Issues.**
- **The 1% holds on average, not for every kind of device.** Under one pooled calibration set, view
  A flags 5% of benign windows on the combined-cycle devices and close to 0% everywhere else, and
  view C with the MLP flags 13% on the stream-consumer devices.
- **Calibrating per device group, the fix proposed in §3, is blocked by sample size and can make
  things worse.** Splitting the budget over three views needs 299 calibration windows per group.
  Only the largest of the 5 groups has them (4 groups hold 0 to 209), so 18% of test windows fall
  back to the pooled set. For the one group that could be calibrated alone, the MLP family's
  false-alarm rate rose to 3.4% in view A, and overall to 3.8%.
- **9% of untouched attacks are labeled suspected evasion**, because view C flags them and view A
  does not. The label means 'the views disagree in the suspicious direction', not proof of evasion.
- **DDoS recall drops** to 96.5% (worst fold 90%) from 99.2% under the learned rule.
- The probe rows are an upper bound on a view-limited attacker, not a realizable attack.

## 9. Rung 5: a learned rule over p-values (§10.8)

**What changed.** The fusion rule goes back from fixed to learned, on rung 4's inputs: a logistic
regression on each view's p-value. As decided on Nov 16, it is trained on clean windows plus
faked-view windows, real attack windows in which one view has been replaced by a benign window's.
It trained on 'view A faked' and 'view C faked'. 'View B faked' and every two-view pattern were
held out, and rungs 3 and 4 were scored on exactly the same test windows and substitutions.

**Clean traffic, balanced accuracy at a 1% budget, pooled over 4 folds, mean of 3 seeds.**

| Rule | Trees on A and C | AAD's MLP on A and C |
| --- | ---: | ---: |
| Rung 3, learned on raw scores | 99.64% | 99.23% |
| Rung 4, fixed conformal rule | **99.49%** | **99.34%** |
| Learned on p-values, clean training only | 99.31% | 99.03% |
| **Rung 5, learned on p-values, clean plus faked** | 98.91% | 98.80% |
| Rung 5, false-alarm rate (budget 1%) | 1.17% | 1.20% |
| Rung 5, false-alarm rate per fold | 2.15 / 1.63 / 0.64 / 0.33 | 1.38 / 1.70 / 0.48 / 1.14 |

**Recall on attack windows by which views were faked** (trees; the MLP family tells the same story):

| Views faked | Rung 3 | Rung 4 | Rung 5 | Rung 5, worst fold | Rung 4, worst fold |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 99.8% | 99.4% | 98.9% | | |
| A (in rung 5's training) | 99.8% | 99.2% | 98.8% | 95.2% | 97.4% |
| C (in rung 5's training) | 98.2% | 98.1% | 98.4% | 95.1% | 95.2% |
| B (held out) | 95.1% | 95.1% | 96.7% | 91.8% | 91.8% |
| A and B (held out) | 94.0% | **91.7%** | 54.5% | 12.7% | 89.2% |
| A and C (held out) | 89.1% | **97.8%** | 65.1% | 31.2% | 94.8% |
| B and C (held out) | 34.3% | **85.9%** | 47.9% | 9.9% | 62.7% |

**What it shows.**
- **Rung 5 does not beat rung 4.** It is 0.6 points lower on clean traffic and goes over the
  false-alarm budget (1.17% against 0.38%).
- **It learned the patterns it was shown and nothing more.** On the two patterns it trained on it
  matches rung 4. On the two-view patterns it never saw, recall falls to 48% to 65%, and on the
  worst fold to 10% to 31%. Rung 4 holds 86% to 98% on the same windows.
- **The fixed rule holds up best of any rule on the ladder.** 'Any one view is enough' cannot be
  talked out of a detection by two benign-looking views. A learned rule that adds up evidence can.
- **It is not only the linear form.** Swapping the logistic regression for boosted trees on the
  same inputs and training rows recovers the A-and-C pattern (98.2%) and still loses to rung 4 on
  A-and-B (77.6% against 91.7%), on B-and-C (72.2% against 85.9%), and on clean traffic.
- **Training on faked views is a trade, not a gain.** For the rule on raw scores it lifted the
  A-and-C pattern from 89% to 99% and cut the A-and-B pattern from 94% to 70%.

**Issues.**
- **This goes against the design choice of Nov 11**, which preferred a learned fusion rule. On this
  evidence the calibrated fixed rule is the better fusion, and the learned rule is only as good as
  the list of attacks it was trained on. That is a decision for you and the supervisors, and it is
  recorded here without changing the plan.
- **The faked windows are idealised.** They are perfect mimicry in a view, not realizable attacks,
  so they bound what a view-limited attacker could do. The comparison between rules is fair, since
  all were scored on the same windows; the absolute figures are not attack success rates.
- **Each rule was fitted on about 266 real attack windows per fold**, plus two faked copies of each.
  A richer set of faked patterns in training would probably close part of the gap, and it would
  also leave fewer patterns to hold out.
- The view models here are scikit-learn's boosted trees and a 1D-CNN. The first plan's models
  were run afterwards (§10), and the ranking of rung 4 over rung 5 held on them.

## 10. The first plan's view models (§10.9)

**What changed.** Every rung so far used stand-ins for the models the first plan named. On Nov 17
you asked for the plan's own models: LightGBM on view A, a Transformer on view B, and a graph neural
network on view C. You chose the graph: one graph per network minute, where a node is a host window
and edges join hosts that talked, the same address seen from another capture, and the same host one
minute earlier. All three were trained on exactly the rows, folds, and seeds of the earlier views,
so the model is the only change, and the ladder was rerun with one model swapped at a time.

**Each model on its own, 1% budget, pooled over 4 folds, mean of 3 seeds.**

| View | Model | Balanced accuracy | False-alarm rate |
| --- | --- | ---: | ---: |
| A | LightGBM (first plan) | 98.69% | 0.75% |
| A | boosted trees (stand-in) | 98.74% | 0.74% |
| B | Transformer (first plan) | 97.94% | 2.30% |
| B | 1D-CNN (stand-in) | 98.77% | 0.88% |
| C | GNN (first plan) | 94.99% | 4.02% |
| C | GNN without cross-capture edges | 94.20% | 1.14% |
| C | boosted trees (stand-in) | 98.77% | 0.40% |

**The ladder, one model swapped at a time.**

| Models | Rung 3 | Rung 4 | Rung 4 false alarms | Rung 5 | Rung 5 false alarms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stand-ins | 99.65% | **99.49%** | 0.38% | 98.91% | 1.17% |
| LightGBM on A | 99.64% | 99.48% | 0.41% | 98.90% | 1.04% |
| LightGBM on A, Transformer on B | 99.47% | 99.12% | 1.04% | 98.76% | 1.36% |
| **First plan: LightGBM, Transformer, GNN** | 98.22% | 98.14% | **3.22%** | 98.19% | 2.43% |
| First plan, GNN without cross-capture edges | 98.98% | 98.76% | 1.52% | 98.77% | 1.22% |

**Rung 4 against rung 5 on the first plan's models**, recall on attack windows with views faked:

| Views faked | Rung 4 | Rung 4, worst fold | Rung 5 | Rung 5, worst fold |
| --- | ---: | ---: | ---: | ---: |
| A (in rung 5's training) | 99.48% | 97.97% | 98.30% | 95.12% |
| C (in rung 5's training) | 98.06% | 95.52% | 98.06% | 95.12% |
| B (held out) | **96.50%** | 93.74% | 77.81% | 16.24% |
| A and B (held out) | **90.16%** | 83.23% | 32.72% | 4.82% |
| A and C (held out) | **97.66%** | 94.96% | 63.86% | 47.10% |
| B and C (held out) | **92.35%** | 88.70% | 43.09% | 4.16% |

**What it shows.**
- **The plan's models do not beat the stand-ins.** LightGBM ties the boosted trees, the Transformer
  is below the 1D-CNN and doubles view B's false alarms, and the GNN is the weakest model on view C.
  Each swap lowers rung 4 a little, and the full set of the plan's models costs 1.35 points.
- **Rung 4 over rung 5 holds on the new models.** The fixed rule keeps 90% to 98% recall on every
  held-out pattern; the learned rule falls to 33% to 78%, and to 4% to 16% on its worst fold for
  three of the four.
- **LightGBM helps in one place only.** When views B and C are faked, view A must catch the window
  alone, and rung 4's recall on that pattern rises from 85.9% to 92.1%.
- **The GNN learned the capture layout.** Gotham watches each address from up to 58 capture points
  at once. A training graph links a benign address to about 17 others each minute, a test fold's
  graph to about 5, and 44% of test benign windows have no such link at all. Attack hosts have few
  links in both, so the GNN read 'no links' as attack, and isolated benign test windows get 8.6%
  false alarms. Removing those edges takes the rate to 1.1%, and removing every edge makes the GNN
  match AAD's MLP, which shows the network code is sound.
- **That is what breaks rung 4's guarantee here.** The 1% bound needs calibration windows and test
  windows to be alike. A test node's graph is smaller by construction, so they are not, and rung 4
  reaches 3.22%.

**Issues.**
- **None of the three models was tuned**, which is also true of the stand-ins. A tuned Transformer
  or GNN might close part of the gap; nothing here shows that it would.
- **The graph result would carry into deployment.** A detector that sees fewer capture points than
  it was trained on shifts the graph the same way. A fair graph needs training graphs built from as
  many captures as a test fold has, or node inputs that do not count capture points.
- **The Transformer's false alarms are uneven by fold**, 0.88% to 4.74% on its own.

## 11. ART attacks on rungs 4 and 5 (§10.10)

**What was asked.** On Nov 17 the project owner asked for rungs 4 and 5 to be tested against
adversarial examples made with ART, in place of the substitution probe. Three choices were made on
Nov 19:
- attack only, with nothing adversarially trained;
- view A's LightGBM attacked by transfer from an MLP surrogate;
- rung 5's held-out split kept. Rung 5 was trained on A or C faked alone; B, AB, AC, BC and ABC are
  held out.

**What was done.** `scripts/30_gotham_art_views.py` attacks each of the first plan's saved view
models once per run, with FGSM, BIM, PGD, and DeepFool at CICIoT2023's settings (eps 0.1).

- **View B** is also swept over eps 0.3, 0.5 and 1.0, and is read two ways: as attacked, and
  rounded back to valid packet tokens.
- **View C's GNN** needed its own attack code, because ART cannot wrap a whole-graph model. It has
  no DeepFool.
- **Scoring.** `scripts/31_gotham_art_rung45.py` combines the per-view results into every
  attacked-view pattern and scores them with rungs 3, 4 and 5. It first checks that, with no
  attack, all 12 runs reproduce the stored rung 3 to 5 results exactly.

**Every result here is feature-space.** The attacks edit model inputs directly and do not adapt to
the fusion rule, so they do not show what a packet-level attacker could do.

**Results.** Pooled recall on attack windows, PGD, eps 0.1 on every view. The worst fold is in
brackets:

| Attacked | Rung 5 trained on it? | Rung 4 | Rung 5 | Probe, rung 4 / rung 5 |
| --- | --- | ---: | ---: | ---: |
| none | | 99.51% (98.00%) | 98.80% (95.12%) | |
| A | yes | 99.49% (97.93%) | 98.70% (95.12%) | 99.48% / 98.30% |
| B | held out | 98.10% (96.06%) | 97.51% (89.92%) | 96.50% / 77.81% |
| AB | held out | 96.23% (90.05%) | 97.39% (89.86%) | 90.16% / 32.72% |
| BC | held out | 95.81% (92.82%) | 95.96% (89.86%) | 92.35% / 43.09% |
| ABC | held out | 91.80% (85.01%) | 94.45% (89.78%) | |
| ABC, B at eps 0.5 | held out | 80.89% | 63.23% | |

**What it changed.**
- **The view models can be evaded on their own.** Under PGD:
  - LightGBM falls from 99.98% to 56% by transfer (18% under DeepFool), ranging from 13% to 93%
    across runs.
  - The GNN falls from 86.5% to 56%.
  - The Transformer barely moves at eps 0.1 (92.5%) but falls to 25% at eps 0.5.
- **At eps 0.1 the probe was too pessimistic about rung 5.** A partly evaded view still looks like
  the patterns rung 5 trained on, and rung 5 ties or beats rung 4 on every held-out pattern.
- **Once view B is really evaded, rung 4 wins again, by a wide margin.**
  - From eps 0.3, B alone takes rung 5 to 76% to 87% while rung 4 holds about 97%.
  - Under ABC, rung 4 leads by 5 to 18 points.
  - Rung 4 is the stable rule across budgets, as the probe said; the probe overstated how soon
    rung 5 breaks.
- **Rung 4's third outcome works on real adversarial examples.** "Suspected evasion" covers 43.5% of
  attack windows under PGD on view A and 72.7% under DeepFool, against 4.2% clean.
- **No attack raised false alarms.** The GNN's message passing moved benign neighbours toward
  benign, if anything.
- **C2 is the weak class.** Under ABC, rung 4 keeps 59% of C2 windows and rung 5 76%.

**Issues.**
- **Feature-space only.** Most of these edits could not come from real packets, and an attacker
  who knew the fusion rule would aim at it.
- **View A's numbers depend on transfer**, which varies sevenfold between runs.
- **The stand-in models were not attacked**, since only the first plan's models were saved.

## 12. Open issues, in one place

| Issue | Effect | What to do |
| --- | --- | --- |
| The split never holds out an attacker | Scores are for a known attacker on an unseen link | State it with every result. An unseen attacker needs the testbed or the other two datasets |
| Flow views existed in under a quarter of windows | Solved in the per-flow form: every window now gets a verdict from views A and B | Done (§7.2) |
| C2 and ToolTransfer are 67 and 13 flows | Their per-flow results rest on a handful of examples from the same attacker tools | Report flow counts beside window counts. Needs new attack traffic to settle |
| Views A and B looked ahead | Solved: both now read a flow only as it stood when the window closed, and the result held | Done (§7.3) |
| The 1% budget holds on average, not per device group | combined-cycle devices get 5% false alarms in view A, stream-consumer 13% in view C | Needs more benign windows for the small groups, or a looser declared budget for them |
| Per-group calibration needs 299 windows per group once the budget is split over 3 views | Only 1 of 5 overlap groups qualifies | Enrollment data per device, or fewer views sharing the budget |
| 10% of Recon flows appear in two captures, in different folds | Slightly flatters Recon in the per-flow form | Deduplicate flows across captures before splitting |
| The split's robustness gain depends on the model family | Clear with AAD's MLP, absent with trees, where the weak point moves to view B | Train the meta-learner with adversarial examples, or constrain it by cost |
| Clean accuracy is near its ceiling | Rungs cannot be separated on clean traffic | Judge the ladder on the adversarial phase |
| Tree models beat AAD's networks | The baseline is not the strongest model | Report the tree reference beside every rung |
| 39% duplicate windows | Slightly flatters every score | Report non-duplicate rows alongside |
| Calibration does not transfer between devices | Measured for unsupervised scores in §3; for the supervised view scores pooled calibration held the budget on average | See the two rows above |
| 47 windows of one device may carry a borrowed label | Small label noise in Recon | Flag them or drop them |
| Flow idle timeout applies only every 500,000 packets | A flow is one five-tuple per capture on most devices | Document, or make the timeout strict and re-extract |
| A learned fusion rule generalizes only to the evasion patterns it trained on | Rung 5 loses to the fixed rule of rung 4, badly on unseen patterns | Decide whether the fixed rule becomes the design's fusion; if a learned rule is kept, train it on realizable attacks |
| No realizable adversarial examples for Gotham yet | The probe and the feature-space ART attacks (§11) bound what an attacker could do; neither shows what one sending real packets can do, and the cost-of-evasion metric is blocked | Port the M4 realizable-attack generator |
| Rung 4 against rung 5 depends on the attack's strength | Under weak feature-space attacks rung 5 ties or beats rung 4 on held-out patterns; under stronger ones rung 4 leads by up to 18 points (§11) | Settle with realizable attacks, and with attacks adaptive to the fusion rule |
| The first plan's view models are weaker than the stand-ins | Rung 4 falls from 99.49% to 98.14% with LightGBM, a Transformer, and a GNN; the Transformer doubles view B's false alarms | Report both sets; decide which models the design keeps. Tuning was not tried |
| The GNN on view C reads how many capture points saw a host | Test graphs are sparser than training graphs, so benign test windows look isolated, view C reaches 4% false alarms, and rung 4 misses its 1% budget (3.22%) | Build training graphs from as many captures as a test fold has, or drop the cross-capture edges (1.52% at rung 4) |
| One dataset so far | Nothing is cross-dataset | IoT-23 and CICIoT2023 through the same extractor (§7) |
| Nothing is committed | Work exists only in the working tree | Commit the branch |

## 13. What comes next

1. Port the M4 attack generator to Gotham, so the ladder can be compared under attack and the
   cost-of-evasion metric can be measured. BruteForce is the class to lead with.
2. Rerun rungs 4 and 5 against those realizable attacks, which is the test that decides between the fixed and the learned rule. The feature-space ART run (§11) is in place to compare against, and `scripts/31` scores any new set of attacked view outputs the same way.
3. Decide which view models the design keeps, now that the first plan's models have been run
   against the stand-ins (§10), and whether the GNN's graph is rebuilt to match test-fold density.
4. The other two datasets through the same extractor, which is also the only way to test an attacker the models have not seen.

## 14. Showing it

| To show | Open or run |
| --- | --- |
| The extraction is reproducible | `scripts\12_verify_gotham_extract.py`: totals and all structural checks |
| The checks | `scripts\20_gotham_precheck.py --root <dataset>` and `artifacts\reports\gotham_leakage_probe.md` |
| Rung 1, both schedules | `artifacts\reports\gotham_rung1.md` and `gotham_rung1_sched.md` |
| Rung 2 | `artifacts\reports\gotham_rung2_sched.md` |
| Rung 3, window-level, both families | `artifacts\reports\gotham_rung3_mlp.md` and `gotham_rung3_hgb.md` |
| Rung 3, per-flow form | `artifacts\reports\gotham_rung3_flows.md` |
| Rung 3, causal | `artifacts\reports\gotham_rung3_causal.md` |
| Rung 4 | `artifacts\reports\gotham_rung4.md` |
| Rung 5 | `artifacts\reports\gotham_rung5.md` |
| The first plan's view models | `artifacts\reports\gotham_rung3_firstplan.md`, and the first table of `gotham_rung4.md` and `gotham_rung5.md` |
| ART attacks on rungs 4 and 5 | `artifacts\reports\gotham_art_rung45.md` |
| A guided path with code and result citations | [`gotham-walkthrough.md`](gotham-walkthrough.md) |
| Every measured claim, re-derived independently | `scripts\19_gotham_independent_verification.py` |
