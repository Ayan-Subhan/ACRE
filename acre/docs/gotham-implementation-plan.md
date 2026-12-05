# Gotham implementation plan: the multi-view pipeline, starting from the released dataset

Written 2026-11-08 (machine B). This plan covers phases 1 to 3 of the proposed next phase: build one
feature extractor, train the three views, and calibrate the fusion. Phase 4 (the adaptive attacker
inside the live testbed) is specified here but cannot start on this machine; §6 says why and what it
needs.

> **The decision this plan follows.** On 2026-11-08 the choice was dataset first, testbed later. The
> Gotham **dataset** is a download and runs anywhere; the Gotham **testbed** needs Linux with KVM,
> which machine B does not have (§6).

Related documents: the co-supervisor report (sections 9 to 11) states the design and the three
attacker criteria. This plan is the engineering version of it.

---

## 0. Where we are starting from

| Item | State on 2026-11-08 |
| --- | --- |
| Branch | `gotham-multiview`, cut from `m4-realizable` |
| Machine B | Windows 11, Ryzen 5 8400F (6 cores, 12 threads), 15.6 GB RAM, CPU only |
| Free disk | 108 GB on C: |
| Python | 3.10.11, venv at the repository root (`..\.venv` from `acre\`) |
| Installed already | numpy 1.24.3, pandas 2.0.3, pyarrow 14.0.2, scikit-learn 1.3.2, TensorFlow 2.13.1, joblib |
| To install | `dpkt`, `lightgbm`, and `tqdm` |
| Reusable from M1 to M4 | `../aad/src/aad/data/split.py`, `src/acre/evaluate.py` (thresholds, bootstrap intervals; copied from `../aad/src/aad/evaluate.py`), `../aad/scripts/01b_probe_leakage.py`, and the realism and projection modules under `../aad/src/aad/attacks/realizable/` for phase 4 |

The CICIoT2023 code is **not** thrown away. The data pipeline, the leakage probe, the threshold
calibration, and the attack machinery all carry over. What changes is the feature extractor, because
the three views need features that CIC's window extractor does not produce.

---

## 1. Environment

Run from `acre\` with the repository venv.

```powershell
..\.venv\Scripts\python.exe -m pip install dpkt==1.9.8 lightgbm==4.3.0 tqdm
```

`dpkt` is the parser CIC used for CICIoT2023, so its packet semantics already match what the M4
realism specification assumed. `lightgbm` serves views A and C on CPU. Views B uses TensorFlow,
which is installed.

Create the working directories (data stays out of version control):

```powershell
mkdir data\raw\gotham, data\interim\gotham, data\processed\gotham
```

---

## 2. Get the dataset

**Record:** Gotham Dataset 2025, Zenodo record 14502760, DOI 10.5281/zenodo.14502760, licence
CC BY 4.0. One file, `GothamDataset2025.zip`, 23.8 GB, md5 `7ca78c0517ccb3d2854e823678e0f206`.

```powershell
curl.exe -L --fail --retry 5 -C - -o data\raw\gotham\GothamDataset2025.zip `
  "https://zenodo.org/records/14502760/files/GothamDataset2025.zip?download=1"
```

Verify before unzipping, because a truncated 23.8 GB download wastes hours later:

```powershell
Get-FileHash data\raw\gotham\GothamDataset2025.zip -Algorithm MD5
```

It must print `7CA78C0517CCB3D2854E823678E0F206`.

**Do not unzip it.** Python's `zipfile` opens a member as a stream, and `dpkt.pcap.Reader` reads it
sequentially, so the extractor can work straight out of the archive. Measured on the 525 MB flood
capture: 1,432,237 packets streamed in 4.2 seconds, which is 338,000 packets per second and about
124 MB/s of uncompressed data. Decompression is **not** the bottleneck; the per-packet feature work
is (§3.6).

This matters for disk. Extracting would cost 32.1 GB on top of the 23.8 GB archive and leave about
24 GB of the 80 GB now free. Streaming leaves the whole 80 GB for the extracted features. Extract
single files only when debugging.

**What is actually inside** (read from the archive index on 2026-11-09, not from the paper):

| Part | Count | Size |
| --- | ---: | ---: |
| `raw/benign/*.pcap` | 78 | part of 25.1 GB |
| `raw/malicious/mirai-dos/*.pcap` | 8 | the largest group |
| `raw/malicious/mirai-infection/*.pcap` | 8 | |
| `raw/malicious/network-scanning/*.pcap` | 8 | |
| `raw/malicious/merlin/*.pcap` | 7 | |
| `raw/malicious/coap-amplificator/*.pcap` | 1 | |
| **PCAP total** | **110** | **25.1 GB** |
| `processed/*.csv` | 78 | 7.0 GB, 35,134,281 rows |
| `README.md` | 1 | 4 KB |
| Uncompressed total | 189 files | 32.1 GB |

The unzipped tree was checked against the archive index on 2026-11-09: 189 files both sides,
no missing file and no size mismatch. Only 8 devices carry attack traffic; the other 70 are
benign throughout.

Three things differ from what the README describes, and each one changes the design.

1. **The metadata files are missing.** The README documents `raw/metadata/metadata-*.json` holding
   device addresses, timestamps, and scenario descriptions "used for labelling the network traffic".
   The archive contains no JSON file at all. Labels therefore have to come from the processed CSVs
   (§3.4).
2. **PCAP basenames repeat across scenario folders.** The same device appears as
   `raw/benign/<device>_….pcap` and again under each attack folder with an identical basename.
   Anything that keys on the basename alone will silently overwrite. Key on (scenario, device).
3. **One CSV per device, spanning every scenario.** There are 78 CSVs against 110 PCAPs, because
   each CSV merges all of that device's captures. One row per packet, 23 fields plus `label`.

**The scenarios were captured on different days**, which makes the capture date a giveaway feature
and a natural split axis:

| Scenario | Capture date (2025) |
| --- | --- |
| Benign, network scanning | January 14 |
| CoAP amplification | January 15 |
| Merlin C2 | January 17 |
| Mirai infection | January 18 |
| Mirai DoS | January 25 |

**There are 18 labels, not the 9 a two-device sample suggested.** Counted over all 78 CSVs,
35,134,281 rows, in 31 seconds:

| Label | Rows | Share | Devices |
| --- | ---: | ---: | ---: |
| Benign | 12,256,883 | 34.89% | 78 |
| Mirai UDP Flooding | 8,897,895 | 25.33% | 6 |
| Mirai TCP Flooding | 6,548,173 | 18.64% | 6 |
| Mirai GRE Flooding | 5,911,401 | 16.83% | 6 |
| TCP Scan | 737,764 | 2.10% | 8 |
| CoAP Amplification | 274,837 | 0.78% | 1 |
| Telnet Brute Force | 227,649 | 0.65% | 8 |
| Merlin TCP Flooding | 120,000 | 0.34% | 6 |
| Merlin ICMP Flooding | 57,580 | 0.16% | 6 |
| Merlin UDP Flooding | 29,996 | 0.09% | 6 |
| Merlin C&C Communication | 29,356 | 0.08% | 3 |
| Ingress Tool Transfer | 21,587 | 0.06% | 8 |
| Unknown | 7,670 | 0.02% | 8 |
| File Download | 7,196 | 0.02% | 5 |
| UDP Scan | 4,242 | 0.01% | 1 |
| Mirai C&C Communication | 1,074 | 0.00% | 3 |
| C&C Communication | 528 | 0.00% | 5 |
| Reporting | 450 | 0.00% | 5 |

Three points follow. `Unknown` is the dataset's **own** uncertainty label, so it is kept as a class
rather than folded into benign; the mapping in `src/acre/extract/gotham.py` keeps it separate from
`Unmapped`, which would mean our own failure to map. The C2 traffic is Mirai and Merlin, which
settles an open item in the co-supervisor report. And **the balance is severe**: three flood labels
are 60.8% of all rows, while the five rarest together are under 0.12%. Capping per class, as M1 did
for CICIoT2023, is not optional here.

**Use the released CSVs for labels only.** Their 23 features come from Tshark, not from our
extractor, and they are per packet rather than per flow, so they cannot be model input without
breaking the one-extractor rule. They are the label source and the cross-check (§3.5).

---

## 3. Phase 1: one extractor, three views

This is the core of the work, and everything after it depends on getting it right.

### 3.1 Why one extractor

Each view needs different features from the **same** packets, and later each dataset must look the
same to the model. If the views came from different tools, or the datasets from different
extractors, a model would learn which tool or which dataset produced a row. One pass over each PCAP
produces all three outputs, keyed so they can be joined.

### 3.2 The three outputs

The package is `src/acre/extract/`, driven by `scripts/11_extract_gotham.py`. One worker handles one
device, because that device's label CSV is loaded once and reused across all of its captures, and it
writes three files per device:

| Output | Grain | Key | Feeds |
| --- | --- | --- | --- |
| `flows/<device>.parquet` | one row per bidirectional flow | `flow_id`, `device`, `scenario` | View A |
| `seqs/<device>.npz` | first 32 packets of flows with 2 or more packets | `flow_id` | View B |
| `hosts/<device>.parquet` | one row per (host, 60 second window) | `meta_host`, `window` | View C |

`flow_id` is the row index within the device, so a sequence always points at a flow in the same
file. A flow is keyed on the order-independent five-tuple, so both directions land on one row, but
**forward means the direction of the first packet**, not whichever address sorts lower. Getting that
wrong made `pkts_fwd` zero for a third of the flows in the first run, which would have made every
forward and backward feature meaningless.

Columns prefixed `meta_` (addresses, ports, start time) are kept for splitting and debugging and
must be dropped before training; §3.6 says why.

### 3.3 What each view holds

**View A, flow statistics (cheap for an attacker to change).** Duration; packet and byte counts in
each direction; packet size minimum, maximum, mean, and standard deviation per direction;
inter-arrival time mean, standard deviation, minimum, and maximum per direction; TCP flag counts
(SYN, ACK, FIN, RST, PSH, URG); protocol; bytes per second and packets per second.

**View B, protocol sequence (medium cost).** The first 32 packets of the flow, each one a token of:
direction, packet-size bin (16 log-spaced bins), the TCP flags byte, an inter-arrival time bin, and
the application-layer message type where it can be parsed (the MQTT control packet type, the CoAP
code), or 0 where it cannot. Flows shorter than 32 packets are padded and masked.

**View C, host behavior over time (expensive to change).** Per host and 60 second window: distinct
destination addresses and ports; connections started; connections that got no reply; bytes and
packets in each direction; the mean and coefficient of variation of the gaps between connections to
the busiest destination; MQTT publishes, distinct topics, and an estimate of the keep-alive
interval; SYN share; and fan-out rate.

The periodicity features in view C are what catch a beacon, and that is the whole argument of the
design, so they were measured rather than assumed. Three results came back. One confirms the design,
one corrects a feature definition, and one reverses the reasoning behind it.

**The periodicity signal is real, it does not rest on volume, and the averages hide the reason it
matters.** Three of the 12 window features carry volume under other names. `ipt_n` equals `pkts_out`
minus 1 in 43,526 of 43,526 windows, so it is the packet count exactly, and training on it alone
reproduces `pkts_out` alone to three decimals and fold for fold, as a monotone transform must.
`ipt_mean_s` is roughly the window length over that count, at a Spearman correlation of 0.658 with
`60/ipt_n`.

The four periodicity columns originally carried 0.0 where they were not measurable, and that choice
was doing more damage than a lost feature. They now carry NaN instead. No window in any of the four
has a genuine 0.0, confirmed across all 43,526, so every zero was an absence and the change loses
nothing:

| Column | Measurable | Spearman with `pkts_out`, defined windows | Under the old zero sentinel |
| --- | ---: | ---: | ---: |
| `gap_mean_s`, `gap_cv` | 15.68% | **-0.089** | **+0.330** |
| `ipt_mean_s`, `ipt_cv` | 60.62% | +0.337 | +0.837 |

For `ipt_cv` the sentinel inflated an existing coupling, since a window with too few packets to
measure a gap is a low-volume window and zero-filling made the feature a packet-count proxy. For
`gap_cv` it did something worse: with 84.32% of windows zero-filled it reversed the sign, so the
feature appeared to rise with volume when it actually falls. A feature can therefore look like it
means the opposite of what it means, purely from how its absences are encoded, and that is the
strongest argument in this document for not filling missing values with a number in the data's own
range. The set below is called 'no direct volume features' rather than volume-free, because `ipt_cv`
retains a real +0.337 coupling even when measured only where it is defined.

With the proxies removed and absences left as NaN, C2 against benign on the 6 devices carrying C2,
leave-one-device-out so that device identity cannot stand in for the label, and gradient boosting so
that absence is branched on rather than imputed:

| Feature set | Pooled | Mean of folds | Worst fold |
| --- | ---: | ---: | ---: |
| Everything (12 features) | 0.938 | 0.965 | 0.869 |
| No direct volume (5 features) | 0.940 | 0.947 | **0.822** |
| Volume, `pkts_out` and `bytes_out` | 0.851 | 0.916 | **0.618** |
| Volume, all 4 features | 0.776 | 0.891 | 0.624 |
| `ipt_cv` alone | 0.844 | 0.839 | 0.726 |
| `gap_cv` alone | 0.195 | 0.522 | 0.375 |

The claim survives the clean encoding and it is narrower than the sentinel version was. The
no-direct-volume set beats volume on both aggregations, 0.940 against 0.851 pooled and 0.822 against
0.618 on the worst fold, and the worst fold is the measure that matters because the detector has to
work on a device it never trained on. The fold spread is why: volume runs 0.62, 0.92, 0.98, 0.98,
0.99, 1.00, one device where it nearly fails and five where it is near perfect, while the
no-direct-volume set runs 0.82, 0.92, 0.96, 0.98, 1.00, 1.00 with no such device. So volume-based C2
detection is device-fragile and regularity-based detection is not, which is a more useful claim than
any margin between averages.

Three things that look like results and are not. **Which volume set is quoted decides whether a
single-feature claim holds, and the fold shapes say why.** `ipt_cv` alone is 0.844 pooled against
0.851 for `pkts_out` and `bytes_out`, a tie, and against 0.776 for all 4 volume features, a win. On
the worst fold it beats every volume variant, 0.726 against 0.618, 0.624, and 0.610. That pair of
verdicts is not aggregation-shopping, and the per-fold runs show it is not: volume goes 0.62, 0.92,
0.98, 0.98, 0.99, 1.00, near perfect on five devices and collapsing on one, while `ipt_cv` goes
0.74, 0.78, 0.82, 0.84, 0.90, 0.96 and never collapses. Volume is better on average and regularity
generalizes more reliably, and 'wins on the worst fold, loses on the pooled figure' is exactly what
those two shapes produce. Quoting both shapes makes the claim explain itself, which is worth doing
because a reviewer's first reading of a worst-fold claim is that the author went looking for the
measure that flattered them.

**`gap_cv` is not the beacon feature, though it is not useless either.** For C2 it contributes
nothing: measurable in 13.91% of C2 windows, clean medians 1.407 benign against 1.406, and alone it
scores 0.195 pooled, which is below chance because single-device folds fit noise that inverts on the
held-out device. It earns its place on the classes that open connections rather than hold one open,
which is where it is measurable at all:

| Class | Windows | `gap_cv` measurable | `ipt_cv` measurable |
| --- | ---: | ---: | ---: |
| BruteForce | 304 | 75.66% | 99.67% |
| Unknown | 129 | 66.67% | 100.00% |
| DDoS | 144 | 51.39% | 100.00% |
| Benign | 38,028 | 14.30% | 59.65% |
| C2 | 690 | 13.91% | 99.57% |
| ToolTransfer | 51 | 0.00% | 94.12% |

A flood or a scan opens connections, so its flow-start gaps exist; a beacon opens one and sends
inside it, so they do not. That is a reason to keep the column, and it is the only reason, because
the directional reading of it does not survive. Pooled across devices, `gap_cv` looked like a
scanner feature: BruteForce flow starts appeared more evenly spaced than benign, median 1.053
against 1.340, and reconnaissance more so at 0.935, separating at a pooled 0.310 and 0.291 with the
sign reversed. Tested per device, which for a raw feature is all leave-one-device-out can mean, it
is nothing:

| Feature and class | Devices | Pooled | Mean per device | Worst | Best |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ipt_cv` / BruteForce | 8 | 0.964 | **0.974** | 0.880 | 1.000 |
| `ipt_cv` / DDoS | 6 | 0.696 | **0.809** | 0.584 | 0.955 |
| `ipt_cv` / Recon | 8 | 0.397 | 0.654 | 0.239 | 1.000 |
| `ipt_cv` / C2 | 6 | 0.565 | 0.464 | 0.173 | 0.763 |
| `gap_cv` / DDoS | 4 | 0.607 | 0.664 | 0.507 | 0.980 |
| `gap_cv` / BruteForce | 6 | 0.310 | 0.575 | 0.229 | 0.915 |
| `gap_cv` / Recon | 6 | 0.291 | 0.500 | 0.197 | 0.926 |
| `gap_cv` / C2 | 1 | 0.678 | 0.418 | 0.418 | 0.418 |

A mean per-device AUC of 0.575 and 0.500 is nothing, and the folds run from 0.197 to 0.926, so the
relationship changes sign between devices. On some devices attack flow starts are more evenly spaced
and on others less, and the pooled figure manufactures a strong effect out of device composition.
`gap_cv` against C2 is not testable at all, since only one device holds both classes with the
feature measurable, and the pooled 0.678 that looked like signal is 0.418 on that single device.
`ipt_cv` against Recon is the cleanest warning in the table: pooled says the attack has the lower
value at 0.397 and the per-device mean says it has the higher value at 0.654, so the sign flips
between the two measures.

**Two directional results do hold per device, and neither is the one the design was built on.**
`ipt_cv` against BruteForce is the strongest single-feature finding anywhere in this work: a mean
per-device AUC of 0.974 over 8 devices, the worst device at 0.880, five of the 8 above 0.98, and a
median of 4.002 against 1.416 for benign. No model, one raw feature. `ipt_cv` against DDoS holds
more weakly at a mean of 0.809 with every device above 0.5. Both are connection-opening classes.
The beacon, which is the class the view C argument was built around, is the one whose directional
claim fails. **The worst fold is
itself unstable.** A second independent implementation of this design reported 0.799 where this one
reports 0.822, and 0.616 where this one reports 0.618, so the gap holds in direction and magnitude
while the third decimal does not. Leave-one-device-out over 6 devices, 3 of which hold 14 to 16 C2
windows, is a small-sample design whatever the aggregation.

**The gap features as first written measure the wrong thing.** `gap_mean_s` and `gap_cv` are computed
from the gaps between flow starts, which needs 3 connections in one window and is therefore defined
for 15.7% of all windows and 13.9% of C2 windows. On their own they reach 0.503 AUC, which is chance.
The features that carry the signal, `ipt_mean_s` and `ipt_cv`, measure gaps between packets, so they
are defined for any window holding 3 packets and they still work for a beacon that opens one
long-lived connection and sends inside it. A C2 channel is exactly that case, which is why the first
definition was blind to the thing it was added to catch.

**The discriminative direction is the reverse of the intuition, and for C2 it is pooled only.** The
expectation was that a beacon looks regular against bursty background traffic. Pooled across
devices the opposite appears: benign traffic is the regular one, at a median inter-packet
coefficient of variation of 1.412 against 2.273 for C2 on windows where both are defined, a ratio of
1.6 rather than the 3.8 the zero sentinel appeared to show. The tempting explanation is that these
are simulated sensors on a fixed schedule while a beacon bursts on contact and then idles, and that
explanation is not established. Per device the direction does not hold for C2 at all, at a mean AUC
of 0.464 over the 6 devices with folds from 0.173 to 0.763, so that separation is largely between
devices rather than within them.

What survives is narrower and still useful. A model reading `ipt_cv` detects C2 on a device it has
not trained on, at a worst fold of 0.726, and that is not the missingness smuggling volume back in.
`ipt_cv` is absent exactly when `pkts_out` is under 3, verified identically true across all 43,526
windows, so the suspicion is fair, but the absence indicator alone scores 0.459 pooled and 0.473 on
the worst fold, adding it explicitly to `ipt_cv` changes the figures by nothing, and restricting to
defined windows still gives 0.713 on the worst fold. A model can carve a range in `ipt_cv` that a
raw ranking cannot order, which is how both facts hold at once. So the claim to make is that a model
reading `ipt_cv` detects C2 on an unseen device, not that C2 beacons irregularly. The second is
unestablished here, and the evasion-cost argument that rests on it has to be presented as a
hypothesis rather than a measurement.

**The cost argument should move to BruteForce rather than be weakened in place.** It was originally
attached to the beacon: regularizing the channel to match a host's cadence forces the attacker to
observe each victim and tune per target, so the cost does not amortize across a botnet. That is
still a reasonable argument and it is now unevidenced per device, so it cannot carry a results
section. The same argument about BruteForce is a measurement. Its separation is a median `ipt_cv` of
4.002 against 1.416 benign, holding on every one of 8 devices at a worst AUC of 0.880 from one raw
feature, so to hide from it an attacker has to slow and regularize its attempts. What that costs is
attempts per minute, which is the attack's own rate, and a rate is far easier to quantify than a
beacon's control latency. The cost-of-evasion section therefore has a class where the detector is
strong, the evaded quantity is the attack's own throughput, and the price is directly measurable.
The design's selling point migrates from C2 to BruteForce, and it is stronger after the move than
the beacon version was before it.

### 3.4 Labelling, from the processed CSVs

The metadata files are missing (§2), so labels come from the per-device CSV. Each CSV row is one
packet, so the join is exact rather than a time-range rule.

**The key is (timestamp in integer microseconds, ip.src, ip.dst, source port, destination port).**
Two details make the difference between a working join and a broken one, and both were found by
testing rather than by reading:

- **The CSV writes ports as floats.** A packet on port 55114 appears as `55114.0`. Parse with
  `int(float(x))`; comparing the strings fails.
- **Build the timestamp as an integer.** `frame.time` looks like
  `"Jan 14, 2025 18:39:55.330053000 GMT"`. Parse to integer microseconds and compare against
  `round(pcap_ts * 1e6)`. Rounding both to 6 decimal places as floats matched only about half the
  packets, because the float lands on either side of the boundary.

Two further observations: `frame.len` is the Ethernet frame length, which is `ip.len` plus 14, and
the addresses are **not** swapped despite the header listing `ip.dst` before `ip.src`.

**The five-field key reaches 100%, but only after tunnelled packets are handled.** The first
implementation matched 74% and fell back to the timestamp for the other 26%. The whole of that gap
was one cause, found by counting the misses per protocol rather than assuming they were noise:

| Stage | Exact-key match on `iotsim-city-power-1` |
| --- | ---: |
| Outer header only | 74% |
| Plus GRE carrying IP | 87% |
| Plus GRE carrying Ethernet (GRETAP) | **100%** |

**Tshark dissects through the tunnel; a naive reader does not.** Mirai sends two GRE floods, and
`frame.protocols` tells them apart: `ip:gre:ip:udp` wraps an IP packet, while
`ip:gre:eth:ethertype:ip:udp` wraps a whole Ethernet frame. In both, the CSV's `ip.src` and `ip.dst`
hold the **outer** addresses but `udp.srcport` and `udp.dstport` hold the **inner** ports. Read only
the outer header and the ports stay 0, so the key misses for every tunnelled packet: 375,303 of
them, 26% of one flood capture, split almost evenly between the two variants. `transport_ports()`
in `src/acre/extract/gotham.py` follows one level of encapsulation, which is what Tshark did.

**Keep the timestamp fallback anyway**, and record the share each tier carries per device. It now
fires for almost nothing, but it is what turns a silent mislabeling into a number on the summary
line. A device where the fallback carries a large share is a device to look at before its rows are
trusted.

Label at the packet level, then roll up: a flow takes the label of its majority packet, and a host
window takes the set of labels seen in it.

Fix the label set **now**, before extracting anything, because changing it later means extracting
everything again. The set has to cover all three datasets:

| Label | Gotham source | Also in |
| --- | --- | --- |
| Benign | background traffic | CICIoT2023, IoT-23 |
| Recon | Masscan, Nmap, Mirai scanning | CICIoT2023 |
| BruteForce | Mirai brute force, Telnet | CICIoT2023 |
| ToolTransfer | Mirai infection stage | IoT-23 (FileDownload) |
| DoS | UDP, SYN, ACK floods, DNS water torture | CICIoT2023 |
| DDoS | Mirai volumetric flooding | CICIoT2023 |
| Amplification | CoAP reflection | neither |
| C2 | Merlin, with the framework as a sub-label | IoT-23 (several families) |
| Web | none | CICIoT2023 |
| Spoofing | none | CICIoT2023 |

Two labels are empty on Gotham (Web and Spoofing) and two are empty elsewhere (Amplification, and
C2 on CICIoT2023). State that in the report rather than hiding it: it is the reason for combining
datasets at all.

### 3.5 Checks before going further

Do not start training until all four pass. They were run on 2026-11-11 and the outcome of each is
in §10.1.

1. **Round trip on one device.** Extract one device's PCAP, then compare the flow count and the byte
   totals against that device's released CSV. Large disagreement means the extractor is wrong, not
   the dataset.
2. **Label sanity.** Every attack named in the metadata appears with a plausible row count, and the
   benign share is reasonable for the capture.
3. **Join integrity.** Every `flow_id` in `seqs.npz` exists in `flows.parquet`, and every host in
   `hosts.parquet` appears in the flows.
4. **Leakage probe.** Run the M1 probe (`../aad/scripts/01b_probe_leakage.py`, adapted to the new columns):
   duplicate rate at float32, single-feature separability, and overlap between splits. CICIoT2023
   turned out to be 39.8% duplicates at model precision, so measure this before believing any score.

### 3.6 Measured cost, and which PCAPs to use

A prototype doing the full three-view work (parse every packet, maintain flow state, keep the first
32 packets per flow, aggregate host windows) was benchmarked on machine B on 2026-11-09:

| File | Size | Packets | Flows | Seconds | Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `benign/hydraulic-system-1` | 1.3 MB | 3,802 | 419 | 0.04 | 94,000 pkt/s |
| `merlin/city-power-1` | 7.4 MB | 35,114 | 15,172 | 0.36 | 97,000 pkt/s |
| `mirai-dos/city-power-1` | 525.2 MB | 1,432,237 | 503,387 | 17.5 | 82,000 pkt/s |

**About 30 MB/s and 82,000 to 97,000 packets per second on one core.** Projecting to the full
25.1 GB of PCAPs:

| Measure | Value |
| --- | --- |
| Labelled packets in the whole set | 35,134,281, counted across the 78 CSVs |
| Single core, parsing only | about 14 minutes |
| 6 workers, parsing only | about 3 to 5 minutes, bounded by the largest capture |

Parsing is only part of the real run. Each device also loads its label CSV, and parsing 35 million
timestamps costs more than reading the packets does. The measured wall-clock figure for the full
run is in §3.7.

**So use all 110 PCAPs.** Parsing the entire set costs minutes, not hours, and there is no compute
argument for a subset. This is the opposite of the CICIoT2023 situation, where 548 GB forced a
sample. The question worth asking is not which files to read but what to emit from them.

**The real constraint is the flow table, not the clock.** The flood capture turned 1.43 million
packets into 503,387 flows, because Mirai's UDP flood randomises the source port, so nearly every
third packet opens a flow that is never seen again. Consequences:

- The 3.54 GB `mirai-dos/ip-camera-museum-1` capture is about 7 times that file and could hold
  roughly 3 million flows. Held in a Python dictionary, that is on the order of 1 GB of state for
  one file. Six such workers at once would exhaust 15.6 GB of RAM.
- **Expire flows after 120 seconds of idleness** and write them out. A flood flow is finished the
  moment after it starts, so expiry keeps the table small and costs nothing in fidelity.
- **Schedule the big files alone.** Four captures (3.54, 2.60, 2.25 and 2.21 GB) hold 42% of all
  bytes. Run those first, one or two at a time, then fill all 6 workers with the remaining 106 files,
  which are each under 2.2 GB and mostly under 10 MB.
- **View B earns nothing from single-packet flows.** Emit a sequence only for flows with 2 or more
  packets; otherwise the flood produces millions of length-1 sequences that carry no ordering.
- **View C is where floods belong.** A flood is obvious in the host window counters and nearly
  invisible in any single flow row. That is the design working as intended, and it is worth saying
  so in the report.

**Feature hygiene**, unchanged from the original plan and now more important because of the per-day
capture schedule:

- Keep attacker IP addresses out of the features. They identify the attack directly.
- Keep the absolute timestamp out. Each scenario was captured on its own day (§2), so a raw
  timestamp is a perfect label. Keep only within-flow and within-window time differences.
- Keep TTL, initial TCP window size, and the port behind a flag. They identify the operating system
  and, later, the source dataset (§7.4).
- Write Parquet per (scenario, device) and concatenate at the end, so a crash costs one file.

---

### 3.7 The first full run

All 110 captures, 78 devices, 4 workers on machine B, 2026-11-09:

| Measure | Value |
| --- | ---: |
| Wall clock | **7.0 minutes** (60 MB/s) |
| Packets read | 35,877,022 |
| Flows | 14,008,716 |
| Sequences (flows with 2 or more packets) | 2,305,308 |
| Host windows | 43,526 |
| Labelled by the exact key | 99.9% |
| Slowest device (`ip-camera-museum-1`, 8.8 GB) | 415 s |
| Output on disk | 254 MB (flows 246 MB, sequences 6.5 MB, host windows 1.3 MB) |

The output is small enough that the extraction can be repeated freely: 254 MB against the 25.1 GB
of captures it came from. There is no reason to treat a re-extraction as expensive.

Packets read counts every frame in the captures. 1,149,885 of them (3.2%) are not IPv4, almost
all ARP, and carry no flow, so the flow tables account for 34,727,137 packets rather than
35,877,022. Both figures are correct and they are not interchangeable: anyone checking the flow
table against the packet count will find the 1.1 million difference, and it is the non-IP frames.

**Labels at both units**, after the fixes below. The same traffic, counted as flows for views A
and B and as 60-second host windows for view C:

| Label | Flows | Share | Host windows | Share |
| --- | ---: | ---: | ---: | ---: |
| DDoS | 13,901,497 | 99.235% | 144 | 0.331% |
| Benign | 53,471 | 0.382% | 38,028 | 87.368% |
| Recon | 43,349 | 0.309% | 3,288 | 7.554% |
| Unlabelled | 4,888 | 0.035% | 890 | 2.045% |
| BruteForce | 3,146 | 0.022% | 304 | 0.698% |
| Unknown | 2,284 | 0.016% | 129 | 0.296% |
| C2 | 67 | 0.000% | 690 | 1.585% |
| ToolTransfer | 13 | 0.000% | 51 | 0.117% |
| Amplification | 1 | 0.000% | 2 | 0.005% |

These results need carrying forward.

**Flow counts say almost nothing about traffic volume.** The CoAP amplification attack is a single
flow holding 274,837 packets over 15 seconds, because every packet shares one five-tuple
(port 5683 to port 5683). At the other extreme, `ip-camera-museum-2` turns 1,233,584 packets of RTSP
video into 3 flows, and the Mirai floods turn 13.8 million packets into 13.8 million near-identical
one-packet flows. View A therefore sees 99.2% DDoS by flow count, while the same traffic is 60.8% of
packets. Any per-flow class balance has to be read with that in mind, and it is the clearest
argument for view C.

**The class balance inverts between the two units rather than softening.** DDoS falls from
99.235% of flows to 0.331% of windows, and Benign rises from 0.382% to 87.368%. Views A and B
therefore face a problem in which almost every row is an attack, and view C faces the opposite
problem in which almost every row is benign. The two need different sampling, different operating
thresholds, and different reporting, so a single class-balance decision taken once for the
pipeline would be wrong for one of them. There are also 322 times fewer windows than flows, which
makes view C the cheaper view to train even though it is the expensive view for an attacker to
manipulate.

**C2 and ToolTransfer are the only classes that gain rows at the window unit.** C2 goes from 67
flows to 690 windows, and ToolTransfer from 13 to 51. A command-and-control beacon is a low-rate
connection that stays open, so it occupies very few flows and a great many consecutive 60-second
windows. This corrects an earlier reading of the flow table, which treated the rare classes as too
small to learn at any unit: they are too small at the flow unit. At the window unit C2 is 1.585%
of rows, which is thin but trainable, and C2 windows are separable by volume alone, at a median of
26 packets sent against 5 for a benign window. The caveat is device spread. Those 690 C2 windows
come from 6 devices and 3 scenarios, against 8 devices each for BruteForce, ToolTransfer, and
Unknown, so a device-held-out split has to keep C2 devices on both sides or the class disappears
from one of them.

**Amplification cannot be a target class at either unit.** It is 1 flow of the 2,316 in the
`coap-amplificator` scenario, and 2 windows of that scenario's 111, on a single device. The
scenario is mostly reconnaissance (2,183 of its 2,316 flows are `Recon`), so the dataset's own
labeling covers the scan that precedes the amplification far better than it covers the
amplification. The report should say the class is present but unmeasurable here rather than print
a score computed on 2 rows.

**The majority verdict on a window decides almost nothing.** Only 483 of 43,526 windows (1.11%)
hold both attack and benign packets, so the rule that resolves a mixed window by its most common
attack class applies to about 1 window in 90. That rule is not a result-moving choice and should
not be presented as one. Window labels come 97.68% from the exact key, 0.28% from the timestamp
fallback, and 2.04% from no match at all, that last figure being the same gap described next,
appearing at the window unit.

**The `Unknown` class is the dataset's own label, not a gap in the mapping.** The raw label in the
processed CSVs is literally `Unknown`, which `LABEL_MAP` passes through unchanged, and 128 of the 129
Unknown windows come from the `network-scanning` scenario with the remaining 1 from
`coap-amplificator`. The scenario named for scanning therefore contributes no `Recon` windows at all.
The two raw labels that map to `Recon`, `TCP Scan` and `UDP Scan`, come from `mirai-infection` at
3,214 windows and `coap-amplificator` at 74. Gotham ships one scenario whose attack traffic it
declines to name, so `Unknown` has to be reported as unlabeled attack traffic rather than as a class
a detector failed on, and the scanning scenario cannot serve as the reconnaissance evidence its name
suggests.

**A few devices have genuinely unlabeled packets.** Most devices reach 100%, but
`combined-cycle-2` through `combined-cycle-9` sit at about 66%, and the `hydraulic-system` devices at
about 95%. These are packets whose timestamp appears nowhere in the device's CSV, so the dataset's
own labeling does not cover them. They are 0.03% of all flows, and they are now labeled
`Unlabelled` rather than being folded into a class. Decide before training whether to drop them or
treat them as benign, and say which in the report.

**Two defects in the first implementation, both found by inspecting the output rather than by it
failing.** A flow took the label of its first labeled packet, so any flow that opened benign and
turned malicious stayed benign; it now takes an attack label over a benign one. And flows that
matched no CSV row were reported as `Unmapped`, the same word used for a raw label the map does not
know, which would have sent anyone reading the summary to fix the wrong thing.

**The first of those two fixes changed no labels at all.** Re-running with attack-wins produced a
class distribution identical to first-packet-wins, down to the last flow. No flow in this dataset
opens benign and turns malicious, because each scenario was captured on its own day against a clean
start. The fix stays, since it costs nothing and the property it relies on is an accident of how
Gotham was captured rather than something the next dataset will repeat. It is worth knowing that it
is currently doing nothing.

## 4. Phase 2: the three views and the baselines

### 4.1 Splits

Split by **device and by time**, never at random. Random splitting would put packets from one flow
on both sides, and the dataset is organised per device precisely so that device identity can be held
out. Hold out whole devices for the test set, and within training use the earlier part of each
capture for training and the later part for validation.

Three measured constraints bound how that split can be drawn.

**A scenario-held-out split deletes classes rather than thinning them.** Holding out a whole scenario
is the natural way to test generalization to an attack type the model has not trained on, and it is
the result a reviewer asks for. At the window unit, BruteForce and ToolTransfer each occur in exactly
one scenario, both `mirai-infection`, and Amplification in one scenario on one device. Holding out
`mirai-infection` removes two classes from training altogether. Counting scenarios per class, only
Benign at 6, Unlabelled at 5, C2 at 3, and Recon, DDoS, and Unknown at 2 each survive the operation.
A scenario-held-out number is therefore reportable for C2, Recon, and DDoS and not for the others,
and the write-up has to say which classes the claim covers instead of reporting one figure.

**The device axis is far tighter for C2 than its 6 devices suggest.** 646 of C2's 690 windows sit on
3 devices, `combined-cycle-1` at 222, `building-monitor-1` at 219, and `ip-camera-museum-1` at 205.
The other 3 devices carry 14 to 16 windows each. Holding out the 3 large devices leaves 44 windows to
train on, so the device split has to be drawn with the per-device counts in hand rather than by
holding out a fixed fraction of devices.

**One scenario cannot be held out at all.** Because `network-scanning` contributes no `Recon`
windows (§3.7), every reconnaissance claim in this project rests on `mirai-infection`, which holds
3,214 of the 3,288 `Recon` windows. Holding out that one scenario takes `BruteForce` and
`ToolTransfer` to exactly zero and leaves `Recon` with 74 windows on a single device, 2.3% of the
class. So a scenario-held-out protocol can hold out `merlin`, `mirai-dos`, `coap-amplificator`, or
`network-scanning`, and holding out `mirai-infection` costs three of the eight classes at once. That
is worth settling before anyone designs the protocol around it, because the natural choice of the
largest attack scenario is the one choice that cannot be made.

**The two axes pull against each other.** The 3 large C2 devices carry their windows in `merlin` and
`mirai-dos`, while the 3 small ones appear only in `mirai-infection`. Holding out `mirai-infection`
leaves 616 C2 windows to train on and 74 to test, which works. Holding out the large devices inverts
that to 44 against 646, which does not. Applying both axes at once removes the class. Draw one axis
at a time and report the two results separately.

### 4.2 Models

| View | Model | Notes |
| --- | --- | --- |
| A | LightGBM | Tabular; compare with XGBoost, Random Forest, and a small MLP |
| B | 1D-CNN first, then a small Transformer | Start with the CNN: it trains in minutes on CPU, and if it matches the Transformer that is a finding worth reporting |
| C | LightGBM | A graph neural network stays a stretch goal |

All three named models, with a graph neural network on view C, were run on Gotham on 2026-11-17
against the stand-ins the ladder was first built with; results are in §10.9.

Starting view B with the 1D-CNN is deliberate. A Transformer over 32 tokens is affordable on CPU,
but the CNN gives a working pipeline sooner, and the comparison is an ablation the panel will expect
anyway.

### 4.3 Baselines to run beside them

- **AAD rebuilt on Gotham data**, so the new pipeline has the published defense to beat.
- **Concatenated features**, every view's features in one model, which is the multi-view design of
  Li et al.
- **Easy features masked**, which is the perturb-ability approach of el Shehaby and Matrawy.

### 4.4 Reporting

Report balanced accuracy, per-label recall, and the false-alarm rate at a single pipeline-wide
budget, with bootstrap intervals from `src/acre/evaluate.py`. Use at least 3 seeds. Every number in
M1 to M4 came from one seed, and that was a weakness the review flagged.

Three reporting rules follow from the measurements in §3.3, §4.1, and §5.1, and each exists because
the obvious single number would mislead.

1. **Any per-class result names the split axis it came from**, because a scenario-held-out figure
   does not exist for BruteForce, ToolTransfer, or Amplification (§4.1).
2. **Any C2 result is reported beside its no-volume ablation**, since the question of whether the
   detector found a beacon or a packet count is the first one a reader should ask. The ablation has
   to drop `ipt_n` and `ipt_mean_s` as well as the four volume features, because both are volume
   proxies and leaving them in inflates the result, and it reports the worst fold and the fold
   spread rather than the mean, because the mean dilutes a per-device failure (§3.3).
3. **Any calibration result reports where the off-site score distribution sits relative to the
   threshold, and its spread over redrawn calibration splits**, not only the achieved false-alarm
   rate. The same pair of devices gives 0.00% at a 1% budget and a bimodal 0% or 95% at a 2% budget,
   so a single transfer figure carries almost no information on its own (§5.1).
4. **No per-device claim is supported by a figure pooled across devices.** On this dataset the
   median pairwise overlap between devices is 0.249 and 44.4% of device pairs share no traffic shape
   at all (§5.1), so between-device variation is large enough that a pooled statistic is
   substantially measuring which devices contributed which rows. Every pooled directional claim
   tried here failed when measured per device, in one case reversing sign (§3.3). A pooled figure on
   this dataset is not weak evidence for a per-device claim, it is evidence about a different
   question, so the per-device spread is the result and the pooled number is context.
5. **Quote an aggregate only when the two aggregates agree.** Mean-of-folds weights every device
   equally and the pooled figure weights by row count, so they diverge exactly when per-device
   performance correlates with per-device sample size, and they can then land on opposite sides of
   0.5. Measured on `ipt_cv`, with rho the Spearman correlation between a device's attack-window
   count and its AUC: BruteForce rho +0.112 and DDoS rho -0.478 both have aggregates that agree,
   while Recon at rho -0.833 and C2 at rho +0.754 have aggregates that disagree in sign. The two
   classes whose aggregates conflict are exactly the two whose correlation exceeds 0.75 in
   magnitude. So compute that correlation first. Where the aggregates agree the effect is real per
   device and either may be quoted; where they disagree, the per-device table is the only honest
   report and neither aggregate should be given (§3.3).

---

## 5. Phase 3: fusion, and the ladder it sits on

The project owner chose **multi-view stacking with a learned fusion** on 2026-11-11, in preference to
a fixed conformal rule, on the grounds that a learned decision mechanism is both the stronger novelty
claim and the better bet on results. Fusion is one variable among three, so the comparison is a
ladder in which each rung moves exactly one of them:

| Rung | Feature sets | Base models | Fusion rule |
| --- | --- | --- | --- |
| 1 | one shared vector | 3 architectures | OR, as AAD publishes it |
| 2 | one shared vector | 3 architectures | learned meta-learner |
| **3** | **3 cost-split sets** | **3 views** | **learned** |
| 4 | 3 cost-split sets | 3 views | conformal p-values, 3 outcomes |
| 5 | 3 cost-split sets | 3 views | p-values, learned |

Rung 1 to rung 2 isolates the fusion rule. Rung 2 to rung 3 isolates the feature split, which is the
contribution. Rung 3 is what gets built. Rung 5 is worth building too, and is probably the answer:
the three views emit a LightGBM margin, a Transformer softmax and a GNN output, which are not on a
comparable scale, and turning each into a p-value against a calibration set fixes that without
taking the decision rule out of the learner's hands.

**Why AAD's own ensemble cannot be the baseline's strength.** Its three models are not diverse in the
way an ensemble needs. `models/mlp.py`, `models/cnn.py` and `models/lstm.py` all open with the
identical `keras.Input(shape=(n_features,), name="features")`, and the CNN and the LSTM both follow
it with `Reshape((n_features, 1), name="to_sequence")`, so the axis they convolve and recur over is
feature column order rather than time. All three therefore see the same perturbed vector, and an
attacker who moves that vector moves it for all three at once. Splitting the inputs by what an
attacker has to pay to change them is the thing that makes the ensemble mean something, which is why
rung 2 to rung 3 is the step that carries the argument.

Rungs 4 and 5 need a calibration set of benign traffic that no view trained on, each view's score
turned into a p-value against it, and an empirical check that the false-alarm rate on held-out benign
traffic matches the budget. If it does not, the calibration set is not exchangeable with the test
traffic, which usually means the split leaked. That check is the gate before phase 4, because an
adaptive attacker tested against an uncalibrated rule measures nothing. Everything in §5.1 below
applies to rungs 4 and 5, and the sample-size floors apply to rung 3 as well wherever a threshold is
set per group.

### 5.1 Calibration does not transfer between devices

Step 1 says to hold out a calibration set of benign traffic. It does not say whose benign traffic,
and that turns out to decide whether the guarantee holds. Measured on 7 devices, with split
conformal at a 1% budget, an isolation forest on the 9 view C features as a stand-in scorer, and
each device cut 50/25/25 into disjoint fit, calibration, and test slices:

| Calibrated on | dom-1 | air-1 | bld-1 | bld-2 | cam-st-1 | cam-mus-1 | pred-1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `domotic-monitor-1` | **0.33** | 1.00 | 1.85 | 2.34 | 0.00 | 0.00 | 24.85 |
| `air-quality-1` | 0.70 | **0.38** | 0.12 | 0.00 | 0.00 | 0.00 | 0.00 |
| `building-monitor-1` | 1.31 | 1.19 | **0.23** | 1.37 | 0.00 | 0.00 | 8.61 |
| `building-monitor-2` | 1.68 | 1.43 | 1.10 | **1.56** | 0.00 | 0.00 | 23.87 |
| `ip-camera-street-1` | 71.26 | 69.59 | 51.50 | 47.66 | **0.33** | 0.62 | 24.85 |
| `ip-camera-museum-1` | 22.10 | 21.38 | 17.13 | 22.66 | 0.41 | **0.00** | 0.00 |
| `predictive-maintenance-1` | 0.78 | 1.15 | 0.12 | 0.39 | 0.00 | 0.00 | **0.78** |

Achieved false-alarm rate as a percentage, against a 1% budget. Rows are the device calibrated on,
columns the device the threshold was applied to, and the bold diagonal is that device's own held-out
test slice. On the diagonal the method does what it claims, at a maximum of 1.56% and a mean of
0.51%. Off the diagonal the mean is 10.07% and the range runs from 0.00% to 71.26%, with 23.8% of
the 42 pairs landing within half a budget of target. Three of those four figures depend on how
absence is encoded and are quoted at a fill of -1; the next note says which. Per-site calibration is
a requirement rather than a precaution either way, and the obvious reading of the table is wrong
twice.

One note on how this table is computed, because getting it wrong moves the headline by 23 points.
The periodicity columns hold NaN where they are not measurable and `IsolationForest` rejects NaN, so
the scorer needs a repair, and the three available ones do not agree:

| Repair | Diagonal max | Transfer mean | Transfer max | Within half a budget |
| --- | ---: | ---: | ---: | ---: |
| Fill absences with an out-of-range constant, 9 features | 1.56% | 10.07% | **71.26%** | 23.8% |
| The same, plus explicit absence-indicator columns | 1.56% | 7.52% | 27.31% | 16.7% |
| Drop `gap_mean_s` and `gap_cv` from the scorer | 1.56% | 9.91% | 47.85% | 11.9% |

The fill is the one to standardize on, and the reason is invariance rather than agreement with the
earlier table. Agreement would be circular, since that table came from the encoding this one
replaces. Sweeping the constant over twelve orders of magnitude, with the splits drawn once and
reused so that only the fill differs:

| Fill | Blowout cell | Diagonal max | Diagonal mean | Transfer mean | Within half a budget |
| --- | ---: | ---: | ---: | ---: | ---: |
| -1 | **71.26%** | **1.56%** | 0.51% | 10.07% | 23.8% |
| -10 | **71.26%** | **1.56%** | 0.62% | 10.82% | 21.4% |
| -1,000 | **71.26%** | **1.56%** | 0.63% | 11.73% | 19.0% |
| -1,000,000 | **71.26%** | **1.56%** | 0.63% | 11.18% | 21.4% |
| -1,000,000,000,000 | **71.26%** | **1.56%** | 0.63% | 11.18% | 21.4% |

The invariance is real, it is partial, and the instability is concentrated rather than spread. The
blowout cell and the diagonal maximum are identical at every constant, and 29 of the 49 cells are
identical across all five, so those are measurements. Of the 20 cells that move, the distribution is
sharply bimodal:

| Cell | Spread across the five constants |
| --- | ---: |
| `domotic-monitor-1` applied to `predictive-maintenance-1` | 24.46 |
| `air-quality-1` applied to `predictive-maintenance-1` | 23.29 |
| `building-monitor-1` applied to `predictive-maintenance-1` | 16.24 |
| the 17 remaining movers | 1.45 and below |

Three cells carry 64.0 of the 70.9 total spread, there is nothing at all between 1.45 and 16.24, and
all three score the same target device. So the honest description is that 3 cells are unstable and
every one of them is a threshold applied to `predictive-maintenance-1`, not that 41% of the table
moves: 17 of the 20 movers shift by less than anyone would quote a transfer rate to. That also
accounts for the aggregate movement, since the transfer mean going from 10.07% to 11.73% is 3 large
cells out of 42 rather than a diffuse wobble.

One fact about that target without a mechanism attached. Its absence profile is unlike any other
device in the pilot: `predictive-maintenance-1` is 24.9% ipt-absent, where the four monitor-like
devices sit at 47.7% to 51.6% and the two cameras at 0.4% and 0.8%, so it is the only device with an
intermediate ratio, and the extremes are exactly the stable columns. That is suggestive and it is
not tested, so it is recorded as an observation and not a cause. One candidate is ruled out:
`predictive-maintenance-1` has a saturated threshold at 127 calibration windows, but in all three
unstable cells it is the target rather than the source, so its own threshold is never used.

Any cell quoted from this table still has to name the fill. The large constants converge,
-1,000,000 and -1,000,000,000,000 being identical cell for cell, and -1 is the outlier of the five
rather than the typical case, with a diagonal mean of 0.51% against the 0.62% to 0.63% the others
cluster at. The table above is published at -1 because that is what produced it, not because -1 is
neutral.

That three cells swing by 16 to 24 points on the encoding of absence is itself worth keeping, because
where it happens at all the forest is reading absence heavily. It is a reason to trust the eventual
view C model, which will handle missingness natively, over this stand-in, and it strengthens the
caveat already on the isolation forest rather than weakening the conclusion. The qualitative findings hold at every
constant and under all three repairs: the diagonal sits at budget, the camera columns go to zero,
the cross-family blowout is catastrophic, and per-site calibration is required.

The fill also keeps the 15.68% of windows where the gap pair is genuinely measurable, which dropping
the pair discards along with halving the blowout. Adding absence indicators on top of the fill is the
worst of the three, since the indicators are redundant once the fill is out of range and the two
extra columns dilute the forest's feature sampling. `scripts/19` regenerates this table and asserts
the two invariant figures, and everything here is reproduced by two independent implementations.

**A cell reading 0.00% is the most fragile number in the table, not the safest.** The tempting
reading is that the threshold went loose and detection power was quietly lost. The scores say the
opposite. Under the forest fitted on `domotic-monitor-1`, the street camera's benign windows score a
median of 0.6677 against that monitor's own calibration median of 0.4240, so the camera's ordinary
traffic is already being seen as near the monitor's extreme tail. The camera's single most extreme
window sits at the monitor's 98.69th percentile, and the 1% threshold sits at its 99th. The whole
camera population is packed into that sliver of a percentile. At a 1% budget nothing crosses and the
cell reads 0.00%, stable across 10 redrawn splits. At a 2% budget the same pair is bimodal across
those same 10 splits: 98.8%, 98.6%, 93.7%, 0.5%, and 0.0% six times. The threshold either lands
above the camera's compressed band or inside it, with nothing in between, so the mean of 29.2% that
summary statistic produces describes no split that actually occurred. A threshold can therefore be
one percentage point of alpha away from flagging almost every benign window on another site while
reporting a perfect false-alarm rate, and which of the two happens is decided by the calibration
draw. The achieved rate is not a sufficient thing to report. Where the off-site score distribution
sits relative to the threshold has to be reported with it, and a transfer figure needs its spread
over redrawn splits rather than a single value. An achieved rate of 0.00% is never a result on its
own.

**The mechanism is a shared modal vector, not a tight cluster against a broad one.** The monitor is
the tight device, at a `pkts_out` median of 4 and a maximum of 17, and the camera is the broad one,
at a median of 10 and a maximum of 6,595. What the two cameras have in common is one identical
feature vector covering 45.8% of the street camera's benign windows and 52.1% of the museum
camera's, every field zero except 10 packets out, 568 bytes out, 1 destination, and 2 destination
ports. That observation generalizes, and testing it properly overturns the obvious recommendation.
Measuring histogram intersection over exact feature vectors for every pair, against distance from
budget as `|log10(achieved/budget)|`, overlap predicts transfer and the device family does not:

| Predictor | Spearman rho | p | n |
| --- | ---: | ---: | ---: |
| Modal-vector overlap | **-0.775** | 1.7e-09 | 42 ordered pairs |
| Modal-vector overlap | **-0.827** | 3.8e-06 | 21 unordered pairs |
| Same device family | -0.318 | 0.040 | 42 ordered pairs |

Overlap predicts transfer about 2.4 times as strongly as the family boundary does, and that ordering
held under every variation tried: four treatments of the cells at exactly 0.00%, the ordered and
unordered forms, and all three repairs above. The family correlation is not negligible, though, at
p 0.040. An earlier pass put it at 0.06 and called it insignificant, and that was wrong. It should
not be called insignificant now, which means the correlation comparison on its own no longer
falsifies the family rule: it shows only that overlap predicts more strongly. The unordered row is
the more honest of the two overlap figures, since overlap is symmetric and the 42 ordered pairs
carry only 21 distinct overlap values, and it also shows why the family statistic cannot bear weight
in either direction: among 21 unordered pairs there is exactly 1 same-family pair. Across the 42
ordered pairs there are 2 same-family ones, both within half a budget, against 20.0% of the 40
cross-family pairs, which is consistent with family mattering and far too small a sample to
establish it.

So the case against the family rule rests on two things, neither of which is a correlation: the
counterexamples below, where cross-family pairs transfer on budget, and the certification coverage
at tau 0.20, where overlap groups cover 77 devices against the family grouping's 72 at an identical
weakest link. The weaker of the two statistics is the one that survived scrutiny, and the strong one
did not.

**The family boundary is falsified by counterexample, and that is what rules it out.** Family
membership is not necessary for a threshold to transfer, and two pairs show it:

| Pair | Overlap | Achieved both ways | Same family |
| --- | ---: | --- | --- |
| `building-monitor-1` and `-2` | 0.750 | 1.37% and 1.10% | yes |
| `air-quality-1` and `domotic-monitor-1` | 0.744 | 0.70% and 1.00% | **no** |
| `ip-camera-street-1` and `-museum-1` | 0.512 | 0.62% and 0.41% | **no** |

An air-quality sensor and a domotic monitor are different device types doing different jobs, and
their thresholds transfer as well as the two building monitors do. Calibrating per family would put
them in separate calibration sets for no reason and would split the two cameras as well. So the
pooling unit is an overlap group computed from the benign windows, not the device family read off the
names, and transfer is only half of what a pooling unit has to deliver. The other half is being large
enough to certify the budget at all, which is the next part.

**Pooling is mandatory, for a reason independent of transfer.** Whatever the groups turn out to be,
they have to be big enough for the conformal quantile to mean anything, and most single devices are
not. Two separate sample-size floors apply at a 1% budget, and they answer different questions.

| Condition | Floor on `n_cal` | Benign windows at a 25% slice | What it buys |
| --- | ---: | ---: | --- |
| `ceil((n+1)(1-alpha)) <= n` | 199 | 796 | the threshold is an interior quantile |
| `1/(n+1) <= alpha` | 99 | 396 | a 1% budget is certifiable at all |

Below 99 calibration points the tightest rate the method can certify is `1/(n_cal+1)`, which exceeds
1%, so a 1% budget cannot be claimed. Between 99 and 198 the threshold is the maximum of the
calibration sample: the coverage bound still holds, at `1/(n_cal+1)`, so the result is conservative
rather than invalid, and the cost is detection power from running tighter than the budget asked for.
Only from 199 upward is the threshold strictly inside the sample.

Measured against both floors, per-device calibration is close to unusable. Only 5 of the 78 devices
reach 199 calibration windows, 58 reach 99, and 20 fall below 99 and cannot certify a 1% budget at
all. The two saturated rows in the table above are in the middle band and are valid, not vacuous:
`building-monitor-2` has 128 calibration windows and holds at 0.775%, `predictive-maintenance-1` has
127 and holds at 0.781%. Both clear the 99 floor, which is why a single-floor rule would have called
them sound, and both sit below 199, which is why their thresholds are maximal.

So pooling is not advisable, it is mandatory for 73 of the 78 devices. A grouping rule has to satisfy
both requirements at once: members must transfer to each other, and each group must clear the
sample-size floor. Clustering all 78 devices by connected components of pairwise overlap, at a
threshold `tau`, and counting devices rather than groups, because the two schemes produce different
numbers of groups and a count of groups is not comparable:

| Grouping | Groups | Certifies 1% | Interior | Saturated | Uncertifiable | Weakest within-group overlap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Overlap, tau 0.15 | 4 | 78 | 76 | 2 | 0 | 0.129 |
| **Overlap, tau 0.20** | 5 | **77** | 75 | 2 | 1 | **0.245** |
| **By device family** | 12 | **72** | 70 | 2 | 6 | **0.245** |
| Overlap, tau 0.30 | 10 | 70 | 70 | 0 | 8 | 0.475 |
| Overlap, tau 0.50 | 12 | 69 | 69 | 0 | 9 | 0.490 |
| Overlap, tau 0.70 | 33 | 58 | 55 | 3 | 20 | 0.699 |

The column that decides this is 'certifies 1%', which is interior plus saturated. A saturated group
still carries a valid bound at `1/(n_cal+1)`, so its devices have a guarantee that is conservative
but real, and only an uncertifiable device has nothing. Counting interior alone makes tau 0.30 look
level with the family grouping at 70 devices each, and it is not level: the family grouping's 2
saturated devices are covered while tau 0.30's 8 uncertifiable ones are not, so the family grouping
covers 72 against 70. Tightening tau buys internal homogeneity and loses coverage, and the exchange
is real rather than free.

**The domination is at tau 0.20, and there it is strict.** It covers 77 devices against the family
grouping's 72, in 5 groups against 12, at an identical weakest within-group overlap of 0.245. The
two schemes share that number because it is the same pair in both, `stream-consumer-1` and
`stream-consumer-2`, which neither scheme splits. So no axis favors the family grouping: equal
internal homogeneity, 5 more devices covered, 7 fewer groups to maintain. Those 5 devices are
exactly `combined-cycle-tls`, which the family rule strands at 88 calibration windows because its
name differs from `combined-cycle` while its traffic shape does not.

Tau 0.15 covers all 78 devices and should still be refused. It absorbs `city-power`, whose strongest
overlap with any other device is 0.1503, and that one merge is what drags the weakest link down to
0.129, the `city-power-1` and `combined-cycle-6` pair. The whole basis for grouping by overlap is
the finding that overlap predicts transfer, so a group whose weakest pair shares 12.9% of its mass
is a group whose members are predicted not to calibrate for each other. Buying the last device by
building a pool that cannot do its job is not a gain.

So tau is a declared choice and not a discovered constant, and the better design is not a single
threshold at all. Cluster by overlap, then merge any group below 199 calibration windows into its
nearest-overlap neighbor. That absorbs `city-power` into `combined-cycle` without pulling the global
weakest link down, because the neighbor is chosen per group rather than by one global cut, and it is
why the rule is worth stating in place of a tau. Report the tau used, the weakest within-group
overlap, and any group run at a looser budget.

One implementation note, because it silently inverts the result. The periodicity columns carry NaN
where they are not measurable, which is 84.21% of windows for the flow-start gaps and 40.78% for the
packet inter-arrival pair, and the overlap measure groups on exact feature vectors. A grouping that
drops rows with a missing key, which is the default in pandas, keeps only the 20% to 36% of each
device's windows that have measurable gaps, and those share no exact vectors across devices, so every
overlap in the table above comes back as exactly 0.000. That reads as a clean finding, that no device
shares any traffic shape with another and per-device calibration is forced, and it is the opposite of
what the data says. NaN has to be treated as a group key. The numbers above were computed that way
and reproduce to four decimals under the NaN encoding: 0.2447 for the stream-consumer pair, 0.1286
for `city-power-1` against `combined-cycle-6`, and 0.7440 for `air-quality-1` against
`domotic-monitor-1`. One honest note on the family grouping's weak link:
its minimum is that same 0.245 stream-consumer pair, and the `predictive-maintenance` family holds
15 devices whose weakest pair shares 0.249, so family pooling does not avoid the weak-link problem.
It only avoids measuring it.

The scorer here is an isolation forest on 9 features rather than the trained view C model, so the
magnitudes will move once a real detector is in place. The family structure, the statistical floor,
and the fragility of the zero cells are the findings, not the exact percentages. The cross-dataset
version of this question, whether a threshold calibrated on Gotham transfers to CICIoT2023 or
IoT-23, is strictly harder and is taken up in §7.4.

---

## 6. Phase 4: what waits for a Linux host

The testbed cannot run on machine B. Both repositories state the same requirements, and neither
mentions Windows.

| Requirement | Source | Machine B |
| --- | --- | --- |
| Ubuntu 20.04 or 22.04 (GothX also lists Fedora 35) | both READMEs | Windows 11 |
| KVM virtualization, with nested virtualization inside a VM | both READMEs | Hyper-V present, no KVM |
| GNS3 server and GUI, Docker, konsole | both READMEs | not installed |
| Memory for the full scenario | the paper's scalability section mentions slightly more than 10 GB | 15.6 GB total, shared with Windows |

- **Upstream testbed:** `github.com/xsaga/gotham-iot-testbed`. Build with `make` (about 30 minutes,
  parallel with `-j`), create templates with `src/create_templates.py`, build the router template
  with `make vyosiso`, then `src/create_topology_gotham.py` and `src/run_scenario_gotham.py`.
- **GothX fork:** `github.com/fukuda-lab/GothX`, MIT licence, adds SINETStream and MQTTset
  topologies and an `install.sh`. Its README says plainly: "We do not guarantee good execution of
  Gotham related code", and its `make` currently fails on the Mirai builder with a Go type error.
  Treat GothX as the source of the MQTT scenarios, not as the Gotham runner.

**What to ask for.** A machine or VM with Ubuntu 22.04, hardware virtualization enabled, 4 or more
cores, 16 GB or more of RAM, and 100 GB of disk. A university lab machine or a cloud VM with nested
virtualization both work. Until then, phases 1 to 3 run on the released captures, which is the whole
point of the ordering.

**When the host exists**, phase 4 is: rebuild the scenario, re-run the released attacks to confirm
the capture matches, add the MQTT C2 implant, then drive the attacker through the positions in
section 11 of the report, capturing and re-extracting after each change.

---

## 7. Combining Gotham with CICIoT2023 and IoT-23

Do this **after** the Gotham-only pipeline works end to end. Combining first would mean debugging the
extractor and the merge at the same time.

### 7.1 Order of work

1. Freeze the extractor and the label set on Gotham.
2. Add IoT-23, which is the smaller and more informative of the two.
3. Add a CICIoT2023 subset last, because its PCAPs are the largest by far.

### 7.2 IoT-23

**Download.** The full set is 21 GB with PCAPs; a version without PCAPs is 8.8 GB and is not enough,
because we need the packets. Take 6 to 8 captures only: ones carrying C&C and C&C-HeartBeat labels,
covering different families (Mirai, Torii, Okiru, Hajime, Muhstik), plus the 3 benign captures from
the Philips Hue lamp, the Amazon Echo, and the Somfy door lock.

**Labels.** IoT-23 labels live in Zeek's `conn.log.labeled`, one row per Zeek flow, not per packet.
After our extractor runs, map each new flow to its Zeek row by 5-tuple and overlapping time, then
carry the label across. Report how many flows failed to match; a high miss rate means the flow
definitions disagree and the mapping needs a tolerance window.

**Mapping to our label set.** C&C and C&C-HeartBeat become `C2` with the family as the sub-label,
FileDownload becomes `ToolTransfer`, PartOfAHorizontalPortScan becomes `Recon`, and DDoS stays
`DDoS`.

**Caveat to state in the report.** The captures are from 2018 and 2019, and the benign side comes
from only 3 devices, so benign IoT-23 traffic is narrow.

### 7.3 CICIoT2023

**The size problem.** The full PCAP release is about 548 GB, which does not fit on this machine.
Take a per-class sample instead: enough captures to cover all 7 categories, a few GB per category.
Record exactly which files were used, because the sample defines the dataset for every later number.

**Why re-extract at all.** The published CSV cannot be mixed with our rows: its 46 features are
means over fixed packet windows, not flows, and CIC's released extractor is not the version that
produced the CSV, which M4 established. Re-extracting also fixes the realism specification, which
until now rested on inferred column meanings.

**Labels.** Each capture file is one attack, so the label comes from the file name. Note that CIC
labels whole captures, so attack files also hold background benign traffic.

### 7.4 The merge, and the check that decides whether it is valid

Concatenate only after all three have passed through the same extractor with the same label set.
Then run the check that matters:

> Train a classifier on **benign rows only**, with the dataset of origin as the target. If it scores
> near 100%, the merged data still announces where each row came from, and any later result is about
> the source, not the attack.

If it does, remove the features that give it away and repeat. The usual culprits are TTL (about 128
on Windows against 64 on Linux), the initial TCP window size, address ranges, and the port. Removing
them costs some accuracy, and that cost is itself worth reporting.

### 7.5 What the combination buys

| Experiment | Needs |
| --- | --- |
| Hold out one C2 family at a time | IoT-23, several families |
| Train on two datasets, test on the third | all three |
| Attacks on IoT application protocols | Gotham only |
| Breadth of network-layer attacks | CICIoT2023 |
| Attacks executed against an adaptive attacker | Gotham testbed, phase 4 |

---

## 8. Risks

| Risk | Sign of it | Response |
| --- | --- | --- |
| The extractor disagrees with the released CSVs | §3.5 check 1 fails | Fix the extractor before anything else; it is the foundation of every later number |
| Emulated traffic is too easy | Near-perfect scores on Gotham before any attack | Report it as saturation, as PAVE did for CICIoMT2024, and lean on the combined set |
| The merge leaks its source | §7.4 classifier near 100% | Drop the identifying features and repeat |
| No Linux host appears | Phase 4 cannot start | Phases 1 to 3 and the hold-out tests still make a complete result; say so in the report |
| Disk fills | Extraction fails part way | Delete the zip after verification, write Parquet per device, keep only the CICIoT2023 sample |
| View C is slow to compute | Extraction time dominated by the window features | Compute view C from the flow table rather than from packets, once flows are correct |

---

## 9. Where this stands, and what comes next

Phase 1 is done. The extractor is `src/acre/extract/gotham.py`, driven by
`scripts/11_extract_gotham.py`, checked by `scripts/12_verify_gotham_extract.py`, and the label
join is confirmed separately by `scripts/10_check_gotham_join.py`. All 110 captures have been
extracted in 7 minutes (§3.7), the structural checks pass, and the four headline totals have been
reproduced from the written output independently of the script that produced it.

The next steps belong to phase 2:

1. **Set the sampling per view, not once for the pipeline.** The two units need opposite treatment
   (§3.7). Views A and B are 99.235% DDoS and need the majority class capped, while view C is
   87.368% benign and needs the attack classes kept whole. Hold both decisions in a config file
   rather than in a notebook.
2. **Report the rare classes from view C only.** C2 and ToolTransfer are 67 and 13 flows, which is
   not trainable, and 690 and 51 windows, which is thin but usable. `Amplification` is excluded
   outright, as are `Unknown` and `Unlabelled`, by the decision recorded below.
3. **Build the window-level split**, honoring four constraints found the hard way. Split by device
   and by time, never at random. Run the leakage probe (§3.5 check 4) on the split rather than the
   pooled rows, since the capture day identifies the scenario. Keep the 6 C2 devices on both sides,
   or C2 vanishes from one. And do not hold out `mirai-infection`, which would take BruteForce and
   ToolTransfer to zero and leave Recon at 74 windows on one device (§4.1).
4. **Draw calibration slices per overlap group**, not per device and not per family. Per-device
   calibration fails the sample-size floor for 73 of the 78 devices, and the family boundary is
   falsified by counterexample (§5.1). Use `TRAIN_EXCLUDED` from the extractor so the split builder
   cannot drift from the exclusion decision.
5. **Train view A first**, since it needs no new code beyond LightGBM, and use it to confirm the
   pipeline end to end before views B and C are built. Then climb the ladder in §5 from rung 1, so
   that each rung moves one variable and the feature split can be attributed on its own.

Both label questions are settled. The project owner decided on 2026-11-11 that `Unknown` and
`Unlabelled` are excluded from training and from reporting, and the decision is recorded in code as
`TRAIN_EXCLUDED` in `src/acre/extract/gotham.py`, importable so that whatever builds the split cannot
drift from it. The extractor still emits both labels, because they are facts about the release and
hiding them would make the gap invisible; the exclusion belongs to the split builder rather than to
the extraction.

A third exclusion follows from arithmetic rather than choice. `Amplification` is 2 windows on 1
device, from a scenario whose 2,316 flows the release labels as 2,183 `Recon` and 1 `Amplification`,
so no capping or weighting makes it reportable and it is in `TRAIN_EXCLUDED` with the other two.

| Excluded | Windows | Flows |
| --- | ---: | ---: |
| `Unlabelled` | 890 | 4,888 |
| `Unknown` | 129 | 2,284 |
| `Amplification` | 2 | 1 |
| **Total** | **1,021** (2.35%) | **7,173** (0.05%) |

That leaves 42,505 windows in 6 trainable classes, each with at least 50 windows on at least 2
devices:

| Class | Windows | Share | Devices | Scenarios |
| --- | ---: | ---: | ---: | ---: |
| Benign | 38,028 | 89.47% | 78 | 6 |
| Recon | 3,288 | 7.74% | 8 | 2 |
| C2 | 690 | 1.62% | 6 | 3 |
| BruteForce | 304 | 0.72% | 8 | 1 |
| DDoS | 144 | 0.34% | 6 | 2 |
| ToolTransfer | 51 | 0.12% | 8 | 1 |

The two single-scenario classes are the reason `mirai-infection` cannot be held out (§4.1).

The second question from §3.7, whether flows are the right unit for view A, is now partly settled.
Flows stay the unit for view A, because the attacker-cost ordering the three views are built on
depends on view A being the cheap view to manipulate, and a flow is what an attacker shapes. What
changes is what view A is expected to detect: the classes it can see at all, with the rare ones
left to view C.

---

## 10. Results: the checks, rung 1, and rung 2

Run on 2026-11-11 and 2026-11-12. Everything here regenerates from `scripts/20` to `scripts/23`,
and the full tables are in `artifacts/reports/gotham_leakage_probe.md`, `gotham_rung1.md`,
`gotham_rung1_sched.md`, `gotham_rung2.md`, and `gotham_rung2_sched.md`.

### 10.1 The four checks of §3.5

| Check | Outcome |
| --- | --- |
| 1. Round trip | Pass. Bytes agree exactly on `city-power-1`, and flow counts agree once the two points below are allowed for |
| 2. Label sanity | Pass, with the caveats already in §3.7: all 18 raw labels appear, and `network-scanning` is 97.4% benign with its attack traffic labeled `Unknown` |
| 3. Join integrity | Pass, `scripts/12`, every structural check |
| 4. Leakage probe | Measured. Nothing blocks training, and three of its figures change how every score below has to be read |

**The release's CSVs for four devices contain other devices' packets.** `cooler-motor-1.csv` has
157,310 rows where that device's PCAP has 22,479 packets, and its own packets plus those of
`cooler-motor-10` to `-15` come to exactly 157,310. `predictive-maintenance-1.csv` matches the same
way exactly, and `hydraulic-system-1.csv` and `combined-cycle-1.csv` to within the packets those
files are already known to lack. The pattern is a filename prefix match in the release's own
pipeline. Three of the four are benign-only families and lose nothing. The fourth matters:
`combined-cycle-1.csv` carries the attack rows of `combined-cycle-10`, so the 47 windows of
`combined-cycle-1` that were labeled by timestamp alone, 41 `Recon`, 5 `DDoS`, and 1 `Unknown`,
may have borrowed a label from the other device.

**The extractor's idle timeout is lazy.** It expires flows only at a scan every 500,000 packets,
so on all but the largest captures a flow is one five-tuple per capture, whatever the gaps inside
it. Rebuilding flows from the CSV with an independent implementation, on `air-quality-1` and
`city-power-1`, gives the extractor's count exactly on 5 of 9 capture-scenarios once ICMP error
packets are handled (Tshark reports the port of the packet an ICMP error quotes, and the packet
itself has none). Of the other 4, 3 differ by exactly the number of packets the CSV lacks, 6, 9,
and 3, and 1 differs by 2 flows in 878,260 that the lazy scan did split.

**A window row is a source host seen in a capture, not a device.** The capture of
`building-monitor-1` holds 97 distinct source hosts, the attackers among them. The 43,526 windows
are (capture, host, minute) rows, which is the right unit for a detector sitting on a link and is
not the same thing as one row per device per minute.

The leakage probe, on the split described in §10.2:

| Probe | Result |
| --- | --- |
| Exact duplicate rows at float32 | 38.96% of windows, against 39.8% for CICIoT2023. Benign 39.7%, `Recon` 44.4%, every other attack class under 4% |
| Feature vectors under both labels | 3 vectors, 13 rows |
| Best single feature, depth-3 tree, held-out devices | `pkts_out` at 72.1% balanced accuracy. Nothing reaches 99% |
| Test rows identical to a training row | 36.6% to 40.5% per fold, all but 3 with the same label |
| Test attack rows from a host that also attacks in training | 96.5% to 100% per fold |

The last row is the one to carry forward. Gotham is one testbed run with one set of attacking
hosts, so a device-held-out split holds out the victim and never the attacker. Every score below is
a known attacker against a link the model has not seen, and none of it measures an unseen attacker.

### 10.2 Rung 1: AAD's detector as published

One row per window, 42,505 after the exclusions of §9, and one shared vector of 56 features: the
11 host-window features, 25 flow statistics averaged over the flows the host started in that
window, 17 averages over the first 8 tokens of those flows' packet sequences, and 3 absence
indicators. The flow and sequence blocks exist for 23.5% of windows, since most windows open no
flow. Four device-held-out folds, each testing 2 of the 8 attack-bearing devices and a quarter of
the 70 benign-only ones, arranged so that all five attack classes are tested in every fold; the
last 20% of each training capture, by time, is the validation slice; 3 seeds. The three networks
are the ones in `config/models.yaml`, unchanged, joined by OR. AAD's validator and discriminator
are not part of this, because both are defined against adversarial examples and Gotham has none
until the attack phase.

Two operating points are reported. 'As published' is argmax for each model and then OR. 'At a 1%
budget' gives the three models one shared false-alarm allowance, the largest for which their OR
stays within 1% on validation benign rows.

**The schedule decided the result, so both are reported.** `config/models.yaml` trains at batch
1,024 with an early-stopping patience of 4, which suited the millions of rows in CICIoT2023. On
about 25,000 training windows that is 25 gradient steps an epoch, and the networks stopped after a
median of 225 to 500 steps. A schedule sized to the data, batch 64 with patience 15 and up to 200
epochs, gives a median of 20,000 to 26,000 steps. Pooled over the four folds, mean of 3 seeds:

| | As configured | Sized to the data |
| --- | ---: | ---: |
| MLP, balanced accuracy at argmax | 81.72% | 97.97% |
| CNN, balanced accuracy at argmax | 72.71% | 97.40% |
| LSTM, balanced accuracy at argmax | 63.75% | 92.49% |
| OR as published, balanced accuracy | 77.87% | 96.32% |
| OR as published, false-alarm rate | 27.80% | 5.06% |
| OR at a 1% budget, balanced accuracy | 76.19% | **98.49%** |
| OR at a 1% budget, recall | 53.70% | 97.84% |
| OR at a 1% budget, achieved false-alarm rate | 1.32% | 0.85% |
| OR at a 1% budget, worst fold | 63.81% | 96.19% |
| OR at a 1% budget, spread over seeds | 6.15 | 0.48 |

The as-configured column is a property of the schedule and not of AAD. It is kept because it is
what the repository's own configuration produces, and because the under-training shows as
instability as much as weakness: on one fold the OR false-alarm rate ran from 15.8% to 74.8% across
the 3 seeds. The right-hand column is the baseline the later rungs are compared with.

What that baseline shows:

- **OR as published costs more than it buys.** At argmax it scores 96.32%, below the MLP alone at
  97.97%, because the OR inherits the LSTM's 4.99% false-alarm rate. Only when the three models
  share one budget does the OR pass its best member, and then by a margin smaller than the spread
  over seeds.
- **C2 is the one weak class.** OR recall at the 1% budget, mean of folds: `Recon` 99.84%,
  `BruteForce` 99.44%, `ToolTransfer` 98.78%, `DDoS` 98.67%, and `C2` 86.73%. Per fold C2 runs
  94.44%, 69.10%, 98.93%, and 84.44%, so the worst fold, which tests `building-monitor-1` and
  `city-power-1`, misses almost a third of it.
- **Duplicates flatter it slightly.** On the test rows that are not exact copies of a training
  row, OR at the 1% budget scores 97.74% at a 1.33% false-alarm rate.
- **A Random Forest on the same folds and features is ahead.** 98.72% at argmax and 99.67% at a
  1% budget, with C2 recall of 99.7%. The networks are not the strongest model for this table, and
  that should be said beside any claim built on them.

On clean traffic this leaves about 1.5 points of headroom. The later rungs cannot show much there,
so what they have to be judged on is C2 on unseen devices, the false-alarm rate on novel rows, and
above all what happens once an attacker is in the loop.

### 10.3 Rung 2: the same networks, a learned fusion rule

Rung 1 to rung 2 changes the fusion rule and nothing else. The base models are not retrained; a
logistic regression on the three models' logits replaces the OR, and its threshold is set at the
same 1% budget on cross-fitted scores so that it is never set on the rows it was fitted to. Here
the meta-learner is fitted on the validation slice. Pooled over the four folds, mean of 3 seeds,
every rule at a 1% budget:

| Rule | Base models as configured | Base models sized to the data |
| --- | ---: | ---: |
| **Rung 2, learned meta-learner** | 79.21% | 98.29% |
| Rung 1, OR | 76.19% | 98.49% |
| Mean of the three probabilities | 69.49% | 98.30% |
| MLP alone | 76.76% | 98.31% |
| CNN alone | 66.01% | 98.25% |
| LSTM alone | 60.22% | 87.65% |
| Spread over seeds, rung 2 | 6.70 | 0.47 |

**On properly trained base models, the fusion rule does not matter.** Rung 2, rung 1, a plain mean,
and the MLP on its own sit within 0.20 points of each other, and the spread over seeds is 0.47. The
meta-learner's coefficients say why: a mean weight of 1.23 on the MLP's logit, 0.19 on the CNN's,
and -0.17 on the LSTM's. Asked to learn a rule, it learned to listen to one model. That is the
measured form of the argument in §5: three networks reading the same vector do not disagree in ways
a fusion rule can use.

**On under-trained base models the learned rule looks better, and the difference is noise.** It
gains 3.02 points over OR, with a spread over seeds of 6.7 on the learned rule and 6.2 on OR.

The per-class picture is mixed rather than neutral. On the data-sized models the learned rule lifts
C2 recall on the worst fold from 69.10% to 77.78%, and gives up `Recon` on another fold, 99.55% to
95.34%, and `DDoS` on a third, 94.67% to 88.00%. Its worst fold is 97.03% against 96.19% for OR.

One caveat on protocol, measured rather than assumed. The validation slice comes from devices the
base models trained on, and their outputs there are more confident than on the test devices: the
MLP's recall at its own 0.5 cut is 99.50% on the rows the meta-learner was fitted to and 96.06% on
the test devices. A meta-learner taught on easy outputs may under-weight the disagreements that
appear on a new device. The textbook remedy is nested stacking, in which the meta-learner is fitted
on predictions for devices the base models never saw: for each test fold, each other fold is held
out in turn, the base models are trained on the remaining two, and their predictions on the inner
fold become the meta-learner's training rows. `scripts/22 --inner-holdout` and
`scripts/23 --meta-source nested` implement it, at 36 more trainings on the data-sized schedule.

| At a 1% budget, pooled, mean of 3 seeds | Fitted on validation rows | Nested stacking |
| --- | ---: | ---: |
| Rung 2, balanced accuracy | 98.29% | 98.12% |
| Rung 2, recall | 97.48% | 96.86% |
| Rung 2, false-alarm rate | 0.90% | 0.62% |
| Rung 2, worst fold | 97.03% | 95.98% |
| Rung 2, C2 recall on the worst fold | 77.78% | 67.43% |
| Rung 1, OR, for reference | 98.49% | 98.49% |
| Meta-learner's fitting rows, median | 6,282 | 32,020 |
| Weight on MLP, CNN, LSTM | 1.23, 0.19, -0.17 | 0.24, 0.60, -0.01 |

The nested rows are as hard as the test rows, as intended: the MLP's recall at its own 0.5 cut is
93.93% on them against 96.06% on the test devices. Under that protocol the tie holds. The learned
rule is 0.37 points below OR with a spread over seeds of 0.46, and the one gain the validation
fit appeared to give, C2 on the worst fold, is gone: 67.43% against 69.10% for OR. The weights also
moved from the MLP to the CNN between the two protocols, which is what a meta-learner does when
its inputs are near copies of each other and there is no real preference to find. Rung 2 is
settled: on one shared vector a learned fusion rule is not better than OR at a matched budget.

Rung 3's meta-learner in §10.4 is fitted on validation rows, so its like-for-like comparison is
the left-hand column here. Nested stacking has not been run for rung 3.

### 10.4 Rung 3: cost-split views, learned fusion (first run, tree family)

Rung 2 to rung 3 changes what each base model may read. The 56 columns are split by attacker cost,
view A the 25 flow statistics, view B the 17 sequence summaries, view C the 11 host-window
features, with one model per view and the same logistic-regression meta-learner. Rows, folds,
seeds, and budget are those of rungs 1 and 2. This run uses histogram gradient boosting for every
model (`scripts/24_gotham_rung3.py --family hgb`; LightGBM was not installed then (see §10.9), and this is
scikit-learn's implementation of the same algorithm), so the comparator is one boosted model on the
shared vector. The MLP-per-view run, which compares directly with rung 2, is reported when it
completes. Pooled over the four folds, mean of 3 seeds, at a 1% budget:

| Model | Balanced accuracy | Recall | False-alarm rate | Worst fold |
| --- | ---: | ---: | ---: | ---: |
| Rung 3, three views with learned fusion | 98.80% | 98.07% | 0.46% | 97.67% |
| One model on the shared vector | 98.96% | 98.35% | 0.43% | 97.14% |
| View C alone | 98.77% | 97.94% | 0.40% | |
| View A alone | 56.76% | 13.77% | 0.25% | |
| View B alone | 56.88% | 13.93% | 0.17% | |

The split costs 0.16 points on clean traffic, inside the noise. The expensive view alone is within
0.2 points of the full model, which is also the 'easy features masked' baseline of §4.3 arriving
early: removing everything cheap to change loses almost nothing. Views A and B alone detect 14% of
attacks because, at the window unit, they exist only where the host opened a flow: 23.5% of windows
overall, 14.5% of C2 windows, and 11.4% of `Recon` windows.

A substitution probe gives a first reading on robustness. On every attack window in the test set,
one view's columns are replaced with the same columns from a random benign test window with the
same flow presence. That is perfect mimicry in one view with nothing checking that the traffic
would still work, so it is an upper bound on a view-limited attacker and not a realizable attack.
Recall on the attack windows:

| View replaced | Rung 3 | Shared model |
| --- | ---: | ---: |
| None | 97.97% | 98.30% |
| A | 97.89% | 95.25% |
| B | 91.37% | 98.10% |
| A and B | 92.80% | 94.47% |
| C | 13.15% | 13.79% |

The meta-learner's mean weights are -0.04 on view A, 1.44 on view B, and 0.94 on view C. Rung 3 is
therefore indifferent to a faked view A, where the shared model loses 3 points, and exposed through
view B, where it loses 6.6 and the shared model 0.2. With both flow views faked the designs are
level. With view C faked both collapse to 13%, `BruteForce` holding longest at 63% because it is
the class whose windows most often carry flows.

So in the tree family the learned fusion adds no robustness: trained on clean traffic alone it has
no reason to distrust any view, and it moved the weak point from the cheap view to the medium one.

**The network family, which is the direct comparison with rung 2, reads differently.** The same
run with AAD's MLP on each view and one MLP on the shared vector
(`scripts/24_gotham_rung3.py --family mlp`):

| | Shared MLP | Rung 3, MLP per view |
| --- | ---: | ---: |
| Balanced accuracy on clean traffic, 1% budget | 98.31% | 97.84% |
| Worst fold | 96.96% | 95.50% |
| Recall on attack windows, nothing replaced | 97.26% | 96.22% |
| View A replaced | 90.03% | 96.18% |
| View B replaced | 96.45% | 96.19% |
| Views A and B replaced | 87.18% | 95.99% |
| View C replaced | 14.60% | 7.72% |

Here the split costs 0.47 points on clean traffic and removes the exposure through the flow views
almost entirely. With both replaced, rung 3 loses 0.23 points of recall and the shared network
10.08, and by class the shared network's `BruteForce` recall falls to 48.5% where rung 3 holds
99.1%. The meta-learner's mean weights are 0.65 on A, 0.70 on B, and 1.28 on C. The price is that
rung 3 leans harder on view C, and with C replaced it falls to 7.7% where the shared network keeps
14.6%.

Three conclusions for the ladder. Detection rests on the expensive view under every design, which
is what the cost argument requires. The split gives a measurable robustness gain against an
attacker limited to the flow views when the base models are AAD's networks, and none when they are
boosted trees, so the gain cannot be claimed without naming the model family. And all of it is an
upper-bound probe: the claim that matters, what it costs an attacker to move view C, waits for the
realizable-attack generator.

One defect was found and fixed while reading these tables. Thresholds were compared against
float32 scores, and a threshold set one unit in the last place above a tied score rounds back onto
the tie in that comparison, so every tied row was flagged. It matters only where a large share of
rows have one identical score, which is views A and B alone in the network family: 76% of windows
have no flows and receive the same output, and those two cells showed a 76% false-alarm rate at a
'1% budget'. They are not reported. Scores are now float64 in `scripts/22` to `scripts/24`. The
budgeted figures of rungs 1 and 2 above were recomputed from the saved probabilities after the fix:
as-configured OR moved from 75.66% to 76.19%, and no data-sized figure moved by more than 0.02.

### 10.5 Rung 3, per-flow form: each view at its own unit

§10.4 split the window's columns, which left views A and B as summaries of the flows a host
started in the window: present in 23.5% of windows and 14.5% of C2 windows. Here each view works
at its own unit (`scripts/25_gotham_rung3_flows.py`). View A is a model on each of the 14,008,716
flows, 21 statistics and the protocol. View B is a 1D-CNN on each flow's first 32 packets, as
direction, size bin, and TCP flags, for the 2,305,308 flows with at least 2 packets. View C is the
window model of §10.4. A flow's verdict is carried to every 60 s window between its first and last
packet, for the initiator and for a responder that sent anything, which is 16,186,609 flow-window
pairs. Since every packet a host sends sits inside some flow's span, every one of the 42,505
windows receives a verdict from view A, and here from view B as well. Per window and per view the
flow scores are reduced to their maximum and mean, and the meta-learner reads those four numbers
and view C's score. The flood class is capped at 50,000 flows per training fold. Folds, seeds, and
budget are unchanged, and the meta-learner is fitted on validation rows as in §10.4.

Two families share view B's CNN: 'plan', with boosted trees on A and C, and 'network', with AAD's
MLP on A and C. Pooled over the four folds, mean of 3 seeds, at a 1% budget:

| Model | Plan family | Network family |
| --- | ---: | ---: |
| Rung 3, per-flow views, learned fusion | **99.47%** | **98.93%** |
| Worst fold | 98.69% | 96.57% |
| False-alarm rate | 0.70% | 0.82% |
| Rung 3, window-level views (§10.4) | 98.80% | 97.84% |
| One model on the shared vector (§10.4) | 98.96% | 98.31% |
| View A alone | 98.66% | 95.89% |
| View B alone | 98.77% | 98.77% |
| View C alone | 98.78% | 97.86% |

In the plan family recall is 100.00% in every fold for `C2`, `BruteForce`, `DDoS`, and
`ToolTransfer`, and 97.78% or better for `Recon`. The class that was the baseline's weak point, C2
at 69.10% on the worst fold in rung 1, is no longer one.

The substitution probe of §10.4, applied to view verdicts, which for separate view models is the
same thing as replacing the view's inputs. Recall on attack windows:

| View replaced | Per-flow, plan | Per-flow, network | Window-level, network | Shared MLP |
| --- | ---: | ---: | ---: | ---: |
| None | 99.62% | 98.62% | 96.22% | 97.26% |
| A | 95.71% | 98.35% | 96.18% | 90.03% |
| B | 98.83% | 92.22% | 96.19% | 96.45% |
| A and B | 85.89% | 85.86% | 95.99% | 87.18% |
| C | 98.22% | 91.40% | 7.72% | 14.60% |

This is the first result in which the multi-view design does what it was proposed to do. Each view
is a detector in its own right, so no single faked view is fatal: the worst case for one view is
95.71% in the plan family and 91.40% in the network family, where the window-level form fell to
7.72% once view C was faked. An attacker now needs two views at once. Faking both flow views
leaves 85.9% overall and 65.25% for C2 in the plan family, which is the class view C is weakest on
and therefore the one that depends most on the flow views.

A rise from 69% to 100% on C2 was checked before being written down:

- No `C2`, `BruteForce`, or `ToolTransfer` flow shares its five-tuple and scenario with a flow in
  another capture, so nothing sits on both sides of the split. `Recon` does: 11.7% of its flows
  appear in two captures and 10.1% in two folds, because a scan between two monitored devices is
  recorded at both ends. That flatters `Recon` slightly and has to be removed before a final figure.
- False alarms are not concentrated where a wholesale shortcut would put them. Among benign windows
  of hosts that also have attack windows in the same capture, 0.00% to 2.10% are flagged per fold.
- View B alone reaches 99.8% on C2 from a flow's first 32 packets. That is not a full answer,
  since those packets can arrive after the window, and §10.6 settles it with causal inputs.

What it does not show is as important.

- **The sample at the flow unit is small for the two classes that improved most.** The 690 C2
  windows are 67 flows, 10.3 windows per flow, and the 51 `ToolTransfer` windows are 13 flows.
  Perfect recall on C2 means about 16 flows per test fold were recognized. Window counts overstate
  that evidence tenfold, so flow counts have to be reported beside them.
- **It is the known-attacker result of §10.1 in its strongest form.** Those 67 flows come from the
  same tools and servers on every device. A per-flow model that recognizes a tool's opening packets
  on a new victim is near to signature matching, and nothing here measures a tool it has not seen.
- **View A looks ahead.** A flow's statistics are over its whole life, and with the lazy timeout of
  §10.1 a flow is a five-tuple for a whole capture, so a window in the first minute of a long flow
  is scored with what the flow did an hour later. That is acceptable for ranking designs offline
  and is not what a live detector has. View B has a bounded form of the same problem: it reads the
  first 32 packets of a flow with no time limit (`SEQ_LEN` in `src/acre/extract/gotham.py`), so for
  a flow slower than 32 packets a minute some of those packets arrive after the window being
  scored. The share of flows affected has not been measured, because the stored tokens carry no
  timestamps. View A needs statistics computed up to each window and view B needs its sequence cut
  at the window end, and both are extractor changes.
- **A flow counts for every window in its span**, whether or not it carried a packet in that minute.
- The probe remains an upper bound on a view-limited attacker and not a realizable attack.

For the ladder, rung 3 now has two forms with different lessons. The window-level form isolates the
split on identical inputs and shows that splitting alone buys little: one view carried everything.
The per-flow form shows why the views have to be real detectors at their own units for the design
to pay, and that when they are, the fusion has redundancy to work with. Rungs 4 and 5 should be
built on the per-flow form.

### 10.6 Rung 3 made causal

§10.5 left two caveats that were ours to remove: view A read a flow's whole-life statistics, and
view B its first 32 packets with no time limit, so both could score a window with packets that
arrived after it closed. The extractor now records what a detector deciding each window at its end
would have (`src/acre/extract/gotham.py`, 'CAUSAL VIEWS'). When a flow's next packet falls in a
later window, the flow is written as it stood at the end of the window it is leaving, with the
packets each side sent in that window and the label as it stood then; the flow row itself is the
record for its last window; and every token carries its window offset from the flow's first. None
of the earlier outputs changed: flows, host windows, and tokens are identical, and the totals are
the same for the fifth run. 62,112 of the 14,008,716 flows cross a window boundary and produce
161,525 intermediate records, so there are 14,170,241 causal rows.

`scripts/26_gotham_rung3_causal.py` rebuilds views A and B on those rows. View A is trained and
scored on each flow as it stood at the end of each window; view B's CNN sees the sequence cut to
the tokens seen by then; and a row is credited to a host's window only if that host sent a packet
in it, 16,081,831 row-window pairs, which removes the 'counts for every window in its span' caveat
as well. View A reaches 100.00% of windows and view B 99.95%. View C is unchanged and its scores
are reused, so only A and B differ from §10.5.

| At a 1% budget, pooled, mean of 3 seeds | Plan family | Network family |
| --- | ---: | ---: |
| Rung 3, causal | **99.65%** | **99.24%** |
| Rung 3, with look-ahead (§10.5) | 99.47% | 98.93% |
| Worst fold, causal | 99.23% | 97.91% |
| False-alarm rate, causal | 0.49% | 0.75% |
| View A alone, causal (was) | 98.73% (98.66%) | 98.66% (95.89%) |
| View B alone, causal (was) | 98.87% (98.77%) | 98.87% (98.77%) |

Recall stays at 100.00% in every fold for `C2`, `BruteForce`, and `ToolTransfer` in both families.
`Recon` is 99.74% (worst fold 98.96%) and `DDoS` 99.17% (96.67%) in the plan family.

| View replaced | Causal, plan | Look-ahead, plan | Causal, network | Look-ahead, network |
| --- | ---: | ---: | ---: | ---: |
| None | 99.79% | 99.62% | 99.20% | 98.62% |
| A | 99.69% | 95.71% | 98.89% | 98.35% |
| B | 95.88% | 98.83% | 96.67% | 92.22% |
| A and B | 94.01% | 85.89% | 93.61% | 85.86% |
| C | 98.15% | 98.22% | 98.60% | 91.40% |

The result was not produced by looking ahead: with it removed, every headline figure is level or
slightly higher. The worst case of the probe improved, from 85.9% to 94% with both flow views
replaced, and C2 under that probe from 65.25% to 76.97% in the plan family. The likely reason for
the small gains is the attribution, which no longer spreads a flow's verdict over minutes in which
it sent nothing; that has not been isolated. What the change does not touch is the sample at the
flow unit, 67 C2 flows and 13 `ToolTransfer` flows, the known-attacker split, and the 10.1% of
`Recon` flows that sit in two folds.

### 10.7 Rung 4: conformal fusion with three outcomes

Rung 3 to rung 4 changes the fusion rule from learned to calibrated and fixed
(`scripts/27_gotham_rung4.py`). The view outputs are those of §10.6. For each view a window gets
one score: for the flow views the maximum or the mean of the host's flow scores, whichever
separates validation attacks from benign windows better, chosen on half of the validation benign
windows that is then set aside (the mean was chosen in 8 to 11 of 12 runs). On the other half, the
calibration windows, the score becomes a p-value, `(1 + #{calibration scores >= s}) / (n + 1)`. A
view flags at `p <= alpha / 3`, so the union of the three flags a benign window at most
`alpha` = 1% of the time when calibration and test windows are exchangeable. The outcomes are those
of §5: pass when no view flags, suspected evasion when view C flags and view A does not, alert for
every other flagged pattern. No attack label enters the rule.

| Pooled over the four folds, mean of 3 seeds | Plan family | Network family |
| --- | ---: | ---: |
| Rung 3, learned, balanced accuracy | 99.65% | 99.24% |
| Rung 4, pooled calibration, balanced accuracy | **99.49%** | **99.34%** |
| Rung 4, recall | 99.37% | 99.34% |
| Rung 4, achieved false-alarm rate | 0.38% | 0.66% |
| Rung 4, achieved rate per fold | 0.70, 0.18, 0.34, 0.30 | 1.23, 0.54, 0.62, 0.33 |
| Rung 3, achieved rate per fold | 0.81, 0.34, 0.54, 0.29 | 1.24, 1.02, 0.54, 0.25 |
| Rung 4, worst fold | 98.61% | 98.32% |
| Rung 4, overlap-group calibration, balanced accuracy | 99.35% | 97.81% |
| Rung 4, overlap-group calibration, achieved rate | 0.77% | 3.83% |

**The check of §5, step 4.** The test devices contributed no calibration windows, so the achieved
rate is the test of exchangeability. With one pooled calibration set it is within the budget in 7
of the 8 fold-and-family cells and over it in one, 1.23%. The learned rule of rung 3, whose
threshold is fitted on the same validation rows, exceeds 1% in two.

**The third outcome.** Shares of the windows in each row, plan family, pooled calibration:

| Windows | Pass | Alert | Suspected evasion |
| --- | ---: | ---: | ---: |
| Benign | 99.62% | 0.30% | 0.08% |
| Attack, untouched | 0.64% | 90.19% | 9.17% |
| Attack, view A replaced | 0.80% | 7.78% | 91.42% |
| Attack, view B replaced | 4.94% | 85.89% | 9.17% |
| Attack, views A and B replaced | 8.36% | 0.12% | 91.52% |
| Attack, view C replaced | 1.95% | 98.03% | 0.02% |

When the cheap view of an attack is made to look benign, 99.20% of the windows are still caught
and 91.42% are named as suspected evasion; in the network family the figures are 98.93% and
94.17%. Neither the OR of rung 1 nor the learned rules of rungs 2 and 3 can say that. The label is
not proof: 9.17% of untouched attacks receive it too, because view C flags them and view A does
not, so it means that the views disagree in the direction an evasion would produce.

**Where the guarantee is uneven, and why per-group calibration did not fix it.** §5.1 found that
thresholds on unsupervised scores do not transfer between devices and proposed calibrating per
overlap group. For the supervised view scores the picture is different in degree and the same in
kind. Under pooled calibration each view flags, per overlap group, this share of benign test
windows against a target of 0.33%:

| Overlap group | Devices | Calibration windows in the group | View A, trees | View A, MLP | View C, MLP |
| --- | ---: | ---: | ---: | ---: | ---: |
| air-quality, building-monitor, cooler-motor, domotic-monitor and others | 56 | 2,554 | 0.00% | 0.00% | 0.13% |
| combined-cycle, combined-cycle-tls | 15 | 117 | 5.15% | 5.74% | 1.00% |
| ip-camera-museum, ip-camera-street | 4 | 209 | 0.00% | 0.00% | 0.04% |
| stream-consumer | 2 | 23 | 0.00% | 0.00% | 12.66% |
| city-power | 1 | 0 | 0.00% | 0.00% | 0.00% |

So the 1% is met on average and not for every kind of device: the pooled threshold is conservative
for most devices and far too loose for two small groups. Calibrating per group cannot repair it
here. Splitting the budget over three views moves the floor of §5.1 from 99 calibration windows to
299, the fewest for which a p-value of `alpha / 3` is attainable, and with half of the validation
slice used for calibration only the 56-device group clears it. The other four groups fall back to
the pooled set, which is 17.8% of test windows. For the one group that can be calibrated alone the
result depends on the model: restricted to its own calibration windows view A flags 0.34% with
trees, on target, and 3.44% with the MLP, because the pooled threshold had been held up by the
high-scoring combined-cycle windows and the MLP's benign scores on held-out devices of the large
group run above its own validation scores. Overall the network family then reaches 3.83%.

Other costs of the fixed rule. `DDoS` recall is 96.50% with a worst fold of 90.00%, where the
learned rule had 99.17% and 96.67%, since a union bound over three views is more conservative than
a fitted threshold. With views A and B both replaced, recall is 91.64% in the plan family against
94.01% for the learned rule, and 94.43% against 93.61% in the network family.

For the ladder. A rule that uses no attack data, carries a stated false-alarm guarantee, and
names an evasion matches the learned rule within 0.2 points on clean traffic. What it does not yet
have is per-device validity, and the sample-size floor says how to get it: more benign windows per
small group, an enrollment period per device, or fewer views sharing the budget. Rung 5, a learned
rule over these p-values, is in §10.8.

### 10.8 Rung 5: a learned rule over calibrated p-values

Rung 4 to rung 5 changes the fusion rule from fixed to learned and keeps rung 4's inputs
(`scripts/28_gotham_rung5.py`). The rule is a logistic regression on `-log10(p)` of the three
views, with the p-values of §10.7 under pooled calibration. Two decisions were taken by the project
owner on 2026-11-16 before it was built. The rule is trained on clean windows plus faked-view
windows, and rung 4 is scored on the same faked-view test windows. The view models stay as they
are, scikit-learn's boosted trees and a 1D-CNN, with LightGBM and a Transformer postponed as later
comparisons.

A faked-view window is a real attack window in which the columns one view contributes to the rule
are replaced by a benign window's, the substitution of §10.4 used here as training data. The rule
is trained on two patterns, view A faked and view C faked. View B faked and every two-view pattern,
A with B, A with C, and B with C, are held out, and all test windows come from held-out devices.
Rows are kept apart as in rung 4: p-values are calibrated on one half of the validation benign
windows, the rule is fitted on the other half and the validation attack windows, a median of 266
per fold with two faked copies of each, and the 1% threshold comes from cross-fitted scores. A
two-by-two separates the effects, raw scores against p-values and clean against clean-plus-faked
training, and a boosted-tree rule on the same inputs and rows tests whether the linear form is what
limits the result.

| Clean traffic, pooled over the four folds, mean of 3 seeds | Plan family | Network family |
| --- | ---: | ---: |
| Rung 3, learned on raw scores, clean training | 99.64% | 99.23% |
| Raw scores, clean plus faked training | 99.34% | 99.06% |
| Rung 4, fixed conformal rule | **99.49%** | **99.34%** |
| Learned on p-values, clean training | 99.31% | 99.03% |
| Rung 5, learned on p-values, clean plus faked training | 98.91% | 98.80% |
| Rung 5 with a boosted-tree rule | 99.05% | 98.79% |
| Rung 5, achieved false-alarm rate | 1.17% | 1.20% |
| Rung 5, achieved rate per fold | 2.15, 1.63, 0.64, 0.33 | 1.38, 1.70, 0.48, 1.14 |
| Rung 4, achieved false-alarm rate | 0.38% | 0.66% |

Recall on attack windows by which views were replaced, plan family:

| Views replaced | Rung 3 | Scores, faked training | Rung 4 | p-values, clean | Rung 5 | Rung 5, tree rule |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 99.79% | 99.47% | 99.36% | 99.48% | 98.94% | 98.91% |
| A, trained on | 99.77% | 99.35% | 99.20% | 99.20% | 98.75% | 98.78% |
| C, trained on | 98.17% | 98.70% | 98.05% | 88.95% | 98.42% | 98.39% |
| B, held out | 95.09% | 79.45% | 95.06% | 97.18% | 96.71% | 88.28% |
| A and B, held out | 93.98% | 69.76% | **91.69%** | 85.36% | 54.50% | 77.55% |
| A and C, held out | 89.11% | 98.55% | **97.77%** | 38.04% | 65.09% | 98.24% |
| B and C, held out | 34.33% | 56.13% | **85.91%** | 44.44% | 47.90% | 72.20% |

The worst fold makes the gap plainer. With two views replaced, rung 5 falls to 12.74%, 31.18%, and
9.89% on its worst fold for the three patterns, where rung 4 holds 89.16%, 94.77%, and 62.72%. In
the network family rung 5's worst folds are 6.95%, 36.34%, and 3.04% against 90.95%, 94.71%, and
88.86%, and its recall on the held-out single view B is 81.90% against 97.48%.

Rung 5 does not improve on rung 4, and the reasons are specific.

- **It learned the patterns it was shown.** On views A and C replaced it matches rung 4. On every
  two-view pattern it is 26 to 38 points below in the plan family, and the mean weights say why:
  2.03 on A, 2.51 on B, and 2.28 on C. A rule that adds evidence needs two views' worth of it, and
  with two views replaced only one is left.
- **The fixed rule has the property a learned rule has to be taught.** 'A window is flagged when
  any one view flags' cannot be outvoted by two views that look benign. It was not trained on any
  pattern and holds up best of any rule on the ladder under every two-view pattern.
- **The limit is not only linearity.** The boosted-tree rule recovers A with C, 98.24%, and is
  still below rung 4 on A with B, 77.55% against 91.69%, on B with C, 72.20% against 85.91%, on the
  held-out single view B, and on clean traffic, with worst folds of 48.51% and 8.11% on the two
  patterns it loses.
- **Faked-view training trades one pattern for another.** For the rule on raw scores it raised A
  with C from 89.11% to 98.55% and lowered A with B from 93.98% to 69.76% and the single view B from
  95.09% to 79.45%.
- **Calibration alone did not help a learned rule either.** With clean training, the rule on
  p-values is below the rule on raw scores on clean traffic and collapses on A with C, 38.04%.
- **The learned rules overrun the budget.** Rung 5 achieves 1.17% and 1.20% against a 1% budget,
  with single folds at 2.15% and 1.70%, where rung 4 achieves 0.38% and 0.66%.

What this does to the design. §5 chose a learned fusion on the expectation that it would be the
stronger design, and named rung 5 as probably the answer. On Gotham, with these views, that is not
what the ladder shows: the calibrated fixed rule of rung 4 is level or better on clean traffic,
keeps its false-alarm guarantee, names a suspected evasion, and holds up far better against evasion
patterns nobody listed in advance. A learned rule is as good as the set of attacks it trained on,
and that set is exactly what a defender does not have. The decision between the two is the project
owner's and is not changed here; the evidence so far favors making rung 4 the design's fusion and
keeping rung 5 as the comparison.

Limits on that conclusion. The faked windows are perfect mimicry in a view with nothing checking
that the attack still works, so every figure in the second table bounds a view-limited attacker
and is not an attack success rate; the comparison between rules is fair because all were scored on
identical windows. The rule had about 266 real attack windows per fold to learn from. Training on
more patterns would close part of the gap and leave fewer to hold out, which is the same trade seen
above at a larger scale. The test that settles it is the realizable-attack generator of phase 4,
run against rungs 4 and 5 alike.

§10.9 repeats this comparison on the first plan's own view models, and the ranking holds.

### 10.9 The first plan's view models

The ladder through §10.8 used stand-ins for the models of §4.2: scikit-learn's histogram boosted
trees for LightGBM on views A and C, and a 1D-CNN for the Transformer on view B. On 2026-11-17 the
project owner asked for the plan's own models on every view, with a graph neural network on view C
in place of the tabular model, and for rungs 4 and 5 to be rerun on them. `scripts/29_gotham_views_firstplan.py`
trains them on exactly the causal rows, folds, seeds, DDoS cap, and early-stopping rows of §10.6,
so the model is the only change, and scripts 26 to 28 read every family from one folder. The
earlier families reproduce their stored results exactly when read from it.

The models. View A is LightGBM 4.3.0 on the raw flow statistics, 2,000 rounds at most with early
stopping on the late-in-capture rows (160 to 204 kept). View B is a pre-norm Transformer encoder,
2 layers, model width 64, 4 heads, feed-forward width 128, learned position embeddings, attention
masked to the packets that exist, and mean pooling over them, 74,050 weights, trained with the
CNN's schedule. View C is a relational GraphSAGE, 2 layers of width 64 with separate weights per
kind of edge, 19,970 weights, trained full-batch with early stopping on the validation nodes. None
was tuned, as none of the stand-ins was.

The graph is the project owner's choice of two offered: one graph per network minute, with a link
to the previous minute. A node is one decision window, (capture, host, minute), so the 42,505
windows every rung is scored on are the nodes, with view C's 13 host inputs. The edges:

| Kind | Joins | Directed edges | Nodes that receive one |
| --- | --- | ---: | ---: |
| talk | two hosts in one capture that exchanged a packet in that minute | 62,912 | 99.8% |
| same | one address in one minute, seen from two captures | 906,020 | 70.1% |
| prev | a host and itself one minute earlier, pointing forward in time | 39,750 | 93.5% |

For each fold every edge between a training capture and a test capture is dropped, so the test
graph is built from the held-out devices alone and no message crosses the split. That leaves
572,510 'same' edges for fold 0, for example.

Each view model on its own, at the 1% budget with its threshold set on validation benign windows,
pooled over the four folds, mean of 3 seeds. A flow view is read as the maximum or the mean of a
window's flow scores, whichever separates validation windows better, as in §10.7; LightGBM's
maximum alone is a poor reading, because about 1% of benign validation windows hold one flow it
scores at 0.999 or more.

| View | Model | Balanced accuracy | Recall | False-alarm rate | Worst fold | Rate per fold |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| A | LightGBM | 98.69% | 98.12% | 0.75% | 98.02% | 1.48, 0.39, 1.02, 0.24 |
| A | scikit-learn boosted trees | 98.74% | 98.22% | 0.74% | 97.76% | 1.47, 0.28, 1.01, 0.32 |
| A | AAD's MLP | 98.77% | 98.44% | 0.90% | 97.15% | 2.12, 0.39, 0.97, 0.25 |
| B | Transformer | 97.94% | 98.18% | 2.30% | 96.14% | 2.83, 0.88, 4.74, 1.21 |
| B | 1D-CNN | 98.77% | 98.42% | 0.88% | 97.01% | 0.88, 2.00, 0.34, 0.30 |
| C | GNN, all edges | 94.99% | 93.99% | 4.02% | 90.81% | 4.39, 4.09, 1.56, 5.55 |
| C | GNN without 'same' | 94.20% | 89.54% | 1.14% | 90.65% | 0.95, 0.87, 0.90, 1.73 |
| C | GNN without 'prev' | 94.07% | 91.59% | 3.44% | 90.35% | 2.72, 3.75, 1.50, 5.30 |
| C | GNN without any edge | 97.88% | 96.49% | 0.73% | 95.34% | 1.05, 0.90, 0.71, 0.32 |
| C | scikit-learn boosted trees | 98.77% | 97.94% | 0.40% | 96.68% | 0.33, 0.58, 0.43, 0.28 |
| C | AAD's MLP | 97.86% | 96.42% | 0.70% | 95.45% | 1.03, 0.95, 0.56, 0.29 |

The ladder with one view's model changed at a time, from the stand-ins of §10.6 to §10.8 towards
the first plan's set, and a last row with the GNN's 'same' edges removed:

| Models on views A, B, C | Rung 3 | Rung 3 rate | Rung 4 | Rung 4 rate | Rung 4 worst fold | Rung 5 | Rung 5 rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| trees, CNN, trees | 99.65% | 0.49% | **99.49%** | 0.38% | 98.61% | 98.91% | 1.17% |
| LightGBM, CNN, trees | 99.64% | 0.49% | 99.48% | 0.41% | 98.60% | 98.90% | 1.04% |
| LightGBM, Transformer, trees | 99.47% | 0.78% | 99.12% | 1.04% | 98.15% | 98.76% | 1.36% |
| LightGBM, Transformer, GNN | 98.22% | 2.82% | 98.14% | 3.22% | 97.28% | 98.19% | 2.43% |
| LightGBM, Transformer, GNN without 'same' | 98.98% | 1.22% | 98.76% | 1.52% | 97.32% | 98.77% | 1.22% |

Rung 4 per fold on the first plan's set reaches 3.43%, 2.12%, 2.92%, and 4.25% against its 1%
budget. Recall on the held-out faked-view patterns of §10.8, same windows and substitutions:

| Models on views A, B, C | Rung 4 A+B | Rung 4 A+C | Rung 4 B+C | Rung 5 A+B | Rung 5 A+C | Rung 5 B+C |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| trees, CNN, trees | 91.69% | 97.77% | 85.91% | 54.50% | 65.09% | 47.90% |
| LightGBM, CNN, trees | 91.69% | 97.77% | 92.14% | 53.15% | 53.29% | 43.55% |
| LightGBM, Transformer, trees | 91.72% | 97.63% | 92.19% | 49.96% | 60.85% | 48.87% |
| LightGBM, Transformer, GNN | 90.16% | 97.66% | 92.35% | 32.72% | 63.86% | 43.09% |
| LightGBM, Transformer, GNN without 'same' | 86.54% | 97.63% | 92.25% | 19.32% | 52.68% | 35.01% |

On the first plan's set rung 4's worst folds on the four held-out patterns (B, A+B, A+C, B+C) are
93.74%, 83.23%, 94.96%, and 88.70%; rung 5's are 16.24%, 4.82%, 47.10%, and 4.16%. The boosted-tree
rule of §10.8 reaches 78.38%, 78.49%, 98.18%, and 63.94% on average there, still below rung 4 on
three of the four.

What these show.

- **The named models are not better on Gotham.** LightGBM ties scikit-learn's trees, as two
  implementations of one algorithm should. The Transformer is below the 1D-CNN and more than
  doubles view B's false-alarm rate, which is the outcome §4.2 anticipated as worth reporting. The
  GNN is the weakest model on view C, and together the three cost rung 4 1.35 points.
- **The ranking of the fusion rules is unchanged.** Rung 4 over rung 5 in §10.8 was not an artifact
  of the stand-ins: on the first plan's set rung 4 holds the held-out patterns at 90% or more on
  average and 83% or more on its worst fold, where rung 5 drops to 4% to 16% on three of them.
- **LightGBM's gain shows only where view A works alone.** With B and C faked, rung 4's recall
  rises from 85.91% to 92.14%. On clean traffic the two tree models cannot be told apart.
- **The GNN learned the capture layout.** Gotham watches the same address from up to 58 captures
  at once. With device-held-out folds a training node has about 17 'same' neighbors each minute
  and a test node about 5 (means of 16.7 to 18.4 against 4.7 to 6.3 for benign nodes), and 44% of
  benign test nodes have none. Attack hosts have few in both (2.3 to 2.6 copies in training, 1.1
  to 1.3 in test), so having no copies became evidence of attack. Isolated benign test nodes get
  8.64% false alarms from the GNN against 0.90% from AAD's MLP on the same nodes
  (`artifacts/reports/gotham_gnn_same_edges.log`). Without 'same' edges the GNN's rate falls to
  1.14%, and without any edge it matches AAD's MLP, 97.88% against 97.86%, which confirms that the
  message passing, not the code around it, causes the shift.
- **The guarantee of rung 4 depends on the graph.** Conformal calibration assumes test windows are
  exchangeable with calibration windows. A test node's neighborhood is sparser by construction, so
  the GNN's scores on benign test windows sit higher than on calibration windows and the 1% bound
  is missed by a factor of 3.

Limits. The models were not tuned, and a tuned Transformer or GNN may do better; this run shows
only that the named models, set up reasonably, do not beat the stand-ins. The graph result is
specific to holding out devices on a network with many capture points per address; it is also the
situation a deployed detector would meet if it saw fewer capture points than its training did. Two
ways to make the graph fair are left open: training graphs built from as many captures as a test
fold has, or node inputs and edges that do not count capture points. The choice of which models
the design keeps is the project owner's; the plan's §4.2 table is left as written.

### 10.10 Rungs 4 and 5 under ART attacks (feature-space)

On 2026-11-17 the project owner asked for rungs 4 and 5 to be tested against adversarial examples
made with ART 1.17.1. Until then every robustness figure was the substitution probe of §10.7 and
§10.8. On 2026-11-19 three choices were made:
- the run is attack only, and nothing is adversarially trained;
- view A's LightGBM is attacked by transfer;
- rung 5's held-out split is kept. A and C alone are patterns it was trained on; B, AB, AC, BC, and
  ABC are held out.

The first plan's models of §10.9 are the ones attacked, since they are the only saved models.

Design.
- **Per view.** Each view is attacked once per run, and patterns are assembled from the per-view
  adversarial scores. This works because the views read disjoint inputs.
- **What moves.** The attacker edits only its own flows in the test fold's attack windows.
  Calibration, validation, and benign rows are never edited.
- **Dedup.** Flood traffic repeats inputs millions of times. The attacks are deterministic per
  input, so each distinct input is attacked once and the result broadcast back, which is exact. For
  view A, 2.1 to 4.3 million rows per fold reduce to 168,000 to 250,000 distinct ones.
- **Settings.** Those of the CICIoT2023 phase 3 (`config/attacks_gotham.yaml`): FGSM, BIM, and PGD
  at eps 0.1, plus DeepFool.

What each view needed:

| View | Model | How it is attacked | What may move |
| --- | --- | --- | --- |
| A | LightGBM | ART on an MLP distilled from the LightGBM's own labels (agreement 99.96% to 100%), replayed on the LightGBM in raw units | the 21 flow statistics; the 4 protocol flags are frozen |
| B | Transformer, (32, 9) tokens | ART white-box, with `wrap()` taking an explicit input shape; eps swept over 0.1, 0.3, 0.5, 1.0 | direction, size bin, and (TCP only) flag bits of packets that exist; presence and padding frozen. A second reading rounds to valid tokens |
| C | relational GraphSAGE | the same L-inf FGSM and PGD written on the full graph, since ART wraps one-sample models | the 11 host features of test attack nodes; absence flags frozen. No DeepFool |

`scripts/31_gotham_art_rung45.py` rebuilds rungs 3, 4, and 5 as scripts 26 to 28 do. With no
attack, every run's confusion counts must equal the stored ones before anything is reported, and
all 12 runs pass.

Results, PGD, recall on attack windows, pooled, with the worst fold in brackets:

| Attacked (eps 0.1 each) | Rung 5 trained on it | Rung 3 | Rung 4 | Rung 5 |
| --- | --- | ---: | ---: | ---: |
| none | | 99.27% | 99.51% (98.00%) | 98.80% (95.12%) |
| A | yes | 99.23% | 99.49% (97.93%) | 98.70% (95.12%) |
| C | yes | 98.88% | 98.59% (95.49%) | 98.66% (95.12%) |
| B | no | 96.76% | 98.10% (96.06%) | 97.51% (89.92%) |
| AB | no | 96.30% | 96.23% (90.05%) | 97.39% (89.86%) |
| AC | no | 98.22% | 98.41% (94.96%) | 98.09% (95.12%) |
| BC | no | 93.12% | 95.81% (92.82%) | 95.96% (89.86%) |
| ABC | no | 91.30% | 91.80% (85.01%) | 94.45% (89.78%) |
| ABC, B at eps 0.3 | no | | 81.94% | 77.12% |
| ABC, B at eps 0.5 | no | | 80.89% | 63.23% |
| B alone at eps 0.5 | no | | 96.98% | 76.32% |

Findings.
- **The view models fall under attack on their own.** Under PGD:
  - LightGBM by transfer falls from 99.98% of attack flows to 56.5%, and to 18.4% under DeepFool,
    with residual detection from 13% to 93% across runs.
  - The GNN falls from 86.5% of attack windows to 56.2%.
  - The Transformer keeps 92.5% at eps 0.1, 43.0% at 0.3, and 25.4% at 0.5.
- **The probe overstated how fast rung 5 fails.** A view moved part of the way still resembles the
  faked patterns rung 5 was trained on, and at eps 0.1 rung 5 ties or beats rung 4 on every
  held-out pattern.
- **The probe's ordering returns once a view is driven far.** With view B at eps 0.3 or more,
  rung 5 drops to 76% to 87% on B alone while rung 4 stays near 97%. Under ABC, rung 4 leads by 5
  to 18 points. The fixed rule is the stable one across attack strengths, as §10.8 concluded.
- **The three-outcome rule works on real adversarial examples.**
  - Attacks on view A put 43.5% (PGD) and 72.7% (DeepFool) of attack windows in "suspected
    evasion", against 4.2% clean.
  - Attacks on view C lower the share, to 1.3%. That is expected, since the outcome is C flagging
    while A passes.
- **No attack raised false alarms.** Rung 4 goes from 3.22% to 3.08% under ABC.
- **C2 is the weak class.** Under ABC with PGD, rung 4 keeps 58.7% of C2 windows and rung 5 76.4%.
  BruteForce keeps 100%.

Limits.
- **Feature-space.** These are feature-space attacks: nothing makes the edited statistics, tokens,
  or host features consistent with one another or with a packet trace.
- **Not adaptive.** They do not target the fusion rule.
- **Eps on a log scale.** View A's eps is in a log-scaled space.
- **Transfer.** View A's results rest on a transfer whose strength varies sevenfold between runs.

The comparison that decides between the fixed and the learned rule still needs realizable attacks
(START-HERE §5.2). The scoring script takes any set of attacked view outputs, so those can be
scored the same way.
