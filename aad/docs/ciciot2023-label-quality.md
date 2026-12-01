# CICIoT2023 — traffic types, IoT relevance, and label quality

Written 2026-10-20 (machine B). This document answers two questions that bear on the FYP's
novelty claim and on how the M2 and M4 numbers should be read:

1. **What traffic is actually in CICIoT2023, and how much of it is IoT-specific?**
2. **How good are the labels, and does label noise inflate (or deflate) our results?**

Both are measured on the 36-feature processed sample (`data/processed/`, the M1 pipeline) and
on CIC's own paper and extractor, with one external study. Where a claim is inferred rather than
measured, it says so.

> **In four sentences.** CICIoT2023 is an **IP-layer** dataset: its 36 usable features are
> TCP/UDP/ICMP/ARP byte-and-flag statistics and seven L7 indicators (HTTP, HTTPS, DNS, SSH), and
> **no IoT application protocol** (MQTT, CoAP, Zigbee, Z-Wave, Matter/Thread) is represented, even
> though the testbed had 105 devices — the 38 Zigbee/Z-Wave devices sat behind hubs and never
> reached the packet capture. An external study (Ramkumar et al., 2024) found the dataset's raw
> per-attack PCAPs mix benign packets from non-targeted devices with attack packets, and that the
> paper's "every attack against every device" description is wrong. We tested whether that
> contamination survives into our processed CSV sample and it largely does not: attack rows are
> **0% byte-identical** to benign windows and **≤ 3.7% near-benign**, and the 199k conflicting-label
> vectors sit almost entirely in the TCP-flood family, not the stealthy categories. So the M2
> recall gap on stealthy categories is **genuine class difficulty, not benign contamination**, and
> M4's evasion denominator (rows all three models detect) filters whatever label noise remains.

---

## 1. Traffic types and IoT relevance

### 1.1 What the protocol indicators show

Per-class mean of the protocol-indicator columns on the training split (share of rows, %):

| class | HTTP | HTTPS | DNS | SSH | TCP | UDP | ARP | ICMP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BenignTraffic | 3.9 | 70.7 | 0.2 | 0.0 | 86.0 | 6.8 | 0.0 | 0.0 |
| DDoS-ICMP_Flood | 0.0 | 0.2 | 0.0 | 0.0 | 0.3 | 0.1 | 0.0 | 99.5 |
| DDoS-UDP_Flood | 0.0 | 0.1 | 0.0 | 0.0 | 0.1 | 99.9 | 0.0 | 0.0 |
| DDoS-SYN_Flood | 11.1 | 5.3 | 0.0 | 0.0 | 99.9 | 0.1 | 0.0 | 0.0 |
| DoS-HTTP_Flood | 58.1 | 2.2 | 0.0 | 0.0 | 99.8 | 0.1 | 0.0 | 0.0 |
| Mirai-udpplain | 0.0 | 0.2 | 0.0 | 0.0 | 0.3 | 99.5 | 0.0 | 0.0 |
| Recon-PortScan | 1.6 | 25.5 | 0.2 | 0.0 | 84.0 | 7.7 | 0.1 | 0.0 |
| DNS_Spoofing | 17.2 | 27.2 | 0.2 | 0.0 | 55.1 | 36.0 | 0.4 | 0.0 |
| MITM-ArpSpoofing | 0.1 | 66.6 | 0.2 | 0.0 | 70.7 | 23.6 | 0.1 | 0.0 |
| CommandInjection | 24.0 | 25.0 | 0.7 | 0.0 | 63.8 | 14.2 | 0.0 | 0.0 |
| DictionaryBruteForce | 0.8 | 32.7 | 0.1 | **14.9** | 73.9 | 11.7 | 0.1 | 0.0 |

(Full 34-class table reproducible from `data/processed/train.npz`; `IPv` and `LLC` are ~100% for
every class and carry no class signal.)

**Reading it.**

- **Everything is IP.** The transport mix is TCP / UDP / ICMP / ARP. The only application-layer
  indicators are HTTP, HTTPS, DNS and SSH. `Telnet`, `SMTP`, `IRC`, `DHCP` existed as columns but
  M1 dropped them as near-constant (< 100 non-mode train rows), so they carry nothing.
- **No IoT-specific application protocol is present at all.** There is no MQTT, CoAP, AMQP, Modbus,
  DDS, Zigbee, Z-Wave, BLE or Matter/Thread column, and nothing in the byte statistics recovers one.
  The attacks are generic network attacks (floods, scans, ARP/DNS spoofing, web-app attacks against
  HTTP, an SSH/▸web brute force) that would look the same on any IP network.
- **SSH appears essentially only in `DictionaryBruteForce`** (14.9% of its rows vs ≤ 0.1%
  elsewhere), consistent with CIC running the brute force with `hydra`/`nmap` against SSH and web
  logins. HTTPS is high almost everywhere because it is the dominant benign service and the capture
  is one shared network.

### 1.2 Why there is no IoT L7 traffic, despite 105 devices

CIC's paper (Neto et al., *Sensors* 23(13):5941, 2023) describes a 105-device testbed, but states
that **67 devices were directly involved in the attacks and the other 38 Zigbee and Z-Wave devices
were connected to five hubs**. Zigbee and Z-Wave are sub-GHz radio protocols; that traffic never
appears on the Ethernet/Wi-Fi tap, so only each hub's **IP uplink** is captured. The extractor
(DPKT over the PCAPs) produces IP/transport features only. Net effect: CICIoT2023 is an IoT
*testbed* but an *IP-traffic* dataset. This is a documentable limitation for the "IoT relevance"
part of the FYP, not a defect in our pipeline.

**Consequence for the novelty argument.** Anything we claim as an IoT-specific contribution cannot
come from the protocol content of CICIoT2023, because there is none below IP. Novelty has to come
from (a) the adversary/realism side (M4+), or (b) bringing in an IoT-application-protocol attack
surface that CICIoT2023 does not cover (MQTT/CoAP). The companion catalog
[`novel-iot-attacks-catalog.md`](novel-iot-attacks-catalog.md) lists candidate attacks for (b).

---

## 2. Label quality

### 2.1 External evidence: the raw PCAPs mix benign and attack traffic

Ramkumar, Cai, McCarthy, Doherty, Nuseibeh & Pasquale, *Diagnosing Unknown Attacks in Smart Homes
Using Abductive Reasoning* (arXiv:2412.10738, 14 Dec 2024; cs.CR preprint — verified title/authors,
not yet peer-reviewed) used CICIoT2023 and report, verbatim:

> "While the CICIoT2023 paper describes all attacks being performed against all devices, we found
> that to be incorrect … the original files consisted of a mix of benign packets for devices not
> being attacked with attack packets specific to each device."

They state they contacted the dataset authors for the real device→attack mapping and **regenerated
the CSVs from the original PCAPs** before they could get usable separation. This is the strongest
published label-quality concern about CICIoT2023 that I could verify. It is about the *raw
per-attack PCAP files* and *per-device attribution*, not about the merged, windowed CSV we train on.

### 2.2 How such contamination would show up in our data

We train on the Kaggle-merged, already-windowed, already-labeled `ciciot23.csv`. If an attack
file's benign packets (from non-targeted devices) were extracted into attack-labeled windows, those
windows would be **benign traffic wearing an attack label** — i.e. attack-labeled rows that are
identical or very close to real benign rows. Two measures catch that, both computed on the test
split against all 1.26M benign windows (train+test):

- **benign-identical %** — share of a class's rows byte-identical (float32, rounded to 4 dp) to some
  benign window;
- **near-benign %** — share whose nearest benign window is within L2 < 0.05 in the 36-dim scaled
  space (a benign sample of 20,000).

### 2.3 Measurements

| class | n(test) | =benign% | near-benign% | OR-recall% | detected-by-all-3% |
| --- | ---: | ---: | ---: | ---: | ---: |
| DDoS/DoS/Mirai floods (18 classes) | — | 0.0 | 0.0 | ~100 | 98–99.9 |
| DDoS-SlowLoris | 3514 | 0.0 | 0.0 | 99.9 | 71.7 |
| VulnerabilityScan | 5608 | 0.0 | 0.0 | 99.8 | 76.4 |
| Recon-HostDiscovery | 9000 | 0.0 | 0.4 | 89.2 | 76.8 |
| Recon-PortScan | 9000 | 0.0 | 0.7 | 74.4 | 59.1 |
| Recon-OSScan | 9000 | 0.0 | 1.3 | 53.8 | 41.7 |
| Recon-PingSweep | 338 | 0.0 | 0.0 | 51.5 | 36.7 |
| DNS_Spoofing | 9000 | 0.0 | 3.7 | 68.6 | 54.1 |
| MITM-ArpSpoofing | 9000 | 0.0 | 0.4 | 81.0 | 71.1 |
| Backdoor_Malware | 482 | 0.0 | 0.0 | 82.2 | 58.9 |
| BrowserHijacking | 879 | 0.0 | 2.6 | 68.0 | 41.4 |
| CommandInjection | 812 | 0.0 | 0.0 | 80.3 | 55.7 |
| SqlInjection | 786 | 0.0 | 0.1 | 79.5 | 59.0 |
| Uploading_Attack | 187 | 0.0 | 0.0 | 73.8 | 49.7 |
| XSS | 577 | 0.0 | 0.2 | 77.8 | 50.8 |
| DictionaryBruteForce | 1960 | 0.0 | 0.7 | 72.0 | 47.2 |

(OR-recall = share flagged by MLP ∨ CNN ∨ LSTM at the 2%-FPR thresholds; the last column is the
share flagged by **all three**, which is M4's source population — see §4.)

**Conflicting-label vectors** (one feature vector appearing under more than one label, from
`class_stats.csv`) total 99,627 distinct vectors file-wide, and they are concentrated in the
**TCP-flood family**: DDoS-SYN_Flood 29,861, DoS-SYN_Flood 20,325, DDoS-SynonymousIP 19,829,
DDoS-TCP / DoS-TCP 14,802 each. The stealthy categories have **0–2** each. These are therefore
*attack↔attack* collisions (SYN vs TCP vs SynonymousIP floods produce the same 100-packet window
statistics), not *attack↔benign* contamination.

### 2.4 Verdict

- **Benign contamination does not survive into our processed sample in any material amount.** No
  attack class is byte-identical to benign (0%), and the largest near-benign share is 3.7%
  (DNS_Spoofing), with the stealthy categories at 0–3.7%. If the Ramkumar contamination were large
  in the merged CSV, these would be much higher.
  - *Why the merged CSV looks cleaner than the raw PCAPs:* M1 deduplicates across the whole file at
    float32 before sampling and keeps all benign whole, so any benign window that genuinely carried
    an attack label would surface as a conflicting vector — and those land in the flood family, not
    the stealthy classes. The merged/windowed CSV is a layer removed from the per-file packet mixing
    Ramkumar describe.
- **The stealthy-category recall gap is real.** Recon-OSScan at 53.8%, DNS_Spoofing at 68.6%, the
  Web classes at 68–82% are not benign rows in disguise — they are genuinely hard to separate from
  benign *and from each other* with these 36 window-mean features. This matches the M2 finding that
  a Random Forest also tops out ~95% and that per-category weighting trades FPR for recall.
- **One caveat stands.** We have *not* independently verified the device→attack mapping, and we do
  not re-extract from PCAPs until M7. The conflicting-label floods and the Ramkumar finding both say
  that *per-flow, per-device* attribution in CICIoT2023 is not trustworthy. Our work only ever uses
  the **binary** and **category** labels on windowed rows, never per-device attribution, so this does
  not reach the M2/M4 results — but it does bound any claim we make about individual flows.

---

## 3. Effect on the M2 numbers

- The M2 report's weak categories (Recon, Spoofing, Web, BruteForce at ~63–75% balanced recall) are
  **not an artefact of mislabeled benign traffic**. §2.3 rules that out. They reflect genuine
  overlap in the 36-feature window-mean space, which is why neither the three networks nor the RF
  reference clear ~95% and why per-category weighting only moves recall by starving benign (FPR → 9.6%).
- The **100-packet window** remains the real confound for the easy classes: every flood and
  `VulnerabilityScan` is captured with a 100-packet window that benign traffic never has, so their
  ~100% / 99.8% recall is partly a window-size tell, not purely attack behaviour. This was already
  the reason M4 splits results into 10-packet vs 100-packet populations; the label-quality check does
  not change it, but it belongs in the same caveat.
- **No change to any M2 artefact is warranted.** This is a reading note on `docs/m2-baselines.md`,
  not a re-run.

## 4. Effect on the M4 numbers

- **M4's evasion denominator already filters label noise.** Every M4 attack perturbs only rows that
  **all three models detect** at their thresholds (the "detected-by-all-3" column, 41–77% for the
  stealthy classes). A benign-looking or mislabeled row is, almost by definition, not detected by all
  three, so it never enters the denominator. Evasion is therefore measured on a *cleanly malicious*
  subset, and residual label noise cannot inflate the headline evasion rates. This is a point in the
  thesis's favour and should be stated when the M4 numbers are presented.
- **The churn lever is unaffected.** M4's finding (90–98% of spec-C wins shorten connections, which
  moves the per-connection running totals `flow_duration`/`Header_Length`/`*_count`) is about
  attacker control of real features, independent of label quality.
- **M7 is where this matters.** The packet-level spot-check re-extracts features from PCAPs. If it
  uses CICIoT2023's own per-attack PCAPs, it inherits the benign-packet mixing Ramkumar describe, so
  M7 must filter by the real device→attack mapping (obtainable from the authors, per Ramkumar) or
  by flow direction before trusting re-extracted rows. Flag added to the M7 hand-over.

## 5. What this means for the project

1. **The IoT-relevance claim cannot rest on CICIoT2023's protocol content** — there is none below
   IP. State CICIoT2023 honestly as an IoT-testbed capture of IP traffic, and locate novelty in the
   adversary (M4+) and, optionally, in an IoT-application-protocol attack surface it does not cover.
2. **Our labels are good enough for binary/category detection**, which is all M2–M8 use; the known
   CICIoT2023 label problems are at the per-flow/per-device level we never rely on.
3. **M4 is robust to the label concern by construction** (the all-three-detect denominator); say so.
4. Candidate attacks that would add genuine IoT relevance are catalogued in
   [`novel-iot-attacks-catalog.md`](novel-iot-attacks-catalog.md).

### Reproducing §1–§2

```powershell
# protocol shares per class, benign-identical / near-benign, OR-recall, detect-by-all-3
..\.venv\Scripts\python.exe <the scratch script in the session log; reads data/processed/*.npz
#   and artifacts/models/*_test_probs.npz + thresholds.json>
```

The computation reads only `data/processed/{train,test}.npz`, the saved test probabilities in
`artifacts/models/`, and `artifacts/models/thresholds.json`; it trains nothing.
