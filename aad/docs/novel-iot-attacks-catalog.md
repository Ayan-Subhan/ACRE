# Candidate IoT-relevant / novel attacks for ACRE

Written 2026-10-20 (machine B). A working catalog, not a decision. The brief: the current pipeline
(reproduce AAD on CICIoT2023 → realizable, defense-aware adversary) risks reducing to
*error-correction of the base paper*. This lists attacks and use-cases that are **(a) IoT-relevant**
and **(b) under-studied in combination with a layered AAD-style detector**, each with what it would
take to implement **in this project**, and a verified source. We decide which to adopt later.

> **The honest framing first.** CICIoT2023 has **no traffic below IP** — no MQTT, CoAP, Zigbee,
> Z-Wave, BLE, Matter/Thread (see [`ciciot2023-label-quality.md`](ciciot2023-label-quality.md) §1).
> So "IoT relevance" can enter ACRE through exactly two doors:
> - **Axis A — new detection targets:** malicious *traffic classes* CICIoT2023 lacks. Every one
>   needs **data we do not have** (another public dataset, or a capture/testbed). This is a scope
>   increase, and its novelty is mostly in *coverage*, not in method.
> - **Axis B — adversarial / poisoning attacks on the detector itself:** techniques that operate on
>   attack traffic *already in CICIoT2023* to evade or corrupt the NIDS. These reuse the existing
>   ML + M4 adversary code, are implementable on CPU in feature space, and are where this project's
>   genuine, defensible novelty lives. M4 already started here.
>
> My recommendation (argued in §4) is that the thesis's novelty should be **Axis B on CICIoT2023,
> optionally validated on one Axis-A dataset with real IoT L7 attacks (CICIoMT2024 or an MQTT set)**,
> not a testbed build. The feasibility column makes the cost of each option explicit.

**Feasibility codes** (this project's constraints: single developer, CPU-only TF 2.13, feature-space
with an optional PCAP spot-check in M7, no live radio/testbed hardware):

- **F1** — implementable now, reusing existing code on CICIoT2023 (feature space).
- **F2** — implementable by porting the M1–M2 pipeline to an existing *public* dataset (moderate effort, no new capture).
- **F3** — needs a new packet capture or testbed we would have to build/run (large effort; radio protocols need hardware).

---

## 1. The 2024–2026 IoT threat landscape vs. what CICIoT2023 covers

Landscape items below are from vendor/industry reporting (secondary sources, dated) unless a paper
is cited; treat volumes as indicative, not peer-reviewed.

| current IoT threat | in CICIoT2023? | note |
| --- | --- | --- |
| Mirai-lineage volumetric floods (SYN/UDP/ACK/GRE/HTTP) | **yes** | the bulk of its labels; still the dominant family (Aisuru, a Mirai-derivative, peaked 29.7 Tbps on 31 Oct 2025 per Cloudflare) |
| TCP/UDP/ICMP floods, fragmentation | **yes** | 12 DDoS + 4 DoS classes |
| Recon scans (host/port/OS/vuln/ping) | **yes** | 5 Recon classes (nmap/fping/vulscan) |
| ARP / DNS spoofing (MITM) | **yes** | 2 Spoofing classes (ettercap) |
| Web-app attacks (SQLi, XSS, cmd inj., upload, browser hijack) | **yes** | 6 Web classes (DVWA/BeEF) over HTTP |
| Dictionary brute force (SSH / web) | **yes** | 1 class (hydra/nmap) |
| **DNS water-torture / random-subdomain flood** | **no** | Mirai's built-in `ATK_VEC_DNS`; DNS floods are now the #1 network-layer vector (Cloudflare H1 2026, 40.0% of Q2) — **A3** |
| **Reflection/amplification** (CLDAP, WS-Discovery, SSDP/UPnP, CoAP, NTP) | **no** | CLDAP +580% QoQ (Cloudflare H1 2026); CoAP amp ×34 (NETSCOUT 2019) — **A2/A4** |
| **Carpet-bombing / randomized-port UDP** | **no** | Aisuru hit ~15k–34k destination ports/s; subnet-wide (/24) — **A5** |
| **MQTT / CoAP application-layer attacks** (slow-DoS, connect/publish flood, malformed) | **no** | the core IoT-protocol gap — **A1** |
| **MQTT-based covert C2** | **no** | e.g. MQsTTang (ESET, 2023) — **A8** |
| **Residential-proxy / stealth botnet behaviour** | **no** | BadBox, Kimwolf (2025–2026) — low-rate, blends with benign — **A6** |
| **Zigbee / Z-Wave / BLE / Matter-Thread** radio-layer attacks | **no** | not capturable at IP; 38 such devices sat behind hubs — **A7** |
| **Adversarial evasion of the NIDS** (feature-/packet-space) | **partly (M4)** | the project's own contribution — **Axis B** |
| **Data-poisoning / backdoor of the NIDS** | **no** | **B5** |

---

## 2. Axis A — IoT-relevant attack classes CICIoT2023 lacks (detection targets)

Each needs data. I give the mechanism at a descriptive level, the IoT relevance, where the data
would come from, the novelty status, and feasibility.

### A1 — MQTT application-layer attacks (slow-DoS, connect/publish flood, malformed) · **F2**
- **What:** denial and abuse against MQTT brokers — low-rate slow-DoS that holds connections open
  (SlowITe/SlowTT), connect-flood and publish-flood exhaustion, and malformed-packet crashes.
- **IoT relevance:** highest of any item here. MQTT is the de-facto IoT messaging protocol;
  CICIoT2023 has none of it.
- **Data (no capture needed):** public labeled datasets exist — **MQTTset** (Vaccari et al., 2020),
  **MQTT-IoT-IDS2020** (Hindy et al., 2021), **MQTT_UAD** (Aveleira-Mata et al., 2025),
  **MQTTEEB-D** (Aqachtoul et al., 2025, real testbed), and the MQTT slice of **CICIoMT2024**
  (Dadkhah et al., 2024: *MQTT Malformed, DoS/DDoS Connect-Flood, DoS/DDoS Publish-Flood*).
- **Novelty:** MQTT IDS is well-trodden; what is *not* done is evaluating a **layered validator +
  discriminator + ensemble** against a **realizable, defense-aware** MQTT adversary. That is Axis B
  applied to MQTT — a real contribution.
- **Fit:** port M1–M2 to CICIoMT2024 or MQTTset (schema differs; new feature/rule set). Then the M4
  realism spec gains genuinely protocol-aware constraints (keep-alive, QoS, topic structure).

### A2 — CoAP reflection / amplification · **F2/F3**
- **What:** spoofed-source requests to CoAP endpoints that reply with larger messages (amplification
  factor ~34, NETSCOUT 2019; CVE-2019-9750 in IoTivity).
- **IoT relevance:** CoAP is the main constrained-device REST protocol (6LoWPAN/UDP). Directly IoT.
- **Data:** no ready labeled dataset found; would need a capture against a CoAP server (libcoap/
  aiocoap) — **F3**. If only the *feature-space* signature is needed, it resembles a UDP flood with
  distinctive sizes and could be synthesised, but that weakens the realism claim.
- **Novelty:** CoAP amplification is documented operationally but barely present in ML-NIDS datasets.
- **Fit:** marginal unless paired with the IoMT testbed track; flagged as out-of-scope-heavy.

### A3 — DNS water-torture / random-subdomain flood · **F2/F3**
- **What:** flood of queries for random non-existent subdomains of a victim domain, forcing
  authoritative-server work and NXDOMAIN storms. Built into Mirai (`ATK_VEC_DNS`, 12-char random
  labels per the public source).
- **IoT relevance:** a core Mirai-family vector; DNS floods are the single largest network-layer
  vector in 2026 (Cloudflare H1 2026). CICIoT2023 has DNS *spoofing* but not DNS *flood*.
- **Data:** not in CICIoT2023; present in some DNS-DDoS sets, or capture against a local resolver
  (**F3**), or feature-synthesise (**F2**, weaker).
- **Novelty:** moderate; the value is coverage of a top real-world vector the base dataset misses.

### A4 — Reflection/amplification family: WS-Discovery, SSDP/UPnP (CallStranger), CLDAP, middlebox-TCP · **F3**
- **What:** abuse of exposed UDP services (WS-Discovery :3702 on cameras/printers/DVRs; SSDP/UPnP;
  CLDAP) and **TCP reflection via non-compliant middleboxes** (Bock et al., USENIX Security 2021) to
  amplify spoofed traffic. CallStranger (CVE-2020-12695) additionally enables data exfiltration.
- **IoT relevance:** WS-Discovery and UPnP are endemic to consumer IoT (cameras, DVRs). High.
- **Data:** no labeled ML dataset found; needs capture (**F3**).
- **Novelty:** these are under-represented in ML-NIDS datasets generally; but the data cost is high.

### A5 — Carpet-bombing / randomized-destination UDP · **F1(partial)/F3**
- **What:** spread flood traffic across thousands of destination ports and a whole /24 rather than one
  IP (Aisuru: ~15k–34k dst ports/s, randomized TTL/source-port/checksum, 30–70 s bursts).
- **IoT relevance:** the current record-setting technique of the dominant IoT botnet family.
- **Data:** the *randomization* is largely in fields CICIoT2023 aggregates away; partially expressible
  as a **feature-space variant** of existing floods (**F1**) but faithfully only from a capture (**F3**).
- **Novelty:** modelling detector robustness to port/field randomization is interesting but data-bound.

### A6 — Residential-proxy / stealth-botnet traffic (BadBox, Kimwolf) · **F3**
- **What:** compromised consumer IoT (Android TV boxes, etc.) used as *low-rate* residential proxies
  / click-fraud nodes rather than floods; blends with benign (Kimwolf, >1.8M devices, 2025–2026).
- **IoT relevance:** a major 2025–2026 shift in how IoT devices are abused.
- **Data:** no suitable labeled flow dataset found; **F3** and hard — the whole point is that it looks
  benign, which is also why it is scientifically interesting.
- **Novelty:** high, but likely beyond a single FYP's data reach.

### A7 — Radio-layer IoT protocols: Zigbee / Z-Wave / BLE / Matter-Thread · **F3 (hardware)**
- **What:** attacks on the sub-IP IoT stack — Thread logical flaws and OpenThread fuzzing bugs
  (ThreadFuzzer, DCOSS-IoT 2026), Matter commissioning/identity attacks (Wang et al., NDSS SDIoTSec
  2024), RPL routing attacks (rank/blackhole; Mayzaud et al., 2016), BLE DoS (in CICIoMT2024).
- **IoT relevance:** maximal — this *is* the IoT-specific attack surface.
- **Data/feasibility:** **not an IP-NIDS problem** and not capturable the way ACRE works; needs radios
  and a testbed. This belongs to the **separate IoMT testbed track** (Cooja/GNS3), not to ACRE's ML
  pipeline. Listed for completeness and to mark the boundary.

### A8 — MQTT (or other IoT-protocol) covert C2 · **F2/F3**
- **What:** command-and-control tunnelled over an IoT protocol — e.g. MQsTTang (ESET, 2023) uses MQTT
  for C2 because it hides in IoT-normal traffic.
- **IoT relevance:** high and current; a detection problem distinct from floods (covert channel, not
  volume).
- **Data:** would need a capture or synthesis over an MQTT dataset (**F2/F3**).
- **Novelty:** covert-C2-over-MQTT detection is sparsely studied; good differentiator, moderate cost.

---

## 3. Axis B — adversarial / poisoning attacks on the detector (the novelty core)

These operate on attack traffic **already in CICIoT2023**, reuse the M4 machinery, and run on CPU.
This is where ACRE can claim method novelty rather than coverage.

### B1 — Realizable, problem-space-constrained evasion · **F1 (started in M4)**
- **What:** adversarial examples that respect feature dependencies and traffic semantics
  (Pierazzi et al., IEEE S&P 2020, problem-space formalism; Apruzzese et al., DTRAP 2021, realistic
  NIDS attacks; Hasan et al., Internet of Things 2026 — the base paper's own ref [7] — on the
  theory-vs-practice gap). M4's projection `P` + primitives `g` already do this in feature space.
- **Novelty here:** extend M4 from a *projection* to a validated **problem-space** attack (M7), and
  report the share of published ART attacks invalidated (M4 already reports 82–100%). Solid.

### B2 — Timing-only reshaping (TANTRA-style) · **F1/F2**
- **What:** evade by changing only *inter-packet timing* so attack flows mimic benign timing, leaving
  packet contents intact (Sharon et al., IEEE TIFS 2022: ~99.99% evasion vs 3 NIDS in their setup).
- **IoT/ACRE fit:** CICIoT2023's features are window-mean statistics, so timing maps onto
  `flow_duration`/`Rate`/`IAT`-like columns — directly expressible as a constrained θ in M4's
  primitive attacker. A **timing-only** primitive subset is a clean, citable ablation.
- **Novelty:** applying TANTRA's idea *through* the AAD validator+discriminator on IoT window features
  is not done; good, low-cost.

### B3 — Traffic-space / packet-mutation evasion (gray/black-box) · **F1/F3**
- **What:** mutate real traffic while preserving function, under gray/black-box knowledge (Han et al.,
  IEEE JSAC 2021, "Traffic Manipulator" vs Kitsune; >97% evasion in half their Kitsune cases).
- **ACRE fit:** M4's black-box (allow/stop) and grey-box (surrogate) attackers are the feature-space
  analogue; the packet-space version is an M7 extension.
- **Novelty:** moderate; mostly strengthens M4's realism claim.

### B4 — Adversarial-RL / generative packet-level evasion (PATG, Amoeba) · **F2/F3**
- **What:** learn evasive traffic with RL or GANs under protocol constraints — PATG (Yao et al.,
  IEEE IoT-J 2025) is a WGAN over reversible traffic vectorization, replay-verified, tested on
  **CICIoT23** among others; Amoeba (Liu et al., Proc. ACM Networking 2023) is adversarial-RL evasion.
- **ACRE fit:** a stronger attacker than PGD; could be an outside check on M4's PGD strength (M4's
  improvement list already asks for a comparison attacker). Higher implementation cost.
- **Novelty:** high as a *defense-aware* RL attacker vs AAD; PATG itself notes it never faced a
  defense-aware detector — ACRE closing that is a genuine gap-fill.

### B5 — Data-poisoning / backdoor of the NIDS or discriminator · **F1/F2**
- **What:** poison training data so a trigger pattern makes malicious traffic be classified benign
  (PCAP-Backdoor, Chathoth & Lee, arXiv 2501.15563, 2025: backdoor at ≤1% poisoning on CPS/IoT
  traffic; existing backdoor defenses struggle).
- **ACRE fit:** entirely new axis for this project and **directly implementable** — poison the M2
  training set and/or the M5 discriminator's adversarial training pool, measure clean accuracy vs
  attack-success-with-trigger, and test whether the validator/discriminator catch it.
- **Novelty:** high. A layered AAD detector has *never* been evaluated against training-time attacks;
  the base paper assumes a clean training set. Strong, self-contained, feasible.

### B6 — Adaptive attack tuned to the AAD discriminator (constraint-satisfying) · **F1 (this is M5)**
- **What:** an attacker that optimizes to satisfy the exact constraint/rule set the defender enforces
  — the documented bypass of constraint-violation detectors like NIDS-CBAD (Kumar et al., 2025),
  which Hasan et al. (2026) call out as unaddressed. ACRE's M5 (discriminator-aware attack via a
  distilled surrogate) is precisely this.
- **Novelty:** this is the plan's intended core contribution; the literature explicitly flags it as a
  gap. Keep it central.

### B7 — Transferability / query-efficient black-box · **F1 (extend M4)**
- **What:** improve M4's black-box beyond random search (boundary-following, CMA-ES over θ) and report
  a query-budget curve; measure cross-model transfer.
- **Novelty:** incremental; strengthens rigour.

---

## 4. Shortlist — what is both IoT-relevant and genuinely novel, and fits here

Ranked by (novelty × feasibility), honest about cost:

1. **B5 data-poisoning / backdoor of the layered AAD detector (F1/F2).** New axis, directly
   implementable on CICIoT2023, no new data, and no prior work evaluates AAD-style layered detection
   against training-time attacks. Highest novelty-per-effort.
2. **B6 discriminator-aware adaptive attack (F1).** Already the planned M5; the literature names it as
   the open gap. Central, keep.
3. **B2 timing-only reshaping as an M4 primitive subset (F1).** Cheap, citable (TANTRA), sharpens the
   realism story.
4. **A1 MQTT attacks on a second dataset (F2).** The one Axis-A move that buys real IoT-protocol
   relevance without a testbed — port M1–M2 to CICIoMT2024 or MQTTset and run the M4 adversary with
   protocol-aware constraints. Medium effort, high relevance; good as the "IoT validation" chapter.
5. **B4 defense-aware RL/generative attacker (F2/F3).** Strongest attacker and a clean gap (PATG never
   faced a defense-aware detector), but the costliest; a stretch goal.

Everything else (A2–A8, B3, B7) is either data-bound beyond a single FYP (needs capture/testbed) or
incremental. A7 (radio protocols) belongs to the separate IoMT testbed track, not ACRE.

**What this does for the novelty problem.** Adopting B5 + B6 (+ B2) makes the thesis "a layered
IoT NIDS evaluated against *realizable, defense-aware, and training-time* adversaries," which is more
than error-correcting the base paper: it adds an attack class (poisoning) the base paper never
considered and an adaptive attacker the whole sub-field flags as unaddressed. A1 adds IoT-protocol
breadth if a second chapter is wanted.

---

## 5. References (verified via OpenAlex/DOI unless marked)

Peer-reviewed / archival:
- Neto et al., *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment*, Sensors 23(13):5941, 2023. doi:10.3390/s23135941
- Pierazzi, Pendlebury, Cortellazzi, Cavallaro, *Intriguing Properties of Adversarial ML Attacks in the Problem Space*, IEEE S&P 2020. doi:10.1109/sp40000.2020.00073
- Apruzzese et al., *Modeling Realistic Adversarial Attacks against Network Intrusion Detection Systems*, DTRAP 2021. doi:10.1145/3469659
- Hasan, Islam, Mamun, Islam, Gao, *Adversarial attacks against NIDS: Bridging the gap between theoretical vulnerabilities and practical constraints*, Internet of Things, 2026. doi:10.1016/j.iot.2026.101997
- Sharon, Berend, Liu, Shabtai, Elovici, *TANTRA: Timing-Based Adversarial Network Traffic Reshaping Attack*, IEEE TIFS 2022. doi:10.1109/tifs.2022.3201377
- Han et al., *Evaluating and Improving Adversarial Robustness of ML-Based Network Intrusion Detectors*, IEEE JSAC 39(8), 2021. doi:10.1109/jsac.2021.3087242
- Yao, Peng, Li, Shen, *Modeling Realistic Adversarial Traffic Against DL-Based IDS in Industrial IoT*, IEEE IoT-J, 2025. doi:10.1109/jiot.2025.3568503
- Liu, Diallo, Patras, *Amoeba: Circumventing ML-supported Network Censorship via Adversarial RL*, Proc. ACM Networking, 2023. doi:10.1145/3629131
- Mirsky, Doitshman, Elovici, Shabtai, *Kitsune: An Ensemble of Autoencoders for Online NIDS*, NDSS 2018. doi:10.14722/ndss.2018.23204
- Vaccari, Aiello, Cambiaso, *SlowITe, a Novel Denial of Service Attack Affecting MQTT*, Sensors 20(10):2932, 2020. doi:10.3390/s20102932
- Vaccari, Aiello, Cambiaso, *SlowTT: A Slow DoS against IoT Networks*, Information 11(9):452, 2020. doi:10.3390/info11090452
- Vaccari et al., *MQTTset, a New Dataset for ML Techniques on MQTT*, Sensors 20(22):6578, 2020. doi:10.3390/s20226578
- Hindy et al., *Machine Learning Based IoT IDS: An MQTT Case Study (MQTT-IoT-IDS2020)*, LNNS, 2021. doi:10.1007/978-3-030-64758-2_6
- Aveleira-Mata et al., *MQTT_UAD: MQTT Under Attack Dataset*, Data in Brief, 2025. doi:10.1016/j.dib.2025.112167
- Aqachtoul et al., *MQTTEEB-D: A Real-World IoT Cybersecurity Dataset …*, Data in Brief, 2025. doi:10.1016/j.dib.2025.111897
- Dadkhah et al., *CICIoMT2024: A benchmark dataset for multi-protocol security assessment in IoMT*, Internet of Things, 2024. doi:10.1016/j.iot.2024.101351
- Ferrag et al., *Edge-IIoTset: … Cyber Security Dataset of IoT and IIoT Applications*, IEEE Access 10:40281, 2022. doi:10.1109/access.2022.3165809
- Koroniotis, Moustafa, Sitnikova, Turnbull, *Bot-IoT dataset*, FGCS, 2019. doi:10.1016/j.future.2019.05.041
- García, Parmisano, Erquiaga, *IoT-23 labeled dataset*, Zenodo, 2020. doi:10.5281/zenodo.4743745
- Antonakakis et al., *Understanding the Mirai Botnet*, USENIX Security 2017.
- Bock, Alaraj, Fax, Hurley, Wustrow, Levin, *Weaponizing Middleboxes for TCP Reflected Amplification*, USENIX Security 2021.
- Kumar, Kumar, Singh, *NIDS-CBAD: Detecting adversarial attacks … using domain constraints*, Int. J. Mach. Learn. Cybern. 16, 2025.
- Wang, Liu, Fang, Jin, Liu, Xing, *WIP: Security Vulnerabilities and Attack Scenarios in Smart Home with Matter*, NDSS SDIoTSec 2024. doi:10.14722/sdiotsec.2024.23048
- Siroš, Heirwegh, Singelée, Preneel, *ThreadFuzzer: A Fuzzing Framework for the Thread Protocol*, DCOSS-IoT 2026.
- Mayzaud, Badonnel, Chrisment, *A Taxonomy of Attacks in RPL-based IoT*, Int. J. Netw. Secur., 2016.
- Ramkumar et al., *Diagnosing Unknown Attacks in Smart Homes Using Abductive Reasoning*, arXiv:2412.10738, 2024. (preprint)
- Chathoth, Lee, *PCAP-Backdoor: Backdoor Poisoning Generator for Network Traffic in CPS/IoT*, arXiv:2501.15563, 2025. (preprint)

Industry / vendor reporting (secondary, dated — use for landscape framing only, verify before citing as fact):
- Cloudflare DDoS Threat Report H1 2026 (DNS floods 40.0% of Q2 network-layer; CLDAP +580% QoQ; 935 attacks >1 Tbps).
- Cloudflare, *Aisuru botnet* threat report (29.7 Tbps, 31 Oct 2025; carpet-bomb UDP; ~15k–34k dst ports/s).
- NETSCOUT ASERT, *CoAP attacks in the wild*, 2019 (amp factor ~34). CVE-2019-9750 (IoTivity).
- Tenable / CERT-CC, CallStranger, CVE-2020-12695 (UPnP SUBSCRIBE; exfiltration + reflected DDoS).
- A10/Akamai, WS-Discovery amplification, 2019 (UDP :3702; cameras/DVRs/printers).
- ESET, *MQsTTang* (Mustang Panda MQTT C2), 2023.
- Unit 42 / XLab, *Kimwolf* botnet (residential proxy, 2025–2026); *Mirai-Source-Code* attack vectors (`ATK_VEC_DNS` water torture) — public GitHub mirror.

*Preprints and vendor items are marked; everything else was confirmed by DOI. Nothing here is cited
from memory.*
