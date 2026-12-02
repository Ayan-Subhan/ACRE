# Plan: realizable attacks that reach verified evasion of the Gotham ladder

*Written Nov 27, 2026, while tier 2 (script 35, v2) finishes. Status: proposed, nothing below is built yet.*

## 0. What "guaranteed evasion" can and cannot mean

No attack can be guaranteed to evade a detector it has never seen, so this plan does not promise that.
What a white-box attacker *can* guarantee is narrower and checkable:

- **Verified evasion.** The ladder is deterministic: the same packets give the same views, the same
  scores, and the same verdicts. Tier 2 already has an exact oracle: apply the edits to the real
  packets, re-extract, score with the saved models, and judge with the clean-fitted rules
  (`Attack.sync`). If an edit set leaves **zero alerting windows** for an attack under that oracle,
  the attack evades that detector on that capture, with certainty. The goal is to find such an edit
  set and to *only ever report or send edits the oracle has verified*.
- **What stays uncertain, and is reported separately:**
  1. **Other models.** The same edits against the other seeds' models (7, 2026), which the attacker
     would not know. This is transfer.
  2. **Execution.** The edits replayed as real traffic in the Gotham testbed, which needs the KVM host
     (open item in §13 of the literature review).
  3. **Retraining.** A defender who retrains on the edited traffic; the continual stage of §12.

So the deliverable is: per attack, either a verified zero-alert edit set with its cost, or a proof-like
argument that no edit inside the threat model can silence a given window, plus the transfer and
execution results.

## 1. Where the attacks stand (tier 2 v2, Nov 27)

These are the best edits so far for the closest attack, mirai-dos C2. "Views over threshold" is per
alerting window, at rung 4's per-model cut-off (α/3).

| Attack, run | Alerting | Views over threshold in those windows | Largest Transformer margins (logits) |
|---|---|---|---|
| fold 0, rung 5, sweep start | 8 | B in 8, A and C in 1 | 18.55 ×4, 4.5, 2.3, 1.0 ×2 |
| fold 0, rung 4, sweep start | 10 | B in 8, A and C in 1, C in 1 | the same |
| fold 1, rung 5, sweep start | 10 | C in 19, A and B in 5, B in 4 | 30.4, 16–16.5 ×4, 1.1 ×3 |
| fold 2, rung 4, sweep start | 11 | B in 4, A and B in 5, C in 1 | 17.2, 16.7, 14.6, 10.4, 9.6, 8.4, 1.6 ×3 |

The rung 5 rows count windows where some model is above α/3. Rung 5 itself alerts on its fused score,
so its alert count can be lower than that count.

What this shows:

- **View A (LightGBM) is solved.** Slowing alone took it to zero inside rung 4 on folds 0 and 1, and
  to zero as a stand-alone detector on fold 1.
- **View B (the Transformer) is the floor.** It reads, for the first 32 packets of a flow, each
  packet's direction, size bin, and flag bits, and nothing about timing (scripts/26 `encode_cut`).
  - Pacing can change its score only by changing where a window cuts the sequence. That is why all
    tier 2 runs stall at the same few windows.
  - The identical 18.55 margins on fold 0 mean the same token sequence recurs, most likely the start
    of each C2 connection.
  - Pace-only runs (folds 1 and 2) could not touch B at all, by construction.
- **View C (the GNN) is the second floor,** on fold 1 especially.
  - Its strongest C2 features are the regularity of the gaps between packets (`ipt_cv`, AUC 0.84 on its
    own) and fan-out.
  - Per-minute slowing scales every gap in a minute by the same factor, so it leaves both unchanged.
- **Floods are out of reach in this threat model.** A DDoS may be slowed at most 2×, and all three
  models flag nearly every window. mirai-dos DDoS is not a target of this plan below level L3 (§4).

## 1a. Results of steps 1 and 2 on fold 0 mirai-dos C2 (Nov 27)

These come from `scripts/36_gotham_b_trace.py`, run at tier 2's best edit (8 windows alerting at
rung 5). The report is `artifacts/reports/gotham_b_trace_fold0_seed42_mirai-dos_C2_split0_rung5_sweep.md`,
and the exhaustive check is the scratch script `b_exhaustive.py`. Both use seed 42's Transformer.

**What the Transformer flags.** All 8 windows where the Transformer is over its threshold trace to one
TCP connection, from the bot (192.168.20.10) to the C2 server (192.168.33.10). Both ends are attacker
hosts, so every packet in it is the attacker's.

- **The pattern:** a handshake, then small data packets (PSH) in both directions, each followed by a
  bare ACK. Every packet is 64 bytes or less (size bin 0).
- **The score:** the Transformer scores the connection at exactly 1.0, at every cut from 2 tokens to 16.
- **The windows:** the view B window score is the *mean* over the window's flow rows. The C2 server's
  windows hold this one flow and nothing else, so they score 1.0. The bot's windows hold 2–6 flows and
  score 0.17–0.5. The threshold is 0.069.

**What the attacker can do about it, under the agreed threat model (L0 and L1).** It can pad the four
data packets (bins 0–8) and set PSH. Every combination was scored by the real Transformer:

| Cut (tokens seen) | Combinations | Lowest score | With the bare ACKs blanked (diagnosis, not allowed) |
|---|---|---|---|
| 7 | 81 | 0.810 | 0.000003 |
| 12 | 6,561 | 0.998 | 0.000000 |
| 14 | 6,561 | 0.996 | 0.000000 |
| 16 | 6,561 | 0.997 | 0.000000 |
| 2–4 (the handshake alone) | – | 1.000 | – |
| A one-message connection (handshake, data, FIN), cuts 4–7 | 9 | 1.000 | – |

**Conclusion: a certificate, not an evasion.** Within L0 and L1, this attack cannot evade rung 4 or
rung 5 on seed 42's models.

- **No allowed edit lowers the C2 connection's score below 0.81,** at any cut a window sees. The C2
  server's windows contain only this flow, so their view B score stays at least 0.81. That is 12 times
  the threshold.
- **Splitting does not help.** A fresh connection's handshake alone already scores 1.0.
- **Correction (same day): it is not the bare ACKs.** Blanking the ACKs took the score to zero, but
  only because a blanked token is an all-zero token the model never saw in training. Removing the
  ACKs properly leaves the score at 1.0 at every cut, with any padding. That test is the "own-stack
  control" one below. What the Transformer flags is the shape of a short, small-packet TCP
  connection: even the handshake alone scores 1.0. No change to that connection's own packets gets it
  under the threshold.

**What this means for the plan:**

- **Steps 3–5** (combining the edits, jitter, and window-by-window search) cannot change this result on
  fold 0 without cover. Jitter targets the GNN, not the Transformer (with cover, step 5 finished the
  rung 4 evasion: see "Step 5" below). They still matter for folds where the GNN is the
  floor (fold 1).
- **The only ways left are beyond L1.** Both need a separate label:
  - **Own-stack control (proposed L2b): tested, does not work.** Both ends of the C2 connection are
    the attacker's hosts, so it could fold its ACKs into its data (delayed or piggybacked ACKs). Three
    versions were rebuilt without bare ACKs:
    - four messages one way;
    - each message answered;
    - the handshake's own third ACK kept.

    All three still score 1.0 at every cut (2–8 tokens), with every padding of the data packets. The
    test is the scratch script `b_ack_cover.py`.
  - **Cover traffic (L3).** The window score is a mean over flows, so benign-looking flows from the C2
    server diluting the one C2 flow would lower it. A flow scoring 1.0 needs at least 14 flows scoring
    near 0 beside it (1/15 < 0.069) in every window of the C2 server. For the bot's windows, which
    already hold 2–6 flows, about 8–12 more are needed. The added flows also change views A and C, so
    the combination must be checked with the oracle.
    - **Token-level check.** On 15,310 benign flow rows of fold 0's test devices, seed 42's
      Transformer gives a median of 2×10⁻⁸; 1.2% score over the threshold. Drawing cover rows from that
      distribution puts a window holding the C2 row (score 1.0) under the threshold in 0% of draws with
      10 cover rows, 84% with 14, 95% with 20, and 99% with 30.
    - **Packet-level check against the oracle:** `scripts/37_gotham_cover.py` adds DNS exchanges
      (62-byte query, 78-byte reply, to the capture's resolver) from each C2 endpoint in every minute it
      sends C2. It reports the attack's alerts and the benign windows' alerts.
    - **Results on fold 0 mirai-dos C2, seed 42,** on top of tier 2's best edit. Reports:
      `artifacts/reports/gotham_cover_*_0-20-30.md` and `_60-120.md`. "Strict" is rung 4's
      per-model cut-off (α/3); "loose" is the model's own cut-off (α).

      | DNS cover per minute (packets added) | Rung 3 | Rung 4 | Rung 5 | Transformer strict / loose | GNN strict / loose | Resolver windows alerting (rung 4) | Benign alerts (rung 4) |
      |---|---|---|---|---|---|---|---|
      | 0 | 11 | 11 | 8 | 8 / 8 | 3 / 89 | 2 | 310 |
      | 20 (11,080) | 11 | **3** | 8 | **0** / 8 | 3 / 155 | 2 | 311 |
      | 30 (16,620) | 11 | **3** | 8 | 0 / 8 | 3 / 162 | 2 | 311 |
      | 60 (33,240) | 11 | 5 | 8 | 0 / 8 | 5 / 186 | **75** | 384 |
      | 120 (66,480) | 157 | **151** | 8 | 0 / 8 | **151** / 188 | 75 | 385 |

    - **What the results mean:**
      - **Rung 4:** about 20 exchanges a minute silence the Transformer and LightGBM inside rung 4,
        leaving only the GNN's 3 windows. Nothing else gives it away: the resolver's windows alert as
        before, and the fold's benign alerts go from 310 to 311. This is the closest any realizable
        attack has come to evading rung 4.
      - **Too much cover backfires.** At 60 a minute the resolver's windows start alerting (75), and
        at 120 the GNN flags the attack's own windows (151): a burst of DNS from one host is itself
        anomalous.
      - **Rung 5 does not move at any level.** The Transformer's window mean falls under its strict
        cut-off but stays over its own, far lower cut-off. Benign windows score near 10⁻⁸, so the
        p-value that rung 5 combines stays extreme. Diluting a 1.0 row to that level would take on the
        order of 10⁵ cover rows per window. **Rung 5 is robust to cover traffic;** its learned rule on
        p-values is what holds.
      - **What is left for rung 4 is the GNN's 3 windows.** Those are the target of step 5 (timing
        jitter, then window-by-window search), now with about 20 cover exchanges a minute as the
        starting point.
  - **Step 5 on the GNN's 3 windows (Nov 27): rung 4 evaded, verified.**
    - **Diagnosis** (scratch script `gnn_diag.py`): the three windows are C2 heartbeats sent while the
      bot floods:
      - bot 192.168.20.10 at minute …789: one ACK the minute after a flood minute;
      - C2 server 192.168.33.10 at …794 and …799: 1–2 packets during flood minutes.

      They score high because of their graph neighbours, not their own features. Cutting the
      `prev` edge from the bot's flood minute drops the first from 0.998 to 0.004. Cutting the
      `talk` edge to the bot's flood window drops the other two to about 0.24. The cover is not the
      cause: all three alert without it.
    - **The edit (timing only, L1): hold C2 while flooding.** `hold_c2` in `scripts/37_gotham_cover.py`
      (`--hold 1`) takes a C2 packet whose minute has an endpoint flooding in that minute or the one
      before. From that packet on, every packet of its connection is delayed to 1 s into the first
      minute with no such flood. One offset is kept per connection and only ever grows, so:
      - each connection keeps its order;
      - every gap inside a burst is kept;
      - nothing is sent earlier, added or removed;
      - `check()` passes.

      On fold 0, 342 packets are delayed, by at most 675 s. C2 windows go from 275 to 297 because
      the held bursts land in new minutes.
    - **Results on fold 0 mirai-dos C2, seed 42,** on top of tier 2's best edit. Report:
      `artifacts/reports/gotham_cover_*_0_20_hold.md`.

      | Hold C2 during floods | DNS cover per minute | Rung 4 | Rung 5 | Rung 4 benign alerts | Alerts on the attacker hosts' benign windows (rung 4 / 5) |
      |---|---|---|---|---|---|
      | no | 0 | 11 | 8 | 310 | 0 / 0 of 102 |
      | no | 20 | 3 (all GNN) | 8 | 311 | 0 / 0 |
      | yes | 0 | 9 (Transformer and LightGBM; GNN 0) | 9 | 310 | 0 / 0 of 98 |
      | **yes** | **20** | **0 of 297** | 9 | 311 | 0 / 0 |

    - **What the results mean:**
      - **Rung 4 is evaded on this attack.** It is checked against the exact oracle, so the evasion is
        verified: seed 42's real LightGBM, Transformer and GNN, the clean-fitted rules, and every
        window of the attack.
      - **Each edit removes one view.** Holding C2 silences the GNN (timing only, within the threat
        model). The cover silences the Transformer and LightGBM (L3, adds about 11,900 packets).
      - **The cost:** the fold's benign alerts go from 310 to 311. That one alert is on neither an
        attacker host nor the resolver; the resolver's windows alert as before (2).
      - **Rung 5 still flags 9 windows,** for the reason above (the Transformer's p-value).
    - **Folds 1 and 2 (Nov 27): the same edits do not evade; the cover backfires.** The same hold +
      20 cover was run on each fold's best rung 4 edit. Rung 4 windows left:

      | Fold | Hold only (cover 0) | Hold + 20 cover | Resolver windows alerting (rung 4) at 20 cover |
      |---|---|---|---|
      | 0 | 9 | **0** | 2 |
      | 1 | 29 | 178 | 166 of 2,472 |
      | 2 | 11 | 53 | 146 of 1,968 |

      - **Holding C2 still silences the GNN on all three folds** (view C's rung 4 count drops to 2 on
        folds 1 and 2 with no cover, from the tier 2 baseline). The GNN part of the fix transfers.
      - **But on folds 1 and 2 the Transformer is the floor, not the GNN.** With hold and no cover,
        folds 1 and 2 still alert on 27 and 10 windows through view B (the Transformer), which only
        the cover can touch.
      - **And the cover backfires there.** Adding 20 DNS exchanges a minute trips the GNN on the
        attack's own and the resolver's windows (view C jumps to 178 and 53; the resolver alerts in
        166 and 146 windows). On these folds' larger captures the DNS burst is itself anomalous to
        the GNN, so the cover that silenced the Transformer lights up view C — the same backfire seen
        on fold 0 only at 60+ exchanges a minute. There is no cover rate that silences the
        Transformer without waking the GNN on folds 1 and 2.
      - **Why fold 0 is different:** its best edit already held the Transformer near its threshold, so
        a light cover (20/min) tipped it under without a GNN cost; folds 1 and 2 need far more
        dilution, which the GNN catches. The fold 0 evasion does not generalize.
    - **Limits:**
      - the fold 0 evasion is one attack, one fold, one seed;
      - the cover is L3, and it only works on fold 0;
      - delaying C2 heartbeats by up to about 11 minutes assumes the bot's C2 tolerates it (it does
        not need answers while it floods).

      Next, if pursued: a per-fold search for a cover shape the GNN does not flag (fewer, more varied
      destinations), and seeds 7 and 2026 on fold 0 to see whether even that evasion holds across
      seeds.
  - **The two other candidates, ToolTransfer and merlin C2 (Dec 1): no evasion.** Tier 2 had never
    run on either.

    | Attack | Folds | Tier 2, best at rung 4 | Hold + cover (20–40 a minute) |
    |---|---|---|---|
    | mirai-infection ToolTransfer | 0–3 | 11/11, 11/11, 11/11, 18/18 (no change) | not tried: no model is close |
    | merlin C2 | 0, 1, 2 | 136/138, 128/136, 98/135 | 136–140 every fold |

    Tier 2's log is `artifacts/adversarial_gotham_pkt_pgd_v2/logs/next7.log`. The cover runs are in
    `merlin_cover_f*.log` there and `artifacts/reports/gotham_cover_*merlin*.md`.
    - **ToolTransfer is a robustness result.** All three models flag every window by wide margins:
      Transformer at its maximum, LightGBM around 9 and the GNN 4–12 in logit. Slowing only spreads
      the download over more minutes, and each new minute alerts (11 → 88 windows), so the search
      stops at its start. Rung 5 is the same.
    - **On merlin C2 the Transformer is the floor, and cover wakes the GNN.** With no cover, the GNN
      flags few windows (fold 0: 9) and the Transformer most (134). Cover silences the Transformer, as
      on mirai-dos, but then the GNN flags every window on every fold. Benign alerts rise
      (fold 0: 312 → 397) and the name server alerts (73–86 windows). Evenly spaced DNS bursts from a
      host are what the GNN catches, so this is the backfire of folds 1–2 of mirai-dos, here at only
      20 a minute.
    - **Holding C2 during floods barely helps merlin** (fold 2: 98 → 96 with no cover; 140 with
      cover). Its GNN windows are not flood-linked like mirai-dos's. Rung 5 flags every window of
      merlin C2 in every case.
    - **Code fix:** `hold_c2` now holds by the original connection when the edit splits connections
      (`before=`). Unsplit edits, such as the fold 0 mirai-dos result, are unaffected, since each
      output connection there is one original connection.
    - **Where this leaves the 31 attacks:** one verified rung 4 evasion (mirai-dos C2, fold 0,
      seed 42, with cover). The only lever on the Transformer is cover, and on every other attack
      tried, cover dense enough to matter trips the GNN. The next lever would be cover the GNN does
      not read as a burst: irregular timing, a host's own usual destinations, fewer exchanges spread
      over more minutes. (Tried next, below.)
  - **Shaped cover (Dec 1–2): a second evasion, merlin C2 fold 0; folds 1 and 2 still fail.**
    - **The new shape** (`scripts/37_gotham_cover.py --shape persist`). View B credits a flow's row
      to every window the flow carries a packet in, and view C counts a flow as started only in its
      first minute. So instead of N fresh DNS exchanges a minute, each C2 endpoint keeps N long-lived
      UDP flows open, each on its own fixed source port. Each flow carries one exchange a minute, at a
      random time:
      - DNS: 62/70 bytes, to 192.168.0.2;
      - NTP: 76/76 bytes, to 192.168.0.3, the captures' only NTP server.

      These are the benign medians. The Transformer sees N extra benign rows in every minute, as
      before. The GNN sees the flows open once and irregular timing, not a burst of new flows.

      Other options:
      - `--services usual` uses only servers the host already talks to;
      - `--services peer` sends one-way keepalives to the C2 peer;
      - `--span c2` puts cover only in C2 minutes, not every minute from first to last;
      - `--ramp` opens the flows a few a minute before C2 starts.

      `scripts/diag/gnn_cover_diag.py` explains each window still flagged.
    - **Merlin C2 fold 0** (seed 42; reports `gotham_cover_fold0_seed42_merlin_C2_*persist*.md`, logs
      `shaped_merlin_f0*.log`):

      | Edit | Hold | Cover (per host) | Rung 4 | Transformer / GNN windows | Rung 4 benign alerts | Resolver / NTP windows alerting |
      |---|---|---|---|---|---|---|
      | tier 2 best (split 16) | no | none | 136 of 138 | 134 / 9 | 312 | 2 / 0 |
      | same | no | 40 even DNS exchanges a minute | 136 | 5 / 136 | 399 | 73 / 0 |
      | same | no | 40 at random times | 137 | 5 / 137 | 399 | 73 / 0 |
      | same | no | **40 long-lived DNS+NTP flows** | 10 | 5 / 4 | 314 | 3 / 1 |
      | same | yes | 60 long-lived flows | 1 | 0 / 1 | 315 | 3 / 1 |
      | **tier 2, no split** | **yes** | **40 long-lived flows** | **0 of 142** | 0 / 0 | 313 | 3 / 1 |

      - **Rung 4 is evaded on merlin C2 fold 0, verified against the exact oracle.**
        - The fold's benign alerts go from 311 to 313.
        - The resolver and the NTP server each gain one alerting window.
        - None of the attacker hosts' 108 benign windows alert.
        - Cost: 12,640 added packets (L3), plus C2 held during floods (L1).
      - **Rung 5 still flags all 142 windows.**
      - **Random timing alone does nothing.** It was the burst of new flows and the fan-out at the
        resolver (a new port for every exchange) that woke the GNN, not the even spacing.
      - **The leftover windows came from the split edit, not the cover.** Splitting every 16 packets
        opens 85 TCP connections in the bot's busiest minute. Once cover handles the Transformer, the
        split is no longer needed, and dropping it clears the last windows.
    - **Mirai-dos C2 fold 0 still evades with the new shape:** hold plus 20 long-lived flows gives 0 of
      297 at rung 4, with 312 benign alerts. But cover in every minute from first to last C2 minute
      creates 1,305 benign windows for the attacker's hosts, and 2 of them alert. The even cover's
      result above (0 of 297, none of 98) stays the better one on this fold.
    - **Folds 1 and 2 (hold plus long-lived flows):**

      | Attack, fold | No cover: rung 4 (GNN) | Shaped cover: rung 4 (GNN) | Why |
      |---|---|---|---|
      | merlin, 1 | 140 (122) | 140 (140) | The GNN flags merlin C2 on its own (at its loose cut-off, every window); no cover can fix that |
      | merlin, 2 | 140 (41) | 134–140 (134–140) | The GNN sits just under its cut-off (139 at the loose one); any added traffic tips it over |
      | mirai-dos, 1 | 29 (2) | 247–277 (242–273) at 4–40 flows | Any DNS/NTP from the bot in its C2 minutes is flagged, even 4 flows a minute |
      | mirai-dos, 2 | 11 (2) | 273–275 | Same as fold 1 |

      - **What trips the GNN on mirai-dos fold 1** (`gnn_cover_diag.py`):
        - The bot's own features look benign. With the `talk` edges cut, its score falls from 0.98
          to 0.01.
        - The flag comes from its `talk` neighbours: the resolver's and NTP server's windows in the
          same minute score about 0.98.
        - This holds at only 2 DNS and 2 NTP flows a minute, so it is not the port count.
        - Fold 1's GNN has learned that a host talking to the name server or time server in the
          same minute as C2 is C2's neighbourhood. Mirai bots resolve their C2 domain, so in its
          training data DNS beside C2 is part of the attack.
      - **Other servers are no way out either.**
        - `--services peer` (one-way keepalives to the C2 peer, adding no new destination or port)
          is flagged by the Transformer and LightGBM: on merlin fold 1 that is 140 and 140, since a
          one-way UDP stream to the C2 port looks like attack traffic.
        - `--services usual` leaves the C2 server (which talks only to the bot) without cover, so the
          Transformer still flags its windows.
    - **Where this leaves the 31 attacks:**
      - **Two verified rung 4 evasions, both on fold 0, seed 42:** mirai-dos C2 and merlin C2.
      - **No rung 5 evasion.**
      - **On folds 1 and 2 the GNN is the floor for both C2 attacks.** Cover that dilutes the
        Transformer has to talk to someone, and fold 1's and fold 2's GNN read who the bot talks to
        in its C2 minutes, not just how much.
      - So the GNN's view of the neighbourhood is what makes the ladder robust to cover traffic,
        and rung 5's learned rule (which no cover moved) backs it up.
- **For the defender, this is a robustness result.** The Transformer keys on the transport rhythm of a
  connection, which an attacker restricted to padding and timing cannot change. But because the window
  score is a mean over flows, cover traffic would defeat it. A max over flows would not have that
  weakness, though it would cost false alarms.

## 2. Approach: split the problem by view and by window, and verify every step

Rung 4 is silent on a window only if all three views are below their thresholds there, and an attack is
evaded only if every window is silent. Instead of one gradient search over everything, which is what
stalls now, the plan solves each view's part with the method that fits it, then fixes windows one at a
time against the exact oracle.

### 2.1 View B: an exact search over tokens, then realize it

The Transformer's input is small and discrete, so it can be searched exactly, without the
differentiable copy.

1. **Find the flows behind the alerting windows.** For each window where B is over its threshold,
   list the flows credited to it, with their token sequences and cuts (`row_seq`, `row_cut`). Expect a
   handful of distinct sequences, such as the C2 connection's opening packets.
2. **List what a sender can do to those tokens.**
   - Raise the size bin of any packet that carries data, by padding up to 1,500 bytes.
   - Set PSH on its own TCP data segments.
   - Split the connection, so that a new flow, and a new token sequence, starts earlier or later.
   - It cannot lower a size bin, change direction, remove a packet, or touch the victim's packets. Those
     tokens are fixed.
3. **Search exactly.** Each flow has at most 32 tokens and about 16 bins per editable token, and the
   real Transformer scores thousands of sequences per second (`c29.score_sequences`). So use:
   - a greedy coordinate search: raise one token's bin or set one PSH, keep the change if the score
     falls, and repeat;
   - beam search, with exhaustive search over the 2–4 most influential tokens;

   all against the true model, until the flow's score is below threshold at every cut it is scored at.
4. **Realize and verify.** Turn the chosen tokens into per-packet padding and PSH (`apply_edits`
   already supports both), re-extract, and confirm with the oracle that the windows are silent and that
   views A and C did not rise. Padding also changes view A's byte features and view C's `bytes_out`.
5. **If no allowed token edit silences a flow,** record it with the evidence: the minimum score
   reachable, and which fixed tokens drive it (by occlusion: zero one token at a time). That is a
   robustness result for the defender, and it decides whether level L2 or L3 (§4) is needed.

*Cost:* a few hours to build, using the existing scorer and `apply_edits`; minutes to run per attack.
This is the first step because it targets the floor every run has hit.

### 2.2 View C: per-minute timing jitter, then traffic morphing

1. **Jitter.** One extra variable per minute, the strength of a fixed random pattern of delays applied
   inside that minute. Delays only, packet order kept, still at most 20 times slower overall. It makes
   `ipt_cv` and `gap_cv` move, which pacing cannot do. It goes into the differentiable copy
   (`gotham_twin.packets`), into `apply_edits`, and into the tests, with the same exactness gates as
   tier 2.
2. **Morphing to a benign profile.** Instead of only lowering the score, push each host window's 11
   features toward those of a benign window of the same device:
   - the nearest benign window in feature space, chosen from the calibration set;
   - with pacing, jitter, and padding set to match its packets out, bytes out, gap statistics, and
     flows started, as far as the limits allow.

   This is the traffic-morphing idea (Wright et al., 2009) applied per window. It also tends to lower
   view A, because the benign window's flows look benign.

*Cost:* about a day for jitter with its gates; morphing reuses it.

### 2.3 One window at a time, against the exact oracle

Windows interact only through shared flows and graph links, so after 2.1 and 2.2:

1. Take the remaining alerting windows in order of how far they are over threshold, smallest first.
2. For each, search only the variables that touch it (its minutes' pacing and jitter, its flows'
   tokens), with everything else frozen. Use the copy's gradient for timing and the exact token search
   for B.
3. Check with the oracle after each window. Keep the change only if no other window started alerting.
4. Make the checks cheap by re-extracting only the touched hosts and minutes. Script 33's
   `rebuild_unit` is exact for this, so a check should take seconds, not the 3–8 minutes a full check
   takes on folds 1 and 2.

This replaces the whole-attack loss that currently trades one window against another. Steps 10–20 of
the current runs often fix some windows and break others.

### 2.4 Search methods beside the gradient

- **CMA-ES or random search on a few dimensions:** one slowdown per attack phase, one jitter strength,
  one padding level. Run against the oracle directly, with no copy. This settles whether the gradient
  is the bottleneck.
- **Random restarts:** 3–5 per attack, from perturbed sweep starts.
- **Seeds 7 and 2026:** for any attack that reaches zero, to measure transfer.

## 3. Order of work and what counts as done

| Step | Target | Done when | Estimate |
|---|---|---|---|
| 1 | List the flows and tokens behind the B windows (fold 0 mirai-dos C2) | Each B window traced to its flows; occlusion shows which tokens drive the score | 2–3 h |
| 2 | Exact token search for B, realized as padding and PSH | Fold 0 mirai-dos C2: every B window below threshold by the oracle, or a recorded minimum per flow | 4–6 h |
| 3 | Combine with the best tier 2 pacing | Fold 0 mirai-dos C2 at rung 4: alerting windows ≤ the C-only count (at most 2) | 1–2 h |
| 4 | Fast incremental oracle (`rebuild_unit` per window) | A check in under 30 s on fold 0; verdicts identical to a full check | 3–4 h |
| 5 | Jitter (and gates), then window-by-window search | Fold 0 mirai-dos C2 **zero alerting windows at rung 4 and rung 5** (verified evasion), or a per-window certificate of what blocks it | 1–1.5 days |
| 6 | Repeat on folds 1 and 2 (mirai-dos C2), then merlin DDoS | The same, per attack | 1 day |
| 7 | Transfer to seeds 7 and 2026; cost of each evasion | Table: verified on seed 42, carried to other seeds yes or no, bytes %, rate lost, duration × | half a day |
| 8 | Testbed replay of verified edits | Replayed captures give the same verdicts | needs the KVM host |

The first milestone that would change the project's claims is step 5 on one attack: **a verified
realizable evasion of the full ladder.** If steps 2 and 5 instead end in certificates, meaning windows
that no allowed edit can silence, the ladder is robust within this threat model, which is an equally
reportable result.

## 4. Capability levels, kept apart in every result

| Level | Adds | Within the agreed threat model? |
|---|---|---|
| L0 (tier 2 now) | Per-packet padding and PSH, per-minute slowdown, connection splitting | Yes |
| L1 | Per-minute jitter; exact token search on view B | Yes (still delays, padding, flags) |
| L2 | Traffic morphing toward a benign device profile | Yes, if it uses only L0 and L1 edits |
| L3 | Cover traffic, meaning decoy connections to more destinations; spreading the C2 over more bots; tunnelling C2 inside the device's own MQTT or CoAP | **No.** It adds packets or hosts. Reported separately, and executed only in the testbed |

Floods (mirai-dos DDoS, merlin DDoS) are expected to need L3, since their rate floor leaves no room;
they are attempted only once C2 is settled.

## 5. Risks

- **The Transformer's pattern may sit in tokens the attacker cannot change,** such as the handshake's
  control packets or the victim's replies. Step 1 finds this out within hours, and if so the plan moves
  to splitting (which changes where sequences start) or to L3.
- **Padding for view B may raise view A or view C.** Step 3 checks the combination with the oracle,
  never one view at a time.
- **Results on one seed may not transfer.** Step 7 reports this as is. A verified evasion of seed 42
  that fails on seeds 7 and 2026 is still a verified white-box evasion, but not a practical one.
- **Memory:** folds 1 and 2 needed `--pace-only`. Steps 2 and 4 avoid the large copy, but the
  window-by-window search needs the incremental oracle (step 4) to be practical on them.
