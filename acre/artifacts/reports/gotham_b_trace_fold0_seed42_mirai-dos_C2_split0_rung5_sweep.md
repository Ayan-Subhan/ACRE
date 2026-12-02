# View B trace: fold0_seed42_mirai-dos_C2_split0_rung5_sweep

Plan step 1 (docs/realizable-evasion-plan.md). The oracle at the run's best edit: rung 4 11, rung 5 8 of 275 windows; view B over its rung 4 threshold (0.068885, window score = mean of row scores) in 8 windows.

Tokens: `>` the flow's initiator sent it, `<` the responder; the number is the size bin (0 = 64 bytes or less, no data; padding reaches at most bin 8); letters are TCP flags (S SYN, A ACK, P PSH, F FIN, R RST, U URG); `*` marks a packet the attacker sends (its sender is an attacker host), the only ones it may change.

## Windows

- window 7680 (192.168.20.10): 2 rows, 1 over; window B score 0.500000; hottest rows [1.0]
- window 7682 (192.168.33.10): 1 rows, 1 over; window B score 1.000000; hottest rows [1.0]
- window 7688 (192.168.20.10): 6 rows, 1 over; window B score 0.166667; hottest rows [1.0]
- window 7689 (192.168.33.10): 1 rows, 1 over; window B score 1.000000; hottest rows [1.0]
- window 7699 (192.168.20.10): 6 rows, 1 over; window B score 0.166667; hottest rows [1.0]
- window 7700 (192.168.33.10): 1 rows, 1 over; window B score 1.000000; hottest rows [1.0]
- window 7710 (192.168.20.10): 1 rows, 1 over; window B score 1.000000; hottest rows [1.0]
- window 7711 (192.168.33.10): 1 rows, 1 over; window B score 1.000000; hottest rows [1.0]

## Patterns over the threshold

- **pattern:** >0S* <0SA* >0A* >0AP* <0A* >0AP* <0A*
- **cut:** 7
- **proto:** 6
- **flows src->dst:** 192.168.20.10 -> 192.168.33.10
- **sender own: src/dst:** True/True
- **rows:** 2
- **windows:** 2
- **score:** 1.0
- **editable tokens:** 7
- **allowed single edits:** 16
- **best single edit:** bin 0->8 at 3 -> 0.869833
- **greedy:** 1.000000 -> 0.810404 in 2 edits
- **greedy path:** bin 0->8 at 3; bin 0->8 at 5
- **tokens that drive it (score drop when blanked):** 3: +1.0000, 1: +1.0000, 4: +0.9999, 2: +0.7075, 6: +0.0275

- **pattern:** >0S* <0SA* >0A* >0AP* <0A* >0AP* <0A* >0AP* <0A* <0AP* >0A* <0A*
- **cut:** 12
- **proto:** 6
- **flows src->dst:** 192.168.20.10 -> 192.168.33.10
- **sender own: src/dst:** True/True
- **rows:** 2
- **windows:** 2
- **score:** 1.0
- **editable tokens:** 12
- **allowed single edits:** 32
- **best single edit:** bin 0->8 at 9 -> 1.000000
- **greedy:** 1.000000 -> 0.998157 in 4 edits
- **greedy path:** bin 0->8 at 9; bin 0->8 at 3; bin 0->8 at 7; bin 0->8 at 5
- **tokens that drive it (score drop when blanked):** 3: +1.0000, 9: +1.0000, 11: +0.9980, 10: +0.1931, 1: +0.1367

- **pattern:** >0S* <0SA* >0A* >0AP* <0A* >0AP* <0A* >0AP* <0A* <0AP* >0A* <0A* >0A* <0A*
- **cut:** 14
- **proto:** 6
- **flows src->dst:** 192.168.20.10 -> 192.168.33.10
- **sender own: src/dst:** True/True
- **rows:** 2
- **windows:** 2
- **score:** 1.0
- **editable tokens:** 14
- **allowed single edits:** 32
- **best single edit:** bin 0->8 at 9 -> 0.999999
- **greedy:** 1.000000 -> 0.995695 in 4 edits
- **greedy path:** bin 0->8 at 9; bin 0->8 at 3; bin 0->8 at 7; bin 0->8 at 5
- **tokens that drive it (score drop when blanked):** 3: +1.0000, 9: +1.0000, 11: +0.9990, 13: +0.9810, 10: +0.1957

- **pattern:** >0S* <0SA* >0A* >0AP* <0A* >0AP* <0A* >0AP* <0A* <0AP* >0A* <0A* >0A* <0A* >0A* <0A*
- **cut:** 16
- **proto:** 6
- **flows src->dst:** 192.168.20.10 -> 192.168.33.10
- **sender own: src/dst:** True/True
- **rows:** 2
- **windows:** 2
- **score:** 1.0
- **editable tokens:** 16
- **allowed single edits:** 32
- **best single edit:** bin 0->8 at 9 -> 0.999999
- **greedy:** 1.000000 -> 0.997294 in 4 edits
- **greedy path:** bin 0->8 at 9; bin 0->8 at 3; bin 0->8 at 7; bin 0->8 at 5
- **tokens that drive it (score drop when blanked):** 3: +1.0000, 9: +1.0000, 11: +0.9992, 13: +0.9817, 12: +0.2249

