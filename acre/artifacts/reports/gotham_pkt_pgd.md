# Gotham tier 2: PGD on the packet edits (pkt_pgd, scripts/35)

White-box PGD on the attacker's own packets (padding per packet, PSH per data segment, a slowdown per minute within the class's floor), through a differentiable copy of the extractor, against rung 4's or rung 5's decision. Every verdict is the real extractor's and models' on packets that pass the threat model's checks. View A's gradient is by transfer (surrogate MLP).

## Attacks evaded

|   seed | rung   |   attacks |   evaded |
|-------:|:-------|----------:|---------:|
|     42 | rung4  |         1 |        0 |
|     42 | rung5  |         1 |        0 |

## Per attack

|   fold |   seed | scenario   | class   | rung   | evaded   |   windows |   best |
|-------:|-------:|:-----------|:--------|:-------|:---------|----------:|-------:|
|      0 |     42 | mirai-dos  | C2      | rung4  | False    |       278 |     69 |
|      0 |     42 | mirai-dos  | C2      | rung5  | False    |       276 |      8 |

## Best edit found against each rung, by either loss

Each re-synced edit (every 20 steps) is scored by the real system at every rung, so an edit found with one rung's loss is also an attack on the others.

|   fold |   seed | scenario   | class   | rung   |   alerting |   windows | found by                           | evaded   |
|-------:|-------:|:-----------|:--------|:-------|-----------:|----------:|:-----------------------------------|:---------|
|      0 |     42 | mirai-dos  | C2      | rung3  |          8 |       276 | rung5 loss, zero start, step 60    | False    |
|      0 |     42 | mirai-dos  | C2      | rung4  |          8 |       276 | rung5 loss, zero start, step 60    | False    |
|      0 |     42 | mirai-dos  | C2      | rung5  |          8 |       276 | rung5 loss, uniform start, step 20 | False    |

## Every run

|   fold |   seed | scenario   | class   |   split | rung   | start   | evaded   |   windows |   alerting at best |   clean alerting |   bytes % |   rate lost % |   steps |   minutes |
|-------:|-------:|:-----------|:--------|--------:|:-------|:--------|:---------|----------:|-------------------:|-----------------:|----------:|--------------:|--------:|----------:|
|      0 |     42 | mirai-dos  | C2      |       0 | rung4  | uniform | False    |       278 |                278 |              nan |     54.99 |            80 |       0 |     63.51 |
|      0 |     42 | mirai-dos  | C2      |       0 | rung4  | zero    | False    |        69 |                 69 |               69 |      0    |             0 |       0 |     40.88 |
|      0 |     42 | mirai-dos  | C2      |       0 | rung5  | uniform | False    |       276 |                  8 |              nan |      0    |            95 |      20 |     46.34 |
|      0 |     42 | mirai-dos  | C2      |       0 | rung5  | zero    | False    |       277 |                  8 |               69 |      9.53 |            95 |      40 |     41.9  |
