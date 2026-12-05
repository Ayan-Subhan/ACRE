# Gotham window table: leakage probe (plan section 3.5, check 4)

42,505 windows, 56 features, device-held-out, 4 folds.

## a. Duplicates at float32

16,560 rows (38.96%) repeat an earlier row exactly; 25,945 distinct vectors. 3 vectors occur under both labels, covering 13 rows.

| class        |   rows |   distinct |   duplicate_% |
|:-------------|-------:|-----------:|--------------:|
| Benign       |  38028 |      22936 |         39.69 |
| BruteForce   |    304 |        304 |          0    |
| C2           |    690 |        689 |          0.14 |
| DDoS         |    144 |        144 |          0    |
| Recon        |   3288 |       1827 |         44.43 |
| ToolTransfer |     51 |         49 |          3.92 |

## b. One feature alone (depth-3 tree, balanced accuracy on the held-out devices)

Flagged, worst fold at or above 99%: none.

| feature            |   mean |   worst_fold |   best_fold |
|:-------------------|-------:|-------------:|------------:|
| pkts_out           | 0.7212 |       0.7133 |      0.73   |
| bytes_out          | 0.6981 |       0.6467 |      0.7309 |
| n_dports           | 0.6804 |       0.6553 |      0.715  |
| ipt_mean_s         | 0.6565 |       0.639  |      0.6683 |
| ipt_cv             | 0.65   |       0.6055 |      0.6825 |
| n_dsts             | 0.6036 |       0.5981 |      0.6068 |
| fa_pkts_per_s_mean | 0.5965 |       0.5677 |      0.6162 |
| fa_iat_min_mean    | 0.5949 |       0.5641 |      0.6132 |
| fa_share_udp       | 0.5948 |       0.5674 |      0.6176 |
| fa_pkts_bwd_mean   | 0.5945 |       0.5636 |      0.6149 |
| fa_len_mean_mean   | 0.5914 |       0.5572 |      0.6092 |
| fb_dir_4           | 0.5909 |       0.5603 |      0.6115 |
| fb_dir_2           | 0.5906 |       0.561  |      0.6107 |
| fa_bytes_bwd_mean  | 0.5896 |       0.5621 |      0.6064 |
| fb_size_1          | 0.5895 |       0.5555 |      0.6089 |

## c and d. Overlap between train and test, per fold

|   fold | test_devices_with_attacks                                 |   train_rows |   test_rows |   test_attack_rows |   test_identical_to_train |   test_identical_to_train_% |   of_which_same_label |   of_which_other_label_only |   attack_rows_from_a_host_also_attacking_in_train_% |
|-------:|:----------------------------------------------------------|-------------:|------------:|-------------------:|--------------------------:|----------------------------:|----------------------:|----------------------------:|----------------------------------------------------:|
|      0 | ['iotsim-air-quality-1', 'iotsim-combined-cycle-1']       |        32212 |       10293 |               1065 |                      4103 |                       39.86 |                  4103 |                           0 |                                                96.5 |
|      1 | ['iotsim-building-monitor-1', 'iotsim-city-power-1']      |        31828 |       10677 |               1021 |                      4323 |                       40.49 |                  4323 |                           0 |                                               100   |
|      2 | ['iotsim-combined-cycle-10', 'iotsim-ip-camera-museum-1'] |        33151 |        9354 |                964 |                      3424 |                       36.6  |                  3423 |                           1 |                                               100   |
|      3 | ['iotsim-domotic-monitor-1', 'iotsim-ip-camera-street-1'] |        30324 |       12181 |               1427 |                      4690 |                       38.5  |                  4688 |                           2 |                                               100   |

Fold 0, share of test rows identical to a training row, by class: Benign 41.4%, BruteForce 0.0%, C2 0.0%, DDoS 0.0%, Recon 38.3%, ToolTransfer 9.1%

Fold 1, share of test rows identical to a training row, by class: Benign 41.8%, BruteForce 0.0%, C2 0.5%, DDoS 0.0%, Recon 43.1%, ToolTransfer 9.1%

Fold 2, share of test rows identical to a training row, by class: Benign 37.5%, BruteForce 0.0%, C2 0.5%, DDoS 0.0%, Recon 43.8%, ToolTransfer 9.1%

Fold 3, share of test rows identical to a training row, by class: Benign 37.8%, BruteForce 0.0%, C2 3.3%, DDoS 0.0%, Recon 49.3%, ToolTransfer 0.0%
