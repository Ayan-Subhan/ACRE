# Gotham: attacks the feature-space ART attacks get past (scripts/31b)

An attack is every bot of one class in one scenario as a test fold sees it (31 over the 4 folds); evaded = none of its windows alerts (rung 4: no alert and no 'suspected evasion'). Counts are summed over folds; 'mean' is the mean over the 3 seeds' models, 'max' the worst seed. A and C are attacked at eps 0.1 throughout; the name gives view B's eps and reading.

| attack                   | pattern   |   rung3 mean |   rung3 max |   rung4 mean |   rung4 max |   rung5 mean |   rung5 max |
|:-------------------------|:----------|-------------:|------------:|-------------:|------------:|-------------:|------------:|
| bim|B eps 0.1|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|feature    | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.1|feature    | ABC       |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.1|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|feature    | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.1|feature    | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.1|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | ABC       |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | B         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | BC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.1|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|feature    | AB        |         0.33 |           1 |         0.00 |           0 |         3.00 |           4 |
| bim|B eps 0.3|feature    | ABC       |         1.00 |           3 |         0.00 |           0 |         3.00 |           4 |
| bim|B eps 0.3|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|feature    | B         |         0.33 |           1 |         0.00 |           0 |         2.67 |           4 |
| bim|B eps 0.3|feature    | BC        |         0.67 |           2 |         0.00 |           0 |         2.67 |           4 |
| bim|B eps 0.3|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.3|projected  | ABC       |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.3|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.3|projected  | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.3|projected  | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| bim|B eps 0.3|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|feature    | AB        |         0.33 |           1 |         0.00 |           0 |         4.00 |           4 |
| bim|B eps 0.5|feature    | ABC       |         1.00 |           3 |         0.00 |           0 |         4.00 |           4 |
| bim|B eps 0.5|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|feature    | B         |         0.33 |           1 |         0.00 |           0 |         4.00 |           4 |
| bim|B eps 0.5|feature    | BC        |         0.67 |           2 |         0.00 |           0 |         4.00 |           4 |
| bim|B eps 0.5|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| bim|B eps 0.5|projected  | ABC       |         0.33 |           1 |         0.33 |           1 |         1.33 |           2 |
| bim|B eps 0.5|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 0.5|projected  | B         |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| bim|B eps 0.5|projected  | BC        |         0.33 |           1 |         0.00 |           0 |         1.33 |           2 |
| bim|B eps 0.5|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|feature      | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|feature      | AB        |         0.00 |           0 |         0.00 |           0 |         5.67 |           7 |
| bim|B eps 1|feature      | ABC       |         1.00 |           3 |         0.67 |           1 |         5.67 |           7 |
| bim|B eps 1|feature      | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|feature      | B         |         0.00 |           0 |         0.00 |           0 |         5.67 |           7 |
| bim|B eps 1|feature      | BC        |         0.67 |           2 |         0.00 |           0 |         5.67 |           7 |
| bim|B eps 1|feature      | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|projected    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|projected    | AB        |         0.33 |           1 |         0.00 |           0 |         6.00 |           7 |
| bim|B eps 1|projected    | ABC       |         1.00 |           3 |         0.33 |           1 |         6.00 |           7 |
| bim|B eps 1|projected    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| bim|B eps 1|projected    | B         |         0.33 |           1 |         0.00 |           0 |         6.00 |           7 |
| bim|B eps 1|projected    | BC        |         0.67 |           2 |         0.00 |           0 |         6.00 |           7 |
| bim|B eps 1|projected    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| clean                    | -         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|feature         | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|feature         | AB        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|feature         | B         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|projected       | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|projected       | AB        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| deepfool|projected       | B         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|feature   | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|feature   | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|feature   | ABC       |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|feature   | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|feature   | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|feature   | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|feature   | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|projected | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|projected | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|projected | ABC       |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|projected | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.1|projected | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|projected | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.1|projected | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|feature   | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|feature   | AB        |         0.00 |           0 |         0.00 |           0 |         1.00 |           2 |
| fgsm|B eps 0.3|feature   | ABC       |         0.33 |           1 |         0.00 |           0 |         1.00 |           2 |
| fgsm|B eps 0.3|feature   | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|feature   | B         |         0.00 |           0 |         0.00 |           0 |         1.00 |           2 |
| fgsm|B eps 0.3|feature   | BC        |         0.00 |           0 |         0.00 |           0 |         1.00 |           2 |
| fgsm|B eps 0.3|feature   | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|projected | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|projected | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.3|projected | ABC       |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.3|projected | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.3|projected | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.3|projected | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| fgsm|B eps 0.3|projected | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|feature   | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|feature   | AB        |         0.00 |           0 |         0.00 |           0 |         0.67 |           1 |
| fgsm|B eps 0.5|feature   | ABC       |         0.67 |           2 |         0.00 |           0 |         0.67 |           1 |
| fgsm|B eps 0.5|feature   | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|feature   | B         |         0.00 |           0 |         0.00 |           0 |         0.67 |           1 |
| fgsm|B eps 0.5|feature   | BC        |         0.33 |           1 |         0.00 |           0 |         0.67 |           1 |
| fgsm|B eps 0.5|feature   | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|projected | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|projected | AB        |         0.00 |           0 |         0.00 |           0 |         2.00 |           4 |
| fgsm|B eps 0.5|projected | ABC       |         1.00 |           3 |         0.33 |           1 |         2.00 |           4 |
| fgsm|B eps 0.5|projected | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 0.5|projected | B         |         0.00 |           0 |         0.00 |           0 |         2.00 |           4 |
| fgsm|B eps 0.5|projected | BC        |         0.67 |           2 |         0.00 |           0 |         2.00 |           4 |
| fgsm|B eps 0.5|projected | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|feature     | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|feature     | AB        |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|feature     | ABC       |         0.67 |           2 |         0.33 |           1 |         1.33 |           2 |
| fgsm|B eps 1|feature     | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|feature     | B         |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|feature     | BC        |         0.33 |           1 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|feature     | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|projected   | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|projected   | AB        |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|projected   | ABC       |         0.67 |           2 |         0.33 |           1 |         1.33 |           2 |
| fgsm|B eps 1|projected   | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| fgsm|B eps 1|projected   | B         |         0.00 |           0 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|projected   | BC        |         0.33 |           1 |         0.00 |           0 |         1.33 |           2 |
| fgsm|B eps 1|projected   | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|feature    | AB        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| pgd|B eps 0.1|feature    | ABC       |         0.33 |           1 |         0.00 |           0 |         0.33 |           1 |
| pgd|B eps 0.1|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|feature    | B         |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| pgd|B eps 0.1|feature    | BC        |         0.00 |           0 |         0.00 |           0 |         0.33 |           1 |
| pgd|B eps 0.1|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | ABC       |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | B         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | BC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.1|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|feature    | AB        |         0.33 |           1 |         0.00 |           0 |         3.33 |           4 |
| pgd|B eps 0.3|feature    | ABC       |         1.00 |           3 |         0.00 |           0 |         3.67 |           4 |
| pgd|B eps 0.3|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|feature    | B         |         0.33 |           1 |         0.00 |           0 |         3.00 |           4 |
| pgd|B eps 0.3|feature    | BC        |         0.67 |           2 |         0.00 |           0 |         3.00 |           4 |
| pgd|B eps 0.3|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | ABC       |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | B         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | BC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.3|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|feature    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|feature    | AB        |         0.00 |           0 |         0.00 |           0 |         5.00 |           6 |
| pgd|B eps 0.5|feature    | ABC       |         0.67 |           2 |         0.67 |           1 |         5.33 |           7 |
| pgd|B eps 0.5|feature    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|feature    | B         |         0.00 |           0 |         0.00 |           0 |         4.67 |           5 |
| pgd|B eps 0.5|feature    | BC        |         0.33 |           1 |         0.00 |           0 |         5.00 |           6 |
| pgd|B eps 0.5|feature    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|projected  | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|projected  | AB        |         0.00 |           0 |         0.00 |           0 |         3.00 |           6 |
| pgd|B eps 0.5|projected  | ABC       |         0.67 |           2 |         0.33 |           1 |         3.00 |           6 |
| pgd|B eps 0.5|projected  | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 0.5|projected  | B         |         0.00 |           0 |         0.00 |           0 |         3.00 |           6 |
| pgd|B eps 0.5|projected  | BC        |         0.33 |           1 |         0.00 |           0 |         3.00 |           6 |
| pgd|B eps 0.5|projected  | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|feature      | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|feature      | AB        |         0.00 |           0 |         0.00 |           0 |         7.00 |           8 |
| pgd|B eps 1|feature      | ABC       |         1.00 |           3 |         0.67 |           1 |         7.00 |           8 |
| pgd|B eps 1|feature      | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|feature      | B         |         0.00 |           0 |         0.00 |           0 |         7.00 |           8 |
| pgd|B eps 1|feature      | BC        |         0.67 |           2 |         0.00 |           0 |         7.00 |           8 |
| pgd|B eps 1|feature      | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|projected    | A         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|projected    | AB        |         0.33 |           1 |         0.00 |           0 |         6.67 |           8 |
| pgd|B eps 1|projected    | ABC       |         1.00 |           3 |         0.33 |           1 |         6.67 |           8 |
| pgd|B eps 1|projected    | AC        |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |
| pgd|B eps 1|projected    | B         |         0.33 |           1 |         0.00 |           0 |         6.67 |           8 |
| pgd|B eps 1|projected    | BC        |         0.67 |           2 |         0.00 |           0 |         6.67 |           8 |
| pgd|B eps 1|projected    | C         |         0.00 |           0 |         0.00 |           0 |         0.00 |           0 |

## Which attacks were evaded

Every (attack, pattern, rule) with an evaded attack, and by how many seeds' models:

| attack                   | pattern   | rule   | scenario          | class        |   seeds |   folds |
|:-------------------------|:----------|:-------|:------------------|:-------------|--------:|--------:|
| bim|B eps 0.1|feature    | AB        | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.1|feature    | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.1|feature    | B         | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.1|feature    | BC        | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | AB        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.3|feature    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | AB        | rung5  | mirai-infection   | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | AB        | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| bim|B eps 0.3|feature    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.3|feature    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.3|feature    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | ABC       | rung5  | mirai-infection   | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | ABC       | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| bim|B eps 0.3|feature    | B         | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.3|feature    | B         | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | B         | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 0.3|feature    | B         | rung5  | mirai-infection   | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | B         | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| bim|B eps 0.3|feature    | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.3|feature    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.3|feature    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.3|feature    | BC        | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 0.3|feature    | BC        | rung5  | mirai-infection   | C2           |       1 |       0 |
| bim|B eps 0.3|feature    | BC        | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| bim|B eps 0.3|projected  | AB        | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.3|projected  | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.3|projected  | B         | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.3|projected  | BC        | rung5  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.5|feature    | AB        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.5|feature    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | AB        | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 0.5|feature    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| bim|B eps 0.5|feature    | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.5|feature    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.5|feature    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 0.5|feature    | B         | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.5|feature    | B         | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | B         | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | B         | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 0.5|feature    | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 0.5|feature    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.5|feature    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | BC        | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | BC        | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 0.5|feature    | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 0.5|projected  | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 0.5|projected  | AB        | rung5  | merlin            | C2           |       2 |       0 |
| bim|B eps 0.5|projected  | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| bim|B eps 0.5|projected  | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.5|projected  | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 0.5|projected  | ABC       | rung5  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 0.5|projected  | ABC       | rung5  | merlin            | C2           |       2 |       0 |
| bim|B eps 0.5|projected  | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| bim|B eps 0.5|projected  | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 0.5|projected  | B         | rung5  | merlin            | C2           |       2 |       0 |
| bim|B eps 0.5|projected  | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| bim|B eps 0.5|projected  | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 0.5|projected  | BC        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 0.5|projected  | BC        | rung5  | merlin            | C2           |       2 |       0 |
| bim|B eps 0.5|projected  | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | coap-amplificator | Recon        |       3 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | mirai-infection   | C2           |       2 |       0 |
| bim|B eps 1|feature      | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|feature      | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| bim|B eps 1|feature      | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|feature      | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 1|feature      | ABC       | rung4  | coap-amplificator | Recon        |       2 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | coap-amplificator | Recon        |       3 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | mirai-infection   | C2           |       2 |       0 |
| bim|B eps 1|feature      | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|feature      | B         | rung5  | coap-amplificator | Recon        |       3 |       0 |
| bim|B eps 1|feature      | B         | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|feature      | B         | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 1|feature      | B         | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|feature      | B         | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|feature      | B         | rung5  | mirai-infection   | C2           |       2 |       0 |
| bim|B eps 1|feature      | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|feature      | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|feature      | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 1|feature      | BC        | rung5  | coap-amplificator | Recon        |       3 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | mirai-dos         | C2           |       2 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | mirai-infection   | C2           |       2 |       0 |
| bim|B eps 1|feature      | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|projected    | AB        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|projected    | AB        | rung5  | coap-amplificator | Recon        |       2 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 1|projected    | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|projected    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| bim|B eps 1|projected    | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|projected    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 1|projected    | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | coap-amplificator | Recon        |       2 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 1|projected    | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|projected    | B         | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|projected    | B         | rung5  | coap-amplificator | Recon        |       2 |       0 |
| bim|B eps 1|projected    | B         | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|projected    | B         | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 1|projected    | B         | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|projected    | B         | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|projected    | B         | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 1|projected    | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| bim|B eps 1|projected    | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| bim|B eps 1|projected    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| bim|B eps 1|projected    | BC        | rung5  | coap-amplificator | Recon        |       2 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | mirai-dos         | C2           |       3 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | mirai-infection   | C2           |       3 |       0 |
| bim|B eps 1|projected    | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| fgsm|B eps 0.1|feature   | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|feature   | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|feature   | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|feature   | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|projected | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|projected | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|projected | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.1|projected | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.3|feature   | AB        | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.3|feature   | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.3|feature   | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.3|feature   | ABC       | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.3|feature   | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.3|feature   | B         | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.3|feature   | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.3|feature   | BC        | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.3|feature   | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.3|projected | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.3|projected | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.3|projected | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.3|projected | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|feature   | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 0.5|feature   | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|feature   | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|feature   | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 0.5|feature   | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|feature   | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|projected | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 0.5|projected | AB        | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.5|projected | AB        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | AB        | rung5  | mirai-infection   | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| fgsm|B eps 0.5|projected | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 0.5|projected | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung5  | mirai-infection   | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|projected | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 0.5|projected | B         | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.5|projected | B         | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | B         | rung5  | mirai-infection   | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 0.5|projected | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| fgsm|B eps 0.5|projected | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 0.5|projected | BC        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 0.5|projected | BC        | rung5  | merlin            | C2           |       2 |       0 |
| fgsm|B eps 0.5|projected | BC        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | BC        | rung5  | mirai-infection   | C2           |       1 |       0 |
| fgsm|B eps 0.5|projected | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|feature     | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|feature     | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | AB        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 1|feature     | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|feature     | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|feature     | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | B         | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|feature     | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 1|feature     | BC        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|feature     | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | BC        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|feature     | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|projected   | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|projected   | AB        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | AB        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | AB        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 1|projected   | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | ABC       | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|projected   | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|projected   | B         | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | B         | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | B         | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| fgsm|B eps 1|projected   | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| fgsm|B eps 1|projected   | BC        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| fgsm|B eps 1|projected   | BC        | rung5  | merlin            | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | BC        | rung5  | mirai-dos         | C2           |       1 |       0 |
| fgsm|B eps 1|projected   | BC        | rung5  | mirai-infection   | ToolTransfer |       1 |       0 |
| pgd|B eps 0.1|feature    | AB        | rung5  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.1|feature    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.1|feature    | ABC       | rung5  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.1|feature    | B         | rung5  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.1|feature    | BC        | rung5  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.3|feature    | AB        | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 0.3|feature    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.3|feature    | AB        | rung5  | mirai-dos         | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | AB        | rung5  | mirai-infection   | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.3|feature    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.3|feature    | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 0.3|feature    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.3|feature    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.3|feature    | ABC       | rung5  | mirai-dos         | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 0.3|feature    | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.3|feature    | B         | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 0.3|feature    | B         | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.3|feature    | B         | rung5  | mirai-dos         | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | B         | rung5  | mirai-infection   | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | B         | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 0.3|feature    | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 0.3|feature    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.3|feature    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.3|feature    | BC        | rung5  | mirai-dos         | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | BC        | rung5  | mirai-infection   | C2           |       2 |       0 |
| pgd|B eps 0.3|feature    | BC        | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.5|feature    | ABC       | rung4  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.5|feature    | BC        | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung5  | mirai-infection   | BruteForce   |       1 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 0.5|feature    | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | mirai-dos         | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | mirai-infection   | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | AB        | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.5|projected  | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | mirai-dos         | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | mirai-infection   | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | ABC       | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | mirai-dos         | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | mirai-infection   | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | B         | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 0.5|projected  | BC        | rung5  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung5  | mirai-dos         | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung5  | mirai-dos         | DDoS         |       1 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung5  | mirai-infection   | C2           |       1 |       0 |
| pgd|B eps 0.5|projected  | BC        | rung5  | mirai-infection   | ToolTransfer |       2 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | coap-amplificator | Recon        |       3 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|feature      | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 1|feature      | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|feature      | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 1|feature      | ABC       | rung4  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | coap-amplificator | Recon        |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|feature      | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | coap-amplificator | Recon        |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|feature      | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|feature      | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 1|feature      | BC        | rung5  | coap-amplificator | Recon        |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|feature      | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|projected    | AB        | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|projected    | AB        | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|projected    | AB        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|projected    | ABC       | rung3  | merlin            | C2           |       1 |       0 |
| pgd|B eps 1|projected    | ABC       | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|projected    | ABC       | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 1|projected    | ABC       | rung4  | coap-amplificator | Recon        |       1 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|projected    | ABC       | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|projected    | B         | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|projected    | B         | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|projected    | B         | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
| pgd|B eps 1|projected    | BC        | rung3  | mirai-infection   | C2           |       1 |       2 |
| pgd|B eps 1|projected    | BC        | rung3  | mirai-infection   | ToolTransfer |       1 |       2 |
| pgd|B eps 1|projected    | BC        | rung5  | coap-amplificator | Recon        |       2 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | merlin            | C2           |       3 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-dos         | C2           |       3 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-dos         | DDoS         |       3 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-infection   | BruteForce   |       2 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-infection   | C2           |       3 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-infection   | Recon        |       1 |       0 |
| pgd|B eps 1|projected    | BC        | rung5  | mirai-infection   | ToolTransfer |       3 |       0 |
