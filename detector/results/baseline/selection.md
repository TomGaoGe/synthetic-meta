# Baseline model selection (validation only)

Each setting trained with seeds [0, 1, 2]; the best mean validation tactic macro-F1 per model is chosen.

| arch        | config         |   val macro-F1 (mean) |   val macro-F1 (std) |   val within 1 (mean) |   best epoch (mean) | chosen   |
|:------------|:---------------|----------------------:|---------------------:|----------------------:|--------------------:|:---------|
| gru         | unregularised  |                 0.613 |                0.031 |                 0.301 |               1.667 |          |
| gru         | d32_dropout0.1 |                 0.659 |                0.028 |                 0.421 |               8.333 |          |
| gru         | d32_dropout0.3 |                 0.683 |                0.021 |                 0.376 |               7.333 | yes      |
| gru         | d64_dropout0.1 |                 0.634 |                0.047 |                 0.661 |               2.667 |          |
| gru         | d64_dropout0.3 |                 0.63  |                0.007 |                 0.728 |               3.667 |          |
| tcn         | unregularised  |                 0.644 |                0.007 |                 0.515 |               1     |          |
| tcn         | d32_dropout0.1 |                 0.655 |                0.017 |                 0.339 |               2     |          |
| tcn         | d32_dropout0.3 |                 0.656 |                0.019 |                 0.411 |               4.333 | yes      |
| tcn         | d64_dropout0.1 |                 0.648 |                0.007 |                 0.453 |               1.333 |          |
| tcn         | d64_dropout0.3 |                 0.653 |                0.037 |                 0.344 |               1.333 |          |
| transformer | unregularised  |                 0.622 |                0.043 |                 0.4   |               2     |          |
| transformer | d32_dropout0.1 |                 0.597 |                0.015 |                 0.387 |               3     |          |
| transformer | d32_dropout0.3 |                 0.593 |                0.038 |                 0.304 |               3     |          |
| transformer | d64_dropout0.1 |                 0.633 |                0.015 |                 0.347 |               3.667 | yes      |
| transformer | d64_dropout0.3 |                 0.628 |                0.019 |                 0.341 |               3.333 |          |
| bag         | unregularised  |                 0.588 |                0.015 |                 0.339 |               1     |          |
| bag         | d32_dropout0.1 |                 0.577 |                0.094 |                 0.219 |               2     |          |
| bag         | d32_dropout0.3 |                 0.611 |                0.016 |                 0.325 |               4.667 |          |
| bag         | d64_dropout0.1 |                 0.623 |                0.032 |                 0.371 |               4     | yes      |
| bag         | d64_dropout0.3 |                 0.614 |                0.006 |                 0.373 |               5     |          |
