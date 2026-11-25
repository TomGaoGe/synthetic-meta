# Permutation importance: transformer (seed 0), clean test set

Unshuffled: {"PR-AUC": 0.999, "recall": 0.984, "tactic macro-F1": 0.826, "within 5": 0.988}. Each row shuffles one feature; larger drop = the model relies on it more.

| feature             |   drop in PR-AUC |   drop in recall |   drop in tactic macro-F1 |   drop in within 5 |
|:--------------------|-----------------:|-----------------:|--------------------------:|-------------------:|
| log_pkts            |            0.871 |            0.931 |                     0.509 |              0.15  |
| log_duration        |            0.02  |            0.007 |                     0.156 |              0.013 |
| proto_other         |            0.006 |            0.008 |                     0.123 |              0.05  |
| win_dst_seen        |            0.004 |            0.011 |                     0.093 |              0     |
| win_same_dport_frac |            0.003 |            0.005 |                     0.189 |              0     |
| log_dt_prev         |            0.002 |            0.002 |                     0.029 |              0     |
| win_log_rate        |            0.002 |            0.001 |                     0.016 |              0     |
| log_bytes           |            0.001 |            0.022 |                     0.082 |              0.094 |
| proto_tcp           |            0.001 |            0.018 |                     0.037 |              0.044 |
| win_uniq_dport      |            0.001 |            0.002 |                    -0.004 |              0.013 |
| log_bytes_per_pkt   |            0     |            0.017 |                     0.046 |              0.069 |
| win_dport_seen      |            0     |            0     |                     0.089 |              0.006 |
| proto_udp           |            0     |            0.006 |                    -0.002 |              0     |
| dst_same_net        |            0     |            0     |                     0.001 |              0     |
| host_is_src         |            0     |            0     |                     0     |              0     |
| win_uniq_dst        |           -0     |           -0.002 |                    -0.009 |              0.006 |
