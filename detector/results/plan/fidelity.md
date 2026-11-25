# Part 1: fidelity of generated data to its real source (real_v2)

Real source = the 9 UWF traces both v2 generators learned from. The floor compares each real trace's first half with its second half (per class), so it shows how much real traffic differs from itself.

## Joint: can a classifier tell real from generated? (ROC-AUC, leave-one-host-out; 0.5 = cannot)

|                      |   all features |   flow features |   context features |
|:---------------------|---------------:|----------------:|-------------------:|
| real vs real (floor) |          0.52  |           0.516 |              0.514 |
| real vs STAN v2      |          0.999 |           0.996 |              0.957 |
| real vs NetShare v2  |          1     |           0.999 |              0.995 |


## Marginals: mean Wasserstein-1 over the 16 features (in real-std units)

|                      |   benign |   attack |
|:---------------------|---------:|---------:|
| real vs real (floor) |    0.005 |    0.019 |
| real vs STAN v2      |    0.101 |    0.129 |
| real vs NetShare v2  |    0.15  |    0.356 |


### Per feature (attack flows)

|                     |   real vs real (floor) |   real vs STAN v2 |   real vs NetShare v2 |
|:--------------------|-----------------------:|------------------:|----------------------:|
| log_duration        |                  0.06  |             0.237 |                 0.425 |
| log_bytes           |                  0.027 |             0.131 |                 0.19  |
| log_pkts            |                  0.016 |             0.061 |                 0.105 |
| log_bytes_per_pkt   |                  0.035 |             0.321 |                 0.3   |
| proto_tcp           |                  0     |             0.009 |                 0.007 |
| proto_udp           |                  0     |             0.008 |                 0.007 |
| proto_other         |                  0     |             0     |                 0     |
| host_is_src         |                  0     |             0     |                 0     |
| dst_same_net        |                  0     |             0     |                 0.01  |
| log_dt_prev         |                  0.003 |             0.149 |                 1.17  |
| win_log_rate        |                  0.039 |             0.804 |                 1.633 |
| win_uniq_dst        |                  0.04  |             0.092 |                 0.553 |
| win_uniq_dport      |                  0.001 |             0.004 |                 0.024 |
| win_dst_seen        |                  0.018 |             0.042 |                 0.103 |
| win_dport_seen      |                  0.017 |             0.034 |                 0.072 |
| win_same_dport_frac |                  0.043 |             0.175 |                 1.1   |


### Per feature (benign flows)

|                     |   real vs real (floor) |   real vs STAN v2 |   real vs NetShare v2 |
|:--------------------|-----------------------:|------------------:|----------------------:|
| log_duration        |                  0.003 |             0.624 |                 0.072 |
| log_bytes           |                  0.001 |             0.085 |                 0.168 |
| log_pkts            |                  0     |             0.112 |                 0.123 |
| log_bytes_per_pkt   |                  0.002 |             0.237 |                 0.333 |
| proto_tcp           |                  0.001 |             0.005 |                 0.004 |
| proto_udp           |                  0.001 |             0.003 |                 0.001 |
| proto_other         |                  0     |             0.001 |                 0.002 |
| host_is_src         |                  0     |             0     |                 0     |
| dst_same_net        |                  0     |             0     |                 0.001 |
| log_dt_prev         |                  0.003 |             0.342 |                 0.533 |
| win_log_rate        |                  0.001 |             0.009 |                 0.04  |
| win_uniq_dst        |                  0.035 |             0.065 |                 0.357 |
| win_uniq_dport      |                  0.001 |             0.002 |                 0.012 |
| win_dst_seen        |                  0.003 |             0.003 |                 0.016 |
| win_dport_seen      |                  0.001 |             0.022 |                 0.033 |
| win_same_dport_frac |                  0.03  |             0.112 |                 0.698 |


## Timing and burst structure

|                               |   real v2 |   STAN v2 |   NetShare v2 |
|:------------------------------|----------:|----------:|--------------:|
| median gap, attack flows (s)  |     0.036 |     0.077 |         8.795 |
| median gap, benign flows (s)  |    30.235 |    29.765 |         8.123 |
| bursts                        |   442     |  1368     |       404     |
| median flows per burst        |   152     |     5     |         3     |
| median burst duration (s)     |  2348.18  |   210.87  |      1166.64  |
| median flows/s inside a burst |     0.069 |     0.035 |         0.005 |
| attack share per host (mean)  |     0.579 |     0.611 |         0.568 |


## Label mix per host (total-variation distance from the real trace; 0 = identical mix)

|             |   mean TVD |
|:------------|-----------:|
| STAN v2     |      0.153 |
| NetShare v2 |      0.022 |

