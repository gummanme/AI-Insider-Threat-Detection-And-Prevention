# Model Evaluation and Alignment Report

## Overview
This report evaluates the three implemented anomaly detection models (Isolation Forest, LSTM, GNN).
- **Isolation Forest:** Session-level anomaly detection.
- **LSTM:** Session-level behavioral sequence anomaly detection.
- **GNN:** User-level structural anomaly detection.

## Overlap Statistics (Session Level)
| Category | Session Count |
|----------|---------------|
| Total Sessions | 470,591 |
| No Anomalies | 419,017 |
| IF Only | 3,770 |
| LSTM Only | 16,252 |
| GNN Only | 22,532 |
| IF + LSTM | 2,545 |
| IF + GNN | 1,687 |
| LSTM + GNN | 3,378 |
| **All Three** | **1,410** |

## Normalization Method
Scores from all three models were min-max normalized to a range of [0, 1] to facilitate direct comparison and future fusion.
A `combined_score_norm` was calculated as the unweighted mean of the three normalized scores.

## Top Consistently Suspicious Users
Based on the combined mean normalized score across all their sessions.

| user    |   if_score_mean |   lstm_score_mean |   gnn_score_mean |   combined_score_mean |   session_count |
|:--------|----------------:|------------------:|-----------------:|----------------------:|----------------:|
| AVM0947 |        0.803767 |       0.101235    |         0.889706 |              0.598236 |             375 |
| MLL0598 |        0.604546 |       0.000677547 |         0.863362 |              0.489528 |             346 |
| BRM0995 |        0.620291 |       0.0864316   |         0.746203 |              0.484309 |             642 |
| MSS0001 |        0.408108 |       0.000747201 |         1        |              0.469618 |             614 |
| ZKS0899 |        0.766365 |       0.0931951   |         0.473966 |              0.444509 |             385 |
| BJM0111 |        0.704775 |       0.181596    |         0.409702 |              0.432024 |             442 |
| HCM0267 |        0.803743 |       0.108442    |         0.338735 |              0.416973 |             346 |
| BJP0134 |        0.640035 |       0.0860144   |         0.519958 |              0.415336 |             615 |
| HSB0196 |        0.840575 |       0.144019    |         0.239896 |              0.408164 |             494 |
| VTT0385 |        0.600375 |       0.0920585   |         0.517526 |              0.40332  |             379 |

## Files Generated
- `aligned_model_predictions.parquet`: Dataset containing all raw and normalized scores.
- `model_score_distributions.png`: Score distribution histograms.
- `model_overlap_upset.png`: Model agreement bar chart.
