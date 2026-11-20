# Fusion Engine Design

## Overview
The Insider Threat Fusion Engine is responsible for consolidating predictions and anomaly scores from three independently trained models into a single, cohesive risk assessment for each user session.

## Score Normalization
The three models (Isolation Forest, LSTM Autoencoder, and Graph Neural Network) compute anomaly scores on fundamentally different scales:
- **Isolation Forest** outputs depth-based anomaly scores.
- **LSTM Autoencoder** outputs sequence reconstruction Mean Squared Error (MSE).
- **GNN** outputs node feature reconstruction MSE based on graph neighborhood aggregations.

Directly comparing or averaging these raw scores is statistically invalid. Score normalization (using Min-Max scaling to map all scores to a strictly bounded `[0, 1]` range) is necessary to ensure that each model contributes proportionately to the final risk score, preventing a model with naturally large raw values from dominating the ensemble.

## Fusion Weights
The final composite risk score is calculated using a configurable weighted average. The initial weights are set to:
- **Isolation Forest:** `0.33` (Local behavioral anomalies)
- **LSTM Autoencoder:** `0.33` (Sequential behavioral anomalies)
- **GNN Autoencoder:** `0.34` (Structural/relationship anomalies)

These weights give roughly equal importance to each perspective of insider threat detection. A slight edge (0.01) is given to the GNN because structural relationships (e.g., interacting with a highly sensitive machine typically unused by the user's peers) are historically strong indicators of lateral movement and exfiltration in enterprise environments.

## Model Agreement
Model agreement provides crucial interpretability:
- A session flagged by a single model might indicate a minor deviation specific to one domain (e.g., sequence order).
- A session flagged by all three models (`all_three_flag = True`) provides high-confidence evidence of a holistic anomaly, deviating locally, sequentially, and structurally. 
- Agreement statistics are included in the output to help analysts prioritize alerts (e.g., investigating "Critical Risk" sessions with 3/3 model agreement first).

## Final Risk Categories
The `final_risk_score` (bounded `[0, 1]`) is mapped to human-readable categories to facilitate operational triage:
- **0.00 – 0.24 = LOW:** Normal behavior; no immediate action required.
- **0.25 – 0.49 = MEDIUM:** Slight deviations; suitable for bulk review or automated monitoring.
- **0.50 – 0.74 = HIGH:** Significant anomalies detected by one or more models; warrants analyst investigation.
- **0.75 – 1.00 = CRITICAL:** Extreme behavioral deviations highly correlated across models; warrants immediate incident response.

## Limitations
> **WARNING:**  
> The `final_risk_score` is a **composite risk score, not a probability of malicious activity.** 
> Unsupervised anomaly detection identifies *unusual* behavior, which can often be benign (e.g., a user starting a new project, an IT admin running a network scan, or a software update). It indicates how anomalous the session is compared to historical baselines, not the mathematical likelihood of malicious intent. Human context and further investigation are required to determine true threat validity.
