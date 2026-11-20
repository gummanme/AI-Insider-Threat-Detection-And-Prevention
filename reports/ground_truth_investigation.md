# Ground Truth Investigation Report

## Analysis of Dataset Files
I inspected the files located in `C:\datas` to identify any reliable ground-truth labels that could be used for evaluating anomaly detection models. 

The columns of the provided dataset files are as follows:
1. **logon.csv**: `id`, `date`, `user`, `pc`, `activity`
2. **device.csv**: `id`, `date`, `user`, `pc`, `activity`
3. **file.csv**: `id`, `date`, `user`, `pc`, `filename`, `content`
4. **email.csv**: `id`, `date`, `user`, `pc`, `to`, `cc`, `bcc`, `from`, `size`, `attachments`, `content`
5. **psychometric.csv**: `employee_name`, `user_id`, `O`, `C`, `E`, `A`, `N`

**Findings:**
- There are no explicit columns denoting malicious users, malicious sessions, or attack periods.
- There is no `label`, `is_malicious`, `scenario`, or similar column in any of these files.
- The datasets only provide raw observational event logs and psychometric scores, representing purely unlabeled data.
- The output of the models (e.g., anomaly flags, risk levels) cannot be used as ground truth, as they are predictions, not empirical labels.

**Conclusion:**
Reliable ground-truth labels were not identified; therefore conventional supervised classification metrics cannot be legitimately calculated.

## Recommended Unsupervised Evaluation Metrics
Since classification metrics (Accuracy, Precision, Recall, F1-score, ROC-AUC, PR-AUC, Confusion Matrix) cannot be legitimately reported without ground truth, the following unsupervised evaluation metrics and statistical proxies are recommended for the research paper:

### 1. Isolation Forest
- **Anomaly Rate**: The percentage of instances flagged as anomalous.
- **Score Distribution**: Histogram and density plots of the raw anomaly scores to visualize separation.
- **Threshold Sensitivity**: How the anomaly rate changes across different threshold values.
- **Feature Importance (if available)**: Which features contribute most to the anomaly scores.

### 2. LSTM Autoencoder
- **Reconstruction Error Distribution**: Mean Squared Error (MSE) distribution across all sequences.
- **Validation Loss**: Learning curve of the validation loss during training to show convergence.
- **Anomaly Threshold**: The statistically derived threshold (e.g., 99th percentile of MSE) used to flag anomalies.
- **Anomaly Rate**: The percentage of sequences exceeding the reconstruction error threshold.

### 3. GNN Autoencoder
- **Reconstruction Error Distribution**: Distribution of node/edge reconstruction errors.
- **Training Loss**: Loss curve indicating how well the model learned the normative graph structure.
- **Anomaly Threshold**: The threshold used for classifying anomalous nodes or subgraphs.
- **Anomaly Rate**: Proportion of graphs or nodes flagged as anomalies.

### 4. Fusion Engine
- **Risk Score Distribution**: Distribution of the aggregated risk scores across all users or sessions.
- **Model Agreement (Concordance)**: Correlation matrix or agreement percentage between the Isolation Forest, LSTM, and GNN flags.
- **High-Risk Cohort Analysis**: Statistical profiling of the top 1% (or top N) highest-risk entities.
- **Score Stability**: How much the fusion risk score fluctuates over time for individual users.

## GROUND TRUTH STATUS
**NOT FOUND**

**Explanation:**
- Classification accuracy cannot be reported because there are no verified labels of malicious activity in the available data. Without knowing the actual true positives and true negatives, calculating metrics like Precision, Recall, F1, and ROC-AUC is mathematically impossible and would compromise the integrity of the evaluation.
- The recommended correct unsupervised evaluation metrics focus on analyzing the score distributions, reconstruction errors, model agreement, and the properties of the thresholding mechanisms.
