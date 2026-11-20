# AI Model Analytics Dashboard Documentation

## Overview
The AI Model Analytics Dashboard provides real-time, comprehensive visibility into all four core machine learning pipeline components within the Insider Threat Detection System:
1. **Isolation Forest** (Session-level tabular anomaly detection)
2. **LSTM Autoencoder** (Sequence-based reconstruction error anomaly detection)
3. **Graph Neural Network / GraphSAGE** (User-level graph structural anomaly detection)
4. **Fusion Engine** (Weighted risk score integration & multi-model consensus)

---

## Architectural & Design Principles

### Clean Architecture Layers
- **Domain Layer (`backend/app/domain/models/analytics.py`)**: Defines Pydantic data schemas (`IsolationForestAnalytics`, `LSTMAnalytics`, `GNNAnalytics`, `FusionAnalytics`, `ModelAnalyticsResponse`).
- **Application Layer (`backend/app/application/use_cases/analytics.py`, `interfaces/analytics_repository.py`)**: Abstract interface `IAnalyticsRepository` and use case `GetModelAnalyticsUseCase`.
- **Infrastructure Layer (`backend/app/infrastructure/analytics/model_analytics_repository.py`)**: Concrete repository that parses pre-computed JSON metrics files from `reports/`.
- **Presentation Layer (`backend/app/presentation/api/v1/analytics.py`)**: REST endpoint `GET /api/v1/analytics/models` protected by JWT authentication.
- **Frontend Presentation (`frontend/src/pages/ModelAnalytics.tsx`)**: React + TypeScript page utilizing Recharts for data visualization and dark-mode styled cards.

### Critical Metrics Clarification
- **Anomaly Rate vs. Accuracy**: Anomaly rates measure the percentage of total sessions or users flagged as anomalous by an unsupervised model based on its decision threshold. Ground-truth labels are not available for this dataset; therefore, **anomaly rate is NOT classification accuracy**. Accuracy, Precision, Recall, and F1 metrics are explicitly documented as *Not available*.

---

## API Endpoint Details

### `GET /api/v1/analytics/models`
- **Authentication**: Bearer JWT Token required
- **Response Format**: JSON (`ModelAnalyticsResponse`)
- **Source Files Consumed**:
  - `reports/isolation_forest_metrics.json`
  - `reports/lstm_metrics.json`
  - `reports/gnn_metrics.json`
  - `reports/fusion_metrics.json`

---

## Verified Metric Values

### 1. Isolation Forest (Session-Level)
- **Total Sessions Analyzed**: 470,591
- **Normal Sessions**: 461,179
- **Anomalies Flagged**: 9,412
- **Anomaly Rate**: 2.00%
- **Hyperparameters**: 200 trees, 16 features, 0.02 contamination
- **Score Range**: Min 0.3655, Mean 0.4402, Max 0.7418, P95 0.5568

### 2. LSTM Autoencoder (Sequence-Level)
- **Total Sessions Analyzed**: 470,591
- **Normal Sessions**: 447,006
- **Anomalies Flagged**: 23,585
- **Anomaly Rate**: 5.01%
- **Training Performance**:
  - **Validation Loss**: 0.1260
  - **Final Train Loss**: 0.1290
  - **Threshold (95th Percentile)**: 0.3077
- **Reconstruction Error**: Mean 0.0432, Std 0.1529, Max 4.3294

### 3. Graph Neural Network (User-Level GraphSAGE)
- **Total Users Analyzed**: 1,000
- **Normal Users**: 950
- **Anomalous Users Flagged**: 50
- **Anomaly Rate**: 5.00%
- **Graph Dimensions**: 2,003 nodes, 48,542 edges
- **Threshold (95th Percentile)**: 0.0200
- **Score Range**: Min 0.0000, Mean 0.0083, Max 0.0509

### 4. Fusion Engine (Risk Integration)
- **Total Sessions Processed**: 470,591
- **Model Weights**: Isolation Forest (0.33), LSTM (0.33), GNN (0.34)
- **Risk Category Distribution**:
  - **LOW Risk**: 433,831 sessions
  - **MEDIUM Risk**: 35,570 sessions
  - **HIGH Risk**: 1,190 sessions
  - **CRITICAL Risk**: 0 sessions
- **Multi-Model Consensus / Agreement**:
  - **0 Models Flagged**: 419,017 sessions
  - **1 Model Flagged**: 42,554 sessions
  - **2 Models Flagged**: 7,610 sessions
  - **3 Models Flagged**: 1,410 sessions

---

## Verification & Testing Commands

### Backend Automated Tests
```powershell
py -m pytest backend/tests/api/v1/test_analytics.py
```
*Result*: 10/10 tests passed in 0.20s.

### Frontend Production Build
```powershell
npm run build
```
*Result*: TypeScript compilation and Vite bundling passed cleanly (`dist/index.html` generated).
