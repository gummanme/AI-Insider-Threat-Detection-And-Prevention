# Alerts API Documentation

The Alerts API sits on top of the previously built ML Pipeline. It synthesizes and structures raw `final_risk_scores.parquet`, `shap_explanations.parquet`, and `graphrag_evidence.parquet` outputs to provide rich, unified alert context and natural language explanations.

## Architectural Design
Following the **Clean Architecture** constraints, this API implements a Singleton `ParquetAlertRepository`. Because all three parquet outputs are extremely well-structured and low footprint (under ~40MB total), this module loads them entirely into pandas DataFrames in-memory on backend startup. This permits real-time dataframe slicing to fuse SHAP features, Graph degree contexts, and IF/LSTM/GNN model scores together instantaneously for any requested session.

## Endpoints

### 1. `GET /api/v1/alerts`
Retrieves a paginated list of high-level alert summaries sorted by `final_risk_score` descending.

**Parameters:**
- `page` (int, default=1)
- `page_size` (int, default=50)
- `risk_level` (str, optional): e.g., `HIGH`, `CRITICAL`
- `min_risk_score` (float, optional)
- `user` (str, optional)
- `pc` (str, optional)
- `flag_count` (int, optional): `0`, `1`, `2`, `3`

**Sample Base Response:**
```json
{
  "items": [
    {
      "alert_id": "977c2ad0-8caf-4f89-bf8a-a68f941f0830",
      "session_id": "977c2ad0-8caf-4f89-bf8a-a68f941f0830",
      "user": "AVM0947",
      "pc": "PC-0285",
      "final_risk_score": 0.690,
      "risk_level": "HIGH",
      "flag_count": 3,
      "if_flag": true,
      "lstm_flag": true,
      "gnn_flag": true,
      "timestamp": null
    }
  ],
  "total": 470591,
  "page": 1,
  "page_size": 1,
  "total_pages": 470591
}
```

### 2. `GET /api/v1/alerts/{session_id}`
Retrieves the deep investigative context for a specific session. This performs an automatic fusion of models, SHAP, and GraphRAG.

**Sample Context Response:**
```json
{
  "session_id": "977c2ad0-8caf-4f89-bf8a-a68f941f0830",
  "user": "AVM0947",
  "pc": "PC-0285",
  "model_scores": {
    "final_risk_score": 0.6898,
    "if_score": 0.882,
    "lstm_score": 0.291,
    "gnn_score": 0.889,
    "flag_count": 3
  },
  "shap_evidence": {
    "top_features": [
      {
        "feature": "usb_connect_count",
        "feature_value": 9.0,
        "contribution": -1.835,
        "direction": "anomalous"
      }
    ]
  },
  "graph_evidence": {
    "relationships": {
      "user_historical_pcs": 30,
      "pc_historical_users": 25
    }
  },
  "behavioral_evidence": {
    "session_event_count": 46
  }
}
```

### 3. `GET /api/v1/alerts/{session_id}/explanation`
Retrieves a highly sanitized, LLM-independent grounded text explanation.

**Sample Explanation Response:**
```json
{
  "session_id": "977c2ad0-8caf-4f89-bf8a-a68f941f0830",
  "risk_level": "HIGH",
  "final_risk_score": 0.690,
  "model_agreement": 3,
  "top_shap_features": ["usb_connect_count", "usb_disconnect_count", "file_access_count"],
  "graph_context": {
    "user_historical_pcs": 30,
    "pc_historical_users": 25
  },
  "grounded_explanation": "Session 977c2ad0... (User: AVM0947 on PC: PC-0285) was flagged with HIGH risk (Score: 0.690). Structurally, AVM0947 interacts with 30 unique PCs historically, and PC-0285 is accessed by 25 unique users. Operationally, the session comprises 46 distinct events."
}
```

## Security
Endpoints require `Authorization: Bearer <token>` via the JWT dependency layer (`get_current_active_user`).

## Limits
Because GraphRAG context was explicitly computed only for the top 20 most severe alerts, the `graph_evidence` object will return as `null` for non-top-20 sessions, and the grounded explanation will gracefully fallback to a standard notification.
