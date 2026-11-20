# GraphRAG Contextual Explanation Design

## Overview
The GraphRAG (Graph Retrieval-Augmented Generation) layer provides contextual, human-readable explanations for anomalous sessions flagged by the Fusion Engine. By structurally retrieving evidence across multiple dimensions (timeline events, GNN topology, SHAP feature importance), the system grounds model scores in concrete operational reality.

## Retrieval Strategy (Graph-Based)
This system does NOT use vector semantic search or embeddings. Because the data in this environment is heavily tabular and categorically exact (e.g., specific PC names, specific event types, exact feature contribution scores), exact programmatic joins across the datasets yield far superior accuracy without the hallucination risks of semantic retrieval.

For a targeted suspicious session, the engine retrieves:
1. **Core Context:** User ID, Session ID, and associated PC.
2. **Model Metrics:** 
   - Final Fusion Risk Score
   - Risk Category
   - Isolation Forest Score
   - LSTM Score
   - GNN Score
   - Model Agreement Flags
3. **Behavioral Explanation:** Top 3 anomalous features provided directly by SHAP.
4. **Structural Context (Graph):**
   - The user's historical degree (how many unique PCs they access).
   - The PC's historical degree (how many unique users access it).
   - This contextualizes whether the relationship is a 1-to-1 dedicated workstation or a highly shared server.
5. **Operational Reality (Timeline):** The exact number of underlying events logged during that session.

## Generation Strategy (LLM-Independent)
To ensure the system works reliably without paid APIs or heavy local models, the Natural Language Generation (NLG) is implemented via **Deterministic Templating**. The system acts as the "Generator" in RAG by weaving the structured evidence into a standard narrative paragraph.

*Example Output:*
> "Session `35439c79...` (User: AJF0370 on PC: PC-3712) was flagged with HIGH risk (Score: 0.667). 2 out of 3 models agreed this was anomalous. The Isolation Forest model (Score: 0.612) and GNN model (Score: 0.851) flagged this session. Explainability analysis highlights file access volume and USB disconnection events as the primary drivers of this alert. Structurally, AJF0370 interacts with 4 unique PCs, and PC-3712 is accessed by 1 unique users. The session comprises 142 distinct events."

*Note on Extensibility:* The code is designed so that a lightweight LLM (e.g., a local Llama 3 instance) could easily replace the template function by passing it the `evidence_object` as a JSON string.

## Evidence Validation
Every generated explanation runs through a strict validation suite:
- **Entity Existence:** Does the user and PC exist in the master timeline?
- **Relationship Validity:** Does the user actually map to that PC in the graph edges?
- **Score Parity:** Does the `final_risk_score` in the evidence dictionary match the exact float in `final_risk_scores.parquet`?
- **Data Grounding:** If the explanation claims a specific SHAP feature, is it present in `shap_explanations.parquet`?

## Limitations
> **WARNING**
> - Contextual correlation does NOT prove malicious intent.
> - High model agreement and structural anomaly simply mean the behavior is historically rare for that user/PC cluster.
> - All explanations are derivations of unsupervised ML deviations. True threat attribution requires human verification of the underlying events.
