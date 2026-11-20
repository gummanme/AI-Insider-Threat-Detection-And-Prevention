import json
import pathlib
import os

def create_notebook():
    cells = []
    
    def add_md(text):
        cells.append({
            "cell_type": "markdown",
            "metadata": {},
            "source": [line + "\n" for line in text.strip().split("\n")]
        })
        
    def add_code(text):
        cells.append({
            "cell_type": "code",
            "execution_count": None,
            "metadata": {},
            "outputs": [],
            "source": [line + "\n" for line in text.strip("\n").split("\n")]
        })

    add_md("""
# 10 - GraphRAG Contextual Explanation Layer
This notebook demonstrates the Retrieval-Augmented Generation process. We retrieve timeline events, graph structures, and SHAP features for the most anomalous sessions, creating a grounded contextual explanation.
""")

    add_code("""
import os
import sys
import pandas as pd
import numpy as np
import networkx as nx
import matplotlib.pyplot as plt
import pathlib
import warnings

warnings.filterwarnings('ignore')
plt.rcParams['figure.figsize'] = (10, 6)
""")

    add_md("## Configuration and Paths")
    add_code("""
_project_root = pathlib.Path(os.path.abspath('')).parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
TIMELINE_FILE = PROCESSED_DIR / 'master_timeline.parquet'
GNN_NODES = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES = PROCESSED_DIR / 'gnn_edges.parquet'
RISK_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'
SHAP_FILE = PROCESSED_DIR / 'shap_explanations.parquet'
""")

    add_md("## Step 1: Load Data Sources")
    add_code("""
df_timeline = pd.read_parquet(TIMELINE_FILE, columns=['session_id', 'user', 'pc'])
df_nodes = pd.read_parquet(GNN_NODES, columns=['node_id', 'name', 'node_type'])
df_edges = pd.read_parquet(GNN_EDGES, columns=['src_node_id', 'dst_node_id'])
df_risk = pd.read_parquet(RISK_FILE)
df_shap = pd.read_parquet(SHAP_FILE)

print("Loaded all datasets.")
""")

    add_md("## Step 2: Build Context Engine")
    add_md("We build mappings and degree counts to contextualize the behavior.")
    add_code("""
name_to_id = dict(zip(df_nodes['name'], df_nodes['node_id']))
id_to_name = dict(zip(df_nodes['node_id'], df_nodes['name']))

src_counts = df_edges['src_node_id'].value_counts()
dst_counts = df_edges['dst_node_id'].value_counts()
""")

    add_md("## Step 3: Natural Language Generation (Templating)")
    add_code("""
def generate_nlg(evidence):
    user = evidence['user']
    pc = evidence['pc']
    session = evidence['session_id'][:8]
    risk = evidence['final_risk_score']
    category = evidence['risk_level']
    agreement = evidence['model_agreement']
    
    flagged_by = []
    if evidence['if_flag']: flagged_by.append('Isolation Forest')
    if evidence['lstm_flag']: flagged_by.append('LSTM')
    if evidence['gnn_flag']: flagged_by.append('GNN')
    flag_str = ", ".join(flagged_by) if flagged_by else "None"
    
    shap_feats = [f['feature'] for f in evidence['shap_top_features']]
    shap_str = ", ".join(shap_feats) if shap_feats else "unknown factors"
    
    user_degree = evidence['graph_relationships']['user_historical_pcs']
    pc_degree = evidence['graph_relationships']['pc_historical_users']
    event_count = evidence['timeline_events']['session_event_count']
    
    return (f"Session `{session}...` (User: {user} on PC: {pc}) was flagged with {category} risk (Score: {risk:.3f}). "
            f"{agreement} out of 3 models agreed this was anomalous. Specifically, the {flag_str} model(s) flagged this session. "
            f"Explainability analysis highlights {shap_str} as the primary behavioral drivers of this alert. "
            f"Structurally, {user} interacts with {user_degree} unique PCs historically, and {pc} is accessed by {pc_degree} unique users. "
            f"Operationally, the session comprises {event_count} distinct events.")
""")

    add_md("## Step 4: Execute GraphRAG for Top Suspicious Session")
    add_code("""
top_session = df_risk.sort_values('final_risk_score', ascending=False).iloc[0]

session_id = top_session['session_id']
user = top_session['user']
pc = top_session['pc']

# Retrieve timeline context
event_count = len(df_timeline[df_timeline['session_id'] == session_id])

# Retrieve graph context
u_id = name_to_id.get(user)
p_id = name_to_id.get(pc)
u_deg = int(src_counts.get(u_id, 0)) if u_id else 0
p_deg = int(dst_counts.get(p_id, 0)) if p_id else 0

# Retrieve SHAP context
s_shap = df_shap[df_shap['session_id'] == session_id].copy()
s_shap['abs_shap'] = s_shap['shap_value'].abs()
top_feat = s_shap.sort_values('abs_shap', ascending=False).head(3)

evidence = {
    'session_id': session_id,
    'user': user,
    'pc': pc,
    'final_risk_score': float(top_session['final_risk_score']),
    'risk_level': top_session['risk_category'],
    'model_agreement': int(top_session['flag_count']),
    'if_flag': bool(top_session['if_flag']),
    'lstm_flag': bool(top_session['lstm_flag']),
    'gnn_flag': bool(top_session['gnn_flag']),
    'graph_relationships': {'user_historical_pcs': u_deg, 'pc_historical_users': p_deg},
    'timeline_events': {'session_event_count': event_count},
    'shap_top_features': [{'feature': r['feature']} for _, r in top_feat.iterrows()]
}

print("== STRUCTURED EVIDENCE ==")
import pprint
pprint.pprint(evidence)

print("\\n== GENERATED EXPLANATION ==")
print(generate_nlg(evidence))
""")

    nb = {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3"
            }
        },
        "nbformat": 4,
        "nbformat_minor": 4
    }
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\10_graphrag.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
