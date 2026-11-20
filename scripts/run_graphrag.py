"""
run_graphrag.py
===============
Executes the GraphRAG retrieval layer to generate grounded, contextual explanations for the highest-risk sessions.
"""

import os
import sys
import json
import logging
import pathlib
import warnings
import pandas as pd
import numpy as np
import networkx as nx
import matplotlib.pyplot as plt

warnings.filterwarnings('ignore')

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S')
log = logging.getLogger('graphrag')

_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
REPORTS_DIR = _project_root / 'reports'

TIMELINE_FILE = PROCESSED_DIR / 'master_timeline.parquet'
GNN_NODES = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES = PROCESSED_DIR / 'gnn_edges.parquet'
RISK_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'
SHAP_FILE = PROCESSED_DIR / 'shap_explanations.parquet'

OUTPUT_EVIDENCE = PROCESSED_DIR / 'graphrag_evidence.parquet'
OUTPUT_EXPLANATIONS = REPORTS_DIR / 'graphrag_explanations.json'
OUTPUT_VALIDATION = REPORTS_DIR / 'graphrag_validation.json'
OUTPUT_VISUALIZATION = REPORTS_DIR / 'graphrag_context.png'

issues = []
def ok(msg): print(f'  OK: {msg}')
def fail(msg): issues.append(f'FAIL: {msg}'); print(f'  FAIL: {msg}')

def generate_nlg(evidence):
    """Deterministically generates a human-readable explanation from the structured evidence."""
    user = evidence['user']
    pc = evidence['pc']
    session = evidence['session_id'][:8]
    risk = evidence['final_risk_score']
    category = evidence['risk_level']
    agreement = evidence['model_agreement']
    
    # Identify which models flagged
    flagged_by = []
    if evidence['if_flag']: flagged_by.append('Isolation Forest')
    if evidence['lstm_flag']: flagged_by.append('LSTM')
    if evidence['gnn_flag']: flagged_by.append('GNN')
    flag_str = ", ".join(flagged_by) if flagged_by else "None"
    
    # SHAP
    shap_feats = [f['feature'] for f in evidence['shap_top_features']]
    shap_str = ", ".join(shap_feats) if shap_feats else "unknown factors"
    
    # Graph Context
    user_degree = evidence['graph_relationships']['user_historical_pcs']
    pc_degree = evidence['graph_relationships']['pc_historical_users']
    
    # Timeline Context
    event_count = evidence['timeline_events']['session_event_count']
    
    explanation = (
        f"Session `{session}...` (User: {user} on PC: {pc}) was flagged with {category} risk (Score: {risk:.3f}). "
        f"{agreement} out of 3 models agreed this was anomalous. Specifically, the {flag_str} model(s) flagged this session. "
        f"Explainability analysis highlights {shap_str} as the primary behavioral drivers of this alert. "
        f"Structurally, {user} interacts with {user_degree} unique PCs historically, and {pc} is accessed by {pc_degree} unique users. "
        f"Operationally, the session comprises {event_count} distinct events."
    )
    return explanation

def main():
    log.info('--- Step 1: Load Data Sources ---')
    for p in [TIMELINE_FILE, GNN_NODES, GNN_EDGES, RISK_FILE, SHAP_FILE]:
        if not p.exists():
            fail(f"Missing required file: {p}")
            return False
            
    df_timeline = pd.read_parquet(TIMELINE_FILE, columns=['session_id', 'user', 'pc'])
    df_nodes = pd.read_parquet(GNN_NODES, columns=['node_id', 'name', 'node_type'])
    df_edges = pd.read_parquet(GNN_EDGES, columns=['src_node_id', 'dst_node_id'])
    df_risk = pd.read_parquet(RISK_FILE)
    df_shap = pd.read_parquet(SHAP_FILE)
    
    ok("Successfully loaded all project datasets.")
    
    log.info('--- Step 2: Build Graph References ---')
    # Create name -> id mappings
    name_to_id = dict(zip(df_nodes['name'], df_nodes['node_id']))
    id_to_name = dict(zip(df_nodes['node_id'], df_nodes['name']))
    
    # Calculate degrees
    src_counts = df_edges['src_node_id'].value_counts()
    dst_counts = df_edges['dst_node_id'].value_counts()
    
    log.info('--- Step 3: Retrieve Context for Top 20 Sessions ---')
    top_sessions = df_risk.sort_values('final_risk_score', ascending=False).head(20)
    
    evidence_objects = []
    explanations = []
    
    for _, row in top_sessions.iterrows():
        session_id = row['session_id']
        user = row['user']
        pc = row['pc']
        
        # 1. Timeline Evidence
        session_events = df_timeline[df_timeline['session_id'] == session_id]
        event_count = len(session_events)
        
        # 2. Graph Evidence
        user_node_id = name_to_id.get(user)
        pc_node_id = name_to_id.get(pc)
        
        # User degree (how many PCs they connect to - outgoing edges)
        user_degree = int(src_counts.get(user_node_id, 0)) if user_node_id else 0
        # PC degree (how many users connect to it - incoming edges)
        pc_degree = int(dst_counts.get(pc_node_id, 0)) if pc_node_id else 0
        
        # 3. SHAP Evidence
        session_shap = df_shap[df_shap['session_id'] == session_id]
        top_shap = []
        if not session_shap.empty:
            # Sort by absolute shap_value magnitude
            session_shap['abs_shap'] = session_shap['shap_value'].abs()
            top_feats = session_shap.sort_values('abs_shap', ascending=False).head(3)
            for _, sf in top_feats.iterrows():
                top_shap.append({
                    'feature': sf['feature'],
                    'contribution': float(sf['shap_value']),
                    'direction': sf['contribution_direction']
                })
        
        # 4. Construct Evidence Object
        evidence = {
            'session_id': session_id,
            'user': user,
            'pc': pc,
            'final_risk_score': float(row['final_risk_score']),
            'risk_level': row['risk_category'],
            'model_agreement': int(row['flag_count']),
            'if_score': float(row['if_score_norm']),
            'lstm_score': float(row['lstm_score_norm']),
            'gnn_score': float(row['gnn_score_norm']),
            'if_flag': bool(row['if_flag']),
            'lstm_flag': bool(row['lstm_flag']),
            'gnn_flag': bool(row['gnn_flag']),
            'graph_relationships': {
                'user_historical_pcs': user_degree,
                'pc_historical_users': pc_degree
            },
            'timeline_events': {
                'session_event_count': event_count
            },
            'shap_top_features': top_shap
        }
        evidence_objects.append(evidence)
        
        # 5. Generate Explanation
        explanation_text = generate_nlg(evidence)
        explanations.append({
            'session_id': session_id,
            'user': user,
            'final_risk_score': float(row['final_risk_score']),
            'generated_explanation': explanation_text
        })
        
    ok(f"Retrieved and generated explanations for {len(evidence_objects)} sessions.")
    print(f"\n[Example Grounded Explanation]\n  -> {explanations[0]['generated_explanation']}\n")

    log.info('--- Step 4: Validate Retrievals ---')
    validation_results = {
        'total_validated': len(evidence_objects),
        'checks': {}
    }
    
    passed_all = True
    for ev in evidence_objects:
        sid = ev['session_id']
        u = ev['user']
        # Check user exists
        user_exists = u in name_to_id
        # Check score matches
        original_score = float(df_risk[df_risk['session_id'] == sid]['final_risk_score'].iloc[0])
        score_matches = np.isclose(ev['final_risk_score'], original_score)
        # Timeline matches
        event_count_valid = ev['timeline_events']['session_event_count'] > 0
        
        if not (user_exists and score_matches and event_count_valid):
            passed_all = False
            validation_results['checks'][sid] = 'FAILED'
        else:
            validation_results['checks'][sid] = 'PASSED'
            
    validation_results['overall_status'] = 'PASS' if passed_all else 'FAIL'
    if passed_all:
        ok("All retrieved contexts perfectly match upstream grounded datasets.")
    else:
        fail("Data validation failed for some sessions. Hallucinations or missing data detected.")
        return False

    log.info('--- Step 5: Save Outputs ---')
    # Save Evidence Parquet
    df_evidence = pd.json_normalize(evidence_objects)
    df_evidence.to_parquet(OUTPUT_EVIDENCE, index=False, compression='snappy')
    ok(f"Saved {OUTPUT_EVIDENCE.name}")
    
    # Save Explanations JSON
    with open(OUTPUT_EXPLANATIONS, 'w', encoding='utf-8') as f:
        json.dump(explanations, f, indent=2)
    ok(f"Saved {OUTPUT_EXPLANATIONS.name}")
    
    # Save Validation JSON
    with open(OUTPUT_VALIDATION, 'w', encoding='utf-8') as f:
        json.dump(validation_results, f, indent=2)
    ok(f"Saved {OUTPUT_VALIDATION.name}")

    log.info('--- Step 6: Graph Visualization ---')
    # We will visualize the bipartite subgraph involving the top 5 suspicious users and their PCs
    top_5_users = list(set([ev['user'] for ev in evidence_objects[:5]]))
    top_5_user_ids = [name_to_id[u] for u in top_5_users if u in name_to_id]
    
    G = nx.Graph()
    # Find all edges involving these users
    sub_edges = df_edges[df_edges['src_node_id'].isin(top_5_user_ids)]
    
    for _, edge in sub_edges.iterrows():
        u_id = edge['src_node_id']
        p_id = edge['dst_node_id']
        u_name = id_to_name.get(u_id, str(u_id))
        p_name = id_to_name.get(p_id, str(p_id))
        
        G.add_node(u_name, bipartite=0, type='user')
        G.add_node(p_name, bipartite=1, type='pc')
        G.add_edge(u_name, p_name)
        
    plt.figure(figsize=(10, 8))
    pos = nx.spring_layout(G, k=0.5, iterations=50)
    
    user_nodes = [n for n, attr in G.nodes(data=True) if attr['type'] == 'user']
    pc_nodes = [n for n, attr in G.nodes(data=True) if attr['type'] == 'pc']
    
    nx.draw_networkx_nodes(G, pos, nodelist=user_nodes, node_color='red', node_size=500, label='Suspicious Users')
    nx.draw_networkx_nodes(G, pos, nodelist=pc_nodes, node_color='lightblue', node_size=300, label='Accessed PCs')
    nx.draw_networkx_edges(G, pos, alpha=0.5)
    nx.draw_networkx_labels(G, pos, font_size=8)
    
    plt.title("Graph Context: Local Neighborhood of Top Suspicious Users")
    plt.legend()
    plt.axis('off')
    plt.tight_layout()
    plt.savefig(OUTPUT_VISUALIZATION, dpi=150)
    plt.close()
    ok(f"Saved local graph visualization to {OUTPUT_VISUALIZATION.name}")

    log.info('--- Final Summary ---')
    print('  OVERALL RESULT: PASS')
    return True

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
