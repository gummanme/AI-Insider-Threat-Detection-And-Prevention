"""
run_fusion_engine.py
====================
Calculates a final composite risk score using weighted fusion of normalized anomaly scores from the Isolation Forest, LSTM, and GNN models.
"""

import os
import sys
import json
import logging
import pathlib
import warnings
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

warnings.filterwarnings('ignore')

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S')
log = logging.getLogger('fusion')

_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
REPORTS_DIR = _project_root / 'reports'

ALIGNED_FILE = PROCESSED_DIR / 'aligned_model_predictions.parquet'

FUSION_OUTPUT_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'
METRICS_FILE = REPORTS_DIR / 'fusion_metrics.json'
SCORE_DIST_PLOT = REPORTS_DIR / 'fusion_score_distribution.png'
RISK_LEVEL_PLOT = REPORTS_DIR / 'risk_level_distribution.png'

# Configurable Weights
WEIGHT_IF = 0.33
WEIGHT_LSTM = 0.33
WEIGHT_GNN = 0.34

issues = []
def ok(msg): print(f'  OK: {msg}')
def fail(msg): issues.append(f'FAIL: {msg}'); print(f'  FAIL: {msg}')

def main():
    log.info('--- Step 1: Load Aligned Predictions ---')
    if not ALIGNED_FILE.exists():
        fail(f'Input file missing: {ALIGNED_FILE}')
        return False
        
    df = pd.read_parquet(ALIGNED_FILE)
    ok(f'Loaded aligned predictions: {len(df):,} sessions')

    log.info('--- Step 2: Weighted Fusion ---')
    # Validate weights
    total_weight = WEIGHT_IF + WEIGHT_LSTM + WEIGHT_GNN
    if not np.isclose(total_weight, 1.0):
        fail(f'Weights must sum to 1.0 (currently {total_weight})')
        return False
        
    df['final_risk_score'] = (
        (df['if_score_norm'] * WEIGHT_IF) +
        (df['lstm_score_norm'] * WEIGHT_LSTM) +
        (df['gnn_score_norm'] * WEIGHT_GNN)
    ).clip(0.0, 1.0)
    
    ok(f'Computed final_risk_score in [0, 1]. Mean: {df["final_risk_score"].mean():.4f}')

    log.info('--- Step 3: Risk Categories ---')
    def map_risk_category(score):
        if score < 0.25: return 'LOW'
        if score < 0.50: return 'MEDIUM'
        if score < 0.75: return 'HIGH'
        return 'CRITICAL'
        
    df['risk_category'] = df['final_risk_score'].apply(map_risk_category)
    cat_counts = df['risk_category'].value_counts()
    for cat in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        count = cat_counts.get(cat, 0)
        ok(f'Category {cat:8s}: {count:,} ({count/len(df)*100:.2f}%)')

    log.info('--- Step 4: Model Agreement Logic ---')
    df['if_flag'] = df['if_anomaly_prediction']
    df['lstm_flag'] = df['lstm_anomaly_prediction']
    df['gnn_flag'] = df['gnn_anomaly_prediction']
    
    df['flag_count'] = df['if_flag'] + df['lstm_flag'] + df['gnn_flag']
    df['all_three_flag'] = (df['flag_count'] == 3).astype(int)
    
    flag_dist = df['flag_count'].value_counts().sort_index()
    for count, n_sessions in flag_dist.items():
        ok(f'Sessions with {count} flags: {n_sessions:,}')
        
    log.info('--- Step 5: Threat Ranking ---')
    # Top 20 Sessions
    top_sessions = df.sort_values('final_risk_score', ascending=False).head(20).reset_index(drop=True)
    top_sessions.index += 1
    
    # Top 20 Users (aggregated)
    user_agg = df.groupby('user').agg(
        mean_risk_score=('final_risk_score', 'mean'),
        max_risk_score=('final_risk_score', 'max'),
        critical_sessions=('risk_category', lambda x: (x == 'CRITICAL').sum()),
        total_sessions=('session_id', 'count')
    ).sort_values('mean_risk_score', ascending=False).reset_index()
    top_users = user_agg.head(20)
    top_users.index += 1
    
    print('\n[Top 10 Highest-Risk Sessions]')
    print(top_sessions[['session_id', 'user', 'final_risk_score', 'risk_category', 'flag_count']].head(10).to_string())
    
    print('\n[Top 10 Highest-Risk Users]')
    print(top_users.head(10).to_string())

    log.info('--- Step 6: Visualizations ---')
    # Final Score Distribution
    plt.figure(figsize=(10, 6))
    sns.histplot(df['final_risk_score'], bins=50, color='purple', alpha=0.7)
    plt.axvline(0.25, color='green', linestyle='--', label='MEDIUM Threshold')
    plt.axvline(0.50, color='orange', linestyle='--', label='HIGH Threshold')
    plt.axvline(0.75, color='red', linestyle='--', label='CRITICAL Threshold')
    plt.title('Final Risk Score Distribution')
    plt.xlabel('Risk Score')
    plt.ylabel('Session Count')
    plt.legend()
    plt.tight_layout()
    plt.savefig(SCORE_DIST_PLOT, dpi=150)
    plt.close()
    ok(f'Saved score distribution plot to {SCORE_DIST_PLOT.name}')
    
    # Risk Category Distribution
    plt.figure(figsize=(8, 6))
    cat_order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    colors = ['#2ca02c', '#ff7f0e', '#d62728', '#9467bd']
    sns.countplot(data=df, x='risk_category', order=cat_order, palette=colors)
    plt.title('Risk Level Distribution')
    plt.ylabel('Session Count')
    for i, cat in enumerate(cat_order):
        count = cat_counts.get(cat, 0)
        plt.text(i, count + (df.shape[0]*0.01), f'{count:,}', ha='center')
    plt.tight_layout()
    plt.savefig(RISK_LEVEL_PLOT, dpi=150)
    plt.close()
    ok(f'Saved risk level plot to {RISK_LEVEL_PLOT.name}')

    log.info('--- Step 7: Save Outputs ---')
    df.to_parquet(FUSION_OUTPUT_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Saved final scores to {FUSION_OUTPUT_FILE.name} ({FUSION_OUTPUT_FILE.stat().st_size/1024:.1f} KB)')
    
    metrics = {
        'total_sessions': len(df),
        'weights': {
            'isolation_forest': WEIGHT_IF,
            'lstm': WEIGHT_LSTM,
            'gnn': WEIGHT_GNN
        },
        'risk_distribution': {
            'LOW': int(cat_counts.get('LOW', 0)),
            'MEDIUM': int(cat_counts.get('MEDIUM', 0)),
            'HIGH': int(cat_counts.get('HIGH', 0)),
            'CRITICAL': int(cat_counts.get('CRITICAL', 0))
        },
        'model_agreement': {
            '0_flags': int(flag_dist.get(0, 0)),
            '1_flag': int(flag_dist.get(1, 0)),
            '2_flags': int(flag_dist.get(2, 0)),
            '3_flags': int(flag_dist.get(3, 0))
        },
        'top_users': top_users.head(20).to_dict(orient='records'),
        'top_sessions': top_sessions[['session_id', 'user', 'final_risk_score', 'risk_category']].head(20).to_dict(orient='records')
    }
    with open(METRICS_FILE, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, indent=2)
    ok(f'Saved metrics to {METRICS_FILE.name}')
    
    log.info('--- Final Validation Summary ---')
    if not issues:
        print('  OVERALL RESULT: PASS')
        return True
    else:
        print('  OVERALL RESULT: FAIL')
        for issue in issues: print(f'    * {issue}')
        return False

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
