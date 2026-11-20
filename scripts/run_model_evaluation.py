"""
run_model_evaluation.py
=======================
Evaluates and aligns scores from Isolation Forest, LSTM, and GNN models.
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
log = logging.getLogger('eval')

_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
REPORTS_DIR = _project_root / 'reports'

IF_FILE = PROCESSED_DIR / 'isolation_forest_predictions.parquet'
LSTM_FILE = PROCESSED_DIR / 'lstm_predictions.parquet'
GNN_FILE = PROCESSED_DIR / 'gnn_predictions.parquet'

ALIGNED_FILE = PROCESSED_DIR / 'aligned_model_predictions.parquet'
EVAL_REPORT_FILE = REPORTS_DIR / 'model_evaluation.md'
DIST_PLOT_FILE = REPORTS_DIR / 'model_score_distributions.png'
OVERLAP_PLOT_FILE = REPORTS_DIR / 'model_overlap_upset.png'

issues = []

def ok(msg): print(f'  OK: {msg}')
def fail(msg): issues.append(f'FAIL: {msg}'); print(f'  FAIL: {msg}')

def main():
    log.info('--- Step 1: Load Predictions ---')
    if not all(p.exists() for p in [IF_FILE, LSTM_FILE, GNN_FILE]):
        fail('One or more prediction files are missing.')
        return False

    df_if = pd.read_parquet(IF_FILE)
    df_lstm = pd.read_parquet(LSTM_FILE)
    df_gnn = pd.read_parquet(GNN_FILE)

    ok(f'Isolation Forest (session): {len(df_if):,} rows')
    ok(f'LSTM (session): {len(df_lstm):,} rows')
    ok(f'GNN (user): {len(df_gnn):,} rows')

    # Rename IF score/pred to be explicitly 'if_'
    df_if = df_if.rename(columns={'anomaly_score': 'if_anomaly_score', 'anomaly_prediction': 'if_anomaly_prediction'})

    log.info('--- Step 2: Join Predictions ---')
    # Merge IF and LSTM on session_id
    df_merged = pd.merge(
        df_if[['session_id', 'user', 'pc', 'if_anomaly_score', 'if_anomaly_prediction']],
        df_lstm[['session_id', 'lstm_anomaly_score', 'lstm_anomaly_prediction']],
        on='session_id', how='inner'
    )
    # Merge with GNN on user
    df_merged = pd.merge(
        df_merged,
        df_gnn[['name', 'gnn_anomaly_score', 'gnn_anomaly_prediction']].rename(columns={'name': 'user'}),
        on='user', how='left'
    )
    ok(f'Merged dataset: {len(df_merged):,} rows')

    log.info('--- Step 3: Normalize Scores ---')
    def normalize(series):
        # MinMax scale to [0, 1]
        s_min = series.min()
        s_max = series.max()
        return (series - s_min) / (s_max - s_min + 1e-9)

    df_merged['if_score_norm'] = normalize(df_merged['if_anomaly_score'])
    df_merged['lstm_score_norm'] = normalize(df_merged['lstm_anomaly_score'])
    df_merged['gnn_score_norm'] = normalize(df_merged['gnn_anomaly_score'])
    
    # Combined score (simple average of normalized scores)
    df_merged['combined_score_norm'] = df_merged[['if_score_norm', 'lstm_score_norm', 'gnn_score_norm']].mean(axis=1)

    log.info('--- Step 4: Overlap Analysis ---')
    a_if = df_merged['if_anomaly_prediction'] == 1
    a_lstm = df_merged['lstm_anomaly_prediction'] == 1
    a_gnn = df_merged['gnn_anomaly_prediction'] == 1

    overlap_stats = {
        'total_sessions': len(df_merged),
        'if_only': int((a_if & ~a_lstm & ~a_gnn).sum()),
        'lstm_only': int((~a_if & a_lstm & ~a_gnn).sum()),
        'gnn_only': int((~a_if & ~a_lstm & a_gnn).sum()),
        'if_lstm_only': int((a_if & a_lstm & ~a_gnn).sum()),
        'if_gnn_only': int((a_if & ~a_lstm & a_gnn).sum()),
        'lstm_gnn_only': int((~a_if & a_lstm & a_gnn).sum()),
        'all_three': int((a_if & a_lstm & a_gnn).sum()),
        'no_anomalies': int((~a_if & ~a_lstm & ~a_gnn).sum())
    }
    
    for k, v in overlap_stats.items():
        ok(f'{k:15s}: {v:,}')

    log.info('--- Step 5: Identify Consistently Suspicious Users ---')
    # Group by user and aggregate scores
    user_agg = df_merged.groupby('user').agg(
        if_score_mean=('if_score_norm', 'mean'),
        lstm_score_mean=('lstm_score_norm', 'mean'),
        gnn_score_mean=('gnn_score_norm', 'mean'),
        combined_score_mean=('combined_score_norm', 'mean'),
        session_count=('session_id', 'count')
    ).sort_values('combined_score_mean', ascending=False).reset_index()

    top_10_users = user_agg.head(10)
    print(top_10_users)

    log.info('--- Step 6: Visualizations ---')
    # Distribution Plot
    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    sns.histplot(df_merged['if_score_norm'], bins=50, ax=axes[0], color='blue', alpha=0.6)
    axes[0].set_title('Isolation Forest (Normalized)')
    
    sns.histplot(df_merged['lstm_score_norm'], bins=50, ax=axes[1], color='orange', alpha=0.6)
    axes[1].set_title('LSTM (Normalized)')
    
    sns.histplot(df_merged['gnn_score_norm'], bins=50, ax=axes[2], color='green', alpha=0.6)
    axes[2].set_title('GNN (Normalized)')
    
    plt.tight_layout()
    plt.savefig(DIST_PLOT_FILE, dpi=150)
    plt.close()
    ok(f'Saved distribution plot to {DIST_PLOT_FILE.name}')

    # Overlap Bar Plot
    overlap_keys = ['if_only', 'lstm_only', 'gnn_only', 'if_lstm_only', 'if_gnn_only', 'lstm_gnn_only', 'all_three']
    overlap_vals = [overlap_stats[k] for k in overlap_keys]
    plt.figure(figsize=(10, 6))
    sns.barplot(x=overlap_keys, y=overlap_vals, palette='viridis')
    plt.xticks(rotation=45)
    plt.title('Model Agreement and Overlap (Session Level)')
    plt.ylabel('Number of Sessions')
    for i, v in enumerate(overlap_vals):
        plt.text(i, v + max(overlap_vals)*0.01, str(v), ha='center')
    plt.tight_layout()
    plt.savefig(OVERLAP_PLOT_FILE, dpi=150)
    plt.close()
    ok(f'Saved overlap plot to {OVERLAP_PLOT_FILE.name}')

    log.info('--- Step 7: Save Aligned Dataset ---')
    df_merged.to_parquet(ALIGNED_FILE, index=False, engine='pyarrow', compression='snappy')
    ok(f'Saved aligned dataset to {ALIGNED_FILE.name} ({ALIGNED_FILE.stat().st_size/1024:.1f} KB)')

    log.info('--- Step 8: Save Report ---')
    md_content = f"""# Model Evaluation and Alignment Report

## Overview
This report evaluates the three implemented anomaly detection models (Isolation Forest, LSTM, GNN).
- **Isolation Forest:** Session-level anomaly detection.
- **LSTM:** Session-level behavioral sequence anomaly detection.
- **GNN:** User-level structural anomaly detection.

## Overlap Statistics (Session Level)
| Category | Session Count |
|----------|---------------|
| Total Sessions | {overlap_stats['total_sessions']:,} |
| No Anomalies | {overlap_stats['no_anomalies']:,} |
| IF Only | {overlap_stats['if_only']:,} |
| LSTM Only | {overlap_stats['lstm_only']:,} |
| GNN Only | {overlap_stats['gnn_only']:,} |
| IF + LSTM | {overlap_stats['if_lstm_only']:,} |
| IF + GNN | {overlap_stats['if_gnn_only']:,} |
| LSTM + GNN | {overlap_stats['lstm_gnn_only']:,} |
| **All Three** | **{overlap_stats['all_three']:,}** |

## Normalization Method
Scores from all three models were min-max normalized to a range of [0, 1] to facilitate direct comparison and future fusion.
A `combined_score_norm` was calculated as the unweighted mean of the three normalized scores.

## Top Consistently Suspicious Users
Based on the combined mean normalized score across all their sessions.

{top_10_users.to_markdown(index=False)}

## Files Generated
- `{ALIGNED_FILE.name}`: Dataset containing all raw and normalized scores.
- `{DIST_PLOT_FILE.name}`: Score distribution histograms.
- `{OVERLAP_PLOT_FILE.name}`: Model agreement bar chart.
"""
    with open(EVAL_REPORT_FILE, 'w', encoding='utf-8') as f:
        f.write(md_content)
    ok(f'Saved markdown report to {EVAL_REPORT_FILE.name}')
    
    return True

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
