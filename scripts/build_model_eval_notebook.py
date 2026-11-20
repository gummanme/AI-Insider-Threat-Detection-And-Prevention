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
# 07 - Model Evaluation and Score Alignment
This notebook loads the predictions from the Isolation Forest, LSTM, and GNN models, aligns them, normalizes the scores, and analyzes the overlap to identify the most consistently suspicious users.
""")

    add_code("""
import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import pathlib
import warnings

warnings.filterwarnings('ignore')

# Set plotting style
sns.set_theme(style="whitegrid")
plt.rcParams['figure.figsize'] = (10, 6)
""")

    add_md("## Configuration and Paths")
    add_code("""
_project_root = pathlib.Path(os.path.abspath('')).parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
REPORTS_DIR = _project_root / 'reports'

IF_FILE = PROCESSED_DIR / 'isolation_forest_predictions.parquet'
LSTM_FILE = PROCESSED_DIR / 'lstm_predictions.parquet'
GNN_FILE = PROCESSED_DIR / 'gnn_predictions.parquet'

ALIGNED_FILE = PROCESSED_DIR / 'aligned_model_predictions.parquet'
""")

    add_md("## Step 1: Load Predictions")
    add_code("""
df_if = pd.read_parquet(IF_FILE)
df_lstm = pd.read_parquet(LSTM_FILE)
df_gnn = pd.read_parquet(GNN_FILE)

print(f"Isolation Forest (session): {len(df_if):,} rows")
print(f"LSTM (session): {len(df_lstm):,} rows")
print(f"GNN (user): {len(df_gnn):,} rows")

# Rename IF score/pred to be explicitly 'if_'
df_if = df_if.rename(columns={'anomaly_score': 'if_anomaly_score', 'anomaly_prediction': 'if_anomaly_prediction'})
""")

    add_md("## Step 2: Join Predictions")
    add_md("""
- Isolation Forest and LSTM are at the **session** level. We join them on `session_id`.
- GNN is at the **user** level. We map the user's GNN score to all of their sessions by joining on `user`.
""")
    add_code("""
df_merged = pd.merge(
    df_if[['session_id', 'user', 'pc', 'if_anomaly_score', 'if_anomaly_prediction']],
    df_lstm[['session_id', 'lstm_anomaly_score', 'lstm_anomaly_prediction']],
    on='session_id', how='inner'
)

df_merged = pd.merge(
    df_merged,
    df_gnn[['name', 'gnn_anomaly_score', 'gnn_anomaly_prediction']].rename(columns={'name': 'user'}),
    on='user', how='left'
)

print(f"Merged dataset: {len(df_merged):,} rows")
display(df_merged.head())
""")

    add_md("## Step 3: Normalize Scores")
    add_md("To facilitate model fusion later, we normalize all scores to the `[0, 1]` range using Min-Max scaling.")
    add_code("""
def normalize(series):
    s_min = series.min()
    s_max = series.max()
    return (series - s_min) / (s_max - s_min + 1e-9)

df_merged['if_score_norm'] = normalize(df_merged['if_anomaly_score'])
df_merged['lstm_score_norm'] = normalize(df_merged['lstm_anomaly_score'])
df_merged['gnn_score_norm'] = normalize(df_merged['gnn_anomaly_score'])

# Calculate a simple unweighted combined score
df_merged['combined_score_norm'] = df_merged[['if_score_norm', 'lstm_score_norm', 'gnn_score_norm']].mean(axis=1)

display(df_merged[['session_id', 'user', 'if_score_norm', 'lstm_score_norm', 'gnn_score_norm', 'combined_score_norm']].head())
""")

    add_md("## Step 4: Visualizing Score Distributions")
    add_code("""
fig, axes = plt.subplots(1, 3, figsize=(18, 5))
sns.histplot(df_merged['if_score_norm'], bins=50, ax=axes[0], color='blue', alpha=0.6)
axes[0].set_title('Isolation Forest (Normalized)')

sns.histplot(df_merged['lstm_score_norm'], bins=50, ax=axes[1], color='orange', alpha=0.6)
axes[1].set_title('LSTM (Normalized)')

sns.histplot(df_merged['gnn_score_norm'], bins=50, ax=axes[2], color='green', alpha=0.6)
axes[2].set_title('GNN (Normalized)')

plt.tight_layout()
plt.show()
""")

    add_md("## Step 5: Overlap Analysis")
    add_code("""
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
    print(f"{k:15s}: {v:,}")
    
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
plt.show()
""")

    add_md("## Step 6: Identify Consistently Suspicious Users")
    add_md("We aggregate the normalized scores back to the user level to find the users who score highly across all models.")
    add_code("""
user_agg = df_merged.groupby('user').agg(
    if_score_mean=('if_score_norm', 'mean'),
    lstm_score_mean=('lstm_score_norm', 'mean'),
    gnn_score_mean=('gnn_score_norm', 'mean'),
    combined_score_mean=('combined_score_norm', 'mean'),
    session_count=('session_id', 'count')
).sort_values('combined_score_mean', ascending=False).reset_index()

top_10_users = user_agg.head(10)
display(top_10_users)
""")

    add_md("## Step 7: Save Aligned Dataset")
    add_code("""
df_merged.to_parquet(ALIGNED_FILE, index=False, engine='pyarrow', compression='snappy')
print(f"Saved aligned dataset to {ALIGNED_FILE}")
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
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\07_model_evaluation.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
