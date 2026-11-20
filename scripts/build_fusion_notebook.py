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
# 08 - Insider Threat Fusion Engine
This notebook combines the normalized scores from the Isolation Forest, LSTM, and GNN models into a final composite risk score.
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

sns.set_theme(style="whitegrid")
plt.rcParams['figure.figsize'] = (10, 6)
""")

    add_md("## Configuration and Paths")
    add_code("""
_project_root = pathlib.Path(os.path.abspath('')).parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
ALIGNED_FILE = PROCESSED_DIR / 'aligned_model_predictions.parquet'
FUSION_OUTPUT_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'

# Configurable Weights
WEIGHT_IF = 0.33
WEIGHT_LSTM = 0.33
WEIGHT_GNN = 0.34
""")

    add_md("## Step 1: Load Aligned Predictions")
    add_code("""
df = pd.read_parquet(ALIGNED_FILE)
print(f"Loaded aligned predictions: {len(df):,} sessions")
display(df.head())
""")

    add_md("## Step 2: Weighted Fusion")
    add_md("We apply a weighted average to the normalized scores to create the `final_risk_score`.")
    add_code("""
df['final_risk_score'] = (
    (df['if_score_norm'] * WEIGHT_IF) +
    (df['lstm_score_norm'] * WEIGHT_LSTM) +
    (df['gnn_score_norm'] * WEIGHT_GNN)
).clip(0.0, 1.0)

print(f"Computed final_risk_score in [0, 1]. Mean: {df['final_risk_score'].mean():.4f}")
""")

    add_md("## Step 3: Risk Categories")
    add_md("""
Map the risk score to actionable categories:
- 0.00 – 0.24 = LOW
- 0.25 – 0.49 = MEDIUM
- 0.50 – 0.74 = HIGH
- 0.75 – 1.00 = CRITICAL
""")
    add_code("""
def map_risk_category(score):
    if score < 0.25: return 'LOW'
    if score < 0.50: return 'MEDIUM'
    if score < 0.75: return 'HIGH'
    return 'CRITICAL'
    
df['risk_category'] = df['final_risk_score'].apply(map_risk_category)
display(df['risk_category'].value_counts())
""")

    add_md("## Step 4: Model Agreement Logic")
    add_code("""
df['if_flag'] = df['if_anomaly_prediction']
df['lstm_flag'] = df['lstm_anomaly_prediction']
df['gnn_flag'] = df['gnn_anomaly_prediction']

df['flag_count'] = df['if_flag'] + df['lstm_flag'] + df['gnn_flag']
df['all_three_flag'] = (df['flag_count'] == 3).astype(int)

display(df['flag_count'].value_counts().sort_index())
""")

    add_md("## Step 5: Threat Ranking")
    add_code("""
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

print("[Top 10 Highest-Risk Sessions]")
display(top_sessions[['session_id', 'user', 'final_risk_score', 'risk_category', 'flag_count']].head(10))

print("[Top 10 Highest-Risk Users]")
display(top_users.head(10))
""")

    add_md("## Step 6: Visualizations")
    add_code("""
plt.figure(figsize=(10, 6))
sns.histplot(df['final_risk_score'], bins=50, color='purple', alpha=0.7)
plt.axvline(0.25, color='green', linestyle='--', label='MEDIUM Threshold')
plt.axvline(0.50, color='orange', linestyle='--', label='HIGH Threshold')
plt.axvline(0.75, color='red', linestyle='--', label='CRITICAL Threshold')
plt.title('Final Risk Score Distribution')
plt.xlabel('Risk Score')
plt.ylabel('Session Count')
plt.legend()
plt.show()

plt.figure(figsize=(8, 6))
cat_order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
colors = ['#2ca02c', '#ff7f0e', '#d62728', '#9467bd']
sns.countplot(data=df, x='risk_category', order=cat_order, palette=colors)
plt.title('Risk Level Distribution')
plt.ylabel('Session Count')
plt.show()
""")

    add_md("## Step 7: Save Outputs")
    add_code("""
df.to_parquet(FUSION_OUTPUT_FILE, index=False, compression='snappy', engine='pyarrow')
print(f"Saved final scores to {FUSION_OUTPUT_FILE}")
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
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\08_fusion_engine.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
