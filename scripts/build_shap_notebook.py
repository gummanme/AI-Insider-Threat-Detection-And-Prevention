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
# 09 - SHAP Explainability (Isolation Forest)
This notebook implements the SHAP (SHapley Additive exPlanations) explainability layer for the Isolation Forest model. 
It analyzes a sample of the dataset to identify the specific behavioral features contributing to high anomaly scores.
""")

    add_code("""
import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import shap
import joblib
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
MODELS_DIR = _project_root / 'models'

IF_MODEL_FILE = MODELS_DIR / 'isolation_forest.pkl'
IF_FEATURES_FILE = PROCESSED_DIR / 'isolation_forest_features.parquet'
FUSION_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'
""")

    add_md("## Step 1: Load Data and Model")
    add_code("""
model = joblib.load(IF_MODEL_FILE)
df_features = pd.read_parquet(IF_FEATURES_FILE)
df_fusion = pd.read_parquet(FUSION_FILE)

feature_cols = [c for c in df_features.columns if c not in ['session_id', 'user', 'pc']]
print(f"Loaded model and {len(df_features):,} feature records.")
""")

    add_md("## Step 2: Select Representative Sample")
    add_md("Computing SHAP values for 470,000+ rows is computationally expensive. We select a representative sample of 2,000 sessions, ensuring the most critical anomalous sessions are included.")
    add_code("""
df_merged = pd.merge(df_features, df_fusion[['session_id', 'final_risk_score', 'risk_category']], on='session_id', how='inner')

top_100 = df_merged.sort_values('final_risk_score', ascending=False).head(100)
remaining = df_merged[~df_merged['session_id'].isin(top_100['session_id'])]
sample_size = min(1900, len(remaining))
background_sample = remaining.sample(n=sample_size, random_state=42)

df_sample = pd.concat([top_100, background_sample]).reset_index(drop=True)
X_sample = df_sample[feature_cols]

print(f"Selected sample of {len(df_sample):,} sessions.")
""")

    add_md("## Step 3: Compute SHAP Values")
    add_code("""
explainer = shap.TreeExplainer(model)
# Isolation Forest tree models typically have loose additivity in SHAP depending on sklearn versions. We disable check_additivity.
shap_values = explainer.shap_values(X_sample, check_additivity=False)
print("Successfully computed SHAP values.")
""")

    add_md("## Step 4: Visualizations")
    add_code("""
plt.figure(figsize=(10, 8))
shap.summary_plot(shap_values, X_sample, plot_type="bar")
plt.show()

plt.figure(figsize=(10, 8))
shap.summary_plot(shap_values, X_sample)
plt.show()
""")

    add_md("## Step 5: Explaining High-Risk Sessions")
    add_code("""
def generate_natural_language_explanation(shap_row, feature_names):
    contributions = list(zip(feature_names, shap_row))
    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    top_3 = contributions[:3]
    
    friendly_names = {
        'total_events': 'overall activity volume',
        'login_count': 'frequency of logins',
        'file_access_count': 'file access volume',
        'usb_connect_count': 'USB connection events',
        'after_hours_events': 'after-hours activity',
        'weekend_events': 'weekend activity',
        'unique_pcs': 'number of unique PCs accessed'
    }
    
    reasons = []
    for f_name, f_val in top_3:
        friendly = friendly_names.get(f_name, f_name.replace('_', ' '))
        reasons.append(f"{friendly}")
        
    reason_str = ", ".join(reasons[:-1]) + f", and {reasons[-1]}" if len(reasons) > 1 else reasons[0]
    return f"High risk is primarily associated with unusual behavior in {reason_str}."

for i in range(5):
    session_id = df_sample.loc[i, 'session_id']
    user = df_sample.loc[i, 'user']
    risk = df_sample.loc[i, 'final_risk_score']
    s_vals = shap_values[i]
    explanation = generate_natural_language_explanation(s_vals, feature_cols)
    print(f"[Session {session_id[:8]}... | User {user} | Risk {risk:.3f}]")
    print(f"  -> {explanation}\\n")
""")

    add_md("""
## Limitations
> **WARNING**
> - **SHAP explains the selected model, not ground-truth malicious intent.**
> - Feature contribution does not prove causality.
> - The final fusion score combines multiple models, while SHAP directly explains only the Isolation Forest here.
> - Explanation != Threat attribution.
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
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\09_shap_explainability.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
