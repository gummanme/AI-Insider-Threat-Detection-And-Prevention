"""
run_shap_explainability.py
==========================
Generates SHAP explainability metrics and human-readable explanations for the Isolation Forest model.
"""

import os
import sys
import json
import joblib
import logging
import pathlib
import warnings
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import shap

warnings.filterwarnings('ignore')

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S')
log = logging.getLogger('shap')

_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
REPORTS_DIR = _project_root / 'reports'
MODELS_DIR = _project_root / 'models'

IF_MODEL_FILE = MODELS_DIR / 'isolation_forest.pkl'
IF_FEATURES_FILE = PROCESSED_DIR / 'isolation_forest_features.parquet'
FUSION_FILE = PROCESSED_DIR / 'final_risk_scores.parquet'

SHAP_EXPLANATIONS_FILE = PROCESSED_DIR / 'shap_explanations.parquet'
GLOBAL_IMP_PLOT = REPORTS_DIR / 'shap_global_importance.png'
SUMMARY_PLOT = REPORTS_DIR / 'shap_summary.png'
METRICS_FILE = REPORTS_DIR / 'shap_metrics.json'

issues = []
def ok(msg): print(f'  OK: {msg}')
def fail(msg): issues.append(f'FAIL: {msg}'); print(f'  FAIL: {msg}')

def generate_natural_language_explanation(shap_row, feature_names):
    """Generates a human-readable string based on the top 3 contributing features."""
    # Pair feature names with their shap values
    contributions = list(zip(feature_names, shap_row))
    # Sort by absolute SHAP value (magnitude of contribution to anomaly score)
    # Note: For sklearn IsolationForest in SHAP, lower/negative SHAP values often push the score towards anomaly (since lower IF scores = anomalous).
    # But wait, TreeExplainer on IsolationForest: the model output is the anomaly score (lower is more anomalous). 
    # To find what pushed the score lower, we look for the most negative SHAP values.
    # However, to be robust, we look at the highest magnitude contributions.
    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    
    top_3 = contributions[:3]
    
    friendly_names = {
        'total_events': 'overall activity volume',
        'login_count': 'frequency of logins',
        'logout_count': 'frequency of logouts',
        'file_access_count': 'file access volume',
        'usb_connect_count': 'USB connection events',
        'usb_disconnect_count': 'USB disconnection events',
        'email_sent_count': 'email activity',
        'after_hours_events': 'after-hours activity',
        'weekend_events': 'weekend activity',
        'session_duration_minutes': 'session duration',
        'unique_pcs': 'number of unique PCs accessed',
        'psych_openness': 'psychometric openness profile',
        'psych_conscientiousness': 'psychometric conscientiousness profile',
        'psych_extraversion': 'psychometric extraversion profile',
        'psych_agreeableness': 'psychometric agreeableness profile',
        'psych_neuroticism': 'psychometric neuroticism profile'
    }
    
    reasons = []
    for f_name, f_val in top_3:
        friendly = friendly_names.get(f_name, f_name.replace('_', ' '))
        direction = 'unusually high or contributing negatively' if f_val < 0 else 'contributing positively'
        reasons.append(f"{friendly}")
        
    reason_str = ", ".join(reasons[:-1]) + f", and {reasons[-1]}" if len(reasons) > 1 else reasons[0]
    return f"High risk is primarily associated with unusual behavior in {reason_str}."

def main():
    log.info('--- Step 1: Load Data and Model ---')
    if not all(p.exists() for p in [IF_MODEL_FILE, IF_FEATURES_FILE, FUSION_FILE]):
        fail('One or more required files are missing.')
        return False
        
    model = joblib.load(IF_MODEL_FILE)
    df_features = pd.read_parquet(IF_FEATURES_FILE)
    df_fusion = pd.read_parquet(FUSION_FILE)
    
    feature_cols = [c for c in df_features.columns if c not in ['session_id', 'user', 'pc']]
    ok(f'Loaded model and {len(df_features):,} feature records.')

    log.info('--- Step 2: Select Representative Sample ---')
    # Merge fusion scores to get risk categories
    df_merged = pd.merge(df_features, df_fusion[['session_id', 'final_risk_score', 'risk_category']], on='session_id', how='inner')
    
    # We don't want to compute SHAP for 470k rows. 
    # Let's take the top 100 highest-risk sessions + a stratified sample of 1,900 other sessions
    top_100 = df_merged.sort_values('final_risk_score', ascending=False).head(100)
    remaining = df_merged[~df_merged['session_id'].isin(top_100['session_id'])]
    sample_size = min(1900, len(remaining))
    background_sample = remaining.sample(n=sample_size, random_state=42)
    
    df_sample = pd.concat([top_100, background_sample]).reset_index(drop=True)
    X_sample = df_sample[feature_cols]
    ok(f'Selected sample of {len(df_sample):,} sessions for SHAP explanation.')

    log.info('--- Step 3: Generate SHAP Values ---')
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_sample, check_additivity=False)
    ok('Successfully computed SHAP values for the sample.')

    log.info('--- Step 4: Extract Top Risk Explanations ---')
    # We know the first 100 rows are the top 100 highest-risk
    top_explanations = []
    for i in range(20):  # Just get explanations for the top 20
        session_id = df_sample.loc[i, 'session_id']
        user = df_sample.loc[i, 'user']
        risk = df_sample.loc[i, 'final_risk_score']
        s_vals = shap_values[i]
        explanation = generate_natural_language_explanation(s_vals, feature_cols)
        top_explanations.append({
            'session_id': session_id,
            'user': user,
            'risk_score': risk,
            'explanation': explanation
        })
        
    for ex in top_explanations[:5]:
        print(f"\n[Session {ex['session_id'][:8]}... | User {ex['user']} | Risk {ex['risk_score']:.3f}]")
        print(f"  -> {ex['explanation']}")

    log.info('--- Step 5: Save Parquet Explanations ---')
    # Flatten the SHAP values into a long-format dataframe
    shap_records = []
    for i in range(len(df_sample)):
        session_id = df_sample.loc[i, 'session_id']
        user = df_sample.loc[i, 'user']
        for j, f_name in enumerate(feature_cols):
            val = df_sample.loc[i, f_name]
            s_val = shap_values[i, j]
            if abs(s_val) > 1e-6:  # Only save meaningful contributions
                shap_records.append({
                    'session_id': session_id,
                    'user': user,
                    'feature': f_name,
                    'feature_value': val,
                    'shap_value': s_val,
                    'contribution_direction': 'anomalous' if s_val < 0 else 'normal' # For Isolation Forest, negative SHAP pushes score lower (more anomalous)
                })
                
    df_shap_long = pd.DataFrame(shap_records)
    df_shap_long.to_parquet(SHAP_EXPLANATIONS_FILE, index=False, compression='snappy')
    ok(f'Saved flattened SHAP explanations to {SHAP_EXPLANATIONS_FILE.name}')

    log.info('--- Step 6: Generate Visualizations ---')
    plt.figure(figsize=(10, 8))
    shap.summary_plot(shap_values, X_sample, plot_type="bar", show=False)
    plt.title("SHAP Global Feature Importance (Isolation Forest)")
    plt.tight_layout()
    plt.savefig(GLOBAL_IMP_PLOT, dpi=150)
    plt.close()
    ok(f'Saved {GLOBAL_IMP_PLOT.name}')
    
    plt.figure(figsize=(10, 8))
    shap.summary_plot(shap_values, X_sample, show=False)
    plt.title("SHAP Summary Plot (Isolation Forest)")
    plt.tight_layout()
    plt.savefig(SUMMARY_PLOT, dpi=150)
    plt.close()
    ok(f'Saved {SUMMARY_PLOT.name}')

    log.info('--- Step 7: Save Metrics ---')
    # Calculate top global features (mean absolute shap value)
    mean_abs_shap = np.abs(shap_values).mean(axis=0)
    global_importance = sorted(list(zip(feature_cols, mean_abs_shap)), key=lambda x: x[1], reverse=True)
    
    metrics = {
        'model_explained': 'Isolation Forest (sklearn)',
        'sessions_explained': len(df_sample),
        'top_global_features': [{'feature': f, 'importance': float(v)} for f, v in global_importance[:10]],
        'top_risk_explanations': top_explanations,
        'limitations': [
            "SHAP explains the selected model, not ground-truth malicious intent.",
            "Feature contribution does not prove causality.",
            "The final fusion score combines multiple models, while SHAP directly explains only the Isolation Forest.",
            "Explanation != Threat attribution."
        ]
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
        return False

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
