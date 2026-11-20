"""
run_isolation_forest.py
=======================
End-to-end execution and validation of the Isolation Forest pipeline.

Mirrors the logic in notebooks/04_isolation_forest.ipynb exactly.

Usage:
    python scripts/run_isolation_forest.py
"""
import os
import sys
import json
import time
import logging
import pathlib
import warnings
from datetime import datetime

warnings.filterwarnings('ignore')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S',
)
log = logging.getLogger('isolation_forest')

# ── Paths ──────────────────────────────────────────────────────────────────────
_script_dir   = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR       = _project_root / 'datasets' / 'processed'
MODELS_DIR          = _project_root / 'models'
REPORTS_DIR         = _project_root / 'reports'

IF_FEATURES_FILE    = PROCESSED_DIR / 'isolation_forest_features.parquet'
IF_PREDICTIONS_FILE = PROCESSED_DIR / 'isolation_forest_predictions.parquet'
IF_MODEL_FILE       = MODELS_DIR    / 'isolation_forest.pkl'
IF_METRICS_FILE     = REPORTS_DIR   / 'isolation_forest_metrics.json'
PLOT_FILE           = REPORTS_DIR   / 'isolation_forest_score_distribution.png'

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Hyperparameters
IF_N_ESTIMATORS  = 200
IF_CONTAMINATION = 0.02
IF_RANDOM_STATE  = 42
IF_N_JOBS        = -1

# ID columns excluded from training
ID_COLS = ['session_id', 'user', 'pc']

# Feature columns for training
FEATURE_COLS = [
    'total_events',
    'login_count',
    'logout_count',
    'file_access_count',
    'usb_connect_count',
    'usb_disconnect_count',
    'email_sent_count',
    'after_hours_events',
    'weekend_events',
    'session_duration_minutes',
    'unique_pcs',
    'psych_openness',
    'psych_conscientiousness',
    'psych_extraversion',
    'psych_agreeableness',
    'psych_neuroticism',
]

# ── Report accumulator ─────────────────────────────────────────────────────────
report_lines = []
issues = []

def rprint(msg=''):
    print(msg)
    report_lines.append(str(msg))

def section(title):
    rprint()
    rprint('=' * 70)
    rprint(f'  {title}')
    rprint('=' * 70)

def subsection(title):
    rprint()
    rprint(f'--- {title} ---')

def ok(msg):
    rprint(f'  OK: {msg}')

def fail(msg):
    issues.append(f'FAIL: {msg}')
    rprint(f'  FAIL: {msg}')


def main():
    import numpy as np
    import pandas as pd
    import joblib
    import sklearn
    from sklearn.ensemble import IsolationForest

    start_time = datetime.now()

    section('ISOLATION FOREST — TRAINING & VALIDATION')
    rprint(f'  Started  : {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    rprint(f'  sklearn  : {sklearn.__version__}')
    rprint(f'  Project  : {_project_root}')

    # ── 1. Load & Validate ────────────────────────────────────────────────────
    subsection('Step 1: Load & Validate Feature Dataset')

    if not IF_FEATURES_FILE.exists():
        fail(f'Feature file not found: {IF_FEATURES_FILE}')
        sys.exit(1)

    log.info(f'Loading {IF_FEATURES_FILE} ...')
    features_df = pd.read_parquet(IF_FEATURES_FILE, engine='pyarrow')
    ok(f'Loaded: {features_df.shape[0]:,} rows x {features_df.shape[1]} columns')

    # Null check
    null_counts = features_df.isnull().sum()
    null_nonzero = null_counts[null_counts > 0]
    if len(null_nonzero) == 0:
        ok('No null values in feature dataset')
    else:
        for col, cnt in null_nonzero.items():
            fail(f'Null values in {col}: {cnt}')

    # Required columns
    missing = [c for c in FEATURE_COLS if c not in features_df.columns]
    if missing:
        fail(f'Missing feature columns: {missing}')
        sys.exit(1)
    ok(f'All {len(FEATURE_COLS)} feature columns present')

    rprint(f'  Columns  : {list(features_df.columns)}')

    # ── 2. Feature Matrix ─────────────────────────────────────────────────────
    subsection('Step 2: Feature Selection')
    X = features_df[FEATURE_COLS].copy()
    ok(f'Training matrix shape: {X.shape}')
    rprint(f'  ID columns excluded: {ID_COLS}')
    rprint(f'  Feature columns    : {FEATURE_COLS}')

    # ── 3. Train Isolation Forest ─────────────────────────────────────────────
    subsection('Step 3: Train Isolation Forest')
    rprint(f'  n_estimators  : {IF_N_ESTIMATORS}')
    rprint(f'  contamination : {IF_CONTAMINATION}')
    rprint(f'  random_state  : {IF_RANDOM_STATE}')
    rprint(f'  n_jobs        : {IF_N_JOBS}')

    log.info('Training IsolationForest ...')
    t_start = time.time()

    iso_forest = IsolationForest(
        n_estimators=IF_N_ESTIMATORS,
        contamination=IF_CONTAMINATION,
        random_state=IF_RANDOM_STATE,
        n_jobs=IF_N_JOBS,
        verbose=0,
    )
    iso_forest.fit(X)
    t_elapsed = time.time() - t_start

    ok(f'Training complete in {t_elapsed:.2f}s')

    # ── 4. Generate Scores & Predictions ─────────────────────────────────────
    subsection('Step 4: Generate Anomaly Scores and Predictions')

    log.info('Scoring ...')
    raw_scores        = iso_forest.score_samples(X)
    anomaly_score     = -raw_scores                          # higher = more anomalous
    anomaly_label     = iso_forest.predict(X)
    anomaly_prediction = (anomaly_label == -1).astype(int)  # 1 = anomaly

    predictions_df = features_df[ID_COLS + FEATURE_COLS].copy()
    predictions_df['anomaly_score']      = anomaly_score
    predictions_df['anomaly_prediction'] = anomaly_prediction

    n_total     = len(predictions_df)
    n_anomalies = int(anomaly_prediction.sum())
    n_normal    = n_total - n_anomalies
    pct_anomaly = n_anomalies / n_total * 100

    ok(f'Total sessions : {n_total:,}')
    ok(f'Normal         : {n_normal:,}  ({100 - pct_anomaly:.2f}%)')
    ok(f'Anomalies      : {n_anomalies:,}  ({pct_anomaly:.2f}%)')

    rprint()
    rprint('  Anomaly score statistics:')
    rprint(predictions_df['anomaly_score'].describe().round(4).to_string())

    # ── 5. Top-20 Most Anomalous Sessions ─────────────────────────────────────
    subsection('Step 5: Top 20 Most Anomalous Sessions')

    top20 = (
        predictions_df
        .sort_values('anomaly_score', ascending=False)
        .head(20)
        [['session_id', 'user', 'pc', 'anomaly_score',
          'total_events', 'file_access_count', 'usb_connect_count',
          'email_sent_count', 'after_hours_events', 'weekend_events',
          'session_duration_minutes']]
        .reset_index(drop=True)
    )
    top20.index = top20.index + 1
    rprint(top20.to_string())

    # ── 6. Plot ───────────────────────────────────────────────────────────────
    subsection('Step 6: Anomaly Score Distribution Plot')
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt

        scores_normal  = predictions_df.loc[predictions_df['anomaly_prediction'] == 0, 'anomaly_score']
        scores_anomaly = predictions_df.loc[predictions_df['anomaly_prediction'] == 1, 'anomaly_score']

        fig, axes = plt.subplots(1, 2, figsize=(14, 5))
        fig.suptitle(
            f'Isolation Forest — Anomaly Score Distribution\n'
            f'n={n_total:,} sessions  |  contamination={IF_CONTAMINATION}  |  n_estimators={IF_N_ESTIMATORS}',
            fontsize=13, fontweight='bold'
        )

        ax = axes[0]
        ax.hist(scores_normal,  bins=80, alpha=0.7, color='steelblue', label=f'Normal  ({n_normal:,})',    density=True)
        ax.hist(scores_anomaly, bins=80, alpha=0.8, color='crimson',   label=f'Anomaly ({n_anomalies:,})', density=True)
        ax.axvline(
            predictions_df['anomaly_score'].quantile(1 - IF_CONTAMINATION),
            color='black', linestyle='--', linewidth=1.5,
            label=f'Decision threshold ({IF_CONTAMINATION:.0%} contamination)'
        )
        ax.set_xlabel('Anomaly Score (higher = more anomalous)', fontsize=11)
        ax.set_ylabel('Density', fontsize=11)
        ax.set_title('Score Distribution by Class', fontsize=11)
        ax.legend(fontsize=9)
        ax.grid(True, alpha=0.3)

        ax2 = axes[1]
        bp_data   = [scores_normal.values, scores_anomaly.values]
        bp_labels = [f'Normal\n({n_normal:,})', f'Anomaly\n({n_anomalies:,})']
        # matplotlib 3.9+ renamed 'labels' -> 'tick_labels'; fall back gracefully
        try:
            bp = ax2.boxplot(bp_data, tick_labels=bp_labels, patch_artist=True,
                             medianprops=dict(color='black', linewidth=2))
        except TypeError:
            bp = ax2.boxplot(bp_data, labels=bp_labels, patch_artist=True,
                             medianprops=dict(color='black', linewidth=2))
        bp['boxes'][0].set_facecolor('steelblue')
        bp['boxes'][0].set_alpha(0.7)
        bp['boxes'][1].set_facecolor('crimson')
        bp['boxes'][1].set_alpha(0.7)
        ax2.set_ylabel('Anomaly Score', fontsize=11)
        ax2.set_title('Score Distribution by Prediction', fontsize=11)
        ax2.grid(True, alpha=0.3, axis='y')

        plt.tight_layout()
        plt.savefig(PLOT_FILE, dpi=150, bbox_inches='tight')
        plt.close()
        ok(f'Plot saved: {PLOT_FILE.name}  ({PLOT_FILE.stat().st_size/1024:.1f} KB)')
    except Exception as e:
        fail(f'Plot generation failed: {e}')

    # ── 7. Save Model ─────────────────────────────────────────────────────────
    subsection('Step 7: Save Model, Predictions, and Metrics')

    log.info(f'Saving model -> {IF_MODEL_FILE}')
    joblib.dump(iso_forest, IF_MODEL_FILE, compress=3)
    ok(f'Model saved: {IF_MODEL_FILE.name}  ({IF_MODEL_FILE.stat().st_size/1024:.1f} KB)')

    log.info(f'Saving predictions -> {IF_PREDICTIONS_FILE}')
    predictions_df.to_parquet(IF_PREDICTIONS_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Predictions saved: {IF_PREDICTIONS_FILE.name}  ({IF_PREDICTIONS_FILE.stat().st_size/1024:.1f} KB)')

    # Metrics JSON
    top20_records = (
        predictions_df
        .sort_values('anomaly_score', ascending=False)
        .head(20)
        [['session_id', 'user', 'pc', 'anomaly_score',
          'total_events', 'file_access_count', 'usb_connect_count',
          'email_sent_count', 'after_hours_events', 'weekend_events',
          'session_duration_minutes']]
        .reset_index(drop=True)
        .to_dict(orient='records')
    )

    metrics = {
        'model': 'IsolationForest',
        'sklearn_version': sklearn.__version__,
        'trained_at': datetime.now().isoformat(),
        'training_duration_seconds': round(t_elapsed, 2),
        'hyperparameters': {
            'n_estimators':  IF_N_ESTIMATORS,
            'contamination': IF_CONTAMINATION,
            'random_state':  IF_RANDOM_STATE,
            'n_jobs':        IF_N_JOBS,
            'max_samples':   'auto',
            'max_features':  1.0,
        },
        'input': {
            'file':            str(IF_FEATURES_FILE),
            'n_samples':       int(n_total),
            'n_features':      len(FEATURE_COLS),
            'feature_columns': FEATURE_COLS,
        },
        'results': {
            'n_total':     int(n_total),
            'n_normal':    int(n_normal),
            'n_anomalies': int(n_anomalies),
            'pct_anomaly': round(float(pct_anomaly), 4),
            'score_mean':  round(float(predictions_df['anomaly_score'].mean()), 6),
            'score_std':   round(float(predictions_df['anomaly_score'].std()),  6),
            'score_min':   round(float(predictions_df['anomaly_score'].min()),  6),
            'score_max':   round(float(predictions_df['anomaly_score'].max()),  6),
            'score_p95':   round(float(predictions_df['anomaly_score'].quantile(0.95)), 6),
            'score_p99':   round(float(predictions_df['anomaly_score'].quantile(0.99)), 6),
        },
        'outputs': {
            'model_file':       str(IF_MODEL_FILE),
            'predictions_file': str(IF_PREDICTIONS_FILE),
            'metrics_file':     str(IF_METRICS_FILE),
            'plot_file':        str(PLOT_FILE),
        },
        'top_20_anomalies': top20_records,
    }

    log.info(f'Saving metrics -> {IF_METRICS_FILE}')
    with open(IF_METRICS_FILE, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, indent=2, default=str)
    ok(f'Metrics saved: {IF_METRICS_FILE.name}  ({IF_METRICS_FILE.stat().st_size/1024:.1f} KB)')

    # ── 8. Round-Trip Validation ──────────────────────────────────────────────
    subsection('Step 8: Round-Trip Validation')

    # Reload model
    iso_loaded   = joblib.load(IF_MODEL_FILE)
    repred       = (iso_loaded.predict(X.head(1000)) == -1).astype(int)
    orig_pred    = predictions_df['anomaly_prediction'].head(1000).values
    match_count  = int((repred == orig_pred).sum())
    if match_count == 1000:
        ok(f'Model round-trip: {match_count}/1000 predictions match after reload')
    else:
        fail(f'Model round-trip mismatch: only {match_count}/1000 match')

    # Reload predictions parquet
    preds_reload = pd.read_parquet(IF_PREDICTIONS_FILE, engine='pyarrow')
    if len(preds_reload) == n_total:
        ok(f'Predictions parquet: {len(preds_reload):,} rows loaded correctly')
    else:
        fail(f'Predictions parquet row count mismatch: expected {n_total}, got {len(preds_reload)}')

    # Reload metrics JSON
    with open(IF_METRICS_FILE, encoding='utf-8') as f:
        metrics_reload = json.load(f)
    assert metrics_reload['results']['n_anomalies'] == n_anomalies
    ok('Metrics JSON: re-opened and anomaly count verified')

    # ── Final Summary ─────────────────────────────────────────────────────────
    end_time = datetime.now()
    section('FINAL SUMMARY')
    rprint(f'  Duration    : {end_time - start_time}')
    rprint()

    files = [
        ('isolation_forest.pkl',                    IF_MODEL_FILE),
        ('isolation_forest_predictions.parquet',    IF_PREDICTIONS_FILE),
        ('isolation_forest_metrics.json',            IF_METRICS_FILE),
        ('isolation_forest_score_distribution.png', PLOT_FILE),
    ]
    for name, path in files:
        if path.exists():
            size_kb = path.stat().st_size / 1024
            rprint(f'  PASS  {name:<48} {size_kb:>8.1f} KB')
        else:
            fail(f'{name} MISSING')
            rprint(f'  FAIL  {name:<48}  MISSING')

    rprint()
    rprint(f'  Samples    : {n_total:,}')
    rprint(f'  Normal     : {n_normal:,}  ({100 - pct_anomaly:.2f}%)')
    rprint(f'  Anomalies  : {n_anomalies:,}  ({pct_anomaly:.2f}%)')
    rprint(f'  Score range: [{predictions_df["anomaly_score"].min():.4f}, {predictions_df["anomaly_score"].max():.4f}]')

    fail_issues = [i for i in issues if i.startswith('FAIL')]
    rprint()
    if not fail_issues:
        rprint('  OVERALL RESULT: PASS')
    else:
        rprint('  OVERALL RESULT: FAIL')
        for i in fail_issues:
            rprint(f'    * {i}')

    return not bool(fail_issues)


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
