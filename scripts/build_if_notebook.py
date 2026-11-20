import json, pathlib

PROJECT_ROOT = pathlib.Path(r"c:\insider_threat")
OUTPUT = PROJECT_ROOT / "notebooks" / "04_isolation_forest.ipynb"

def md(*lines):
    return {"cell_type":"markdown","metadata":{},"source":["\n".join(lines)]}

def code(*lines):
    return {"cell_type":"code","execution_count":None,"metadata":{},"outputs":[],"source":["\n".join(lines)]}

cells = []

# ── TITLE ──────────────────────────────────────────────────────────────────
cells.append(md(
"# Isolation Forest — Anomaly Detection Training",
"",
"**Notebook:** `04_isolation_forest.ipynb`  ",
"**Input:** `datasets/processed/isolation_forest_features.parquet`  ",
"**Depends on:** `03_feature_engineering.ipynb` (must be run first)",
"",
"### What this notebook does",
"- Loads session-level feature vectors produced by the Feature Engineering pipeline",
"- Trains an Isolation Forest model (unsupervised anomaly detection)",
"- Scores every session with an anomaly score and binary prediction",
"- Saves the trained model, predictions, and metrics",
"",
"### Outputs",
"| File | Contents |",
"|------|----------|",
"| `models/isolation_forest.pkl` | Serialised trained IsolationForest model |",
"| `datasets/processed/isolation_forest_predictions.parquet` | Session scores + predictions |",
"| `reports/isolation_forest_metrics.json` | Summary metrics |",
"",
"> This notebook does **NOT** use SHAP or integrate with LSTM / GNN yet.",
))

# ── SECTION 1: CONFIG ──────────────────────────────────────────────────────
cells.append(md("---","## 1. Configuration"))

cells.append(code(
"import os, pathlib, logging",
"from dotenv import load_dotenv",
"",
"_notebook_dir = pathlib.Path(os.path.abspath(''))",
"_project_root = _notebook_dir.parent",
"_env_path = _project_root / '.env'",
"",
"if _env_path.exists():",
"    load_dotenv(dotenv_path=_env_path, override=False)",
"    print(f'Loaded .env from: {_env_path}')",
"else:",
"    print(f'.env not found at {_env_path}')",
"",
"# ── Input / output paths ──────────────────────────────────────────────────",
"PROCESSED_DIR   = _project_root / 'datasets' / 'processed'",
"MODELS_DIR      = _project_root / 'models'",
"REPORTS_DIR     = _project_root / 'reports'",
"",
"FEATURES_FILE   = PROCESSED_DIR / 'isolation_forest_features.parquet'",
"PREDICTIONS_FILE = PROCESSED_DIR / 'isolation_forest_predictions.parquet'",
"MODEL_FILE      = MODELS_DIR / 'isolation_forest.pkl'",
"METRICS_FILE    = REPORTS_DIR / 'isolation_forest_metrics.json'",
"",
"MODELS_DIR.mkdir(parents=True, exist_ok=True)",
"REPORTS_DIR.mkdir(parents=True, exist_ok=True)",
"",
"print(f'Input  : {FEATURES_FILE}')",
"print(f'Model  : {MODEL_FILE}')",
"print(f'Preds  : {PREDICTIONS_FILE}')",
"print(f'Metrics: {METRICS_FILE}')",
"",
"if not FEATURES_FILE.exists():",
"    raise FileNotFoundError(",
"        f'Feature file not found: {FEATURES_FILE}\\n'",
"        'Run notebooks/03_feature_engineering.ipynb first.'",
"    )",
))

cells.append(code(
"# ── Isolation Forest hyperparameters ─────────────────────────────────────",
"IF_N_ESTIMATORS  = 200",
"IF_CONTAMINATION = 0.02   # expected fraction of anomalies",
"IF_RANDOM_STATE  = 42",
"IF_N_JOBS        = -1     # use all available CPU cores",
"",
"print('Isolation Forest hyperparameters:')",
"print(f'  n_estimators  : {IF_N_ESTIMATORS}')",
"print(f'  contamination : {IF_CONTAMINATION}  (={IF_CONTAMINATION*100:.0f}% of sessions flagged as anomalous)')",
"print(f'  random_state  : {IF_RANDOM_STATE}')",
"print(f'  n_jobs        : {IF_N_JOBS}')",
))

# ── SECTION 2: IMPORTS ─────────────────────────────────────────────────────
cells.append(md("---","## 2. Imports"))

cells.append(code(
"import json, warnings",
"import numpy as np",
"import pandas as pd",
"import matplotlib",
"import matplotlib.pyplot as plt",
"import matplotlib.ticker as mticker",
"import joblib",
"from sklearn.ensemble import IsolationForest",
"from sklearn.impute import SimpleImputer",
"from sklearn.pipeline import Pipeline",
"from sklearn.preprocessing import StandardScaler",
"from IPython.display import display, Markdown",
"",
"warnings.filterwarnings('ignore')",
"matplotlib.rcParams.update({",
"    'figure.dpi': 120,",
"    'axes.spines.top': False,",
"    'axes.spines.right': False,",
"    'font.size': 11,",
"})",
"pd.set_option('display.max_columns', None)",
"pd.set_option('display.float_format', '{:.4f}'.format)",
"",
"logging.basicConfig(",
"    level=logging.INFO,",
"    format='%(asctime)s [%(levelname)s] %(message)s',",
"    datefmt='%H:%M:%S',",
")",
"log = logging.getLogger('isolation_forest')",
"",
"import sklearn",
"print(f'scikit-learn {sklearn.__version__}')",
"print(f'pandas       {pd.__version__}')",
"print(f'numpy        {np.__version__}')",
"print(f'matplotlib   {matplotlib.__version__}')",
"print(f'joblib       {joblib.__version__}')",
))

# ── SECTION 3: LOAD FEATURES ───────────────────────────────────────────────
cells.append(md(
"---",
"## 3. Load engineered features",
"",
"Load the session-level feature table produced by `03_feature_engineering.ipynb`.",
))

cells.append(code(
"log.info(f'Loading features from {FEATURES_FILE} ...')",
"",
"features = pd.read_parquet(FEATURES_FILE, engine='pyarrow')",
"",
"log.info(f'  Loaded {len(features):,} sessions  x  {len(features.columns)} columns')",
"print(f'Shape  : {features.shape}')",
"print(f'Memory : {features.memory_usage(deep=True).sum() / 1024**2:.1f} MB')",
"print()",
"print('Columns:')",
"for col in features.columns:",
"    null_pct = features[col].isna().mean() * 100",
"    print(f'  {col:<35} dtype={str(features[col].dtype):<15} nulls={null_pct:.1f}%')",
))

# ── SECTION 4: SELECT NUMERIC FEATURES ────────────────────────────────────
cells.append(md(
"---",
"## 4. Select numeric feature columns",
"",
"The Isolation Forest operates on numeric data only.",
"Non-numeric columns (`session_id`, `user`, `pc`) are retained as metadata",
"but excluded from the feature matrix `X`.",
))

cells.append(code(
"# Columns that are identifiers / metadata — not used as model features",
"META_COLS = ['session_id', 'user', 'pc']",
"",
"# All numeric columns except metadata",
"FEATURE_COLS = [",
"    c for c in features.select_dtypes(include='number').columns",
"    if c not in META_COLS",
"]",
"",
"print(f'Feature columns selected ({len(FEATURE_COLS)}):',)",
"for col in FEATURE_COLS:",
"    null_count = features[col].isna().sum()",
"    print(f'  {col:<35} nulls: {null_count:,}')",
"",
"# Retain metadata separately for joining back after scoring",
"meta = features[META_COLS].copy()",
"X_raw = features[FEATURE_COLS].copy()",
"",
"print(f'\\nFeature matrix shape: {X_raw.shape}')",
))

# ── SECTION 5: HANDLE MISSING VALUES ──────────────────────────────────────
cells.append(md(
"---",
"## 5. Handle missing values",
"",
"Missing values in psychometric columns occur when a user has no psychometric record.",
"They are imputed with the **median** of the respective column — a robust, non-leaking strategy",
"for unsupervised settings where no labels exist.",
"",
"The imputer is fitted **only** on the training data (which here is the full dataset,",
"since Isolation Forest is unsupervised and there is no train/test split required",
"for threshold calibration).",
))

cells.append(code(
"null_counts = X_raw.isnull().sum()",
"has_nulls = null_counts[null_counts > 0]",
"",
"if len(has_nulls) > 0:",
"    print('Columns with missing values (will be median-imputed):')",
"    print(has_nulls.to_string())",
"else:",
"    print('No missing values detected — no imputation needed.')",
"",
"print(f'\\nTotal cells: {X_raw.size:,}  Missing: {X_raw.isnull().sum().sum():,}')",
))

# ── SECTION 6: TRAIN ISOLATION FOREST ─────────────────────────────────────
cells.append(md(
"---",
"## 6. Train Isolation Forest",
"",
"The model is wrapped in a `sklearn.pipeline.Pipeline` that chains:",
"1. **`SimpleImputer`** — median imputation for any missing values",
"2. **`StandardScaler`** — zero-mean unit-variance scaling (Isolation Forest does not",
"   require scaling, but it is good practice for reproducibility and future model stacking)",
"3. **`IsolationForest`** — the anomaly detector",
"",
"The entire pipeline is saved with `joblib.dump` so it can be loaded and applied",
"to new data without re-fitting the imputer or scaler.",
))

cells.append(code(
"log.info('Building Isolation Forest pipeline ...')",
"",
"pipeline = Pipeline(steps=[",
"    ('imputer', SimpleImputer(strategy='median')),",
"    ('scaler',  StandardScaler()),",
"    ('model',   IsolationForest(",
"        n_estimators  = IF_N_ESTIMATORS,",
"        contamination = IF_CONTAMINATION,",
"        random_state  = IF_RANDOM_STATE,",
"        n_jobs        = IF_N_JOBS,",
"    )),",
"])",
"",
"print('Pipeline steps:')",
"for name, step in pipeline.steps:",
"    print(f'  {name}: {step}')",
))

cells.append(code(
"log.info(f'Fitting pipeline on {len(X_raw):,} sessions ...')",
"import time",
"t0 = time.perf_counter()",
"",
"pipeline.fit(X_raw)",
"",
"elapsed = time.perf_counter() - t0",
"log.info(f'  Training complete in {elapsed:.2f}s')",
"print(f'Training time: {elapsed:.2f} seconds')",
"print(f'Model fitted on: {len(X_raw):,} sessions  x  {len(FEATURE_COLS)} features')",
"",
"# Retrieve the fitted IsolationForest step for inspection",
"if_model = pipeline.named_steps['model']",
"print(f'Number of estimators (trees): {len(if_model.estimators_)}')",
"print(f'Max samples per tree        : {if_model.max_samples_}')",
"print(f'Contamination threshold     : {if_model.contamination}')",
"print(f'Offset (decision boundary)  : {if_model.offset_:.6f}')",
))

# ── SECTION 7: GENERATE SCORES & PREDICTIONS ──────────────────────────────
cells.append(md(
"---",
"## 7. Generate anomaly scores and predictions",
"",
"Two outputs per session:",
"- **`anomaly_score`** — raw decision function output (`score_samples`). ",
"  *More negative = more anomalous.*",
"- **`prediction`** — binary label: `1` = normal, `-1` = anomaly (sklearn convention).",
"  Derived by applying the contamination threshold to the anomaly scores.",
))

cells.append(code(
"log.info('Scoring all sessions ...')",
"",
"# score_samples returns the mean anomaly score of X — more negative = more anomalous",
"anomaly_scores = pipeline.score_samples(X_raw)",
"",
"# predict returns 1 for inliers, -1 for outliers",
"predictions = pipeline.predict(X_raw)",
"",
"# Assemble prediction DataFrame",
"results = meta.copy()",
"results['anomaly_score'] = anomaly_scores",
"results['prediction']    = predictions",
"results['is_anomaly']    = (predictions == -1)",
"",
"# Rank anomalies — rank 1 = most anomalous",
"results['anomaly_rank']  = results['anomaly_score'].rank(method='min').astype(int)",
"",
"# Join original feature columns for full context in output file",
"results = results.join(X_raw)",
"",
"total_sessions  = len(results)",
"n_anomalies     = results['is_anomaly'].sum()",
"anomaly_pct     = 100 * n_anomalies / total_sessions",
"",
"print(f'Total sessions scored : {total_sessions:,}')",
"print(f'Anomalies flagged     : {n_anomalies:,}  ({anomaly_pct:.2f}%)')",
"print(f'Normal sessions       : {total_sessions - n_anomalies:,}  ({100 - anomaly_pct:.2f}%)')",
"print()",
"print('Anomaly score statistics:')",
"print(results['anomaly_score'].describe().round(6).to_string())",
))

# ── SECTION 8: VISUALISATIONS ─────────────────────────────────────────────
cells.append(md(
"---",
"## 8. Visualisations",
))

cells.append(md("### 8.1 Anomaly score distribution"))

cells.append(code(
"fig, axes = plt.subplots(1, 2, figsize=(14, 5))",
"fig.suptitle('Isolation Forest — Anomaly Score Distribution', fontsize=14, fontweight='bold', y=1.01)",
"",
"# ── Left: histogram of all scores ────────────────────────────────────────",
"ax = axes[0]",
"normal_scores  = results.loc[~results['is_anomaly'], 'anomaly_score']",
"anomaly_scores_arr = results.loc[ results['is_anomaly'],  'anomaly_score']",
"",
"ax.hist(normal_scores,  bins=60, alpha=0.75, color='#4C9BE8', label=f'Normal  (n={len(normal_scores):,})',  density=True)",
"ax.hist(anomaly_scores_arr, bins=30, alpha=0.85, color='#E84C4C', label=f'Anomaly (n={len(anomaly_scores_arr):,})', density=True)",
"",
"threshold = results.loc[results['is_anomaly'], 'anomaly_score'].max()",
"ax.axvline(threshold, color='black', linestyle='--', linewidth=1.2, label=f'Threshold ({threshold:.4f})')",
"ax.set_xlabel('Anomaly Score (lower = more anomalous)')",
"ax.set_ylabel('Density')",
"ax.set_title('Score Distribution by Class')",
"ax.legend(fontsize=9)",
"",
"# ── Right: sorted scores (anomaly profile curve) ──────────────────────────",
"ax2 = axes[1]",
"sorted_scores = results['anomaly_score'].sort_values().values",
"colors = ['#E84C4C' if s <= threshold else '#4C9BE8' for s in sorted_scores]",
"ax2.scatter(range(len(sorted_scores)), sorted_scores, c=colors, s=1.5, alpha=0.6)",
"ax2.axhline(threshold, color='black', linestyle='--', linewidth=1.2, label='Decision boundary')",
"ax2.set_xlabel('Session rank (sorted by score)')",
"ax2.set_ylabel('Anomaly Score')",
"ax2.set_title('Sorted Score Profile')",
"ax2.legend(fontsize=9)",
"",
"plt.tight_layout()",
"plt.savefig(REPORTS_DIR / 'isolation_forest_score_dist.png', dpi=150, bbox_inches='tight')",
"plt.show()",
"print(f'Saved: {REPORTS_DIR}/isolation_forest_score_dist.png')",
))

cells.append(md("### 8.2 Top 20 anomalous sessions"))

cells.append(code(
"display(Markdown('**Top 20 most anomalous sessions** (lowest anomaly score = most anomalous):'))",
"",
"top20_cols = [",
"    'anomaly_rank', 'session_id', 'user', 'pc', 'anomaly_score',",
"    'total_events', 'after_hours_events', 'weekend_events',",
"    'email_sent_count', 'file_access_count', 'usb_connect_count',",
"    'session_duration_minutes',",
"]",
"# Keep only columns that exist in results",
"top20_cols = [c for c in top20_cols if c in results.columns]",
"",
"top20 = (",
"    results[results['is_anomaly']]",
"    .sort_values('anomaly_score')",
"    .head(20)[top20_cols]",
"    .reset_index(drop=True)",
")",
"display(top20)",
))

cells.append(md("### 8.3 Feature distributions — normal vs. anomaly"))

cells.append(code(
"PLOT_FEATURES = [",
"    'total_events', 'after_hours_events', 'weekend_events',",
"    'email_sent_count', 'file_access_count', 'usb_connect_count',",
"    'session_duration_minutes',",
"]",
"# Keep only those present in results",
"PLOT_FEATURES = [f for f in PLOT_FEATURES if f in results.columns]",
"",
"n_plots = len(PLOT_FEATURES)",
"ncols = 4",
"nrows = (n_plots + ncols - 1) // ncols",
"",
"fig, axes = plt.subplots(nrows, ncols, figsize=(16, 4 * nrows))",
"fig.suptitle('Feature Distributions: Normal vs. Anomaly', fontsize=14, fontweight='bold', y=1.01)",
"axes_flat = axes.flatten() if nrows > 1 else [axes] if ncols == 1 else axes.flatten()",
"",
"for i, feat in enumerate(PLOT_FEATURES):",
"    ax = axes_flat[i]",
"    norm_vals = results.loc[~results['is_anomaly'], feat].dropna()",
"    anom_vals = results.loc[ results['is_anomaly'], feat].dropna()",
"    # Use shared bins across both distributions",
"    all_vals = pd.concat([norm_vals, anom_vals])",
"    bins = min(50, max(10, int(all_vals.nunique() / 2)))",
"    ax.hist(norm_vals, bins=bins, alpha=0.65, color='#4C9BE8', label='Normal',  density=True)",
"    ax.hist(anom_vals, bins=bins, alpha=0.80, color='#E84C4C', label='Anomaly', density=True)",
"    ax.set_title(feat, fontsize=10)",
"    ax.set_ylabel('Density')",
"    ax.legend(fontsize=8)",
"",
"# Hide unused subplots",
"for j in range(n_plots, len(axes_flat)):",
"    axes_flat[j].set_visible(False)",
"",
"plt.tight_layout()",
"plt.savefig(REPORTS_DIR / 'isolation_forest_feature_dists.png', dpi=150, bbox_inches='tight')",
"plt.show()",
"print(f'Saved: {REPORTS_DIR}/isolation_forest_feature_dists.png')",
))

cells.append(md("### 8.4 Anomaly percentage summary"))

cells.append(code(
"display(Markdown('**Anomaly summary by user (top 20 most-flagged users):**'))",
"",
"user_summary = (",
"    results.groupby('user').agg(",
"        total_sessions   = ('session_id', 'count'),",
"        anomaly_sessions = ('is_anomaly', 'sum'),",
"        avg_anomaly_score = ('anomaly_score', 'mean'),",
"        min_anomaly_score = ('anomaly_score', 'min'),",
"    ).reset_index()",
")",
"user_summary['anomaly_rate'] = (",
"    user_summary['anomaly_sessions'] / user_summary['total_sessions'] * 100",
").round(1)",
"",
"# Top 20 by number of anomalous sessions",
"top_users = user_summary.sort_values('anomaly_sessions', ascending=False).head(20)",
"display(top_users.reset_index(drop=True))",
"",
"print(f'\\nUsers with at least one anomalous session: {(user_summary[\"anomaly_sessions\"] > 0).sum():,}')",
"print(f'Users with ALL sessions flagged as anomaly: {(user_summary[\"anomaly_sessions\"] == user_summary[\"total_sessions\"]).sum():,}')",
))

# ── SECTION 9: FEATURE SUMMARY TABLE ──────────────────────────────────────
cells.append(md(
"---",
"## 9. Feature summary",
"",
"Descriptive statistics for each feature, broken out by normal vs. anomaly class.",
))

cells.append(code(
"display(Markdown('### Feature statistics: Normal sessions'))",
"display(results[~results['is_anomaly']][FEATURE_COLS].describe().T.round(4))",
))

cells.append(code(
"display(Markdown('### Feature statistics: Anomalous sessions'))",
"display(results[ results['is_anomaly']][FEATURE_COLS].describe().T.round(4))",
))

cells.append(code(
"display(Markdown('### Mean feature values — Normal vs. Anomaly'))",
"",
"comparison = pd.DataFrame({",
"    'normal_mean':  results[~results['is_anomaly']][FEATURE_COLS].mean(),",
"    'anomaly_mean': results[ results['is_anomaly']][FEATURE_COLS].mean(),",
"}).round(4)",
"comparison['ratio (anomaly/normal)'] = (comparison['anomaly_mean'] / comparison['normal_mean'].replace(0, np.nan)).round(2)",
"display(comparison)",
))

# ── SECTION 10: SAVE MODEL & OUTPUTS ─────────────────────────────────────
cells.append(md(
"---",
"## 10. Save model, predictions, and metrics",
))

cells.append(code(
"# ── Save trained pipeline ────────────────────────────────────────────────",
"log.info(f'Saving model -> {MODEL_FILE}')",
"joblib.dump(pipeline, MODEL_FILE, compress=3)",
"model_size_kb = MODEL_FILE.stat().st_size / 1024",
"print(f'Saved model   : {MODEL_FILE.name}  ({model_size_kb:.1f} KB)')",
))

cells.append(code(
"# ── Save predictions ─────────────────────────────────────────────────────",
"log.info(f'Saving predictions -> {PREDICTIONS_FILE}')",
"",
"# Column order: metadata first, then scores, then features",
"pred_columns = (",
"    ['session_id', 'user', 'pc', 'anomaly_score', 'prediction', 'is_anomaly', 'anomaly_rank']",
"    + FEATURE_COLS",
")",
"pred_columns = [c for c in pred_columns if c in results.columns]",
"",
"results[pred_columns].to_parquet(",
"    PREDICTIONS_FILE, index=False, compression='snappy', engine='pyarrow'",
")",
"pred_size_kb = PREDICTIONS_FILE.stat().st_size / 1024",
"print(f'Saved predictions: {PREDICTIONS_FILE.name}  ({pred_size_kb:.1f} KB)')",
"print(f'  Rows    : {len(results):,}')",
"print(f'  Columns : {len(pred_columns)}')",
))

cells.append(code(
"# ── Build and save metrics JSON ──────────────────────────────────────────",
"log.info(f'Saving metrics -> {METRICS_FILE}')",
"",
"anomaly_score_stats = results['anomaly_score'].describe()",
"",
"metrics = {",
"    'model': {",
"        'class':          'sklearn.ensemble.IsolationForest',",
"        'n_estimators':   IF_N_ESTIMATORS,",
"        'contamination':  IF_CONTAMINATION,",
"        'random_state':   IF_RANDOM_STATE,",
"        'n_jobs':         IF_N_JOBS,",
"        'max_samples':    int(if_model.max_samples_),",
"        'offset':         float(if_model.offset_),",
"        'training_time_s': round(elapsed, 4),",
"    },",
"    'data': {",
"        'total_sessions':    int(total_sessions),",
"        'feature_count':     int(len(FEATURE_COLS)),",
"        'feature_names':     FEATURE_COLS,",
"    },",
"    'results': {",
"        'n_anomalies':       int(n_anomalies),",
"        'n_normal':          int(total_sessions - n_anomalies),",
"        'anomaly_pct':       round(float(anomaly_pct), 4),",
"        'users_flagged':     int((user_summary['anomaly_sessions'] > 0).sum()),",
"    },",
"    'score_stats': {",
"        'mean':  round(float(anomaly_score_stats['mean']), 6),",
"        'std':   round(float(anomaly_score_stats['std']),  6),",
"        'min':   round(float(anomaly_score_stats['min']),  6),",
"        'p25':   round(float(anomaly_score_stats['25%']),  6),",
"        'p50':   round(float(anomaly_score_stats['50%']),  6),",
"        'p75':   round(float(anomaly_score_stats['75%']),  6),",
"        'max':   round(float(anomaly_score_stats['max']),  6),",
"    },",
"    'artifacts': {",
"        'model':          str(MODEL_FILE.resolve()),",
"        'predictions':    str(PREDICTIONS_FILE.resolve()),",
"        'score_dist_plot': str((REPORTS_DIR / 'isolation_forest_score_dist.png').resolve()),",
"        'feature_dist_plot': str((REPORTS_DIR / 'isolation_forest_feature_dists.png').resolve()),",
"    },",
"}",
"",
"METRICS_FILE.write_text(json.dumps(metrics, indent=2), encoding='utf-8')",
"metrics_size_kb = METRICS_FILE.stat().st_size / 1024",
"print(f'Saved metrics : {METRICS_FILE.name}  ({metrics_size_kb:.1f} KB)')",
"print()",
"print('Metrics snapshot:')",
"print(json.dumps(metrics['results'], indent=2))",
))

# ── SECTION 11: FINAL SUMMARY ─────────────────────────────────────────────
cells.append(md(
"---",
"## 11. Final summary",
))

cells.append(code(
"display(Markdown('### Model and inference summary'))",
"",
"print('=' * 65)",
"print('  ISOLATION FOREST — TRAINING COMPLETE')",
"print('=' * 65)",
"print(f'  Sessions scored    : {total_sessions:>10,}')",
"print(f'  Anomalies flagged  : {n_anomalies:>10,}  ({anomaly_pct:.2f}%)')",
"print(f'  Normal sessions    : {total_sessions - n_anomalies:>10,}  ({100-anomaly_pct:.2f}%)')",
"print(f'  Training time      : {elapsed:.2f}s')",
"print()",
"print('  Saved artifacts:')",
"print(f'    Model       -> {MODEL_FILE.name}')",
"print(f'    Predictions -> {PREDICTIONS_FILE.name}')",
"print(f'    Metrics     -> {METRICS_FILE.name}')",
"print(f'    Plots       -> reports/')",
"print('=' * 65)",
))

cells.append(code(
"# ── Reload model and verify round-trip ───────────────────────────────────",
"display(Markdown('### Model reload verification'))",
"",
"loaded_pipeline = joblib.load(MODEL_FILE)",
"verify_scores   = loaded_pipeline.score_samples(X_raw[:10])",
"original_scores = pipeline.score_samples(X_raw[:10])",
"",
"assert np.allclose(verify_scores, original_scores, atol=1e-9), \\",
"    'Score mismatch after reload!'",
"",
"print('Model reload verified: scores match on first 10 sessions.')",
"print(f'  Verify scores  : {verify_scores.round(6).tolist()}')",
"print(f'  Original scores: {original_scores.round(6).tolist()}')",
))

# ── ASSEMBLE NOTEBOOK ─────────────────────────────────────────────────────
notebook = {
    "nbformat": 4,
    "nbformat_minor": 5,
    "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python", "version": "3.11.0"},
    },
    "cells": cells,
}

OUTPUT.write_text(json.dumps(notebook, indent=1, ensure_ascii=False), encoding="utf-8")
print(f"Written: {OUTPUT}  ({OUTPUT.stat().st_size/1024:.1f} KB, {len(cells)} cells)")
