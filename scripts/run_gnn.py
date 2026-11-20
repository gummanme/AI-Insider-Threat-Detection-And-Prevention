"""
run_gnn.py
==========
End-to-end training and validation of the GNN Anomaly Detector.
Mirrors the logic in notebooks/06_gnn.ipynb.

Architecture: Graph Autoencoder (GAE)
  - Encoder: 2-layer GraphSAGE (SAGEConv) to compute node embeddings.
  - Decoder: 
      1. Inner Product Decoder (reconstructs edges / graph structure).
      2. Feature Decoder (reconstructs node features from embeddings).
  - Anomaly Score: Mean Squared Error of node feature reconstruction.

Usage:
    python scripts/run_gnn.py
"""
import os
import sys
import json
import time
import random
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
log = logging.getLogger('gnn')

# ── Project Paths ──────────────────────────────────────────────────────────────
_script_dir   = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR         = _project_root / 'datasets' / 'processed'
MODELS_DIR            = _project_root / 'models'
REPORTS_DIR           = _project_root / 'reports'

GNN_NODES_FILE        = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES_FILE        = PROCESSED_DIR / 'gnn_edges.parquet'
GNN_PREDICTIONS_FILE  = PROCESSED_DIR / 'gnn_predictions.parquet'
GNN_MODEL_FILE        = MODELS_DIR    / 'gnn_model.pt'
GNN_METRICS_FILE      = REPORTS_DIR   / 'gnn_metrics.json'
LOSS_CURVE_FILE       = REPORTS_DIR   / 'gnn_loss_curve.png'
ERROR_DIST_FILE       = REPORTS_DIR   / 'gnn_reconstruction_error_dist.png'

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ── Hyperparameters ────────────────────────────────────────────────────────────
HIDDEN_DIM           = 32
LATENT_DIM           = 16
NUM_EPOCHS           = 200
LR                   = 0.005
THRESHOLD_PERCENTILE = 95
RANDOM_SEED          = 42

NODE_FEATURES = [
    'total_events', 'total_sessions', 'unique_pcs_used', 'email_sent_count', 
    'file_access_count', 'usb_connect_count', 'psych_openness', 
    'psych_conscientiousness', 'psych_extraversion', 'psych_agreeableness', 
    'psych_neuroticism', 'after_hours_ratio', 'weekend_ratio', 'unique_users'
]

# Report accumulator
issues = []

def section(title):
    print()
    print('=' * 70)
    print(f'  {title}')
    print('=' * 70)

def subsection(title):
    print(f'\n--- {title} ---')

def ok(msg):
    print(f'  OK: {msg}')

def fail(msg):
    issues.append(f'FAIL: {msg}')
    print(f'  FAIL: {msg}')


# ── Reproducibility ────────────────────────────────────────────────────────────
def set_seeds(seed: int = RANDOM_SEED):
    random.seed(seed)
    import numpy as np
    np.random.seed(seed)
    import torch
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


# ── Model ──────────────────────────────────────────────────────────────────────
def build_model(in_channels, hidden_channels, out_channels, device):
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import SAGEConv, InnerProductDecoder, GAE

    class GNNEncoder(nn.Module):
        def __init__(self, in_channels, hidden_channels, out_channels):
            super().__init__()
            self.conv1 = SAGEConv(in_channels, hidden_channels)
            self.conv2 = SAGEConv(hidden_channels, out_channels)

        def forward(self, x, edge_index):
            x = self.conv1(x, edge_index).relu()
            return self.conv2(x, edge_index)

    class AnomalyGAE(GAE):
        def __init__(self, encoder, in_channels, out_channels):
            super().__init__(encoder, decoder=InnerProductDecoder())
            # Feature decoder to reconstruct original node features
            self.feature_decoder = nn.Sequential(
                nn.Linear(out_channels, hidden_channels),
                nn.ReLU(),
                nn.Linear(hidden_channels, in_channels)
            )

        def reconstruct_features(self, z):
            return self.feature_decoder(z)

    encoder = GNNEncoder(in_channels, hidden_channels, out_channels)
    model = AnomalyGAE(encoder, in_channels, out_channels).to(device)
    
    n_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    log.info(f'Model parameters: {n_params:,}')
    return model


# ── Plotting ───────────────────────────────────────────────────────────────────
def plot_loss_curve(losses):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt

        epochs = list(range(1, len(losses) + 1))
        fig, ax = plt.subplots(figsize=(9, 4))
        ax.plot(epochs, losses, 'b-', linewidth=2, label='Total Loss (BCE + MSE)')
        ax.set_xlabel('Epoch')
        ax.set_ylabel('Loss')
        ax.set_title('Graph Autoencoder — Training Loss')
        ax.legend()
        ax.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(LOSS_CURVE_FILE, dpi=150, bbox_inches='tight')
        plt.close()
        ok(f'Loss curve saved: {LOSS_CURVE_FILE.name}  ({LOSS_CURVE_FILE.stat().st_size/1024:.1f} KB)')
    except Exception as e:
        fail(f'Loss curve plot failed: {e}')


def plot_error_distribution(all_errors, is_user_mask, threshold, n_anomalies, n_users):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        import numpy as np

        user_errors = all_errors[is_user_mask]

        fig, axes = plt.subplots(1, 2, figsize=(14, 5))
        fig.suptitle(
            f'GNN Anomaly Score Distribution (Users Only)\n'
            f'n={n_users:,} users  |  threshold={threshold:.4f} (p{THRESHOLD_PERCENTILE})  |  anomalies={n_anomalies:,} ({100*n_anomalies/n_users:.2f}%)',
            fontsize=12, fontweight='bold'
        )

        ax = axes[0]
        ax.hist(user_errors, bins=60, alpha=0.6, color='steelblue', density=True, label='User Errors')
        ax.axvline(threshold, color='crimson', linestyle='--', linewidth=2,
                   label=f'Threshold (p{THRESHOLD_PERCENTILE}) = {threshold:.4f}')
        ax.set_xlabel('Reconstruction Error (MSE)')
        ax.set_ylabel('Density')
        ax.set_title('User Set Reconstruction Errors')
        ax.legend(fontsize=9)
        ax.grid(True, alpha=0.3)

        ax2 = axes[1]
        normal_errors  = user_errors[user_errors <= threshold]
        anomaly_errors = user_errors[user_errors > threshold]
        ax2.hist(normal_errors,  bins=60, alpha=0.7, color='steelblue', density=True, label=f'Normal  ({len(normal_errors):,})')
        ax2.hist(anomaly_errors, bins=30,  alpha=0.8, color='crimson',   density=True, label=f'Anomaly ({len(anomaly_errors):,})')
        ax2.axvline(threshold, color='black', linestyle='--', linewidth=1.5, label='Threshold')
        ax2.set_xlabel('Reconstruction Error (MSE)')
        ax2.set_ylabel('Density')
        ax2.set_title('Users — Error by Prediction')
        ax2.legend(fontsize=9)
        ax2.grid(True, alpha=0.3)

        plt.tight_layout()
        plt.savefig(ERROR_DIST_FILE, dpi=150, bbox_inches='tight')
        plt.close()
        ok(f'Error distribution saved: {ERROR_DIST_FILE.name}  ({ERROR_DIST_FILE.stat().st_size/1024:.1f} KB)')
    except Exception as e:
        fail(f'Error distribution plot failed: {e}')


# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    import numpy as np
    import pandas as pd
    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Data
    import torch_geometric.transforms as T

    start_time = datetime.now()
    set_seeds(RANDOM_SEED)

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

    section('GNN AUTOENCODER — TRAINING & VALIDATION')
    print(f'  Started  : {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'  PyTorch  : {torch.__version__}')
    print(f'  Device   : {device}')
    print(f'  Project  : {_project_root}')

    # ── 1. Load & Validate ────────────────────────────────────────────────────
    subsection('Step 1: Load & Validate GNN Datasets')

    if not GNN_NODES_FILE.exists() or not GNN_EDGES_FILE.exists():
        fail(f'Input files not found!')
        sys.exit(1)

    log.info(f'Loading {GNN_NODES_FILE.name} ...')
    nodes_df = pd.read_parquet(GNN_NODES_FILE)
    ok(f'Nodes Loaded: {nodes_df.shape[0]:,} rows x {nodes_df.shape[1]} columns')

    log.info(f'Loading {GNN_EDGES_FILE.name} ...')
    edges_df = pd.read_parquet(GNN_EDGES_FILE)
    ok(f'Edges Loaded: {edges_df.shape[0]:,} rows x {edges_df.shape[1]} columns')

    # Ensure nodes are sorted by node_id
    nodes_df = nodes_df.sort_values('node_id').reset_index(drop=True)
    assert (nodes_df['node_id'].values == np.arange(len(nodes_df))).all(), "node_ids must be strictly contiguous from 0 to N-1"

    # Fill NaNs with 0 (since user features are NaN for PCs and vice versa)
    x_df = nodes_df[NODE_FEATURES].fillna(0.0)
    
    # Normalize features to [0, 1] using min-max scaling
    x_min = x_df.min()
    x_max = x_df.max()
    x_scaled = (x_df - x_min) / (x_max - x_min + 1e-9)

    x_tensor = torch.tensor(x_scaled.astype('float32').values, dtype=torch.float)
    edge_index = torch.tensor([edges_df['src_node_id'].values, edges_df['dst_node_id'].values], dtype=torch.long)
    
    # To make the graph undirected
    edge_index_undirected = torch.cat([edge_index, edge_index.flip(0)], dim=1)

    # ── 2. Build PyG Data Object ──────────────────────────────────────────────
    subsection('Step 2: Build Graph')
    
    data = Data(x=x_tensor, edge_index=edge_index_undirected)
    # PyG transform to create training negative edges for link prediction BCE loss
    transform = T.RandomLinkSplit(num_val=0.0, num_test=0.0, is_undirected=True, add_negative_train_samples=True)
    train_data, _, _ = transform(data)
    
    data = data.to(device)
    train_data = train_data.to(device)
    
    ok(f'Graph Nodes: {data.num_nodes:,}')
    ok(f'Graph Edges (undirected): {data.num_edges:,}')
    ok(f'Node Features: {data.num_node_features}')

    # ── 3. Build Model ────────────────────────────────────────────────────────
    subsection('Step 3: Build Graph Autoencoder')
    model = build_model(data.num_node_features, HIDDEN_DIM, LATENT_DIM, device)
    optimizer = torch.optim.Adam(model.parameters(), lr=LR)

    print(f'  Architecture: SAGEConv({data.num_node_features}->{HIDDEN_DIM}) -> SAGEConv({HIDDEN_DIM}->{LATENT_DIM})')
    print(f'  Decoders: InnerProduct (Edges) + MLP (Features)')

    # ── 4. Training ───────────────────────────────────────────────────────────
    subsection('Step 4: Train Model')
    print(f'  Epochs: {NUM_EPOCHS}  |  LR: {LR}  |  Seed: {RANDOM_SEED}')
    print()

    losses = []
    t_train_start = time.time()
    
    model.train()
    for epoch in range(1, NUM_EPOCHS + 1):
        optimizer.zero_grad()
        z = model.encode(train_data.x, train_data.edge_index)
        
        # Structure Loss (Link Prediction BCE)
        loss_struct = model.recon_loss(z, train_data.edge_label_index)
        
        # Feature Loss (Node Feature MSE)
        x_recon = model.reconstruct_features(z)
        loss_feat = F.mse_loss(x_recon, train_data.x)
        
        loss = loss_struct + loss_feat
        loss.backward()
        optimizer.step()
        
        losses.append(loss.item())
        if epoch % 20 == 0 or epoch == 1:
            print(f'  Epoch {epoch:>3}/{NUM_EPOCHS} | Loss: {loss.item():.4f}  (Struct: {loss_struct.item():.4f}, Feat: {loss_feat.item():.4f})')

    t_train_total = time.time() - t_train_start
    ok(f'Training complete in {t_train_total:.1f}s')

    # ── 5. Loss Curves ────────────────────────────────────────────────────────
    subsection('Step 5: Training Loss Curve')
    plot_loss_curve(losses)

    # ── 6. Compute Reconstruction Errors ─────────────────────────────────────
    subsection('Step 6: Compute Anomaly Scores')
    log.info('Scoring nodes ...')
    
    model.eval()
    with torch.no_grad():
        z = model.encode(data.x, data.edge_index)
        x_recon = model.reconstruct_features(z)
        # Node-level MSE
        node_errors = F.mse_loss(x_recon, data.x, reduction='none').mean(dim=1).cpu().numpy()

    is_user = (nodes_df['node_type'] == 'user').values
    user_errors = node_errors[is_user]
    
    ok(f'All Node errors : mean={node_errors.mean():.6f}  std={node_errors.std():.6f}')
    ok(f'User Node errors: mean={user_errors.mean():.6f}  std={user_errors.std():.6f}')

    # ── 7. Anomaly Threshold ──────────────────────────────────────────────────
    subsection('Step 7: Anomaly Threshold')
    threshold = float(np.percentile(user_errors, THRESHOLD_PERCENTILE))
    ok(f'Threshold (p{THRESHOLD_PERCENTILE} of user errors): {threshold:.6f}')

    # ── 8. Generate Predictions ───────────────────────────────────────────────
    subsection('Step 8: Generate Anomaly Predictions')
    gnn_anomaly_prediction = (user_errors > threshold).astype(int)
    n_anomalies = int(gnn_anomaly_prediction.sum())
    n_users     = len(user_errors)
    pct_anomaly = n_anomalies / n_users * 100

    ok(f'Total Users    : {n_users:,}')
    ok(f'Normal Users   : {n_users - n_anomalies:,}  ({100 - pct_anomaly:.2f}%)')
    ok(f'Anomalous Users: {n_anomalies:,}  ({pct_anomaly:.2f}%)')

    predictions_df = nodes_df[is_user][['node_id', 'node_type', 'name']].copy()
    predictions_df['gnn_anomaly_score']      = user_errors
    predictions_df['gnn_anomaly_prediction'] = gnn_anomaly_prediction

    # ── 9. Top-20 Most Anomalous Users ───────────────────────────────────────
    subsection('Step 9: Top 20 Most Anomalous Users')
    top20 = (
        predictions_df
        .sort_values('gnn_anomaly_score', ascending=False)
        .head(20)
        .reset_index(drop=True)
    )
    top20.index += 1
    print(top20.to_string())

    # ── 10. Reconstruction Error Distribution ─────────────────────────────────
    subsection('Step 10: Score Distribution Plot')
    plot_error_distribution(node_errors, is_user, threshold, n_anomalies, n_users)

    # ── 11. Save Outputs ──────────────────────────────────────────────────────
    subsection('Step 11: Save Model, Predictions, and Metrics')

    # Save model
    log.info(f'Saving model -> {GNN_MODEL_FILE}')
    torch.save({
        'model_state_dict': model.state_dict(),
        'hyperparameters': {
            'IN_CHANNELS': data.num_node_features,
            'HIDDEN_DIM': HIDDEN_DIM,
            'LATENT_DIM': LATENT_DIM,
            'NUM_EPOCHS': NUM_EPOCHS,
        },
        'threshold': threshold,
        'threshold_percentile': THRESHOLD_PERCENTILE,
        'trained_at': datetime.now().isoformat(),
        'normalization': {
            'min': x_min.to_dict(),
            'max': x_max.to_dict()
        }
    }, GNN_MODEL_FILE)
    ok(f'Model saved: {GNN_MODEL_FILE.name}  ({GNN_MODEL_FILE.stat().st_size/1024:.1f} KB)')

    # Save predictions
    log.info(f'Saving predictions -> {GNN_PREDICTIONS_FILE}')
    predictions_df.to_parquet(
        GNN_PREDICTIONS_FILE, index=False, compression='snappy', engine='pyarrow'
    )
    ok(f'Predictions saved: {GNN_PREDICTIONS_FILE.name}  ({GNN_PREDICTIONS_FILE.stat().st_size/1024:.1f} KB)')

    # Save metrics JSON
    top20_records = (
        predictions_df
        .sort_values('gnn_anomaly_score', ascending=False)
        .head(20)
        [['node_id', 'name', 'gnn_anomaly_score', 'gnn_anomaly_prediction']]
        .reset_index(drop=True)
        .to_dict(orient='records')
    )

    metrics = {
        'model': 'Graph Autoencoder (GraphSAGE)',
        'pytorch_version': torch.__version__,
        'trained_at': datetime.now().isoformat(),
        'training_duration_seconds': round(t_train_total, 2),
        'hyperparameters': {
            'in_channels': data.num_node_features,
            'hidden_dim': HIDDEN_DIM,
            'latent_dim': LATENT_DIM,
            'num_epochs': NUM_EPOCHS,
            'learning_rate': LR,
            'random_seed': RANDOM_SEED,
        },
        'threshold': {
            'value': round(float(threshold), 6),
            'percentile': THRESHOLD_PERCENTILE,
        },
        'input': {
            'nodes_file': str(GNN_NODES_FILE),
            'edges_file': str(GNN_EDGES_FILE),
            'n_nodes': int(data.num_nodes),
            'n_edges': int(data.num_edges),
            'n_features': int(data.num_node_features),
            'feature_columns': NODE_FEATURES,
        },
        'results': {
            'n_users': int(n_users),
            'n_normal': int(n_users - n_anomalies),
            'n_anomalies': int(n_anomalies),
            'pct_anomaly': round(float(pct_anomaly), 4),
            'score_mean': round(float(user_errors.mean()), 6),
            'score_std':  round(float(user_errors.std()),  6),
            'score_max':  round(float(user_errors.max()),  6),
        },
        'outputs': {
            'model_file': str(GNN_MODEL_FILE),
            'predictions_file': str(GNN_PREDICTIONS_FILE),
            'metrics_file': str(GNN_METRICS_FILE),
            'loss_curve': str(LOSS_CURVE_FILE),
            'error_dist': str(ERROR_DIST_FILE),
        },
        'top_20_anomalies': top20_records,
    }

    log.info(f'Saving metrics -> {GNN_METRICS_FILE}')
    with open(GNN_METRICS_FILE, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, indent=2, default=str)
    ok(f'Metrics saved: {GNN_METRICS_FILE.name}  ({GNN_METRICS_FILE.stat().st_size/1024:.1f} KB)')

    # ── 12. Round-Trip Validation ─────────────────────────────────────────────
    subsection('Step 12: Round-Trip Validation')

    # Reload model
    checkpoint = torch.load(GNN_MODEL_FILE, map_location=device, weights_only=False)
    hp = checkpoint['hyperparameters']
    assert hp['IN_CHANNELS'] == data.num_node_features
    assert hp['HIDDEN_DIM']  == HIDDEN_DIM
    ok(f'Model checkpoint: reloaded, hyperparameters verified')

    # Reload predictions
    preds_reload = pd.read_parquet(GNN_PREDICTIONS_FILE, engine='pyarrow')
    assert len(preds_reload) == n_users, \
        f'Row count mismatch: expected {n_users}, got {len(preds_reload)}'
    assert 'gnn_anomaly_score'      in preds_reload.columns
    assert 'gnn_anomaly_prediction' in preds_reload.columns
    ok(f'Predictions parquet: {len(preds_reload):,} rows, required columns present')

    # Reload metrics
    with open(GNN_METRICS_FILE, encoding='utf-8') as f:
        metrics_reload = json.load(f)
    assert metrics_reload['results']['n_anomalies'] == n_anomalies
    ok('Metrics JSON: re-opened, anomaly count verified')

    # ── Final Summary ─────────────────────────────────────────────────────────
    end_time = datetime.now()
    section('FINAL SUMMARY')
    print(f'  Duration    : {end_time - start_time}')
    print()

    output_files = [
        ('gnn_model.pt',                      GNN_MODEL_FILE),
        ('gnn_predictions.parquet',           GNN_PREDICTIONS_FILE),
        ('gnn_metrics.json',                  GNN_METRICS_FILE),
        ('gnn_loss_curve.png',                LOSS_CURVE_FILE),
        ('gnn_reconstruction_error_dist.png', ERROR_DIST_FILE),
    ]
    for name, path in output_files:
        if path.exists():
            size_kb = path.stat().st_size / 1024
            print(f'  PASS  {name:<48} {size_kb:>8.1f} KB')
        else:
            fail(f'{name} MISSING')
            print(f'  FAIL  {name:<48}  MISSING')

    print()
    print(f'  Users      : {n_users:,}')
    print(f'  Normal     : {n_users - n_anomalies:,}  ({100 - pct_anomaly:.2f}%)')
    print(f'  Anomalies  : {n_anomalies:,}  ({pct_anomaly:.2f}%)')
    print(f'  Threshold  : {threshold:.6f}  (p{THRESHOLD_PERCENTILE} of user errors)')
    print(f'  Final Loss : {losses[-1]:.4f}')
    print(f'  Train time : {t_train_total:.1f}s')

    fail_issues = [i for i in issues if i.startswith('FAIL')]
    print()
    if not fail_issues:
        print('  OVERALL RESULT: PASS')
    else:
        print('  OVERALL RESULT: FAIL')
        for i in fail_issues:
            print(f'    * {i}')

    return not bool(fail_issues)


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
