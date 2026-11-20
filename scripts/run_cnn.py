"""
run_cnn.py
==========
End-to-end training, validation, and inference of the 1D Temporal CNN Autoencoder
for Insider Threat Behavioral Pattern Recognition.

Architecture: 1D Temporal Convolutional Autoencoder (CNN-AE)
  - Input: Behavioral activity tensor [B, Channels=20, Length=50]
      * 16-dim learned embedding of categorical event types (logon, logoff, email, file, device)
      * 4-dim normalized temporal features (hour of day, day of week, after-hours flag, weekend flag)
  - Encoder:
      * Conv1d (20 -> 64, kernel=5, padding=2) + BatchNorm1d + LeakyReLU
      * Conv1d (64 -> 128, kernel=3, padding=1) + BatchNorm1d + LeakyReLU
      * MaxPool1d (kernel=2) -> temporal reduction (50 -> 25)
      * Conv1d (128 -> 64, kernel=3, padding=1) + BatchNorm1d + LeakyReLU
      * Conv1d (64 -> 32, kernel=3, padding=1) + LeakyReLU (Latent bottleneck)
  - Decoder:
      * Conv1d (32 -> 64, kernel=3, padding=1) + BatchNorm1d + LeakyReLU
      * Upsample (25 -> 50)
      * Conv1d (64 -> 128, kernel=3, padding=1) + BatchNorm1d + LeakyReLU
      * Conv1d (128 -> 64, kernel=3, padding=1) + BatchNorm1d + LeakyReLU
      * Event head: Conv1d (64 -> 6, kernel=1) -> logits for cross-entropy loss
      * Numeric head: Conv1d (64 -> 4, kernel=1) -> reconstructed temporal signals
  - Anomaly Score: Masked reconstruction loss (CE + MSE) over valid session timesteps.
  - Threshold: 95th percentile of normal baseline errors.

Usage:
    python scripts/run_cnn.py [--epochs 6] [--sample 50000]
"""

import os
import sys
import json
import time
import random
import logging
import argparse
import pathlib
import warnings
from datetime import datetime

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

import torch
import torch.nn as nn
import torch.nn.functional as F
import torch.optim as optim

warnings.filterwarnings('ignore')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S',
)
log = logging.getLogger('cnn')

# ── Project Paths ──────────────────────────────────────────────────────────────
_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
MODELS_DIR = _project_root / 'models'
REPORTS_DIR = _project_root / 'reports'

SEQUENCES_FILE = PROCESSED_DIR / 'lstm_sequences.parquet'
CNN_MODEL_FILE = MODELS_DIR / 'cnn_model.pt'
CNN_PREDICTIONS_FILE = PROCESSED_DIR / 'cnn_predictions.parquet'
CNN_METRICS_FILE = REPORTS_DIR / 'cnn_metrics.json'
LOSS_CURVE_FILE = REPORTS_DIR / 'cnn_loss_curve.png'
ERROR_DIST_FILE = REPORTS_DIR / 'cnn_reconstruction_error_dist.png'

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ── Hyperparameters ────────────────────────────────────────────────────────────
VOCAB_SIZE = 6          # event types: 0 to 5
PAD_IDX = VOCAB_SIZE    # 6 = padding index
EMBEDDING_DIM = 16      # learned embedding dim for event types
NUM_NUMERIC = 4         # hour_of_day, day_of_week, is_after_hours, is_weekend
MAX_SEQ_LEN = 50        # cap length at 50 timesteps
BATCH_SIZE = 512
LR = 0.003
RANDOM_SEED = 42
THRESHOLD_PERCENTILE = 95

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

def set_seeds(seed: int = RANDOM_SEED):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


# ── Model Architecture ─────────────────────────────────────────────────────────
class TemporalCNNAutoencoder(nn.Module):
    """
    1D Temporal Convolutional Autoencoder for multi-channel behavioral logs.
    Captures temporal bursts, localized event n-grams, and activity rhythms.
    """
    def __init__(self, vocab_size=VOCAB_SIZE, pad_idx=PAD_IDX,
                 emb_dim=EMBEDDING_DIM, num_numeric=NUM_NUMERIC, latent_dim=32):
        super().__init__()
        self.pad_idx = pad_idx
        self.embedding = nn.Embedding(vocab_size + 1, emb_dim, padding_idx=pad_idx)
        in_channels = emb_dim + num_numeric

        # ── Encoder ──
        self.enc_conv1 = nn.Conv1d(in_channels, 64, kernel_size=5, padding=2)
        self.enc_bn1 = nn.BatchNorm1d(64)
        self.enc_conv2 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
        self.enc_bn2 = nn.BatchNorm1d(128)
        self.pool = nn.MaxPool1d(kernel_size=2)  # 50 -> 25
        self.enc_conv3 = nn.Conv1d(128, 64, kernel_size=3, padding=1)
        self.enc_bn3 = nn.BatchNorm1d(64)
        self.latent_conv = nn.Conv1d(64, latent_dim, kernel_size=3, padding=1)

        # ── Decoder ──
        self.dec_conv1 = nn.Conv1d(latent_dim, 64, kernel_size=3, padding=1)
        self.dec_bn1 = nn.BatchNorm1d(64)
        self.upsample = nn.Upsample(scale_factor=2, mode='linear', align_corners=False)  # 25 -> 50
        self.dec_conv2 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
        self.dec_bn2 = nn.BatchNorm1d(128)
        self.dec_conv3 = nn.Conv1d(128, 64, kernel_size=3, padding=1)
        self.dec_bn3 = nn.BatchNorm1d(64)

        # ── Output Reconstruction Heads ──
        self.event_head = nn.Conv1d(64, vocab_size, kernel_size=1)
        self.numeric_head = nn.Conv1d(64, num_numeric, kernel_size=1)

    def forward(self, event_ids, numeric_feats):
        # event_ids: [B, T], numeric_feats: [B, T, 4]
        emb = self.embedding(event_ids).permute(0, 2, 1)  # [B, emb_dim, T]
        num = numeric_feats.permute(0, 2, 1)              # [B, 4, T]
        x = torch.cat([emb, num], dim=1)                 # [B, in_channels, T]

        # Encoder
        x = F.leaky_relu(self.enc_bn1(self.enc_conv1(x)), 0.2)
        x = F.leaky_relu(self.enc_bn2(self.enc_conv2(x)), 0.2)
        x = self.pool(x)                                 # [B, 128, 25]
        x = F.leaky_relu(self.enc_bn3(self.enc_conv3(x)), 0.2)
        z = F.leaky_relu(self.latent_conv(x), 0.2)       # [B, latent_dim, 25]

        # Decoder
        d = F.leaky_relu(self.dec_bn1(self.dec_conv1(z)), 0.2)
        d = self.upsample(d)                             # [B, 64, 50]
        d = F.leaky_relu(self.dec_bn2(self.dec_conv2(d)), 0.2)
        d = F.leaky_relu(self.dec_bn3(self.dec_conv3(d)), 0.2)

        event_logits = self.event_head(d).permute(0, 2, 1)    # [B, T, vocab_size]
        numeric_recon = self.numeric_head(d).permute(0, 2, 1) # [B, T, 4]
        return event_logits, numeric_recon, z


# ── Loss and Metrics ───────────────────────────────────────────────────────────
def compute_masked_loss(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    B, T, V = event_logits.shape
    ce = F.cross_entropy(
        event_logits.reshape(-1, V),
        event_ids.reshape(-1),
        ignore_index=PAD_IDX,
        reduction='none'
    ).reshape(B, T)
    ce_loss = (ce * mask).sum() / mask.sum().clamp(min=1.0)

    mse = F.mse_loss(numeric_recon, numeric_feats, reduction='none').mean(-1)
    mse_loss = (mse * mask).sum() / mask.sum().clamp(min=1.0)

    total_loss = ce_loss + mse_loss
    return total_loss, ce_loss.item(), mse_loss.item()


def compute_session_anomaly_scores(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    B, T, V = event_logits.shape
    ce = F.cross_entropy(
        event_logits.reshape(-1, V),
        event_ids.reshape(-1),
        ignore_index=PAD_IDX,
        reduction='none'
    ).reshape(B, T)

    mse = F.mse_loss(numeric_recon, numeric_feats, reduction='none').mean(-1)
    valid_counts = mask.sum(dim=1).clamp(min=1.0)
    per_step_error = ((ce + mse) * mask).sum(dim=1) / valid_counts
    return per_step_error.detach().cpu().numpy()


# ── Data Pipeline ──────────────────────────────────────────────────────────────
def prepare_batch_tensors(batch_records, max_len=MAX_SEQ_LEN):
    B = len(batch_records)
    event_ids = np.full((B, max_len), PAD_IDX, dtype=np.int64)
    numeric_feats = np.zeros((B, max_len, 4), dtype=np.float32)
    mask = np.zeros((B, max_len), dtype=np.float32)

    for i, (ev, hr, dow, ah, we, length) in enumerate(batch_records):
        n = min(length, max_len)
        if n > 0:
            event_ids[i, :n] = ev[:n]
            numeric_feats[i, :n, 0] = hr[:n] / 23.0
            numeric_feats[i, :n, 1] = dow[:n] / 6.0
            numeric_feats[i, :n, 2] = ah[:n]
            numeric_feats[i, :n, 3] = we[:n]
            mask[i, :n] = 1.0

    return (
        torch.from_numpy(event_ids),
        torch.from_numpy(numeric_feats),
        torch.from_numpy(mask)
    )


# ── Training & Evaluation Routine ──────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Train and evaluate the CNN Anomaly Detector")
    parser.add_argument("--epochs", type=int, default=6, help="Number of training epochs")
    parser.add_argument("--sample", type=int, default=60000, help="Number of sessions to train on")
    parser.add_argument("--batch-size", type=int, default=512, help="Batch size")
    args = parser.parse_args()

    set_seeds(RANDOM_SEED)
    start_time = datetime.now()
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

    section('CNN AUTOENCODER — TRAINING & VALIDATION')
    print(f'  Started  : {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'  PyTorch  : {torch.__version__}')
    print(f'  Device   : {device}')
    print(f'  Project  : {_project_root}')

    # Step 1: Load Data
    subsection('Step 1: Load Sequence Dataset')
    if not SEQUENCES_FILE.exists():
        fail(f'Dataset missing: {SEQUENCES_FILE}')
        return False

    log.info(f'Loading {SEQUENCES_FILE.name} ...')
    df = pd.read_parquet(SEQUENCES_FILE)
    total_sessions = len(df)
    ok(f'Loaded {total_sessions:,} sessions from {SEQUENCES_FILE.name}')

    # Sample for training efficiency
    sample_size = min(args.sample, total_sessions)
    log.info(f'Selecting {sample_size:,} sessions for training & validation ...')
    df_train_pool = df.sample(n=sample_size, random_state=RANDOM_SEED).reset_index(drop=True)

    def extract_records(sub_df):
        records = []
        ev_vals = sub_df['event_type_seq'].values
        hr_vals = sub_df['hour_of_day_seq'].values
        dow_vals = sub_df['day_of_week_seq'].values
        ah_vals = sub_df['is_after_hours_seq'].values
        we_vals = sub_df['is_weekend_seq'].values
        len_vals = sub_df['seq_length'].values
        for i in range(len(sub_df)):
            records.append((
                ev_vals[i], hr_vals[i], dow_vals[i], ah_vals[i], we_vals[i], int(len_vals[i])
            ))
        return records

    all_records = extract_records(df_train_pool)
    split_idx = int(0.85 * len(all_records))
    train_recs = all_records[:split_idx]
    val_recs = all_records[split_idx:]
    ok(f'Prepared: {len(train_recs):,} train, {len(val_recs):,} validation')

    # Step 2: Build Model
    subsection('Step 2: Initialize Temporal CNN Autoencoder')
    model = TemporalCNNAutoencoder().to(device)
    num_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    ok(f'Model initialized with {num_params:,} parameters')
    optimizer = optim.AdamW(model.parameters(), lr=LR, weight_decay=1e-4)
    scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs)

    # Step 3: Train Loop
    subsection('Step 3: Training Model')
    print(f'  Epochs: {args.epochs}  |  Batch Size: {args.batch_size}  |  LR: {LR}')
    train_losses, val_losses = [], []
    best_val_loss = float('inf')
    best_state = None

    t0_train = time.time()
    for ep in range(1, args.epochs + 1):
        t_ep = time.time()
        model.train()
        random.shuffle(train_recs)
        ep_train_loss = 0.0
        n_train_batches = 0

        for b_start in range(0, len(train_recs), args.batch_size):
            b_recs = train_recs[b_start: b_start + args.batch_size]
            b_ev, b_num, b_mask = prepare_batch_tensors(b_recs)
            b_ev, b_num, b_mask = b_ev.to(device), b_num.to(device), b_mask.to(device)

            optimizer.zero_grad()
            ev_logits, num_recon, _ = model(b_ev, b_num)
            loss, _, _ = compute_masked_loss(ev_logits, num_recon, b_ev, b_num, b_mask)
            loss.backward()
            optimizer.step()

            ep_train_loss += loss.item()
            n_train_batches += 1

        avg_train = ep_train_loss / max(1, n_train_batches)
        scheduler.step()

        # Validation
        model.eval()
        ep_val_loss = 0.0
        n_val_batches = 0
        with torch.no_grad():
            for b_start in range(0, len(val_recs), args.batch_size):
                b_recs = val_recs[b_start: b_start + args.batch_size]
                b_ev, b_num, b_mask = prepare_batch_tensors(b_recs)
                b_ev, b_num, b_mask = b_ev.to(device), b_num.to(device), b_mask.to(device)
                ev_logits, num_recon, _ = model(b_ev, b_num)
                loss, _, _ = compute_masked_loss(ev_logits, num_recon, b_ev, b_num, b_mask)
                ep_val_loss += loss.item()
                n_val_batches += 1

        avg_val = ep_val_loss / max(1, n_val_batches)
        train_losses.append(avg_train)
        val_losses.append(avg_val)

        if avg_val < best_val_loss:
            best_val_loss = avg_val
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

        marker = ' *' if avg_val == best_val_loss else ''
        print(f'  Epoch {ep:>2}/{args.epochs}  train_loss={avg_train:.4f}  val_loss={avg_val:.4f}  '
              f'elapsed={time.time()-t_ep:.1f}s{marker}')

    ok(f'Training complete in {time.time()-t0_train:.1f}s (Best Val Loss: {best_val_loss:.4f})')
    model.load_state_dict(best_state)

    # Step 4: Compute Anomaly Scores & Threshold
    subsection('Step 4: Compute Reconstruction Anomaly Scores')
    model.eval()
    all_scores = []
    log.info('Evaluating reconstruction errors across validation pool ...')
    with torch.no_grad():
        for b_start in range(0, len(val_recs), args.batch_size):
            b_recs = val_recs[b_start: b_start + args.batch_size]
            b_ev, b_num, b_mask = prepare_batch_tensors(b_recs)
            b_ev, b_num, b_mask = b_ev.to(device), b_num.to(device), b_mask.to(device)
            ev_logits, num_recon, _ = model(b_ev, b_num)
            scores = compute_session_anomaly_scores(ev_logits, num_recon, b_ev, b_num, b_mask)
            all_scores.extend(scores.tolist())

    scores_arr = np.array(all_scores)
    threshold = float(np.percentile(scores_arr, THRESHOLD_PERCENTILE))
    ok(f'Validation Scores: mean={scores_arr.mean():.4f}, std={scores_arr.std():.4f}')
    ok(f'Anomaly Threshold (p{THRESHOLD_PERCENTILE}): {threshold:.4f}')

    # Step 5: Scoring Dataset & Saving Predictions
    subsection('Step 5: Generate Predictions & Normalized Risk Scores')
    log.info(f'Generating predictions on sample evaluation set of {sample_size:,} sessions ...')
    eval_recs = extract_records(df_train_pool)
    eval_scores = []
    with torch.no_grad():
        for b_start in range(0, len(eval_recs), args.batch_size):
            b_recs = eval_recs[b_start: b_start + args.batch_size]
            b_ev, b_num, b_mask = prepare_batch_tensors(b_recs)
            b_ev, b_num, b_mask = b_ev.to(device), b_num.to(device), b_mask.to(device)
            ev_logits, num_recon, _ = model(b_ev, b_num)
            scores = compute_session_anomaly_scores(ev_logits, num_recon, b_ev, b_num, b_mask)
            eval_scores.extend(scores.tolist())

    eval_scores_arr = np.array(eval_scores)
    min_score, max_score = float(eval_scores_arr.min()), float(eval_scores_arr.max())
    normalized_scores = (eval_scores_arr - min_score) / max(1e-6, max_score - min_score)
    predictions = (eval_scores_arr >= threshold).astype(int)

    df_preds = pd.DataFrame({
        'session_id': df_train_pool['session_id'],
        'user': df_train_pool['user'],
        'cnn_raw_score': eval_scores_arr,
        'cnn_score_norm': normalized_scores,
        'cnn_anomaly_prediction': predictions
    })

    df_preds.to_parquet(CNN_PREDICTIONS_FILE, index=False, compression='snappy')
    ok(f'Saved predictions to {CNN_PREDICTIONS_FILE.name} ({len(df_preds):,} rows)')
    anom_count = int(predictions.sum())
    anom_pct = (anom_count / len(predictions)) * 100
    ok(f'Flagged Anomalies: {anom_count:,} ({anom_pct:.2f}%)')

    # Step 6: Generate Visualizations
    subsection('Step 6: Generate Visualization Artifacts')
    # Loss Curve
    plt.figure(figsize=(8, 5))
    plt.plot(range(1, len(train_losses) + 1), train_losses, label='Train Loss', marker='o')
    plt.plot(range(1, len(val_losses) + 1), val_losses, label='Validation Loss', marker='s')
    plt.title('CNN Autoencoder Training & Validation Loss')
    plt.xlabel('Epoch')
    plt.ylabel('Loss (CE + MSE)')
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(LOSS_CURVE_FILE, dpi=150)
    plt.close()
    ok(f'Saved loss curve: {LOSS_CURVE_FILE.name}')

    # Error Distribution
    plt.figure(figsize=(9, 5))
    sns.histplot(eval_scores_arr, bins=60, kde=True, color='#2563eb', stat='density')
    plt.axvline(threshold, color='red', linestyle='--', linewidth=2,
                label=f'p{THRESHOLD_PERCENTILE} Threshold ({threshold:.4f})')
    plt.title('CNN Reconstruction Error Distribution & Anomaly Cutoff')
    plt.xlabel('Reconstruction Error (CE + MSE)')
    plt.ylabel('Density')
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(ERROR_DIST_FILE, dpi=150)
    plt.close()
    ok(f'Saved error distribution: {ERROR_DIST_FILE.name}')

    # Step 7: Save Model Weights & Metrics
    subsection('Step 7: Save Model Checkpoint & Metrics')
    torch.save({
        'model_state_dict': model.state_dict(),
        'hyperparameters': {
            'vocab_size': VOCAB_SIZE,
            'pad_idx': PAD_IDX,
            'embedding_dim': EMBEDDING_DIM,
            'num_numeric': NUM_NUMERIC,
            'max_seq_len': MAX_SEQ_LEN,
            'threshold': threshold,
            'min_score': min_score,
            'max_score': max_score
        },
        'architecture': '1D Temporal Convolutional Autoencoder'
    }, CNN_MODEL_FILE)
    ok(f'Model checkpoint saved: {CNN_MODEL_FILE.name}')

    metrics_data = {
        'model_name': 'CNN Autoencoder',
        'architecture': '1D Temporal Convolutional Neural Network',
        'parameters': num_params,
        'sessions_evaluated': len(df_preds),
        'best_val_loss': best_val_loss,
        'anomaly_threshold': threshold,
        'flagged_anomalies': anom_count,
        'anomaly_rate_percent': round(anom_pct, 2),
        'score_stats': {
            'min': float(min_score),
            'mean': float(eval_scores_arr.mean()),
            'p50': float(np.percentile(eval_scores_arr, 50)),
            'p90': float(np.percentile(eval_scores_arr, 90)),
            'p95': float(threshold),
            'max': float(max_score)
        }
    }
    with open(CNN_METRICS_FILE, 'w', encoding='utf-8') as f:
        json.dump(metrics_data, f, indent=2)
    ok(f'Saved metrics: {CNN_METRICS_FILE.name}')

    section('FINAL CNN MODEL SUMMARY')
    print(f'  Model Checkpoint : {CNN_MODEL_FILE}')
    print(f'  Predictions      : {CNN_PREDICTIONS_FILE}')
    print(f'  Metrics Report   : {CNN_METRICS_FILE}')
    print(f'  Anomalies Flagged: {anom_count:,} / {len(df_preds):,} ({anom_pct:.2f}%)')
    print(f'  Threshold (p95)  : {threshold:.4f}')
    print('  OVERALL RESULT: PASS')
    return True


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
