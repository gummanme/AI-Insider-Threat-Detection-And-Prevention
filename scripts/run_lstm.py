"""
run_lstm.py
===========
End-to-end training and validation of the LSTM Autoencoder anomaly detector.
Mirrors the logic in notebooks/05_lstm.ipynb exactly.

Architecture: LSTM Autoencoder (encoder-decoder)
  - Encoder: LSTM that compresses variable-length behavioral sequences to a
    fixed-size latent vector.
  - Decoder: LSTM that reconstructs the original sequence from the latent vector.
  - Anomaly score: Per-session mean reconstruction error (CE + MSE).
  - Threshold: 95th percentile of training-set reconstruction errors.

Usage:
    python scripts/run_lstm.py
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
log = logging.getLogger('lstm')

# ── Project Paths ──────────────────────────────────────────────────────────────
_script_dir   = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR        = _project_root / 'datasets' / 'processed'
MODELS_DIR           = _project_root / 'models'
REPORTS_DIR          = _project_root / 'reports'

LSTM_SEQUENCES_FILE  = PROCESSED_DIR / 'lstm_sequences.parquet'
LSTM_PREDICTIONS_FILE = PROCESSED_DIR / 'lstm_predictions.parquet'
LSTM_MODEL_FILE      = MODELS_DIR    / 'lstm_autoencoder.pt'
LSTM_METRICS_FILE    = REPORTS_DIR   / 'lstm_metrics.json'
LOSS_CURVE_FILE      = REPORTS_DIR   / 'lstm_loss_curve.png'
ERROR_DIST_FILE      = REPORTS_DIR   / 'lstm_reconstruction_error_dist.png'

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ── Hyperparameters ────────────────────────────────────────────────────────────
VOCAB_SIZE   = 6     # event types 0-5 (device_connect, device_disconnect,
                     #   email_sent, file_access, logoff, logon)
PAD_IDX      = VOCAB_SIZE  # index 6 = padding (never a real event type)
EMBEDDING_DIM = 16   # event type embedding dimension
NUM_NUMERIC  = 4     # hour_of_day, day_of_week, is_after_hours, is_weekend
HIDDEN_DIM   = 64    # LSTM hidden units
NUM_LAYERS   = 1     # LSTM layers (1 is fast, sufficient for this vocab size)
MAX_SEQ_LEN  = 50    # cap sequences at 50 steps (covers >99% of sessions)
BATCH_SIZE   = 1024  # large batch for CPU efficiency
NUM_EPOCHS   = 10    # training epochs
LR           = 1e-3  # Adam learning rate
TRAIN_RATIO  = 0.80  # 80/20 train/validation split
THRESHOLD_PERCENTILE = 95  # flag top-5% reconstruction errors as anomalies
RANDOM_SEED  = 42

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


# ── Dataset ────────────────────────────────────────────────────────────────────
def build_dataset(df, max_seq_len: int = MAX_SEQ_LEN):
    """
    Pre-extract all sequences from the DataFrame into Python lists for fast
    __getitem__ access.  Avoids slow row-by-row pandas access during training.
    """
    import numpy as np

    event_seqs   = df['event_type_seq'].values    # numpy arrays of np.int64
    hour_seqs    = df['hour_of_day_seq'].values
    dow_seqs     = df['day_of_week_seq'].values
    ah_seqs      = df['is_after_hours_seq'].values
    we_seqs      = df['is_weekend_seq'].values
    raw_lens     = df['seq_length'].values.astype(np.int32)
    seq_lens     = np.minimum(raw_lens, max_seq_len).astype(np.int32)

    records = []
    for i in range(len(df)):
        n = int(seq_lens[i])
        records.append((
            event_seqs[i][:n].astype(np.int64),
            hour_seqs[i][:n].astype(np.float32),
            dow_seqs[i][:n].astype(np.float32),
            ah_seqs[i][:n].astype(np.float32),
            we_seqs[i][:n].astype(np.float32),
            n,
        ))
    return records


class SequenceDataset:
    """Minimal dataset wrapper — no torch.Dataset dependency for portability."""
    def __init__(self, records):
        self.records = records

    def __len__(self):
        return len(self.records)

    def __getitem__(self, idx):
        return self.records[idx]


def collate_fn(batch):
    """
    Collates a batch of (event_arr, hour_arr, dow_arr, ah_arr, we_arr, n)
    tuples into padded tensors.

    Sorts by seq_len descending (required for pack_padded_sequence with
    enforce_sorted=True).

    Numeric features are normalised:
        hour / 23.0   → [0, 1]
        dow  / 6.0    → [0, 1]
        after_hours   → {0, 1}
        weekend       → {0, 1}
    """
    import torch
    import numpy as np

    # Sort descending by length
    batch = sorted(batch, key=lambda x: x[5], reverse=True)
    B = len(batch)
    max_len = batch[0][5]  # already sorted

    # Allocate output tensors (padding: event_ids → PAD_IDX, numerics → 0)
    event_ids    = torch.full((B, max_len), PAD_IDX, dtype=torch.long)
    numeric_feats = torch.zeros(B, max_len, NUM_NUMERIC, dtype=torch.float)
    mask          = torch.zeros(B, max_len, dtype=torch.float)
    seq_lens      = []

    for i, (et, hr, dw, ah, we, n) in enumerate(batch):
        event_ids[i, :n]        = torch.from_numpy(et)
        numeric_feats[i, :n, 0] = torch.from_numpy(hr) / 23.0
        numeric_feats[i, :n, 1] = torch.from_numpy(dw) / 6.0
        numeric_feats[i, :n, 2] = torch.from_numpy(ah)
        numeric_feats[i, :n, 3] = torch.from_numpy(we)
        mask[i, :n]              = 1.0
        seq_lens.append(n)

    return {
        'event_ids':     event_ids,
        'numeric_feats': numeric_feats,
        'mask':          mask,
        'seq_lens':      torch.tensor(seq_lens, dtype=torch.long),
    }


def make_loader(records, batch_size: int, shuffle: bool):
    """Tiny DataLoader replacement (avoids multiprocessing on Windows)."""
    import torch
    import numpy as np

    indices = list(range(len(records)))
    if shuffle:
        random.shuffle(indices)

    for start in range(0, len(indices), batch_size):
        batch_idx = indices[start: start + batch_size]
        batch = [records[i] for i in batch_idx]
        yield collate_fn(batch)


# ── Model ──────────────────────────────────────────────────────────────────────
def build_model(device):
    import torch
    import torch.nn as nn

    class LSTMAutoencoder(nn.Module):
        """
        LSTM Autoencoder for behavioral sequence anomaly detection.

        Encoder:
            - Embeds event type tokens (learned embedding, dim=EMBEDDING_DIM).
            - Concatenates with 4 normalised numeric temporal features.
            - Feeds into a uni-directional LSTM using packed sequences for
              efficiency with variable-length inputs.
            - Final LSTM hidden state = latent representation of the session.

        Decoder:
            - Receives encoder's final (h_n, c_n) as initial hidden state.
            - Input at each step is a zero vector of size HIDDEN_DIM (the
              latent code drives reconstruction purely through the hidden state).
            - Two output heads:
                * event_head   → logits for VOCAB_SIZE event types (CE loss)
                * numeric_head → reconstructed numeric features   (MSE loss)

        Anomaly score:
            Mean per-step reconstruction loss (CE + MSE) over valid timesteps,
            so that session length does not artificially inflate the score.
        """

        def __init__(self):
            super().__init__()
            # Embedding: indices 0–5 = real events, index PAD_IDX=6 = padding
            self.embedding = nn.Embedding(
                VOCAB_SIZE + 1, EMBEDDING_DIM, padding_idx=PAD_IDX
            )
            input_dim = EMBEDDING_DIM + NUM_NUMERIC

            self.encoder = nn.LSTM(
                input_dim, HIDDEN_DIM, NUM_LAYERS, batch_first=True
            )
            self.decoder = nn.LSTM(
                HIDDEN_DIM, HIDDEN_DIM, NUM_LAYERS, batch_first=True
            )
            self.event_head   = nn.Linear(HIDDEN_DIM, VOCAB_SIZE)
            self.numeric_head = nn.Linear(HIDDEN_DIM, NUM_NUMERIC)

            self._init_weights()

        def _init_weights(self):
            for name, p in self.named_parameters():
                if 'weight_ih' in name:
                    nn.init.xavier_uniform_(p)
                elif 'weight_hh' in name:
                    nn.init.orthogonal_(p)
                elif 'bias' in name:
                    nn.init.zeros_(p)

        def forward(self, event_ids, numeric_feats, seq_lens):
            """
            Args:
                event_ids    : LongTensor [B, T]  — padded event type indices
                numeric_feats: FloatTensor [B, T, 4] — padded numeric features
                seq_lens     : LongTensor [B]     — actual lengths (sorted desc)
            Returns:
                event_logits : [B, T, VOCAB_SIZE]
                numeric_recon: [B, T, NUM_NUMERIC]
            """
            import torch.nn.utils.rnn as rnn_utils

            B, T = event_ids.shape

            # ── Encoder ───────────────────────────────────────────────────────
            emb = self.embedding(event_ids)             # [B, T, E]
            x   = torch.cat([emb, numeric_feats], -1)  # [B, T, E+4]

            # Pack for efficient LSTM on variable-length sequences
            packed = rnn_utils.pack_padded_sequence(
                x, seq_lens.cpu(), batch_first=True, enforce_sorted=True
            )
            _, (h_n, c_n) = self.encoder(packed)        # h_n: [1, B, H]

            # ── Decoder ───────────────────────────────────────────────────────
            # Input: zeros at each timestep; hidden state carries the context
            dec_in  = torch.zeros(B, T, HIDDEN_DIM, device=event_ids.device)
            dec_out, _ = self.decoder(dec_in, (h_n, c_n))  # [B, T, H]

            # ── Output heads ─────────────────────────────────────────────────
            event_logits  = self.event_head(dec_out)    # [B, T, VOCAB_SIZE]
            numeric_recon = self.numeric_head(dec_out)  # [B, T, NUM_NUMERIC]

            return event_logits, numeric_recon

    model = LSTMAutoencoder().to(device)
    n_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    log.info(f'Model parameters: {n_params:,}')
    return model


# ── Loss & Error ───────────────────────────────────────────────────────────────
def masked_loss(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    """
    Computes masked reconstruction loss over valid (non-padded) positions.

    CE loss  : cross-entropy on event type reconstruction.
    MSE loss : mean squared error on numeric feature reconstruction.
    Combined : CE + MSE (equal weight).
    """
    import torch
    import torch.nn.functional as F

    B, T, V = event_logits.shape

    # Cross-entropy on event types (padded positions excluded via ignore_index)
    ce = F.cross_entropy(
        event_logits.view(-1, V),
        event_ids.view(-1),
        ignore_index=PAD_IDX,
        reduction='none',
    ).view(B, T)                               # [B, T]
    ce_loss = (ce * mask).sum() / mask.sum()

    # MSE on numeric features
    mse = F.mse_loss(
        numeric_recon, numeric_feats, reduction='none'
    ).mean(-1)                                 # [B, T]
    mse_loss = (mse * mask).sum() / mask.sum()

    return ce_loss + mse_loss, ce_loss.item(), mse_loss.item()


def per_session_errors(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    """
    Returns per-session mean reconstruction error [B].

    This is the raw LSTM anomaly score: higher = more anomalous.
    """
    import torch
    import torch.nn.functional as F

    B, T, V = event_logits.shape

    ce = F.cross_entropy(
        event_logits.view(-1, V),
        event_ids.view(-1),
        ignore_index=PAD_IDX,
        reduction='none',
    ).view(B, T)

    mse = F.mse_loss(
        numeric_recon, numeric_feats, reduction='none'
    ).mean(-1)

    valid_counts = mask.sum(1).clamp(min=1.0)
    errors = ((ce + mse) * mask).sum(1) / valid_counts   # [B]
    return errors.detach().cpu().numpy()


# ── Training Loop ──────────────────────────────────────────────────────────────
def run_epoch(model, records, batch_size, device, optimizer=None):
    """Runs one training or evaluation epoch. Returns avg loss."""
    import torch

    training = optimizer is not None
    model.train(training)

    total_loss = 0.0
    n_batches  = 0

    ctx = torch.no_grad if not training else torch.enable_grad
    with ctx():
        for batch in make_loader(records, batch_size, shuffle=training):
            event_ids     = batch['event_ids'].to(device)
            numeric_feats = batch['numeric_feats'].to(device)
            mask          = batch['mask'].to(device)
            seq_lens      = batch['seq_lens']

            event_logits, numeric_recon = model(event_ids, numeric_feats, seq_lens)

            loss, _, _ = masked_loss(
                event_logits, numeric_recon, event_ids, numeric_feats, mask
            )

            if training:
                optimizer.zero_grad()
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=5.0)
                optimizer.step()

            total_loss += loss.item()
            n_batches  += 1

    return total_loss / max(n_batches, 1)


def score_all(model, records, batch_size, device):
    """Computes reconstruction errors for all sessions. Returns np.ndarray."""
    import torch
    import numpy as np

    model.eval()
    all_errors = []

    with torch.no_grad():
        for batch in make_loader(records, batch_size, shuffle=False):
            event_ids     = batch['event_ids'].to(device)
            numeric_feats = batch['numeric_feats'].to(device)
            mask          = batch['mask'].to(device)
            seq_lens      = batch['seq_lens']

            event_logits, numeric_recon = model(event_ids, numeric_feats, seq_lens)
            errs = per_session_errors(
                event_logits, numeric_recon, event_ids, numeric_feats, mask
            )
            all_errors.append(errs)

    return np.concatenate(all_errors)


# ── Plotting ───────────────────────────────────────────────────────────────────
def plot_loss_curve(train_losses, val_losses):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt

        epochs = list(range(1, len(train_losses) + 1))
        fig, ax = plt.subplots(figsize=(9, 4))
        ax.plot(epochs, train_losses, 'b-o', markersize=4, label='Train Loss')
        ax.plot(epochs, val_losses,   'r-s', markersize=4, label='Val Loss')
        ax.set_xlabel('Epoch')
        ax.set_ylabel('Reconstruction Loss (CE + MSE)')
        ax.set_title('LSTM Autoencoder — Training / Validation Loss')
        ax.legend()
        ax.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(LOSS_CURVE_FILE, dpi=150, bbox_inches='tight')
        plt.close()
        ok(f'Loss curve saved: {LOSS_CURVE_FILE.name}  ({LOSS_CURVE_FILE.stat().st_size/1024:.1f} KB)')
    except Exception as e:
        fail(f'Loss curve plot failed: {e}')


def plot_error_distribution(train_errors, all_errors, threshold, n_anomalies, n_total):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        import numpy as np

        fig, axes = plt.subplots(1, 2, figsize=(14, 5))
        fig.suptitle(
            f'LSTM Autoencoder — Reconstruction Error Distribution\n'
            f'n={n_total:,} sessions  |  threshold={threshold:.4f} (p{THRESHOLD_PERCENTILE})  |  anomalies={n_anomalies:,} ({100*n_anomalies/n_total:.2f}%)',
            fontsize=12, fontweight='bold'
        )

        ax = axes[0]
        ax.hist(train_errors, bins=100, alpha=0.6, color='steelblue', density=True, label='Train errors')
        ax.axvline(threshold, color='crimson', linestyle='--', linewidth=2,
                   label=f'Threshold (p{THRESHOLD_PERCENTILE}) = {threshold:.4f}')
        ax.set_xlabel('Reconstruction Error (CE + MSE)')
        ax.set_ylabel('Density')
        ax.set_title('Training Set Reconstruction Errors')
        ax.legend(fontsize=9)
        ax.grid(True, alpha=0.3)

        ax2 = axes[1]
        normal_errors  = all_errors[all_errors <= threshold]
        anomaly_errors = all_errors[all_errors > threshold]
        ax2.hist(normal_errors,  bins=100, alpha=0.7, color='steelblue', density=True, label=f'Normal  ({len(normal_errors):,})')
        ax2.hist(anomaly_errors, bins=50,  alpha=0.8, color='crimson',   density=True, label=f'Anomaly ({len(anomaly_errors):,})')
        ax2.axvline(threshold, color='black', linestyle='--', linewidth=1.5, label='Threshold')
        ax2.set_xlabel('Reconstruction Error (CE + MSE)')
        ax2.set_ylabel('Density')
        ax2.set_title('All Sessions — Error by Prediction')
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
    import torch.optim as optim

    start_time = datetime.now()
    set_seeds(RANDOM_SEED)

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

    section('LSTM AUTOENCODER — TRAINING & VALIDATION')
    print(f'  Started  : {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'  PyTorch  : {torch.__version__}')
    print(f'  Device   : {device}')
    print(f'  Project  : {_project_root}')

    # ── 1. Load & Validate ────────────────────────────────────────────────────
    subsection('Step 1: Load & Validate LSTM Sequence Dataset')

    if not LSTM_SEQUENCES_FILE.exists():
        fail(f'Input not found: {LSTM_SEQUENCES_FILE}')
        sys.exit(1)

    log.info(f'Loading {LSTM_SEQUENCES_FILE} ...')
    df = pd.read_parquet(LSTM_SEQUENCES_FILE, engine='pyarrow')
    ok(f'Loaded: {df.shape[0]:,} rows x {df.shape[1]} columns')

    REQUIRED_SEQ_COLS = [
        'session_id', 'user', 'event_type_seq', 'hour_of_day_seq',
        'day_of_week_seq', 'is_after_hours_seq', 'is_weekend_seq', 'seq_length',
    ]
    missing = [c for c in REQUIRED_SEQ_COLS if c not in df.columns]
    if missing:
        fail(f'Missing columns: {missing}')
        sys.exit(1)
    ok(f'All required columns present')

    null_counts = {c: int(df[c].isnull().sum()) for c in ['session_id', 'user', 'seq_length']}
    for col, cnt in null_counts.items():
        if cnt > 0:
            fail(f'Null values in {col}: {cnt}')
        else:
            ok(f'No nulls in {col}')

    n_total = len(df)
    seq_len_stats = df['seq_length'].describe()
    print(f'  seq_length  min={int(seq_len_stats["min"])}  '
          f'mean={seq_len_stats["mean"]:.1f}  '
          f'max={int(seq_len_stats["max"])}  '
          f'capped at MAX_SEQ_LEN={MAX_SEQ_LEN}')

    # Unique event types
    all_et = np.concatenate(df['event_type_seq'].values)
    et_unique = sorted(set(int(x) for x in all_et))
    assert max(et_unique) < VOCAB_SIZE, f'Event type {max(et_unique)} >= VOCAB_SIZE {VOCAB_SIZE}'
    ok(f'Event types present: {et_unique}  (expected 0–{VOCAB_SIZE-1})')

    # ── 2. Build Dataset Records ──────────────────────────────────────────────
    subsection('Step 2: Build Dataset')
    log.info('Pre-processing sequences ...')
    t0 = time.time()
    all_records = build_dataset(df, MAX_SEQ_LEN)
    ok(f'Sequences prepared: {len(all_records):,} in {time.time()-t0:.1f}s')

    # Train / validation split (random, reproducible)
    indices     = list(range(n_total))
    random.shuffle(indices)
    split       = int(n_total * TRAIN_RATIO)
    train_idx   = indices[:split]
    val_idx     = indices[split:]
    train_recs  = [all_records[i] for i in train_idx]
    val_recs    = [all_records[i] for i in val_idx]
    ok(f'Train: {len(train_recs):,}  |  Val: {len(val_recs):,}')

    # ── 3. Build Model ────────────────────────────────────────────────────────
    subsection('Step 3: Build LSTM Autoencoder')
    model = build_model(device)
    n_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    ok(f'Trainable parameters: {n_params:,}')
    print(f'  Architecture: Embedding({VOCAB_SIZE+1},{EMBEDDING_DIM}) + '
          f'LSTM({EMBEDDING_DIM+NUM_NUMERIC}->{HIDDEN_DIM}) -> '
          f'LSTM({HIDDEN_DIM}->{HIDDEN_DIM})')

    optimizer = optim.Adam(model.parameters(), lr=LR)
    scheduler = optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, mode='min', factor=0.5, patience=2, min_lr=1e-5
    )

    # ── 4. Training ───────────────────────────────────────────────────────────
    subsection('Step 4: Train Model')
    print(f'  Epochs: {NUM_EPOCHS}  |  Batch: {BATCH_SIZE}  |  LR: {LR}  |  Seed: {RANDOM_SEED}')
    print()

    train_losses, val_losses = [], []
    best_val_loss = float('inf')
    best_state    = None
    t_train_start = time.time()

    for epoch in range(1, NUM_EPOCHS + 1):
        t_ep = time.time()
        train_loss = run_epoch(model, train_recs, BATCH_SIZE, device, optimizer)
        val_loss   = run_epoch(model, val_recs,   BATCH_SIZE, device, optimizer=None)
        scheduler.step(val_loss)

        train_losses.append(train_loss)
        val_losses.append(val_loss)

        if val_loss < best_val_loss:
            best_val_loss = val_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}

        elapsed = time.time() - t_ep
        lr_now  = optimizer.param_groups[0]['lr']
        marker  = ' *' if val_loss == best_val_loss else ''
        print(f'  Epoch {epoch:>2}/{NUM_EPOCHS}  '
              f'train={train_loss:.4f}  val={val_loss:.4f}  '
              f'lr={lr_now:.2e}  ({elapsed:.1f}s){marker}')

    t_train_total = time.time() - t_train_start
    ok(f'Training complete in {t_train_total:.1f}s  |  best_val_loss={best_val_loss:.4f}')

    # Restore best model weights
    model.load_state_dict(best_state)
    ok('Best model weights restored')

    # ── 5. Loss Curves ────────────────────────────────────────────────────────
    subsection('Step 5: Training / Validation Loss Curve')
    plot_loss_curve(train_losses, val_losses)

    # ── 6. Compute Reconstruction Errors ─────────────────────────────────────
    subsection('Step 6: Compute Reconstruction Errors')
    log.info('Scoring training set ...')
    train_errors = score_all(model, train_recs, BATCH_SIZE, device)
    ok(f'Train errors: mean={train_errors.mean():.4f}  std={train_errors.std():.4f}  '
       f'min={train_errors.min():.4f}  max={train_errors.max():.4f}')

    log.info('Scoring full dataset ...')
    all_errors = score_all(model, all_records, BATCH_SIZE, device)
    ok(f'All-session errors: mean={all_errors.mean():.4f}  std={all_errors.std():.4f}')

    # ── 7. Anomaly Threshold ──────────────────────────────────────────────────
    subsection('Step 7: Anomaly Threshold (from Training Distribution)')
    # Threshold derived ONLY from training-set reconstruction errors.
    # Sessions whose error exceeds this threshold are flagged as anomalies.
    threshold = float(np.percentile(train_errors, THRESHOLD_PERCENTILE))
    ok(f'Threshold (p{THRESHOLD_PERCENTILE} of train errors): {threshold:.6f}')

    # ── 8. Generate Predictions ───────────────────────────────────────────────
    subsection('Step 8: Generate Anomaly Predictions')
    lstm_anomaly_prediction = (all_errors > threshold).astype(int)
    n_anomalies = int(lstm_anomaly_prediction.sum())
    n_normal    = n_total - n_anomalies
    pct_anomaly = n_anomalies / n_total * 100

    ok(f'Total sessions : {n_total:,}')
    ok(f'Normal         : {n_normal:,}  ({100 - pct_anomaly:.2f}%)')
    ok(f'Anomalies      : {n_anomalies:,}  ({pct_anomaly:.2f}%)')

    predictions_df = df[['session_id', 'user', 'pc']].copy()
    predictions_df['lstm_anomaly_score']      = all_errors
    predictions_df['lstm_anomaly_prediction'] = lstm_anomaly_prediction

    # ── 9. Top-20 Most Anomalous Sessions ────────────────────────────────────
    subsection('Step 9: Top 20 Most Anomalous Sessions')
    top20 = (
        predictions_df
        .sort_values('lstm_anomaly_score', ascending=False)
        .head(20)
        .reset_index(drop=True)
    )
    top20.index += 1
    print(top20.to_string())

    # ── 10. Reconstruction Error Distribution ─────────────────────────────────
    subsection('Step 10: Reconstruction Error Distribution Plot')
    plot_error_distribution(train_errors, all_errors, threshold, n_anomalies, n_total)

    # ── 11. Save Outputs ──────────────────────────────────────────────────────
    subsection('Step 11: Save Model, Predictions, and Metrics')

    # Save model (state_dict + metadata)
    log.info(f'Saving model -> {LSTM_MODEL_FILE}')
    torch.save({
        'model_state_dict': model.state_dict(),
        'hyperparameters': {
            'VOCAB_SIZE': VOCAB_SIZE, 'PAD_IDX': PAD_IDX,
            'EMBEDDING_DIM': EMBEDDING_DIM, 'NUM_NUMERIC': NUM_NUMERIC,
            'HIDDEN_DIM': HIDDEN_DIM, 'NUM_LAYERS': NUM_LAYERS,
            'MAX_SEQ_LEN': MAX_SEQ_LEN,
        },
        'threshold': threshold,
        'threshold_percentile': THRESHOLD_PERCENTILE,
        'train_losses': train_losses,
        'val_losses': val_losses,
        'trained_at': datetime.now().isoformat(),
    }, LSTM_MODEL_FILE)
    ok(f'Model saved: {LSTM_MODEL_FILE.name}  ({LSTM_MODEL_FILE.stat().st_size/1024:.1f} KB)')

    # Save predictions
    log.info(f'Saving predictions -> {LSTM_PREDICTIONS_FILE}')
    predictions_df.to_parquet(
        LSTM_PREDICTIONS_FILE, index=False, compression='snappy', engine='pyarrow'
    )
    ok(f'Predictions saved: {LSTM_PREDICTIONS_FILE.name}  ({LSTM_PREDICTIONS_FILE.stat().st_size/1024:.1f} KB)')

    # Save metrics JSON
    top20_records = (
        predictions_df
        .sort_values('lstm_anomaly_score', ascending=False)
        .head(20)
        [['session_id', 'user', 'pc', 'lstm_anomaly_score', 'lstm_anomaly_prediction']]
        .reset_index(drop=True)
        .to_dict(orient='records')
    )

    metrics = {
        'model': 'LSTM Autoencoder',
        'pytorch_version': torch.__version__,
        'device': str(device),
        'trained_at': datetime.now().isoformat(),
        'training_duration_seconds': round(t_train_total, 2),
        'hyperparameters': {
            'vocab_size': VOCAB_SIZE,
            'embedding_dim': EMBEDDING_DIM,
            'num_numeric_features': NUM_NUMERIC,
            'hidden_dim': HIDDEN_DIM,
            'num_layers': NUM_LAYERS,
            'max_seq_len': MAX_SEQ_LEN,
            'batch_size': BATCH_SIZE,
            'num_epochs': NUM_EPOCHS,
            'learning_rate': LR,
            'train_ratio': TRAIN_RATIO,
            'random_seed': RANDOM_SEED,
        },
        'training': {
            'n_train': len(train_recs),
            'n_val': len(val_recs),
            'best_val_loss': round(float(best_val_loss), 6),
            'final_train_loss': round(float(train_losses[-1]), 6),
            'final_val_loss': round(float(val_losses[-1]), 6),
            'train_losses': [round(float(x), 6) for x in train_losses],
            'val_losses': [round(float(x), 6) for x in val_losses],
        },
        'threshold': {
            'value': round(float(threshold), 6),
            'percentile': THRESHOLD_PERCENTILE,
            'basis': 'training set reconstruction errors',
        },
        'input': {
            'file': str(LSTM_SEQUENCES_FILE),
            'n_samples': int(n_total),
            'feature_columns': ['event_type_seq', 'hour_of_day_seq',
                                'day_of_week_seq', 'is_after_hours_seq', 'is_weekend_seq'],
        },
        'results': {
            'n_total': int(n_total),
            'n_normal': int(n_normal),
            'n_anomalies': int(n_anomalies),
            'pct_anomaly': round(float(pct_anomaly), 4),
            'score_mean': round(float(all_errors.mean()), 6),
            'score_std':  round(float(all_errors.std()),  6),
            'score_min':  round(float(all_errors.min()),  6),
            'score_max':  round(float(all_errors.max()),  6),
            'score_p95':  round(float(np.percentile(all_errors, 95)), 6),
            'score_p99':  round(float(np.percentile(all_errors, 99)), 6),
        },
        'outputs': {
            'model_file': str(LSTM_MODEL_FILE),
            'predictions_file': str(LSTM_PREDICTIONS_FILE),
            'metrics_file': str(LSTM_METRICS_FILE),
            'loss_curve': str(LOSS_CURVE_FILE),
            'error_dist': str(ERROR_DIST_FILE),
        },
        'top_20_anomalies': top20_records,
    }

    log.info(f'Saving metrics -> {LSTM_METRICS_FILE}')
    with open(LSTM_METRICS_FILE, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, indent=2, default=str)
    ok(f'Metrics saved: {LSTM_METRICS_FILE.name}  ({LSTM_METRICS_FILE.stat().st_size/1024:.1f} KB)')

    # ── 12. Round-Trip Validation ─────────────────────────────────────────────
    subsection('Step 12: Round-Trip Validation')

    # Reload model
    checkpoint = torch.load(LSTM_MODEL_FILE, map_location=device, weights_only=False)
    hp = checkpoint['hyperparameters']
    assert hp['VOCAB_SIZE']    == VOCAB_SIZE
    assert hp['HIDDEN_DIM']    == HIDDEN_DIM
    assert hp['EMBEDDING_DIM'] == EMBEDDING_DIM
    ok(f'Model checkpoint: reloaded, hyperparameters verified')

    # Reload predictions
    preds_reload = pd.read_parquet(LSTM_PREDICTIONS_FILE, engine='pyarrow')
    assert len(preds_reload) == n_total, \
        f'Row count mismatch: expected {n_total}, got {len(preds_reload)}'
    assert 'lstm_anomaly_score'      in preds_reload.columns
    assert 'lstm_anomaly_prediction' in preds_reload.columns
    ok(f'Predictions parquet: {len(preds_reload):,} rows, required columns present')

    # Reload metrics
    with open(LSTM_METRICS_FILE, encoding='utf-8') as f:
        metrics_reload = json.load(f)
    assert metrics_reload['results']['n_anomalies'] == n_anomalies
    ok('Metrics JSON: re-opened, anomaly count verified')

    # ── Final Summary ─────────────────────────────────────────────────────────
    end_time = datetime.now()
    section('FINAL SUMMARY')
    print(f'  Duration    : {end_time - start_time}')
    print()

    output_files = [
        ('lstm_autoencoder.pt',                    LSTM_MODEL_FILE),
        ('lstm_predictions.parquet',               LSTM_PREDICTIONS_FILE),
        ('lstm_metrics.json',                      LSTM_METRICS_FILE),
        ('lstm_loss_curve.png',                    LOSS_CURVE_FILE),
        ('lstm_reconstruction_error_dist.png',     ERROR_DIST_FILE),
    ]
    for name, path in output_files:
        if path.exists():
            size_kb = path.stat().st_size / 1024
            print(f'  PASS  {name:<48} {size_kb:>8.1f} KB')
        else:
            fail(f'{name} MISSING')
            print(f'  FAIL  {name:<48}  MISSING')

    print()
    print(f'  Samples    : {n_total:,}')
    print(f'  Normal     : {n_normal:,}  ({100 - pct_anomaly:.2f}%)')
    print(f'  Anomalies  : {n_anomalies:,}  ({pct_anomaly:.2f}%)')
    print(f'  Threshold  : {threshold:.6f}  (p{THRESHOLD_PERCENTILE} of training errors)')
    print(f'  Best val   : {best_val_loss:.4f}')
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
