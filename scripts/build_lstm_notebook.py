import json
import pathlib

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
# 05 - LSTM Behavioral Anomaly Detection
This notebook implements an LSTM Autoencoder for behavioral anomaly detection using the prepared behavioral sequences.
""")

    add_code("""
import os
import sys
import json
import time
import random
import pathlib
import warnings
from datetime import datetime

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F
import torch.nn.utils.rnn as rnn_utils
import matplotlib.pyplot as plt

warnings.filterwarnings('ignore')

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"PyTorch Version: {torch.__version__}")
print(f"Device: {device}")
""")

    add_md("## Configuration and Paths")
    add_code("""
_project_root = pathlib.Path(os.path.abspath('')).parent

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

# Hyperparameters
VOCAB_SIZE   = 6     # event types 0-5
PAD_IDX      = VOCAB_SIZE  # index 6 = padding
EMBEDDING_DIM = 16   # event type embedding dimension
NUM_NUMERIC  = 4     # hour, dow, after_hours, weekend
HIDDEN_DIM   = 64    # LSTM hidden units
NUM_LAYERS   = 1     # LSTM layers
MAX_SEQ_LEN  = 50    # cap sequences at 50 steps
BATCH_SIZE   = 1024
NUM_EPOCHS   = 10
LR           = 1e-3
TRAIN_RATIO  = 0.80
THRESHOLD_PERCENTILE = 95
RANDOM_SEED  = 42

def set_seeds(seed=RANDOM_SEED):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False

set_seeds()
""")

    add_md("## Step 1: Load and Validate Data")
    add_code("""
df = pd.read_parquet(LSTM_SEQUENCES_FILE, engine='pyarrow')
print(f"Loaded: {df.shape[0]:,} rows x {df.shape[1]} columns")

seq_len_stats = df['seq_length'].describe()
print(f"Seq Length: min={int(seq_len_stats['min'])} mean={seq_len_stats['mean']:.1f} max={int(seq_len_stats['max'])}")
""")

    add_md("## Step 2: Build Dataset and Dataloader")
    add_code("""
def build_dataset(df, max_seq_len=MAX_SEQ_LEN):
    event_seqs   = df['event_type_seq'].values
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

def collate_fn(batch):
    batch = sorted(batch, key=lambda x: x[5], reverse=True)
    B = len(batch)
    max_len = batch[0][5]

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

def make_loader(records, batch_size, shuffle):
    indices = list(range(len(records)))
    if shuffle:
        random.shuffle(indices)
    for start in range(0, len(indices), batch_size):
        batch_idx = indices[start: start + batch_size]
        yield collate_fn([records[i] for i in batch_idx])

all_records = build_dataset(df, MAX_SEQ_LEN)
n_total = len(df)
indices = list(range(n_total))
random.shuffle(indices)
split = int(n_total * TRAIN_RATIO)
train_recs = [all_records[i] for i in indices[:split]]
val_recs   = [all_records[i] for i in indices[split:]]
print(f"Train: {len(train_recs):,} | Val: {len(val_recs):,}")
""")

    add_md("## Step 3: Build LSTM Autoencoder")
    add_code("""
class LSTMAutoencoder(nn.Module):
    def __init__(self):
        super().__init__()
        self.embedding = nn.Embedding(VOCAB_SIZE + 1, EMBEDDING_DIM, padding_idx=PAD_IDX)
        input_dim = EMBEDDING_DIM + NUM_NUMERIC
        
        self.encoder = nn.LSTM(input_dim, HIDDEN_DIM, NUM_LAYERS, batch_first=True)
        self.decoder = nn.LSTM(HIDDEN_DIM, HIDDEN_DIM, NUM_LAYERS, batch_first=True)
        self.event_head   = nn.Linear(HIDDEN_DIM, VOCAB_SIZE)
        self.numeric_head = nn.Linear(HIDDEN_DIM, NUM_NUMERIC)
        
        for name, p in self.named_parameters():
            if 'weight_ih' in name: nn.init.xavier_uniform_(p)
            elif 'weight_hh' in name: nn.init.orthogonal_(p)
            elif 'bias' in name: nn.init.zeros_(p)

    def forward(self, event_ids, numeric_feats, seq_lens):
        B, T = event_ids.shape
        
        # Encoder
        emb = self.embedding(event_ids)
        x   = torch.cat([emb, numeric_feats], -1)
        
        packed = rnn_utils.pack_padded_sequence(x, seq_lens.cpu(), batch_first=True, enforce_sorted=True)
        _, (h_n, c_n) = self.encoder(packed)
        
        # Decoder
        dec_in  = torch.zeros(B, T, HIDDEN_DIM, device=event_ids.device)
        dec_out, _ = self.decoder(dec_in, (h_n, c_n))
        
        # Output Heads
        event_logits  = self.event_head(dec_out)
        numeric_recon = self.numeric_head(dec_out)
        
        return event_logits, numeric_recon

model = LSTMAutoencoder().to(device)
print(f"Trainable parameters: {sum(p.numel() for p in model.parameters() if p.requires_grad):,}")
""")

    add_md("## Step 4: Loss Functions and Training Loop")
    add_code("""
def masked_loss(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    B, T, V = event_logits.shape
    
    ce = F.cross_entropy(event_logits.view(-1, V), event_ids.view(-1), ignore_index=PAD_IDX, reduction='none').view(B, T)
    ce_loss = (ce * mask).sum() / mask.sum()
    
    mse = F.mse_loss(numeric_recon, numeric_feats, reduction='none').mean(-1)
    mse_loss = (mse * mask).sum() / mask.sum()
    
    return ce_loss + mse_loss

def per_session_errors(event_logits, numeric_recon, event_ids, numeric_feats, mask):
    B, T, V = event_logits.shape
    ce = F.cross_entropy(event_logits.view(-1, V), event_ids.view(-1), ignore_index=PAD_IDX, reduction='none').view(B, T)
    mse = F.mse_loss(numeric_recon, numeric_feats, reduction='none').mean(-1)
    
    valid_counts = mask.sum(1).clamp(min=1.0)
    errors = ((ce + mse) * mask).sum(1) / valid_counts
    return errors.detach().cpu().numpy()

def run_epoch(model, records, batch_size, device, optimizer=None):
    training = optimizer is not None
    model.train(training)
    total_loss, n_batches = 0.0, 0
    
    with torch.no_grad() if not training else torch.enable_grad():
        for batch in make_loader(records, batch_size, shuffle=training):
            event_ids     = batch['event_ids'].to(device)
            numeric_feats = batch['numeric_feats'].to(device)
            mask          = batch['mask'].to(device)
            seq_lens      = batch['seq_lens']
            
            event_logits, numeric_recon = model(event_ids, numeric_feats, seq_lens)
            loss = masked_loss(event_logits, numeric_recon, event_ids, numeric_feats, mask)
            
            if training:
                optimizer.zero_grad()
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=5.0)
                optimizer.step()
                
            total_loss += loss.item()
            n_batches  += 1
            
    return total_loss / max(n_batches, 1)
""")
    
    add_md("## Step 5: Execute Training")
    add_code("""
optimizer = optim.Adam(model.parameters(), lr=LR)
scheduler = optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode='min', factor=0.5, patience=2, min_lr=1e-5)

train_losses, val_losses = [], []
best_val_loss = float('inf')
best_state = None

print("Starting Training...")
for epoch in range(1, NUM_EPOCHS + 1):
    t_ep = time.time()
    train_loss = run_epoch(model, train_recs, BATCH_SIZE, device, optimizer)
    val_loss   = run_epoch(model, val_recs,   BATCH_SIZE, device, None)
    scheduler.step(val_loss)
    
    train_losses.append(train_loss)
    val_losses.append(val_loss)
    
    if val_loss < best_val_loss:
        best_val_loss = val_loss
        best_state = {k: v.clone() for k, v in model.state_dict().items()}
        
    print(f"Epoch {epoch:>2}/{NUM_EPOCHS} | Train Loss: {train_loss:.4f} | Val Loss: {val_loss:.4f} | Time: {time.time()-t_ep:.1f}s")

model.load_state_dict(best_state)
print("Best model restored.")
""")

    add_md("## Step 6: Compute Anomaly Scores and Evaluate")
    add_code("""
def score_all(model, records, batch_size, device):
    model.eval()
    all_errors = []
    with torch.no_grad():
        for batch in make_loader(records, batch_size, shuffle=False):
            event_logits, numeric_recon = model(batch['event_ids'].to(device), batch['numeric_feats'].to(device), batch['seq_lens'])
            errs = per_session_errors(event_logits, numeric_recon, batch['event_ids'].to(device), batch['numeric_feats'].to(device), batch['mask'].to(device))
            all_errors.append(errs)
    return np.concatenate(all_errors)

train_errors = score_all(model, train_recs, BATCH_SIZE, device)
all_errors = score_all(model, all_records, BATCH_SIZE, device)

threshold = float(np.percentile(train_errors, THRESHOLD_PERCENTILE))
print(f"Anomaly Threshold (p{THRESHOLD_PERCENTILE} of train errors): {threshold:.4f}")

df['lstm_anomaly_score'] = all_errors
df['lstm_anomaly_prediction'] = (all_errors > threshold).astype(int)

n_anomalies = df['lstm_anomaly_prediction'].sum()
print(f"Anomalies found: {n_anomalies:,} ({n_anomalies/len(df)*100:.2f}%)")
""")

    add_md("## Step 7: Top 20 Anomalous Sessions")
    add_code("""
top20 = df.sort_values('lstm_anomaly_score', ascending=False).head(20)[['session_id', 'user', 'pc', 'lstm_anomaly_score']]
top20.reset_index(drop=True, inplace=True)
top20.index += 1
display(top20)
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
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\05_lstm.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
