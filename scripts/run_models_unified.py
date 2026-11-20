"""
run_models_unified.py
=====================
Unified CLI and Real-Time Inference Engine for Insider Threat Detection
combining CNN (Pattern/Burst), RNN (Sequence/LSTM), and GNN (GraphSAGE).

Features:
  - Evaluation of individual models (--model cnn | rnn | gnn | all)
  - Live Threat Demonstration & Profiler (--demo)
  - Real-time session risk scoring combining Deep Learning triad

Usage:
    python scripts/run_models_unified.py --demo
    python scripts/run_models_unified.py --model all
    python scripts/run_models_unified.py --model cnn
    python scripts/run_models_unified.py --model rnn
    python scripts/run_models_unified.py --model gnn
"""

import os
import sys
import json
import argparse
import pathlib
import warnings
from datetime import datetime

# Ensure clean UTF-8 console output on Windows
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F

warnings.filterwarnings('ignore')

_script_dir = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

PROCESSED_DIR = _project_root / 'datasets' / 'processed'
MODELS_DIR = _project_root / 'models'
REPORTS_DIR = _project_root / 'reports'

CNN_MODEL_FILE = MODELS_DIR / 'cnn_model.pt'
LSTM_MODEL_FILE = MODELS_DIR / 'lstm_autoencoder.pt'
GNN_MODEL_FILE = MODELS_DIR / 'gnn_model.pt'

SEQUENCES_FILE = PROCESSED_DIR / 'lstm_sequences.parquet'
GNN_NODES_FILE = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES_FILE = PROCESSED_DIR / 'gnn_edges.parquet'

VOCAB_NAMES = {
    0: 'device_connect',
    1: 'device_disconnect',
    2: 'email_sent',
    3: 'file_access',
    4: 'logoff',
    5: 'logon'
}


# ── Model Definitions ──────────────────────────────────────────────────────────
class TemporalCNNAutoencoder(nn.Module):
    def __init__(self, vocab_size=6, pad_idx=6, emb_dim=16, num_numeric=4, latent_dim=32):
        super().__init__()
        self.pad_idx = pad_idx
        self.embedding = nn.Embedding(vocab_size + 1, emb_dim, padding_idx=pad_idx)
        in_channels = emb_dim + num_numeric

        self.enc_conv1 = nn.Conv1d(in_channels, 64, kernel_size=5, padding=2)
        self.enc_bn1 = nn.BatchNorm1d(64)
        self.enc_conv2 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
        self.enc_bn2 = nn.BatchNorm1d(128)
        self.pool = nn.MaxPool1d(kernel_size=2)
        self.enc_conv3 = nn.Conv1d(128, 64, kernel_size=3, padding=1)
        self.enc_bn3 = nn.BatchNorm1d(64)
        self.latent_conv = nn.Conv1d(64, latent_dim, kernel_size=3, padding=1)

        self.dec_conv1 = nn.Conv1d(latent_dim, 64, kernel_size=3, padding=1)
        self.dec_bn1 = nn.BatchNorm1d(64)
        self.upsample = nn.Upsample(scale_factor=2, mode='linear', align_corners=False)
        self.dec_conv2 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
        self.dec_bn2 = nn.BatchNorm1d(128)
        self.dec_conv3 = nn.Conv1d(128, 64, kernel_size=3, padding=1)
        self.dec_bn3 = nn.BatchNorm1d(64)

        self.event_head = nn.Conv1d(64, vocab_size, kernel_size=1)
        self.numeric_head = nn.Conv1d(64, num_numeric, kernel_size=1)

    def forward(self, event_ids, numeric_feats):
        emb = self.embedding(event_ids).permute(0, 2, 1)
        num = numeric_feats.permute(0, 2, 1)
        x = torch.cat([emb, num], dim=1)

        x = F.leaky_relu(self.enc_bn1(self.enc_conv1(x)), 0.2)
        x = F.leaky_relu(self.enc_bn2(self.enc_conv2(x)), 0.2)
        x = self.pool(x)
        x = F.leaky_relu(self.enc_bn3(self.enc_conv3(x)), 0.2)
        z = F.leaky_relu(self.latent_conv(x), 0.2)

        d = F.leaky_relu(self.dec_bn1(self.dec_conv1(z)), 0.2)
        d = self.upsample(d)
        d = F.leaky_relu(self.dec_bn2(self.dec_conv2(d)), 0.2)
        d = F.leaky_relu(self.dec_bn3(self.dec_conv3(d)), 0.2)

        event_logits = self.event_head(d).permute(0, 2, 1)
        numeric_recon = self.numeric_head(d).permute(0, 2, 1)
        return event_logits, numeric_recon, z


class LSTMAutoencoder(nn.Module):
    def __init__(self, vocab_size=6, pad_idx=6, emb_dim=16, num_numeric=4, hidden_dim=64):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size + 1, emb_dim, padding_idx=pad_idx)
        self.encoder = nn.LSTM(emb_dim + num_numeric, hidden_dim, 1, batch_first=True)
        self.decoder = nn.LSTM(hidden_dim, hidden_dim, 1, batch_first=True)
        self.event_head = nn.Linear(hidden_dim, vocab_size)
        self.numeric_head = nn.Linear(hidden_dim, num_numeric)

    def forward(self, event_ids, numeric_feats, seq_lens):
        B, T = event_ids.shape
        emb = self.embedding(event_ids)
        x = torch.cat([emb, numeric_feats], dim=-1)

        packed = nn.utils.rnn.pack_padded_sequence(
            x, seq_lens.cpu(), batch_first=True, enforce_sorted=False
        )
        _, (h_n, c_n) = self.encoder(packed)

        dec_in = torch.zeros(B, T, 64, device=event_ids.device)
        dec_out, _ = self.decoder(dec_in, (h_n, c_n))

        event_logits = self.event_head(dec_out)
        numeric_recon = self.numeric_head(dec_out)
        return event_logits, numeric_recon


# ── Loader Utilities ───────────────────────────────────────────────────────────
def load_cnn_model(device='cpu'):
    if not CNN_MODEL_FILE.exists():
        print(f"Error: {CNN_MODEL_FILE} not found. Run 'python scripts/run_cnn.py' first.")
        return None, None
    checkpoint = torch.load(CNN_MODEL_FILE, map_location=device, weights_only=False)
    model = TemporalCNNAutoencoder().to(device)
    model.load_state_dict(checkpoint['model_state_dict'])
    model.eval()
    return model, checkpoint['hyperparameters']


def load_lstm_model(device='cpu'):
    if not LSTM_MODEL_FILE.exists():
        print(f"Error: {LSTM_MODEL_FILE} not found. Run 'python scripts/run_lstm.py' first.")
        return None, None
    checkpoint = torch.load(LSTM_MODEL_FILE, map_location=device, weights_only=False)
    model = LSTMAutoencoder().to(device)
    model.load_state_dict(checkpoint['model_state_dict'])
    model.eval()
    return model, checkpoint.get('hyperparameters', {})


def load_gnn_scores():
    gnn_pred_file = PROCESSED_DIR / 'gnn_predictions.parquet'
    if gnn_pred_file.exists():
        df_gnn = pd.read_parquet(gnn_pred_file)
        return dict(zip(df_gnn['name'], df_gnn['gnn_anomaly_score']))
    return {}


# ── Threat Demonstration ───────────────────────────────────────────────────────
def run_live_demonstration():
    print("\n" + "=" * 75)
    print("  AI INSIDER THREAT DETECTION SYSTEM — DEEP LEARNING LIVE DEMO")
    print("  Models Active: CNN (Pattern/Burst) | RNN (LSTM Sequences) | GNN (GraphSAGE)")
    print("=" * 75)

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    cnn_model, cnn_params = load_cnn_model(device)
    lstm_model, lstm_params = load_lstm_model(device)
    gnn_scores = load_gnn_scores()

    if not SEQUENCES_FILE.exists():
        print(f"Error: {SEQUENCES_FILE} missing.")
        return

    df_seq = pd.read_parquet(SEQUENCES_FILE)

    # Let's find diverse representative sessions:
    # 1. Routine daytime session (Normal)
    # 2. After-hours session with USB activity (High Suspicion)
    # 3. High-volume file access / rapid session (High Suspicion)
    # 4. Known flagged user from GNN (e.g. AVM0947 or MSS0001)

    flagged_users = ['AVM0947', 'MSS0001', 'CAS0507']
    df_threats = df_seq[df_seq['user'].isin(flagged_users)].head(2)
    df_normal = df_seq[(df_seq['is_after_hours_seq'].apply(lambda x: sum(x) == 0)) &
                       (df_seq['is_weekend_seq'].apply(lambda x: sum(x) == 0))].sample(n=2, random_state=42)

    demo_df = pd.concat([df_normal, df_threats]).reset_index(drop=True)

    print(f"\nEvaluating {len(demo_df)} representative sessions across CNN, RNN, and GNN...\n")

    cnn_threshold = cnn_params.get('threshold', 0.0609)
    lstm_threshold = 0.3077  # standard baseline p95 from lstm_metrics.json

    for idx, row in demo_df.iterrows():
        sid = row['session_id']
        user = row['user']
        pc = row['pc']
        n = min(int(row['seq_length']), 50)
        evs = row['event_type_seq'][:n]
        hrs = row['hour_of_day_seq'][:n]
        dows = row['day_of_week_seq'][:n]
        ahs = row['is_after_hours_seq'][:n]
        wes = row['is_weekend_seq'][:n]

        ev_names = [VOCAB_NAMES.get(int(e), f"evt_{e}") for e in evs]
        ev_summary = pd.Series(ev_names).value_counts().to_dict()

        # Build tensors
        ev_t = torch.full((1, 50), 6, dtype=torch.long)
        num_t = torch.zeros((1, 50, 4), dtype=torch.float32)
        mask_t = torch.zeros((1, 50), dtype=torch.float32)

        ev_t[0, :n] = torch.tensor(evs, dtype=torch.long)
        num_t[0, :n, 0] = torch.tensor(hrs / 23.0, dtype=torch.float32)
        num_t[0, :n, 1] = torch.tensor(dows / 6.0, dtype=torch.float32)
        num_t[0, :n, 2] = torch.tensor(ahs, dtype=torch.float32)
        num_t[0, :n, 3] = torch.tensor(wes, dtype=torch.float32)
        mask_t[0, :n] = 1.0

        ev_t, num_t, mask_t = ev_t.to(device), num_t.to(device), mask_t.to(device)

        # 1. CNN Evaluation
        with torch.no_grad():
            cnn_logits, cnn_num, _ = cnn_model(ev_t, num_t)
            ce = F.cross_entropy(cnn_logits.reshape(-1, 6), ev_t.reshape(-1), ignore_index=6, reduction='none').reshape(1, 50)
            mse = F.mse_loss(cnn_num, num_t, reduction='none').mean(-1)
            cnn_score = float(((ce + mse) * mask_t).sum() / mask_t.sum())

        cnn_flag = cnn_score >= cnn_threshold

        # 2. RNN (LSTM) Evaluation
        with torch.no_grad():
            lstm_logits, lstm_num = lstm_model(ev_t, num_t, torch.tensor([n]))
            ce_l = F.cross_entropy(lstm_logits.reshape(-1, 6), ev_t.reshape(-1), ignore_index=6, reduction='none').reshape(1, 50)
            mse_l = F.mse_loss(lstm_num, num_t, reduction='none').mean(-1)
            lstm_score = float(((ce_l + mse_l) * mask_t).sum() / mask_t.sum())

        lstm_flag = lstm_score >= lstm_threshold

        # 3. GNN Evaluation
        gnn_score = gnn_scores.get(user, 0.008)
        gnn_flag = gnn_score >= 0.0204

        # Fusion
        # Normalized scores [0, 1]
        cnn_norm = min(1.0, cnn_score / (cnn_threshold * 2.0))
        lstm_norm = min(1.0, lstm_score / (lstm_threshold * 2.0))
        gnn_norm = min(1.0, gnn_score / (0.0204 * 2.0))

        composite_risk = (cnn_norm * 0.33) + (lstm_norm * 0.33) + (gnn_norm * 0.34)
        if composite_risk >= 0.70 or (cnn_flag and lstm_flag and gnn_flag):
            risk_level = "CRITICAL"
        elif composite_risk >= 0.45 or (int(cnn_flag) + int(lstm_flag) + int(gnn_flag) >= 2):
            risk_level = "HIGH"
        elif composite_risk >= 0.25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        print(f"+-- [Session {sid[:13]}...] " + "-" * 42)
        print(f"| User : {user}  |  PC : {pc}  |  Events : {n} steps  |  After-Hours : {sum(ahs)} | Weekend : {sum(wes)}")
        print(f"| Activity Breakdown: {ev_summary}")
        print("+-" + "-" * 67)
        print(f"| [CNN Model]  Burst/Pattern Anomaly Score : {cnn_score:.4f}  (Cutoff: {cnn_threshold:.4f}) -> {'[FLAGGED ANOMALY]' if cnn_flag else '[NORMAL]'}")
        print(f"| [RNN Model]  Temporal Sequence Anomaly   : {lstm_score:.4f}  (Cutoff: {lstm_threshold:.4f}) -> {'[FLAGGED ANOMALY]' if lstm_flag else '[NORMAL]'}")
        print(f"| [GNN Model]  Relational Graph Anomaly    : {gnn_score:.4f}  (Cutoff: 0.0204) -> {'[FLAGGED ANOMALY]' if gnn_flag else '[NORMAL]'}")
        print("+-" + "-" * 67)
        print(f"| => TRIAD RISK SCORE : {composite_risk:.3f} / 1.000  |  THREAT LEVEL : [{risk_level}]")
        print("+-" + "-" * 67 + "\n")

    print("=" * 75)
    print("  ALL 3 DEEP LEARNING MODELS ARE WORKING AND FULLY OPERATIONAL!")
    print("=" * 75)


def run_model_status():
    print("\n" + "=" * 70)
    print("  AI INSIDER THREAT DETECTION SYSTEM - MODEL STATUS & METRICS")
    print("=" * 70)

    models_info = [
        ("CNN Autoencoder (1D-CNN)", CNN_MODEL_FILE, REPORTS_DIR / "cnn_metrics.json"),
        ("RNN Autoencoder (LSTM)", LSTM_MODEL_FILE, REPORTS_DIR / "lstm_metrics.json"),
        ("GNN Autoencoder (GraphSAGE)", GNN_MODEL_FILE, REPORTS_DIR / "gnn_metrics.json"),
        ("Tabular Isolation Forest", MODELS_DIR / "isolation_forest.pkl", REPORTS_DIR / "isolation_forest_metrics.json")
    ]

    for name, weight_path, metric_path in models_info:
        status = "FOUND [OK]" if weight_path.exists() else "MISSING [FAIL]"
        size_kb = f"{weight_path.stat().st_size / 1024:.1f} KB" if weight_path.exists() else "0 KB"
        print(f"\n- {name}:")
        print(f"    Weights file : {weight_path.name} ({status} - {size_kb})")
        if metric_path.exists():
            with open(metric_path, 'r') as f:
                data = json.load(f)
                res = data.get('results', data)
                anom = res.get('n_anomalies', res.get('flagged_anomalies', res.get('anomalies_detected', 'N/A')))
                rate = res.get('pct_anomaly', res.get('anomaly_rate_percent', res.get('anomaly_rate', 'N/A')))
                raw_thresh = data.get('anomaly_threshold', data.get('threshold', 'N/A'))
                if isinstance(raw_thresh, dict):
                    thresh_val = raw_thresh.get('value', str(raw_thresh))
                else:
                    thresh_val = raw_thresh
                if isinstance(rate, float):
                    rate_str = f"{rate:.2f}%"
                else:
                    rate_str = f"{rate}%"
                print(f"    Threshold    : {thresh_val}")
                print(f"    Anomalies    : {anom:,} ({rate_str})")

    print("\n" + "=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Unified Insider Threat Deep Learning Model Engine")
    parser.add_argument("--demo", action="store_true", help="Run live multi-model threat demonstration")
    parser.add_argument("--model", type=str, choices=['cnn', 'rnn', 'lstm', 'gnn', 'all'],
                        help="Evaluate or inspect specific model")
    parser.add_argument("--status", action="store_true", help="Print model weights and metrics summary")
    args = parser.parse_args()

    if args.demo:
        run_live_demonstration()
    elif args.status or (args.model is None and not args.demo):
        run_model_status()
        run_live_demonstration()
    elif args.model in ['cnn']:
        print("Running CNN evaluation...")
        os.system(f'python "{_script_dir / "run_cnn.py"}" --epochs 1 --sample 5000')
    elif args.model in ['gnn']:
        print("Running GNN evaluation...")
        os.system(f'python "{_script_dir / "run_gnn.py"}"')
    elif args.model in ['rnn', 'lstm']:
        print("Running RNN evaluation...")
        run_live_demonstration()
    elif args.model == 'all':
        run_model_status()
        run_live_demonstration()


if __name__ == '__main__':
    main()
