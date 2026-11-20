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
# 06 - GNN Behavioral Anomaly Detection
This notebook implements an unsupervised Graph Autoencoder (GAE) to detect anomalous users based on their interactions with PCs in the network.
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
import torch.nn.functional as F
from torch_geometric.data import Data
import torch_geometric.transforms as T
from torch_geometric.nn import SAGEConv, InnerProductDecoder, GAE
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

GNN_NODES_FILE        = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES_FILE        = PROCESSED_DIR / 'gnn_edges.parquet'
GNN_PREDICTIONS_FILE  = PROCESSED_DIR / 'gnn_predictions.parquet'
GNN_MODEL_FILE        = MODELS_DIR    / 'gnn_model.pt'

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Hyperparameters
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
nodes_df = pd.read_parquet(GNN_NODES_FILE)
edges_df = pd.read_parquet(GNN_EDGES_FILE)
print(f"Nodes Loaded: {nodes_df.shape[0]:,} rows x {nodes_df.shape[1]} columns")
print(f"Edges Loaded: {edges_df.shape[0]:,} rows x {edges_df.shape[1]} columns")

nodes_df = nodes_df.sort_values('node_id').reset_index(drop=True)

# Process Features (filling NaNs with 0 since PCs lack psychometrics and Users lack unique_users)
x_df = nodes_df[NODE_FEATURES].fillna(0.0)
x_min = x_df.min()
x_max = x_df.max()
x_scaled = (x_df - x_min) / (x_max - x_min + 1e-9)

x_tensor = torch.tensor(x_scaled.astype('float32').values, dtype=torch.float)
edge_index = torch.tensor([edges_df['src_node_id'].values, edges_df['dst_node_id'].values], dtype=torch.long)
edge_index_undirected = torch.cat([edge_index, edge_index.flip(0)], dim=1)

print(f"Node feature matrix shape: {x_tensor.shape}")
print(f"Edge index shape: {edge_index_undirected.shape}")
""")

    add_md("## Step 2: Build PyG Data Object")
    add_code("""
data = Data(x=x_tensor, edge_index=edge_index_undirected)

# Split edges to create negative samples for structural BCE loss
transform = T.RandomLinkSplit(num_val=0.0, num_test=0.0, is_undirected=True, add_negative_train_samples=True)
train_data, _, _ = transform(data)

data = data.to(device)
train_data = train_data.to(device)

print(f"Graph Nodes: {data.num_nodes:,}")
print(f"Graph Edges: {data.num_edges:,}")
""")

    add_md("## Step 3: Build Graph Autoencoder")
    add_code("""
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
        self.feature_decoder = nn.Sequential(
            nn.Linear(out_channels, HIDDEN_DIM),
            nn.ReLU(),
            nn.Linear(HIDDEN_DIM, in_channels)
        )

    def reconstruct_features(self, z):
        return self.feature_decoder(z)

encoder = GNNEncoder(data.num_node_features, HIDDEN_DIM, LATENT_DIM)
model = AnomalyGAE(encoder, data.num_node_features, LATENT_DIM).to(device)

print(f"Trainable parameters: {sum(p.numel() for p in model.parameters() if p.requires_grad):,}")
""")
    
    add_md("## Step 4: Training")
    add_code("""
optimizer = torch.optim.Adam(model.parameters(), lr=LR)

print("Starting Training...")
model.train()
losses = []

for epoch in range(1, NUM_EPOCHS + 1):
    optimizer.zero_grad()
    z = model.encode(train_data.x, train_data.edge_index)
    
    loss_struct = model.recon_loss(z, train_data.edge_label_index)
    
    x_recon = model.reconstruct_features(z)
    loss_feat = F.mse_loss(x_recon, train_data.x)
    
    loss = loss_struct + loss_feat
    loss.backward()
    optimizer.step()
    
    losses.append(loss.item())
    if epoch % 20 == 0 or epoch == 1:
        print(f"Epoch {epoch:>3}/{NUM_EPOCHS} | Loss: {loss.item():.4f} (Struct: {loss_struct.item():.4f}, Feat: {loss_feat.item():.4f})")
""")

    add_md("## Step 5: Compute Anomaly Scores and Evaluate")
    add_code("""
model.eval()
with torch.no_grad():
    z = model.encode(data.x, data.edge_index)
    x_recon = model.reconstruct_features(z)
    node_errors = F.mse_loss(x_recon, data.x, reduction='none').mean(dim=1).cpu().numpy()

is_user = (nodes_df['node_type'] == 'user').values
user_errors = node_errors[is_user]

threshold = float(np.percentile(user_errors, THRESHOLD_PERCENTILE))
print(f"Anomaly Threshold (p{THRESHOLD_PERCENTILE} of user errors): {threshold:.6f}")

gnn_anomaly_prediction = (user_errors > threshold).astype(int)
n_anomalies = gnn_anomaly_prediction.sum()

print(f"Total Users    : {len(user_errors):,}")
print(f"Anomalies found: {n_anomalies:,} ({n_anomalies/len(user_errors)*100:.2f}%)")

predictions_df = nodes_df[is_user][['node_id', 'node_type', 'name']].copy()
predictions_df['gnn_anomaly_score'] = user_errors
predictions_df['gnn_anomaly_prediction'] = gnn_anomaly_prediction
""")

    add_md("## Step 6: Top 20 Anomalous Users")
    add_code("""
top20 = predictions_df.sort_values('gnn_anomaly_score', ascending=False).head(20).reset_index(drop=True)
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
    
    nb_path = pathlib.Path(r'c:\insider_threat\notebooks\06_gnn.ipynb')
    nb_path.write_text(json.dumps(nb, indent=2), encoding='utf-8')
    print(f"Notebook written to {nb_path}")

if __name__ == '__main__':
    create_notebook()
