"""Detectors for the evaluation.

The four AI-ITDPS detectors reuse the model code in scripts/ (same architectures, losses and hyperparameters);
only the data they are trained and scored on changes (time-ordered / user-disjoint splits instead of all data).
Baselines (LOF, One-Class SVM, dense autoencoder) use the same 16 session features as the Isolation Forest.

Every detector returns a Result: test scores (higher = more anomalous), test flags, and train-score statistics
used by the fusion (min/max for min-max scaling, quantiles for rank fusion).
"""
from __future__ import annotations

import random
import sys
import time
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from common import IF_FEATURES, PSYCH, ROOT

sys.path.insert(0, str(ROOT / "scripts"))


@dataclass
class Result:
    test_scores: np.ndarray
    test_flags: np.ndarray
    train_scores: np.ndarray
    threshold: float
    fit_s: float
    score_s: float
    extra: dict = field(default_factory=dict)

    def meta(self) -> dict:
        tr = self.train_scores
        return {"threshold": float(self.threshold), "fit_seconds": self.fit_s, "score_seconds": self.score_s,
                "train_min": float(np.min(tr)), "train_max": float(np.max(tr)), "n_train_scores": int(len(tr)),
                "train_quantiles": np.quantile(tr, np.linspace(0, 1, 2001)).tolist(), **self.extra}


def _seed_all(seed: int) -> None:
    import torch
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def device():
    import torch
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


# ------------------------------------------------------------------------------ session-feature models
def isolation_forest(X_tr: np.ndarray, X_te: np.ndarray, seed: int) -> Result:
    """scripts/run_isolation_forest.py: 200 trees, contamination 0.02, score = -score_samples."""
    from sklearn.ensemble import IsolationForest
    t = time.time()
    m = IsolationForest(n_estimators=200, contamination=0.02, max_samples="auto", random_state=seed, n_jobs=-1).fit(X_tr)
    fit = time.time() - t
    t = time.time()
    s_te = -m.score_samples(X_te)
    sc = time.time() - t
    s_tr = -m.score_samples(X_tr)
    thr = float(np.quantile(s_tr, 0.98))          # contamination 0.02 on the training data
    return Result(s_te, (s_te > thr).astype(np.int8), s_tr, thr, fit, sc)


def lof(X_tr: np.ndarray, X_te: np.ndarray, seed: int, n_fit: int = 50_000) -> Result:
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.preprocessing import StandardScaler
    rng = np.random.default_rng(seed)
    idx = rng.choice(len(X_tr), min(n_fit, len(X_tr)), replace=False)
    sc_ = StandardScaler().fit(X_tr)
    t = time.time()
    m = LocalOutlierFactor(n_neighbors=20, novelty=True, n_jobs=-1).fit(sc_.transform(X_tr[idx]))
    fit = time.time() - t
    t = time.time()
    s_te = -m.score_samples(sc_.transform(X_te))
    sc = time.time() - t
    s_tr = -m.score_samples(sc_.transform(X_tr[idx]))
    thr = float(np.quantile(s_tr, 0.95))
    return Result(s_te, (s_te > thr).astype(np.int8), s_tr, thr, fit, sc, {"fit_sample": int(len(idx))})


def ocsvm(X_tr: np.ndarray, X_te: np.ndarray, seed: int, n_fit: int = 10_000) -> Result:
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import OneClassSVM
    rng = np.random.default_rng(seed)
    idx = rng.choice(len(X_tr), min(n_fit, len(X_tr)), replace=False)
    sc_ = StandardScaler().fit(X_tr)
    t = time.time()
    m = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale").fit(sc_.transform(X_tr[idx]))
    fit = time.time() - t
    t = time.time()
    s_te = -m.score_samples(sc_.transform(X_te))
    sc = time.time() - t
    s_tr = -m.score_samples(sc_.transform(X_tr[idx]))
    thr = float(np.quantile(s_tr, 0.95))
    return Result(s_te, (s_te > thr).astype(np.int8), s_tr, thr, fit, sc, {"fit_sample": int(len(idx))})


def dense_ae(X_tr: np.ndarray, X_te: np.ndarray, seed: int, epochs: int = 15) -> Result:
    import torch
    import torch.nn as nn
    from sklearn.preprocessing import StandardScaler
    _seed_all(seed)
    dev = device()
    sc_ = StandardScaler().fit(X_tr)
    xtr = torch.tensor(sc_.transform(X_tr), dtype=torch.float32)
    xte = torch.tensor(sc_.transform(X_te), dtype=torch.float32)
    d = xtr.shape[1]
    model = nn.Sequential(nn.Linear(d, 12), nn.ReLU(), nn.Linear(12, 6), nn.ReLU(), nn.Linear(6, 12), nn.ReLU(), nn.Linear(12, d)).to(dev)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    t = time.time()
    for _ in range(epochs):
        perm = torch.randperm(len(xtr))
        for i in range(0, len(xtr), 2048):
            b = xtr[perm[i:i + 2048]].to(dev)
            opt.zero_grad()
            loss = ((model(b) - b) ** 2).mean()
            loss.backward()
            opt.step()
    fit = time.time() - t

    def score(x):
        out = []
        with torch.no_grad():
            for i in range(0, len(x), 8192):
                b = x[i:i + 8192].to(dev)
                out.append(((model(b) - b) ** 2).mean(1).cpu().numpy())
        return np.concatenate(out)
    t = time.time()
    s_te = score(xte)
    sc = time.time() - t
    s_tr = score(xtr)
    thr = float(np.quantile(s_tr, 0.95))
    return Result(s_te, (s_te > thr).astype(np.int8), s_tr, thr, fit, sc)


# ------------------------------------------------------------------------------- sequence models
def lstm_ae(rec_tr: list, rec_te: list, seed: int) -> Result:
    """scripts/run_lstm.py: same model/loss/optimiser; random 80/20 train/validation split of the TRAINING period,
    best-validation weights, threshold = p95 of training errors."""
    import torch
    import run_lstm as L
    L.set_seeds(seed)
    dev = device()
    idx = list(range(len(rec_tr)))
    random.shuffle(idx)
    cut = int(len(idx) * L.TRAIN_RATIO)
    tr, va = [rec_tr[i] for i in idx[:cut]], [rec_tr[i] for i in idx[cut:]]
    model = L.build_model(dev)
    opt = torch.optim.Adam(model.parameters(), lr=L.LR)
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, mode="min", factor=0.5, patience=2, min_lr=1e-5)
    best, best_state, curve = float("inf"), None, []
    t = time.time()
    for _ in range(L.NUM_EPOCHS):
        trl = L.run_epoch(model, tr, L.BATCH_SIZE, dev, opt)
        val = L.run_epoch(model, va, L.BATCH_SIZE, dev, optimizer=None)
        sched.step(val)
        curve.append((trl, val))
        if val < best:
            best, best_state = val, {k: v.clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    fit = time.time() - t
    s_tr = L.score_all(model, tr, L.BATCH_SIZE, dev)
    t = time.time()
    s_te = L.score_all(model, rec_te, L.BATCH_SIZE, dev)
    sc = time.time() - t
    thr = float(np.percentile(s_tr, L.THRESHOLD_PERCENTILE))
    return Result(s_te, (s_te > thr).astype(np.int8), s_tr, thr, fit, sc,
                  {"best_val_loss": best, "loss_curve": curve, "n_fit": len(tr), "n_val": len(va)})


def cnn_ae(rec_tr: list, rec_te: list, seed: int, sample: int = 60_000, epochs: int = 6, batch: int = 512) -> Result:
    """scripts/run_cnn.py defaults: 60,000 sampled sessions, 85/15 split, 6 epochs, AdamW 3e-3 + cosine,
    best-validation weights, threshold = p95 of validation errors."""
    import torch
    import run_cnn as C
    C.set_seeds(seed)
    dev = device()
    rng = np.random.default_rng(seed)
    pool = [rec_tr[i] for i in rng.choice(len(rec_tr), min(sample, len(rec_tr)), replace=False)]
    cut = int(0.85 * len(pool))
    tr, va = pool[:cut], pool[cut:]
    model = C.TemporalCNNAutoencoder().to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=C.LR, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)

    def batches(recs):
        for i in range(0, len(recs), batch):
            ev, num, mask = C.prepare_batch_tensors(recs[i:i + batch])
            yield ev.to(dev), num.to(dev), mask.to(dev)

    def score(recs):
        model.eval()
        out = []
        with torch.no_grad():
            for ev, num, mask in batches(recs):
                lg, nr, _ = model(ev, num)
                out.append(C.compute_session_anomaly_scores(lg, nr, ev, num, mask))
        return np.concatenate(out)

    best, best_state = float("inf"), None
    t = time.time()
    for _ in range(epochs):
        model.train()
        random.shuffle(tr)
        for ev, num, mask in batches(tr):
            opt.zero_grad()
            lg, nr, _ = model(ev, num)
            loss, _, _ = C.compute_masked_loss(lg, nr, ev, num, mask)
            loss.backward()
            opt.step()
        sched.step()
        model.eval()
        vl, nb = 0.0, 0
        with torch.no_grad():
            for ev, num, mask in batches(va):
                lg, nr, _ = model(ev, num)
                vl += C.compute_masked_loss(lg, nr, ev, num, mask)[0].item()
                nb += 1
        vl /= max(nb, 1)
        if vl < best:
            best, best_state = vl, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    fit = time.time() - t
    s_va = score(va)
    t = time.time()
    s_te = score(rec_te)
    sc = time.time() - t
    thr = float(np.percentile(s_va, C.THRESHOLD_PERCENTILE))
    return Result(s_te, (s_te >= thr).astype(np.int8), s_va, thr, fit, sc, {"best_val_loss": best})


# ----------------------------------------------------------------------------------------- GNN
NODE_FEATURES = ["total_events", "total_sessions", "unique_pcs_used", "email_sent_count", "file_access_count",
                 "usb_connect_count", *PSYCH, "after_hours_ratio", "weekend_ratio", "unique_users"]


def build_graph(tl: pd.DataFrame, psych: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    """Same node features and edges as scripts/run_feature_engineering.py, for the events given."""
    et = tl["event_type"]
    user_agg = tl.assign(
        email=(et == "email_sent"), file=(et == "file_access"), usb=(et == "device_connect")).groupby("user").agg(
        total_events=("event_id", "count"), total_sessions=("session_id", "nunique"), unique_pcs_used=("pc", "nunique"),
        after_hours_sum=("is_after_hours", "sum"), weekend_sum=("is_weekend", "sum"),
        email_sent_count=("email", "sum"), file_access_count=("file", "sum"), usb_connect_count=("usb", "sum"))
    user_agg = user_agg.join(psych, how="left")
    user_agg["after_hours_ratio"] = (user_agg["after_hours_sum"] / user_agg["total_events"]).round(4)
    user_agg["weekend_ratio"] = (user_agg["weekend_sum"] / user_agg["total_events"]).round(4)
    user_agg = user_agg.drop(columns=["after_hours_sum", "weekend_sum"]).reset_index().rename(columns={"user": "name"})
    user_agg.insert(0, "node_type", "user")
    pc_agg = tl.groupby("pc").agg(total_events=("event_id", "count"), total_sessions=("session_id", "nunique"),
                                  unique_users=("user", "nunique"), after_hours_sum=("is_after_hours", "sum"),
                                  weekend_sum=("is_weekend", "sum"))
    pc_agg["after_hours_ratio"] = (pc_agg["after_hours_sum"] / pc_agg["total_events"]).round(4)
    pc_agg["weekend_ratio"] = (pc_agg["weekend_sum"] / pc_agg["total_events"]).round(4)
    pc_agg = pc_agg.drop(columns=["after_hours_sum", "weekend_sum"]).reset_index().rename(columns={"pc": "name"})
    pc_agg.insert(0, "node_type", "pc")
    nodes = pd.concat([user_agg, pc_agg], ignore_index=True, sort=False)
    uid = {n: i for i, n in enumerate(user_agg["name"])}
    pid = {n: i + len(user_agg) for i, n in enumerate(pc_agg["name"])}
    pairs = tl[["user", "pc"]].drop_duplicates()
    edges = np.array([pairs["user"].map(uid).to_numpy(), pairs["pc"].map(pid).to_numpy()], dtype=np.int64)
    return nodes, edges


def gnn(tl_tr: pd.DataFrame, tl_te: pd.DataFrame, psych: pd.DataFrame, seed: int, features: list[str] | None = None) -> Result:
    """scripts/run_gnn.py: GraphSAGE graph autoencoder (edge BCE + feature MSE), 200 epochs, Adam 5e-3.
    Trained on the training-period graph, user scores = feature-reconstruction error on the test-period graph,
    with the training graph's min-max scaling. Returns per-USER scores (mapped to sessions by the caller)."""
    import torch
    import torch.nn.functional as F
    import torch_geometric.transforms as T
    from torch_geometric.data import Data
    import run_gnn as G
    feats = features or NODE_FEATURES
    G.set_seeds(seed)
    dev = device()
    n_tr, e_tr = build_graph(tl_tr, psych)
    n_te, e_te = build_graph(tl_te, psych)
    x_tr_df = n_tr[feats].fillna(0.0)
    lo, hi = x_tr_df.min(), x_tr_df.max()

    def tensor(nodes):
        x = (nodes[feats].fillna(0.0) - lo) / (hi - lo + 1e-9)
        return torch.tensor(x.astype("float32").values)

    def data(nodes, edges):
        ei = torch.tensor(edges)
        return Data(x=tensor(nodes), edge_index=torch.cat([ei, ei.flip(0)], dim=1))

    d_tr = data(n_tr, e_tr)
    train_data, _, _ = T.RandomLinkSplit(num_val=0.0, num_test=0.0, is_undirected=True, add_negative_train_samples=True)(d_tr)
    train_data, d_tr = train_data.to(dev), d_tr.to(dev)
    model = G.build_model(len(feats), G.HIDDEN_DIM, G.LATENT_DIM, dev)
    opt = torch.optim.Adam(model.parameters(), lr=G.LR)
    t = time.time()
    model.train()
    for _ in range(G.NUM_EPOCHS):
        opt.zero_grad()
        z = model.encode(train_data.x, train_data.edge_index)
        loss = model.recon_loss(z, train_data.edge_label_index) + F.mse_loss(model.reconstruct_features(z), train_data.x)
        loss.backward()
        opt.step()
    fit = time.time() - t

    def user_errors(d, nodes):
        model.eval()
        with torch.no_grad():
            z = model.encode(d.x, d.edge_index)
            err = F.mse_loss(model.reconstruct_features(z), d.x, reduction="none").mean(dim=1).cpu().numpy()
        is_user = (nodes["node_type"] == "user").to_numpy()
        return pd.Series(err[is_user], index=nodes.loc[is_user, "name"].to_numpy())

    u_tr = user_errors(d_tr, n_tr)
    t = time.time()
    u_te = user_errors(data(n_te, e_te).to(dev), n_te)
    sc = time.time() - t
    thr = float(np.percentile(u_tr.to_numpy(), G.THRESHOLD_PERCENTILE))
    return Result(u_te.to_numpy(), (u_te.to_numpy() > thr).astype(np.int8), u_tr.to_numpy(), thr, fit, sc,
                  {"test_users": u_te.index.tolist(), "train_users": u_tr.index.tolist(),
                   "train_user_scores": u_tr.to_numpy().tolist(),
                   "graph_train": {"nodes": int(len(n_tr)), "user_pc_pairs": int(e_tr.shape[1])},
                   "graph_test": {"nodes": int(len(n_te)), "user_pc_pairs": int(e_te.shape[1])}})


# ------------------------------------------------------------------ GNN on weekly snapshot graphs (causal)
WINDOW_DAYS = 7


def week_index(ts: pd.Series, origin: pd.Timestamp) -> np.ndarray:
    """Week number relative to origin (the train/test cutoff, a Monday); negative weeks are in the training period."""
    return np.floor((ts - origin).dt.total_seconds() / (WINDOW_DAYS * 86400)).astype(int).to_numpy()


def gnn_weekly(tl_tr: pd.DataFrame, tl_te: pd.DataFrame, psych: pd.DataFrame, seed: int, origin: pd.Timestamp,
               features: list[str] | None = None) -> Result:
    """Same GraphSAGE graph autoencoder as scripts/run_gnn.py (architecture, loss, Adam 5e-3, 200 epochs), trained on
    one user-PC graph per training week instead of one all-time graph. Each test week is scored with the graph of that
    week only, so a score never uses events from later weeks; it becomes available at the end of the week.
    Returns per-(user, week) scores."""
    import torch
    import torch.nn.functional as F
    import torch_geometric.transforms as T
    from torch_geometric.data import Data
    import run_gnn as G
    feats = features or NODE_FEATURES
    G.set_seeds(seed)
    dev = device()

    def graphs(tl):
        wk = week_index(tl["timestamp"], origin)
        out = {}
        for w in np.unique(wk):
            out[int(w)] = build_graph(tl[wk == w], psych)
        return out

    g_tr, g_te = graphs(tl_tr), graphs(tl_te)
    allx = pd.concat([n[feats] for n, _ in g_tr.values()]).fillna(0.0)
    lo, hi = allx.min(), allx.max()

    def data(nodes, edges):
        x = torch.tensor(((nodes[feats].fillna(0.0) - lo) / (hi - lo + 1e-9)).astype("float32").values)
        ei = torch.tensor(edges)
        return Data(x=x, edge_index=torch.cat([ei, ei.flip(0)], dim=1))

    split = T.RandomLinkSplit(num_val=0.0, num_test=0.0, is_undirected=True, add_negative_train_samples=True)
    train_set = [split(data(n, e))[0].to(dev) for n, e in g_tr.values()]
    model = G.build_model(len(feats), G.HIDDEN_DIM, G.LATENT_DIM, dev)
    opt = torch.optim.Adam(model.parameters(), lr=G.LR)
    t = time.time()
    model.train()
    for _ in range(G.NUM_EPOCHS):
        for i in np.random.permutation(len(train_set)):
            d = train_set[i]
            opt.zero_grad()
            z = model.encode(d.x, d.edge_index)
            loss = model.recon_loss(z, d.edge_label_index) + F.mse_loss(model.reconstruct_features(z), d.x)
            loss.backward()
            opt.step()
    fit = time.time() - t

    def user_week_errors(gs):
        model.eval()
        rows = []
        with torch.no_grad():
            for w, (nodes, edges) in gs.items():
                d = data(nodes, edges).to(dev)
                z = model.encode(d.x, d.edge_index)
                err = F.mse_loss(model.reconstruct_features(z), d.x, reduction="none").mean(dim=1).cpu().numpy()
                is_user = (nodes["node_type"] == "user").to_numpy()
                rows.append(pd.DataFrame({"user": nodes.loc[is_user, "name"].to_numpy(), "week": w, "score": err[is_user]}))
        return pd.concat(rows, ignore_index=True)

    u_tr = user_week_errors(g_tr)
    t = time.time()
    u_te = user_week_errors(g_te)
    sc = time.time() - t
    thr = float(np.percentile(u_tr["score"].to_numpy(), G.THRESHOLD_PERCENTILE))
    return Result(u_te["score"].to_numpy(), (u_te["score"].to_numpy() > thr).astype(np.int8), u_tr["score"].to_numpy(), thr, fit, sc,
                  {"test_table": u_te, "train_table": u_tr, "window_days": WINDOW_DAYS, "train_graphs": len(g_tr), "test_graphs": len(g_te),
                   "mean_train_graph_nodes": float(np.mean([len(n) for n, _ in g_tr.values()]))})
