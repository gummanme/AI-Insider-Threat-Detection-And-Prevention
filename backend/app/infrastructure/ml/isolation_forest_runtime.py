"""Dependency-free Isolation Forest scoring for the backend (Phase B).

The detector is trained with scikit-learn in the evaluation environment (scripts/build_deployed_model.py) and exported
to plain arrays (`.npz`): per node the split feature, threshold, children and the path-length contribution of a leaf.
Scoring here uses only NumPy, so the backend needs neither scikit-learn nor pickle. The build script checks that this
implementation reproduces scikit-learn's `-score_samples` on every test session before the artifact is accepted.

Score definition (scikit-learn's): s(x) = 2 ** ( - sum_t h_t(x) / (T * c(max_samples)) ), where h_t(x) is the depth of
the leaf reached in tree t (root = 1) plus c(n_leaf) - 1. Higher = more anomalous. Inputs are cast to float32 before the
threshold comparisons, as scikit-learn's trees do.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np


class ArtifactError(RuntimeError):
    """The model artifact is missing, altered or does not match its manifest."""


def export_sklearn_forest(model, path: Path) -> None:
    """Write a fitted sklearn IsolationForest as arrays (used by the build script, needs sklearn)."""
    feats, left, right, thr, value, offsets, sub = [], [], [], [], [], [0], []
    for t, (est, fidx) in enumerate(zip(model.estimators_, model.estimators_features_)):
        tree = est.tree_
        leaf_value = model._decision_path_lengths[t] + model._average_path_length_per_tree[t] - 1.0
        feats.append(tree.feature.astype(np.int32))
        left.append(tree.children_left.astype(np.int32))
        right.append(tree.children_right.astype(np.int32))
        thr.append(tree.threshold.astype(np.float64))
        value.append(np.asarray(leaf_value, dtype=np.float64))
        sub.append(np.asarray(fidx, dtype=np.int32))
        offsets.append(offsets[-1] + tree.node_count)
    from sklearn.ensemble._iforest import _average_path_length  # noqa: PLC0415
    denom = len(model.estimators_) * float(_average_path_length([model.max_samples_])[0])
    np.savez_compressed(
        path, feature=np.concatenate(feats), left=np.concatenate(left), right=np.concatenate(right),
        threshold=np.concatenate(thr), leaf_value=np.concatenate(value), offsets=np.asarray(offsets, dtype=np.int64),
        tree_features=np.stack(sub), denominator=np.asarray([denom]), n_features=np.asarray([model.n_features_in_]))


@dataclass(frozen=True)
class Calibration:
    """Maps a raw score to a 0-100 alert risk using training-score quantiles (see the manifest)."""
    lo: float
    alert: float
    high: float
    hi: float

    def risk(self, s: np.ndarray) -> np.ndarray:
        s = np.asarray(s, dtype=np.float64)
        out = np.empty_like(s)
        a = s < self.alert
        b = (s >= self.alert) & (s < self.high)
        c = s >= self.high
        out[a] = 39.0 * np.clip((s[a] - self.lo) / max(self.alert - self.lo, 1e-12), 0.0, 1.0)
        out[b] = 40.0 + 29.0 * (s[b] - self.alert) / max(self.high - self.alert, 1e-12)
        out[c] = 70.0 + 30.0 * np.clip((s[c] - self.high) / max(self.hi - self.high, 1e-12), 0.0, 1.0)
        return np.round(out, 1)


class IsolationForestRuntime:
    def __init__(self, arrays: dict[str, np.ndarray], features: Sequence[str], manifest: dict[str, Any]) -> None:
        self.feature = arrays["feature"]
        self.left = arrays["left"]
        self.right = arrays["right"]
        self.threshold = arrays["threshold"]
        self.leaf_value = arrays["leaf_value"]
        self.offsets = arrays["offsets"]
        self.tree_features = arrays["tree_features"]
        self.denominator = float(arrays["denominator"][0])
        self.features = list(features)
        self.manifest = manifest
        p = manifest["calibration"]["points"]
        self.calibration = Calibration(p["min"], p["alert"], p["high"], p["max"])
        if int(arrays["n_features"][0]) != len(self.features):
            raise ArtifactError("feature count in arrays does not match the manifest")

    @property
    def version(self) -> str:
        return self.manifest["version"]

    @classmethod
    def load(cls, manifest_path: str | Path) -> "IsolationForestRuntime":
        """Load and verify: the arrays file must match the sha256 recorded in the manifest."""
        manifest_path = Path(manifest_path)
        if not manifest_path.exists():
            raise ArtifactError(f"manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        rt = manifest.get("runtime_artifact") or {}
        npz = manifest_path.parent / rt.get("file", "")
        if not rt or not npz.is_file():
            raise ArtifactError(f"runtime artifact missing for {manifest.get('version')}")
        digest = hashlib.sha256(npz.read_bytes()).hexdigest()
        if digest != rt.get("sha256"):
            raise ArtifactError(f"sha256 mismatch for {npz.name}: artifact altered or wrong file")
        with np.load(npz, allow_pickle=False) as z:
            arrays = {k: z[k] for k in z.files}
        return cls(arrays, manifest["features"], manifest)

    def vectorize(self, rows: Sequence[dict[str, Any]]) -> np.ndarray:
        """Feature rows (dicts) -> matrix in manifest order. Missing or non-numeric values are rejected."""
        X = np.empty((len(rows), len(self.features)), dtype=np.float64)
        for i, r in enumerate(rows):
            for j, f in enumerate(self.features):
                v = r.get(f)
                if v is None:
                    raise ValueError(f"row {i}: missing feature '{f}'")
                X[i, j] = float(v)
        if not np.isfinite(X).all():
            raise ValueError("non-finite feature value")
        return X

    def score(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float32).astype(np.float64)   # sklearn compares float32 inputs
        if X.ndim != 2 or X.shape[1] != len(self.features):
            raise ValueError(f"expected {len(self.features)} features, got {X.shape}")
        n = X.shape[0]
        depth = np.zeros(n, dtype=np.float64)
        rows = np.arange(n)
        for t in range(len(self.offsets) - 1):
            base = int(self.offsets[t])
            Xt = X[:, self.tree_features[t]]
            node = np.zeros(n, dtype=np.int64)
            active = np.ones(n, dtype=bool)
            while active.any():
                g = base + node[active]
                f = self.feature[g]
                is_leaf = self.left[g] < 0
                idx = rows[active]
                done = idx[is_leaf]
                active[done] = False
                go = idx[~is_leaf]
                if go.size == 0:
                    break
                gg = g[~is_leaf]
                left = Xt[go, f[~is_leaf]] <= self.threshold[gg]
                node[go] = np.where(left, self.left[gg], self.right[gg])
            depth += self.leaf_value[base + node]
        return np.power(2.0, -depth / self.denominator)

    def risk(self, scores: np.ndarray) -> np.ndarray:
        return self.calibration.risk(scores)
