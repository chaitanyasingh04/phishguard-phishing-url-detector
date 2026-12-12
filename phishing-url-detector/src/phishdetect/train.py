"""Train and evaluate the phishing-URL classifier.

    python -m phishdetect.train --data data/sample_urls.csv

Input CSV needs two columns: ``url`` and ``label`` (1 = phishing, 0 = benign).

Evaluation notes
----------------
* Duplicates are dropped before splitting.
* The split is grouped by registered domain, so URLs from the same site never
  appear in both train and test. A random split would leak and inflate scores.
* A logistic-regression baseline is reported next to the main model.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from . import __version__
from .features import FEATURE_NAMES, parse, to_vector

DEFAULT_MODEL = Path("models/model.joblib")


def load_dataset(path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    if not {"url", "label"} <= set(df.columns):
        raise ValueError("CSV must contain 'url' and 'label' columns")
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset="url")
    df["label"] = df["label"].astype(int)
    return df.reset_index(drop=True)


def _metrics(y_true, y_pred, y_prob) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y_true, y_prob), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def train(data_path: str | Path, model_path: str | Path = DEFAULT_MODEL,
          seed: int = 42) -> dict:
    df = load_dataset(data_path)
    X = np.array([to_vector(u) for u in df["url"]])
    y = df["label"].to_numpy()
    groups = df["url"].map(lambda u: parse(u).registered_domain or u).to_numpy()

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed)
    tr, te = next(splitter.split(X, y, groups))

    baseline = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
    baseline.fit(X[tr], y[tr])

    model = RandomForestClassifier(
        n_estimators=300, min_samples_leaf=2, class_weight="balanced",
        n_jobs=-1, random_state=seed,
    )
    model.fit(X[tr], y[tr])

    report = {
        "version": __version__,
        "dataset": str(data_path),
        "n_train": int(len(tr)), "n_test": int(len(te)),
        "phishing_share": round(float(y.mean()), 4),
        "baseline_logreg": _metrics(y[te], baseline.predict(X[te]),
                                    baseline.predict_proba(X[te])[:, 1]),
        "random_forest": _metrics(y[te], model.predict(X[te]),
                                  model.predict_proba(X[te])[:, 1]),
        "top_features": sorted(
            zip(FEATURE_NAMES, map(lambda v: round(float(v), 4), model.feature_importances_)),
            key=lambda t: -t[1])[:10],
    }

    # Refit on all data for the shipped model; metrics above come from the held-out split.
    model.fit(X, y)
    model_path = Path(model_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES, "version": __version__}, model_path)
    model_path.with_name("metrics.json").write_text(json.dumps(report, indent=2))
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--data", required=True, help="CSV with url,label columns")
    ap.add_argument("--out", default=str(DEFAULT_MODEL))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    print(json.dumps(train(args.data, args.out, args.seed), indent=2))


if __name__ == "__main__":
    main()
