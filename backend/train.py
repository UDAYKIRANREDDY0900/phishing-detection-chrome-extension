"""Training and benchmarking pipeline for the Chrome Extension ML engine."""

from __future__ import annotations

import json
import pathlib
import time
import urllib.request
import zipfile

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .features import (
    FEATURE_NAMES,
    PHIUSIIL_DOM_COLUMN_MAP,
    extract_url_only_features,
)

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
MODELS_DIR = PROJECT_ROOT / "backend" / "models"
DATA_DIR = PROJECT_ROOT / "data" / "raw"
UCI_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def _resolve_dataset_csv() -> pathlib.Path:
    """Locate local UCI PhiUSIIL CSV or download it if absent."""
    local_csv = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
    if local_csv.exists():
        return local_csv
    sibling_csv = (
        PROJECT_ROOT.parent
        / "phishing-url-detector"
        / "data"
        / "raw"
        / "PhiUSIIL_Phishing_URL_Dataset.csv"
    )
    if sibling_csv.exists():
        return sibling_csv

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = DATA_DIR / "phiusiil.zip"
    urllib.request.urlretrieve(UCI_URL, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(DATA_DIR)
    return local_csv


def build_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """Build 38 multi-signal (Lexical + Domain/SSL + DOM) features from dataset rows."""
    url_rows = [extract_url_only_features(u) for u in df["URL"].astype(str)]
    url_df = pd.DataFrame(url_rows, index=df.index)

    for feat_name, col_name in PHIUSIIL_DOM_COLUMN_MAP.items():
        url_df[feat_name] = pd.to_numeric(df[col_name], errors="coerce")

    return url_df[list(FEATURE_NAMES)].astype(np.float32)


def build_models(random_state: int = 42) -> dict[str, Pipeline]:
    """Build Random Forest, Gradient Boosting, and Logistic Regression pipelines."""
    return {
        "Random Forest": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=160,
                        max_depth=24,
                        min_samples_leaf=3,
                        n_jobs=-1,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "Gradient Boosting": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "clf",
                    HistGradientBoostingClassifier(
                        max_iter=200,
                        learning_rate=0.08,
                        max_leaf_nodes=63,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "Logistic Regression": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, random_state=random_state)),
            ]
        ),
    }


def run_training(test_size: float = 0.20, random_state: int = 42) -> dict:
    """Train, benchmark, and export the multi-signal phishing classifier."""
    csv_path = _resolve_dataset_csv()
    usecols = ["URL", "label"] + list(PHIUSIIL_DOM_COLUMN_MAP.values())
    df = pd.read_csv(csv_path, usecols=usecols).dropna(subset=["URL", "label"])
    df["URL"] = df["URL"].astype(str).str.strip()
    df = df.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    # PhiUSIIL: label 0 = phishing, 1 = legitimate -> invert to is_phishing
    y = (df["label"].astype(int) == 0).to_numpy(dtype=np.int32)

    df_train, df_test, y_train, y_test = train_test_split(
        df, y, test_size=test_size, stratify=y, random_state=random_state
    )

    X_train = build_feature_matrix(df_train)
    X_test = build_feature_matrix(df_test)

    models = build_models(random_state=random_state)
    results: dict[str, dict] = {}
    fitted: dict[str, Pipeline] = {}

    for name, pipe in models.items():
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        train_s = time.perf_counter() - t0

        y_prob = pipe.predict_proba(X_test)[:, 1]
        y_pred = (y_prob >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
        fpr = float(fp / max(fp + tn, 1))

        results[name] = {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "precision": float(precision_score(y_test, y_pred)),
            "recall": float(recall_score(y_test, y_pred)),
            "f1": float(f1_score(y_test, y_pred)),
            "roc_auc": float(roc_auc_score(y_test, y_prob)),
            "false_positive_rate": fpr,
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "train_time_s": float(train_s),
        }
        fitted[name] = pipe

    best_name = max(results.keys(), key=lambda k: (results[k]["f1"], results[k]["roc_auc"]))
    best_model = fitted[best_name]

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": best_model,
            "model_name": best_name,
            "feature_names": list(FEATURE_NAMES),
            "threshold": 0.5,
        },
        MODELS_DIR / "best_model.joblib",
    )

    comp_rows = [
        {"model": name, **vals, "is_best": name == best_name}
        for name, vals in results.items()
    ]
    pd.DataFrame(comp_rows).to_csv(MODELS_DIR / "model_comparison.csv", index=False)

    metadata = {
        "project": "Phishing Detection Chrome Extension",
        "dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "feature_count": len(FEATURE_NAMES),
        "feature_names": list(FEATURE_NAMES),
        "best_model": best_name,
        "models": results,
    }
    with open(MODELS_DIR / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    return metadata


if __name__ == "__main__":
    meta = run_training()
    print(f"Best model: {meta['best_model']} ({meta['feature_count']} multi-signal features)")
    for name, m in meta["models"].items():
        print(
            f"  - {name:20s} | Acc={m['accuracy']:.4f} | F1={m['f1']:.4f} "
            f"| FPR={m['false_positive_rate']:.4%} | AUC={m['roc_auc']:.4f}"
        )
