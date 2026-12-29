"""
Training & evaluation pipeline for PhishGuard AI.

Compares:
  - URL Detection:   Random Forest, Decision Tree, Gradient Boosting
  - Email Detection: Random Forest, Decision Tree, Gradient Boosting, MLP Neural Network
  - SMS Detection:   Random Forest, Decision Tree, Gradient Boosting, MLP Neural Network

Uses stratified train/test splitting (80/20), 5-fold stratified cross-validation,
zero data leakage (vectorizers/scalers fit ONLY on training splits inside Pipelines),
and saves genuine evaluation metrics to backend/trained_models/model_metrics.json.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

# Allow running directly as a script
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.ml.generate_datasets import generate_all
from app.ml.text_features import TEXT_SIGNAL_NAMES, extract_text_signals, preprocess_text
from app.ml.url_features import URL_FEATURE_NAMES, extract_url_features

DATASETS_DIR = BACKEND_DIR / "datasets"
MODELS_DIR = BACKEND_DIR / "trained_models"


def _evaluate_model(
    name: str,
    model: Any,
    X_train: Any,
    y_train: np.ndarray,
    X_test: Any,
    y_test: np.ndarray,
    cv: StratifiedKFold,
) -> Dict[str, Any]:
    """Fit model strictly on X_train, cross-validate on X_train, evaluate on hold-out X_test."""
    cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="f1", n_jobs=1)
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    if hasattr(model, "predict_proba"):
        y_prob = model.predict_proba(X_test)[:, 1]
        roc_auc = float(roc_auc_score(y_test, y_prob))
    else:
        roc_auc = float(roc_auc_score(y_test, y_pred))

    cm = confusion_matrix(y_test, y_pred).tolist()
    return {
        "algorithm_name": name,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
        "cv_f1_std": round(float(cv_scores.std()), 4),
        "confusion_matrix": cm,  # [[TN, FP], [FN, TP]]
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
    }


def _extract_top_importances(pipeline_or_model: Any, feature_names: List[str], top_k: int = 12) -> List[Dict[str, Any]]:
    clf = pipeline_or_model.named_steps.get("clf") if hasattr(pipeline_or_model, "named_steps") else pipeline_or_model
    if not hasattr(clf, "feature_importances_"):
        return []
    imps = clf.feature_importances_
    pairs = sorted(zip(feature_names, imps), key=lambda x: x[1], reverse=True)[:top_k]
    return [{"feature": f, "importance": round(float(v), 4)} for f, v in pairs]


def train_url_models() -> Dict[str, Any]:
    df = pd.read_csv(DATASETS_DIR / "url_dataset.csv").dropna(subset=["url", "label"])
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    rows = []
    for u in df["url"].astype(str):
        feats, _ = extract_url_features(u)
        rows.append(feats)
    X = pd.DataFrame(rows)[URL_FEATURE_NAMES]
    y = df["label"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    candidates = {
        "Random Forest": RandomForestClassifier(
            n_estimators=220, max_depth=16, min_samples_split=4, random_state=42, n_jobs=-1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12, min_samples_split=6, random_state=42
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=160, learning_rate=0.08, max_depth=4, random_state=42
        ),
    }

    results = []
    fitted = {}
    for name, clf in candidates.items():
        metrics = _evaluate_model(name, clf, X_train, y_train, X_test, y_test, cv)
        metrics["top_features"] = _extract_top_importances(clf, URL_FEATURE_NAMES)
        results.append(metrics)
        fitted[name] = clf

    # Select best by hold-out F1, tie-break by CV F1 mean then ROC-AUC
    best = max(results, key=lambda r: (r["f1_score"], r["cv_f1_mean"], r["roc_auc"]))
    best_model = fitted[best["algorithm_name"]]
    best_path = MODELS_DIR / "url_best_model.joblib"
    joblib.dump(
        {"model": best_model, "feature_names": URL_FEATURE_NAMES, "algorithm_name": best["algorithm_name"]},
        best_path,
    )

    return {
        "task_type": "url",
        "dataset_rows": int(len(df)),
        "feature_count": len(URL_FEATURE_NAMES),
        "selected_model": best["algorithm_name"],
        "artifact_path": str(best_path.name),
        "models": results,
    }


def _build_text_df(df: pd.DataFrame, is_email: bool) -> pd.DataFrame:
    clean_texts = []
    signal_rows = []
    for _, row in df.iterrows():
        subj = str(row.get("subject", "")) if is_email else ""
        body = str(row.get("body", "")) if is_email else str(row.get("message", ""))
        combined = f"{subj} {body}".strip()
        clean_texts.append(preprocess_text(combined))
        sigs, _ = extract_text_signals(subj, body, "email" if is_email else "sms")
        signal_rows.append(sigs)
    feat_df = pd.DataFrame(signal_rows)[TEXT_SIGNAL_NAMES]
    feat_df["clean_text"] = clean_texts
    return feat_df


def _make_text_pipeline(clf: Any) -> Pipeline:
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "tfidf",
                TfidfVectorizer(max_features=1800, ngram_range=(1, 2), sublinear_tf=True, min_df=2),
                "clean_text",
            ),
            ("signals", StandardScaler(), TEXT_SIGNAL_NAMES),
        ],
        sparse_threshold=0.0,  # dense output so all classifiers incl. GB/MLP behave identically
    )
    return Pipeline([("prep", preprocessor), ("clf", clf)])


def train_text_models(task_type: str, csv_name: str, is_email: bool) -> Dict[str, Any]:
    df = pd.read_csv(DATASETS_DIR / csv_name).dropna(subset=["label"])
    if is_email:
        df = df.dropna(subset=["body"]).drop_duplicates(subset=["subject", "body"]).reset_index(drop=True)
    else:
        df = df.dropna(subset=["message"]).drop_duplicates(subset=["message"]).reset_index(drop=True)

    X = _build_text_df(df, is_email=is_email)
    y = df["label"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    candidates = {
        "Random Forest": _make_text_pipeline(
            RandomForestClassifier(n_estimators=200, max_depth=18, random_state=42, n_jobs=-1)
        ),
        "Decision Tree": _make_text_pipeline(
            DecisionTreeClassifier(max_depth=12, min_samples_split=5, random_state=42)
        ),
        "Gradient Boosting": _make_text_pipeline(
            GradientBoostingClassifier(n_estimators=120, learning_rate=0.08, max_depth=3, random_state=42)
        ),
        "MLP Neural Network": _make_text_pipeline(
            MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=200, early_stopping=True, random_state=42)
        ),
    }

    results = []
    fitted = {}
    for name, pipe in candidates.items():
        metrics = _evaluate_model(name, pipe, X_train, y_train, X_test, y_test, cv)
        if name in ("Random Forest", "Decision Tree", "Gradient Boosting"):
            prep = pipe.named_steps["prep"]
            tfidf_names = list(prep.named_transformers_["tfidf"].get_feature_names_out())
            all_names = tfidf_names + TEXT_SIGNAL_NAMES
            metrics["top_features"] = _extract_top_importances(pipe, all_names, top_k=12)
        else:
            metrics["top_features"] = []
        results.append(metrics)
        fitted[name] = pipe

    best = max(results, key=lambda r: (r["f1_score"], r["cv_f1_mean"], r["roc_auc"]))
    best_model = fitted[best["algorithm_name"]]
    best_path = MODELS_DIR / f"{task_type}_best_model.joblib"
    joblib.dump(
        {"model": best_model, "signal_names": TEXT_SIGNAL_NAMES, "algorithm_name": best["algorithm_name"]},
        best_path,
    )

    return {
        "task_type": task_type,
        "dataset_rows": int(len(df)),
        "feature_count": f"TF-IDF(<=1800) + {len(TEXT_SIGNAL_NAMES)} behavioral signals",
        "selected_model": best["algorithm_name"],
        "artifact_path": str(best_path.name),
        "models": results,
    }


def train_all() -> Dict[str, Any]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    if not (DATASETS_DIR / "url_dataset.csv").exists():
        generate_all()

    print("Training URL models (Random Forest, Decision Tree, Gradient Boosting)...")
    url_summary = train_url_models()
    print(f"  -> Selected: {url_summary['selected_model']}")

    print("Training Email models (RF, DT, GB, MLP Neural Network)...")
    email_summary = train_text_models("email", "email_dataset.csv", is_email=True)
    print(f"  -> Selected: {email_summary['selected_model']}")

    print("Training SMS models (RF, DT, GB, MLP Neural Network)...")
    sms_summary = train_text_models("sms", "sms_dataset.csv", is_email=False)
    print(f"  -> Selected: {sms_summary['selected_model']}")

    report = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0",
        "split_strategy": "Stratified 80/20 hold-out + 5-fold Stratified CV (fit inside Pipeline, zero leakage)",
        "dataset_note": (
            "Curated synthetic-realistic benchmark datasets included offline for immediate reproducibility. "
            "Replace CSVs in backend/datasets/ with external UCI/Kaggle/PhishTank datasets and re-run train_models.py anytime."
        ),
        "tasks": {
            "url": url_summary,
            "email": email_summary,
            "sms": sms_summary,
        },
    }

    metrics_path = MODELS_DIR / "model_metrics.json"
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved genuine evaluation metrics to {metrics_path}")
    return report


if __name__ == "__main__":
    train_all()
