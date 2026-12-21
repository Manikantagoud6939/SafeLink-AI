"""Model training and held-out evaluation script for SafeLink AI.

Usage:
    py -3.14 -m ml.train_model
"""

from __future__ import annotations

import inspect
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline

from config import settings
from ml.dataset_builder import load_dataset_csv, write_dataset_csvs
from ml.features import build_feature_union


def _make_logistic_regression() -> LogisticRegression:
    """Instantiate LogisticRegression cleanly across scikit-learn versions without deprecation warnings."""
    params = inspect.signature(LogisticRegression.__init__).parameters
    kwargs = {
        "max_iter": 1000,
        "class_weight": "balanced",
        "random_state": 42,
    }
    if "alpha" in params:
        kwargs["alpha"] = 0.5  # equivalent to C=2.0
    else:
        kwargs["C"] = 2.0
    return LogisticRegression(**kwargs)


def train_and_evaluate(
    data_dir: Path | None = None,
    model_path: Path | None = None,
    report_path: Path | None = None,
) -> dict:
    """Train ML phishing pipeline on train_dataset.csv and evaluate on held-out test_dataset.csv."""
    target_data_dir = data_dir or settings.DATA_DIR
    target_model_path = model_path or settings.ML_MODEL_PATH
    target_report_path = report_path or settings.ML_EVAL_REPORT_PATH

    train_csv = target_data_dir / "train_dataset.csv"
    test_csv = target_data_dir / "test_dataset.csv"
    if not train_csv.exists() or not test_csv.exists():
        train_csv, test_csv = write_dataset_csvs(target_data_dir)

    train_records = load_dataset_csv(train_csv)
    test_records = load_dataset_csv(test_csv)

    # Guarantee zero data leakage between train and held-out test sets
    train_text_set = {r["text"].strip() for r in train_records}
    test_text_set = {r["text"].strip() for r in test_records}
    if train_text_set & test_text_set:
        raise RuntimeError("Train and test datasets overlap; aborting training.")

    X_train = [{"text": r["text"], "channel": r["channel"]} for r in train_records]
    y_train = np.array([r["label"] for r in train_records], dtype=int)

    X_test = [{"text": r["text"], "channel": r["channel"]} for r in test_records]
    y_test = np.array([r["label"] for r in test_records], dtype=int)

    base_clf = _make_logistic_regression()
    calibrated_clf = CalibratedClassifierCV(
        estimator=base_clf,
        cv=5,
        method="sigmoid",
    )

    # Cross-validation on training split only
    cv_pipeline = Pipeline(
        [
            ("features", build_feature_union()),
            ("classifier", _make_logistic_regression()),
        ]
    )
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(cv_pipeline, X_train, y_train, cv=cv, scoring="f1")

    # Fit interpretable uncalibrated logistic model alongside calibrated classifier
    feature_union = build_feature_union()
    X_train_mat = feature_union.fit_transform(X_train, y_train)
    explain_lr = _make_logistic_regression()
    explain_lr.fit(X_train_mat, y_train)

    calibrated_pipeline = Pipeline(
        [
            ("features", feature_union),
            ("classifier", calibrated_clf),
        ]
    )
    calibrated_pipeline.fit(X_train, y_train)

    # Evaluate on held-out test set
    y_prob = calibrated_pipeline.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    per_channel = {}
    for ch in ("email", "sms", "url"):
        idx = [i for i, r in enumerate(test_records) if r["channel"] == ch]
        if idx:
            ch_y = y_test[idx]
            ch_pred = y_pred[idx]
            per_channel[ch] = {
                "samples": len(idx),
                "accuracy": round(float(accuracy_score(ch_y, ch_pred)), 4),
                "precision": round(float(precision_score(ch_y, ch_pred, zero_division=0)), 4),
                "recall": round(float(recall_score(ch_y, ch_pred, zero_division=0)), 4),
                "f1_score": round(float(f1_score(ch_y, ch_pred, zero_division=0)), 4),
            }

    feature_names = feature_union.get_feature_names_out()
    coefs = explain_lr.coef_[0]
    top_phish_idx = np.argsort(coefs)[-12:][::-1]
    top_legit_idx = np.argsort(coefs)[:12]

    evaluation_report = {
        "model_name": "Calibrated Logistic Regression (Word + Char TF-IDF + Cybersecurity Lexical Features)",
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset": {
            "train_samples": int(len(train_records)),
            "train_phishing": int(y_train.sum()),
            "train_legitimate": int(len(y_train) - y_train.sum()),
            "test_samples": int(len(test_records)),
            "test_phishing": int(y_test.sum()),
            "test_legitimate": int(len(y_test) - y_test.sum()),
            "train_test_overlap": 0,
        },
        "train_cv_5fold_f1_mean": round(float(cv_f1.mean()), 4),
        "train_cv_5fold_f1_std": round(float(cv_f1.std()), 4),
        "test_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(fpr, 4),
            "brier_score": round(float(brier_score_loss(y_test, y_prob)), 4),
        },
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "per_channel_test_metrics": per_channel,
        "top_phishing_indicators": [
            {"feature": str(feature_names[i]), "weight": round(float(coefs[i]), 3)}
            for i in top_phish_idx
        ],
        "top_legitimate_indicators": [
            {"feature": str(feature_names[i]), "weight": round(float(coefs[i]), 3)}
            for i in top_legit_idx
        ],
    }

    target_model_path.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "pipeline": calibrated_pipeline,
        "explain_coef": coefs,
        "feature_names": feature_names,
        "metadata": evaluation_report,
    }
    joblib.dump(artifact, target_model_path)

    target_report_path.parent.mkdir(parents=True, exist_ok=True)
    target_report_path.write_text(json.dumps(evaluation_report, indent=2), encoding="utf-8")

    return evaluation_report


if __name__ == "__main__":
    report = train_and_evaluate()
    print(json.dumps(report, indent=2))
