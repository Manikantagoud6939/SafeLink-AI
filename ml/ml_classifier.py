"""Runtime ML classifier wrapper with explainability and heuristic fallback."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import joblib
import numpy as np

from config import settings

logger = logging.getLogger("safelink_ai")


class PhishingMLClassifier:
    """Loads saved scikit-learn phishing pipeline and produces calibrated predictions."""

    def __init__(
        self,
        model_path: Path | str | None = None,
        report_path: Path | str | None = None,
    ) -> None:
        self.model_path = Path(model_path) if model_path is not None else settings.ML_MODEL_PATH
        self.report_path = Path(report_path) if report_path is not None else settings.ML_EVAL_REPORT_PATH
        self.pipeline = None
        self.explain_coef = None
        self.feature_names = None
        self.metadata: dict = {}
        self.is_loaded: bool = False
        self.load_error: str = ""
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        if not self.model_path.exists():
            self.load_error = f"ML model artifact not found at {self.model_path}"
            return
        try:
            artifact = joblib.load(self.model_path)
            self.pipeline = artifact["pipeline"]
            self.explain_coef = artifact.get("explain_coef")
            self.feature_names = artifact.get("feature_names")
            self.metadata = artifact.get("metadata", {})
            self.is_loaded = True
            self.load_error = ""
        except Exception as exc:
            self.pipeline = None
            self.is_loaded = False
            self.load_error = f"Failed to load ML model artifact: {exc}"
            logger.warning("ML model unavailable; heuristic fallback active.")

    def get_evaluation_report(self) -> dict:
        """Return saved held-out evaluation report if available."""
        if self.metadata:
            return self.metadata
        if self.report_path.exists():
            try:
                return json.loads(self.report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        return {
            "available": False,
            "message": "Model evaluation report not found. Run `py -3.14 -m ml.train_model`.",
        }

    def predict(self, text: str, channel: str) -> dict:
        """Predict phishing vs legitimate with calibrated probability and feature reasons.

        Falls back gracefully when the trained model artifact is unavailable.
        """
        if not self.is_loaded or self.pipeline is None:
            return {
                "ml_available": False,
                "fallback_active": True,
                "prediction": "Heuristic Fallback",
                "phishing_probability": None,
                "confidence": None,
                "top_features": [],
                "reason": self.load_error or "ML artifact unavailable; heuristic engine used.",
            }

        sample = [{"text": text, "channel": channel}]
        probs = self.pipeline.predict_proba(sample)[0]
        legit_prob = float(probs[0])
        phish_prob = float(probs[1])
        is_phish = phish_prob >= 0.5
        prediction = "Phishing / Scam" if is_phish else "Legitimate"
        calibrated_confidence = round((phish_prob if is_phish else legit_prob) * 100.0, 1)

        top_features = self._explain_instance(sample, is_phish)

        return {
            "ml_available": True,
            "fallback_active": False,
            "prediction": prediction,
            "phishing_probability": round(phish_prob, 4),
            "confidence": calibrated_confidence,
            "top_features": top_features,
        }

    def _explain_instance(self, sample: list[dict], is_phish: bool) -> list[dict]:
        """Compute highest-contributing active features for this specific message."""
        if self.pipeline is None or self.explain_coef is None or self.feature_names is None:
            return []
        try:
            features_step = self.pipeline.named_steps["features"]
            vec = features_step.transform(sample)
            row = vec.toarray()[0] if hasattr(vec, "toarray") else np.asarray(vec)[0]
            contributions = row * self.explain_coef

            nonzero_idx = np.where(row != 0)[0]
            if len(nonzero_idx) == 0:
                return []

            if is_phish:
                ranked = sorted(nonzero_idx, key=lambda i: contributions[i], reverse=True)
                selected = [i for i in ranked if contributions[i] > 0][:4]
            else:
                ranked = sorted(nonzero_idx, key=lambda i: contributions[i])
                selected = [i for i in ranked if contributions[i] < 0][:4]

            results = []
            for idx in selected:
                raw_name = str(self.feature_names[idx])
                clean_name = (
                    raw_name.replace("word_tfidf__", "")
                    .replace("char_tfidf__", "char:")
                    .replace("lexical__", "signal:")
                )
                results.append(
                    {
                        "feature": clean_name,
                        "contribution": round(float(contributions[idx]), 3),
                    }
                )
            return results
        except Exception:
            return []
