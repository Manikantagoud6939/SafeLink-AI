"""Tests for SafeLink AI ML classifier, train/test separation, evaluation, and fallback."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ai.ai_detector import ThreatIntelligenceService
from config import settings
from ml.dataset_builder import load_dataset_csv
from ml.ml_classifier import PhishingMLClassifier


class TestSafeLinkML(unittest.TestCase):
    def test_train_and_test_datasets_are_strictly_disjoint(self) -> None:
        train_rows = load_dataset_csv(settings.DATA_DIR / "train_dataset.csv")
        test_rows = load_dataset_csv(settings.DATA_DIR / "test_dataset.csv")
        self.assertGreaterEqual(len(train_rows), 100)
        self.assertGreaterEqual(len(test_rows), 40)

        train_texts = {r["text"].strip() for r in train_rows}
        test_texts = {r["text"].strip() for r in test_rows}
        self.assertEqual(len(train_texts & test_texts), 0)

    def test_ml_classifier_loads_and_explains_predictions(self) -> None:
        clf = PhishingMLClassifier()
        self.assertTrue(clf.is_loaded)

        phish = clf.predict(
            "URGENT: Verify account password immediately at http://micros0ft-login-verify.xyz/signin",
            channel="email",
        )
        self.assertTrue(phish["ml_available"])
        self.assertFalse(phish["fallback_active"])
        self.assertEqual(phish["prediction"], "Phishing / Scam")
        self.assertGreater(phish["confidence"], 60.0)
        self.assertGreater(len(phish["top_features"]), 0)

        legit = clf.predict(
            "Hi team, please find the sprint notes at https://learn.microsoft.com/en-us/azure/",
            channel="email",
        )
        self.assertEqual(legit["prediction"], "Legitimate")
        self.assertGreater(legit["confidence"], 55.0)

    def test_evaluation_report_contains_required_metrics(self) -> None:
        clf = PhishingMLClassifier()
        report = clf.get_evaluation_report()
        for key in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate", "brier_score"):
            self.assertIn(key, report["test_metrics"])
        cm = report["confusion_matrix"]
        self.assertEqual(cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"], report["dataset"]["test_samples"])

    def test_heuristic_fallback_when_model_file_missing(self) -> None:
        missing_clf = PhishingMLClassifier(model_path=Path("/nonexistent/missing_model.joblib"))
        self.assertFalse(missing_clf.is_loaded)

        service = ThreatIntelligenceService(ml_classifier=missing_clf)
        res = service.run_analysis(
            analysis_type="email",
            sender="Microsoft Security <alert@micros0ft-verify.xyz>",
            subject="URGENT password verify",
            content="Verify your password immediately at http://micros0ft-verify.xyz/login",
            check_threat_intel=False,
        )
        self.assertFalse(res["ml_available"])
        self.assertTrue(res["fallback_active"])
        self.assertIsNone(res["model_confidence"])
        self.assertEqual(res["risk_level"], "High Risk")


if __name__ == "__main__":
    unittest.main()
