# SafeLink AI — ML Evaluation Audit Report

**Audit Date:** 2026-12-23  
**Audit Script:** `scratch/audit_ml_real.py` (executed directly against `data/` and `models/phishing_model.joblib`)

## Dataset Verification
| Metric | Claimed on Site | Verified Actual | Match? |
|---|---|---|---|
| Training samples | 156 | **156** (`78` phishing / `78` legitimate) | YES |
| Testing samples | 52 | **52** (`26` phishing / `26` legitimate) | YES |
| Total samples | 208 | **208** | YES |
| Train channels | — | `email: 60`, `sms: 48`, `url: 48` | Verified |
| Test channels | — | `email: 20`, `sms: 16`, `url: 16` | Verified |
| Internal duplicates (train / test) | — | **0 / 0** | Clean |
| Exact train/test overlap | 0 | **0** | Disjoint |

## Model Architecture
- **Artifact:** `models/phishing_model.joblib` (669,284 bytes)
- **Pipeline steps:** `['features', 'classifier']` (`Word + Char TF-IDF + Cybersecurity Lexical Features` → `Calibrated Logistic Regression`)
- **Trained model active?** **Yes** (`ml_model_loaded=True`, fallback activates cleanly if file missing).

## Held-Out Test Metrics (Verified Directly Against `test_dataset.csv`)
| Metric | Value | Notes |
|---|---|---|
| **Confusion Matrix** | `TN=26, FP=0, FN=4, TP=22` | 4 phishing samples missed (FN), 0 false alarms (FP) |
| **Accuracy** | **92.31%** (`0.9231`) | Matches `models/evaluation_report.json` |
| **Precision** | **100.00%** (`1.0000`) | Matches `models/evaluation_report.json` |
| **Recall** | **84.62%** (`0.8462`) | Matches `models/evaluation_report.json` |
| **F1-score** | **91.67%** (`0.9167`) | Matches `models/evaluation_report.json` |
| **False-Positive Rate (FPR)** | **0.00%** (`0.0000`) | 0 / 26 legitimate flagged |
| **False-Negative Rate (FNR)** | **15.38%** (`0.1538`) | 4 / 26 phishing missed |
| **Brier Score** | **0.0499** | From `evaluation_report.json` |

### Per-Channel Test Metrics (`evaluation_report.json`)
- **Email (n=20):** Accuracy `90.0%`, Precision `100.0%`, Recall `80.0%`, F1 `88.89%`
- **SMS (n=16):** Accuracy `93.75%`, Precision `100.0%`, Recall `87.5%`, F1 `93.33%`
- **URL (n=16):** Accuracy `93.75%`, Precision `100.0%`, Recall `87.5%`, F1 `93.33%`

## Limitations & Recommendations
- **Small benchmark size (208 samples):** Too small to generalize to all real-world, zero-day, or adversarial phishing campaigns. Real-world accuracy will be lower than this controlled benchmark.
- **Language skew:** Training data is primarily English; Hindi/Telugu inputs rely more heavily on multilingual heuristic rules.
- **Recommendation:** Expand to 10,000+ diverse, verified, time-split samples (e.g., Enron/PhishTank/SMS Spam Collection/OpenPhish) with deduplication before any production deployment.
