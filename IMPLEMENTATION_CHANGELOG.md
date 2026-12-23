# SafeLink AI — Phase 2 Major System Upgrade Changelog

**Date:** 2026-12-23  
**Base Commit:** `7f1fe65` (with local `v=15.0.1` 176-country Threat Heatmap Choropleth)

## Summary of Changes Implemented
1. **Phase 1 — Real-Time System Status (`ai/ai_detector.py`, `backend/api.py`, `frontend/index.html`, `frontend/script.js`):**
   - Upgraded `GET /api/health` with `system_status` (`Online` / `Degraded`), `checked_at` UTC timestamp, `ai_engine_status` (`Ready` / `Rule-Based` / `Unavailable`), `model_name`, `model_version`, `threat_intel_status` (`Connected` / `Offline Lexical Mode`), `live_threat_feeds_connected`, and `services` map.
   - Wrapped DB check in `try/except` so partial failures report `Degraded` cleanly rather than HTTP 500.
   - Upgraded frontend `checkHealth()` with 8s `AbortController` timeout, `#sys-checked-at` timestamp display, truthful status labels, and 60s periodic refresh while tab is visible.
2. **Phase 2 — Standardized 5-Tier Risk Classification (`ai/ai_detector.py`):**
   - Documented `CLASSIFICATION_THRESHOLDS` and added `map_canonical_classification()` (`VERIFIED SAFE`, `UNVERIFIED`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL`) and `build_primary_recommended_action()`.
   - Preserved backward-compatible `risk_level` and `severity_tier` fields.
3. **Phase 3 — Unified 10-Field Scanner Output Envelope (`ai/ai_detector.py`, `backend/analyzer.py`):**
   - Added `scan_id`, `risk_classification`, `detection_reasons`, `suspicious_indicators`, `recommended_action`, `scan_timestamp`, `detection_mode_label`, `analysis_limitations`, and `scanner_type` across all scanners.
4. **Phase 5 — Real ML Dataset & Model Audit (`scratch/audit_ml_real.py`, `ML_EVALUATION_REPORT.md`):**
   - Verified directly against `data/train_dataset.csv` (`156`), `data/test_dataset.csv` (`52`), and `models/phishing_model.joblib`: `0` duplicates, `0` train/test overlap, `TN=26, FP=0, FN=4, TP=22`, Accuracy `92.31%`, Precision `100%`, Recall `84.62%`, F1 `91.67%`, FPR `0%`, FNR `15.38%`.
5. **Phase 6 & 8 — Tests & Audit Documentation:**
   - Added `tests/test_phase2_upgrade.py` (`4` comprehensive test methods covering health fields, 5-tier boundaries, unified scanner envelope + bad inputs, and Admin RBAC `401`).
   - Created `SYSTEM_STATUS_AUDIT.md`, `SCANNER_TEST_REPORT.md`, `ML_EVALUATION_REPORT.md`, `SECURITY_AUDIT_REPORT.md`, `PRIVACY_DATA_FLOW_REPORT.md`, and `IMPLEMENTATION_CHANGELOG.md`.

## Verification Summary
- `python -m unittest tests.test_phase2_upgrade tests.test_threat_map tests.test_v3_modules tests.test_api tests.test_detection tests.test_ml tests.test_qr security.security_tests -v`: **58 / 58 passed** (`7.054s`).
- `scratch/audit_v3.py`: `VIEWS=31 NAVS=31 DUP_IDS={} INLINE_STYLES=0 INLINE_HANDLERS=0 I18N_ATTRS=117 MISSING_EN=[] MISSING_HI=[] MISSING_TE=[]`.
- `node --check frontend\script.js`: `0` errors.
