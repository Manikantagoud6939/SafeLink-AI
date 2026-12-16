# SafeLink AI Phishing Dataset Documentation

## Overview
SafeLink AI includes a curated, multi-channel labelled benchmark dataset split strictly into non-overlapping training and held-out testing files:

- `data/train_dataset.csv`: **156 labelled samples** across `email`, `sms`, and `url` channels (`1` = Phishing/Scam, `0` = Legitimate).
- `data/test_dataset.csv`: **52 held-out unseen samples** across `email`, `sms`, and `url` channels (`0` duplicate texts shared with `train_dataset.csv`).

## Schema
Each CSV contains four columns:
- `id`: Sequential row identifier
- `channel`: `email`, `sms`, or `url`
- `label`: `1` (Phishing / Scam) or `0` (Legitimate)
- `text`: Message text (with optional headers) or URL string

## Edge Cases Covered
To ensure honest precision and prevent single-keyword false positives:
- Legitimate bank OTP alerts containing *"Do NOT share this OTP"* are labelled `0`.
- Legitimate workplace emails mentioning *"urgent"* or *"password policy"* with official Microsoft URLs are labelled `0`.
- Official authentication URLs (e.g., `https://login.microsoftonline.com/...`) are labelled `0`.
- Multilingual KYC/OTP SMS scams (including Hindi and Telugu scam variants), BEC wire/gift-card lures, Punycode/IDN homographs, and IP URLs are labelled `1`.

## Training on External Large Datasets
For production or larger academic experiments, you can append or replace rows in `data/train_dataset.csv` and `data/test_dataset.csv` using public datasets such as:
- UCI SMS Spam Collection
- Nazario / Enron Phishing Email Corpora
- PhishTank / OpenPhish / URLhaus labelled URL feeds

Then re-run:
```powershell
py -3.14 -m ml.train_model
```
This regenerates `models/phishing_model.joblib` and `models/evaluation_report.json` with updated held-out metrics.
