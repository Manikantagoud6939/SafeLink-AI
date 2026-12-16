"""Feature extraction and preprocessing pipeline for SafeLink AI ML classifier.

Kept in an importable module (`ml.features`) so joblib artifacts deserialize
cleanly across CLI scripts, FastAPI workers, and unit tests.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MaxAbsScaler

from ai.url_analyzer import SHORTENER_DOMAINS, SUSPICIOUS_TLDS, extract_urls

_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|action required|expires?|suspended|locked|blocked|final warning|within \d+ hours?)\b",
    re.IGNORECASE,
)
_CREDENTIAL_RE = re.compile(
    r"\b(password|passcode|pin|otp|mfa|credentials|verify account|confirm account|sign in|login)\b",
    re.IGNORECASE,
)
_FINANCIAL_RE = re.compile(
    r"\b(wire transfer|gift card|invoice|customs fee|redelivery|unpaid toll|won prize|claim now|reward|refund)\b",
    re.IGNORECASE,
)
_KYC_RE = re.compile(
    r"\b(kyc|pan card|aadhaar|bank verification|debit card|credit card|reactivate)\b",
    re.IGNORECASE,
)
_PROTECTIVE_OTP_RE = re.compile(
    r"\b(do not|never|don't)\s+share\b",
    re.IGNORECASE,
)


def normalize_text_for_ml(text: str) -> str:
    """Preprocess raw email/SMS/URL text consistently before vectorization."""
    if not text:
        return ""
    cleaned = re.sub(r"\s+", " ", str(text)).strip()
    return cleaned


class TextSelector(BaseEstimator, TransformerMixin):
    """Select normalized text string column from list of dict records."""

    def fit(self, X, y=None):
        return self

    def get_feature_names_out(self, input_features=None):
        return np.asarray(["text"], dtype=object)

    def transform(self, X):
        return [normalize_text_for_ml(item.get("text", "") if isinstance(item, dict) else str(item)) for item in X]


class LexicalFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract numerical cybersecurity signals from text, embedded URLs, and channel."""

    FEATURE_NAMES = [
        "char_len_scaled",
        "word_count_scaled",
        "url_count",
        "http_unencrypted_count",
        "shortener_count",
        "suspicious_tld_count",
        "ip_host_flag",
        "at_symbol_flag",
        "punycode_flag",
        "urgency_kw_count",
        "credential_kw_count",
        "financial_kw_count",
        "kyc_kw_count",
        "protective_otp_notice",
        "uppercase_ratio",
        "digit_ratio",
        "exclamation_count",
        "channel_email",
        "channel_sms",
        "channel_url",
    ]

    def fit(self, X, y=None):
        return self

    def get_feature_names_out(self, input_features=None):
        return np.asarray(self.FEATURE_NAMES, dtype=object)

    def transform(self, X):
        rows = []
        for item in X:
            if isinstance(item, dict):
                text = str(item.get("text", ""))
                channel = str(item.get("channel", "email")).lower()
            else:
                text = str(item)
                channel = "url" if text.strip().lower().startswith(("http://", "https://", "www.")) else "email"

            rows.append(self._extract_single(text, channel))
        return np.asarray(rows, dtype=np.float64)

    @staticmethod
    def _extract_single(text: str, channel: str) -> list[float]:
        stripped = text.strip()
        char_len = len(stripped)
        words = stripped.split()
        word_count = len(words)

        urls = extract_urls(stripped)
        if channel == "url" and stripped and not urls:
            urls = [stripped if "://" in stripped else f"http://{stripped}"]

        http_count = 0
        shortener_count = 0
        suspicious_tld_count = 0
        ip_flag = 0.0
        at_flag = 0.0
        punycode_flag = 0.0

        for u in urls:
            if u.lower().startswith("http://"):
                http_count += 1
            try:
                parsed = urlparse(u if "://" in u else f"http://{u}")
                host = (parsed.hostname or "").lower()
                if "@" in parsed.netloc:
                    at_flag = 1.0
                if "xn--" in host:
                    punycode_flag = 1.0
                parts = host.split(".")
                reg = ".".join(parts[-2:]) if len(parts) >= 2 else host
                if reg in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
                    shortener_count += 1
                tld = parts[-1] if len(parts) >= 2 else ""
                if tld in SUSPICIOUS_TLDS:
                    suspicious_tld_count += 1
                try:
                    ipaddress.ip_address(host)
                    ip_flag = 1.0
                except ValueError:
                    pass
            except ValueError:
                continue

        urgency_hits = len(_URGENCY_RE.findall(stripped))
        cred_hits = len(_CREDENTIAL_RE.findall(stripped))
        fin_hits = len(_FINANCIAL_RE.findall(stripped))
        kyc_hits = len(_KYC_RE.findall(stripped))
        protective_notice = 1.0 if _PROTECTIVE_OTP_RE.search(stripped) else 0.0

        alpha_chars = [c for c in stripped if c.isalpha()]
        upper_chars = [c for c in alpha_chars if c.isupper()]
        upper_ratio = (len(upper_chars) / len(alpha_chars)) if alpha_chars else 0.0
        digit_ratio = (sum(c.isdigit() for c in stripped) / char_len) if char_len else 0.0
        exclamations = min(10, stripped.count("!"))

        return [
            min(1.0, char_len / 1500.0),
            min(1.0, word_count / 250.0),
            float(min(5, len(urls))),
            float(min(5, http_count)),
            float(min(5, shortener_count)),
            float(min(5, suspicious_tld_count)),
            ip_flag,
            at_flag,
            punycode_flag,
            float(min(8, urgency_hits)),
            float(min(8, cred_hits)),
            float(min(8, fin_hits)),
            float(min(8, kyc_hits)),
            protective_notice,
            upper_ratio,
            digit_ratio,
            float(exclamations),
            1.0 if channel == "email" else 0.0,
            1.0 if channel == "sms" else 0.0,
            1.0 if channel == "url" else 0.0,
        ]


def build_feature_union() -> FeatureUnion:
    """Create combined word TF-IDF, char TF-IDF, and lexical cybersecurity feature union."""
    word_branch = Pipeline(
        [
            ("select", TextSelector()),
            (
                "tfidf_word",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=3500,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
        ]
    )
    char_branch = Pipeline(
        [
            ("select", TextSelector()),
            (
                "tfidf_char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=3500,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
        ]
    )
    lexical_branch = Pipeline(
        [
            ("lexical", LexicalFeatureExtractor()),
            ("scaler", MaxAbsScaler()),
        ]
    )

    return FeatureUnion(
        transformer_list=[
            ("word_tfidf", word_branch),
            ("char_tfidf", char_branch),
            ("lexical", lexical_branch),
        ]
    )
