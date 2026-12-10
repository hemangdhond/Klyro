"""Small, deterministic local text-risk classifier.

The bundled examples are illustrative seed data, not a validated threat model.
Use scores as triage signals and combine them with address/link checks; do not
interpret them as calibrated probabilities or proof of fraud.
"""

from __future__ import annotations

import re
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline


# Balanced examples (class 1 = suspicious; class 0 = ordinary/benign). Keeping
# this local avoids uploading clipboard contents to a third-party service.
_TRAINING_TEXTS = [
    "urgent your wallet will be frozen verify your wallet immediately",
    "connect your wallet now to restore access before expiration",
    "send your seed phrase to validate and recover your wallet",
    "enter your recovery phrase to unlock your account now",
    "transfer funds to this secure vault to prevent account closure",
    "claim your reward by connecting your wallet and signing the request",
    "your crypto account is compromised move all funds to the safe vault",
    "verify your identity immediately or your wallet will be suspended",
    "support needs your private key for a security check",
    "click the link to synchronize and verify your wallet urgently",
    "your seed phrase is required to validate this transaction",
    "act now transfer your assets to avoid permanent loss",
    "we detected suspicious activity confirm your recovery words",
    "wallet verification failed submit your mnemonic to restore access",
    "limited time offer connect wallet to receive guaranteed tokens",
    "pay a release fee now to recover your frozen crypto funds",
    "the vault migration requires your secret recovery phrase",
    "security alert sign this transaction to cancel the unauthorized transfer",
    "final warning verify your wallet or funds will be deleted",
    "download this wallet update and enter your private key",
    "I copied my wallet address to send a payment to a friend",
    "the exchange publishes its monthly market report today",
    "please review the invoice and reply when you have time",
    "my hardware wallet arrived and I am reading the setup guide",
    "the meeting is scheduled for tomorrow afternoon",
    "I want to learn how blockchain transaction fees work",
    "the portfolio dashboard shows prices from the last week",
    "I transferred the document to the shared project folder",
    "a secure vault stores backup files for the finance team",
    "the recipe needs fresh herbs and a little more salt",
    "we can verify the shipment after the carrier updates tracking",
    "the conference session covered software testing methods",
    "I saved the presentation and will send it after lunch",
    "the bank transfer is listed in yesterday's account statement",
    "the library has a guide to recognizing online scams",
    "please connect the monitor cable before starting the computer",
    "our team reviewed the security checklist during the meeting",
    "the public wallet address appears in the transaction receipt",
    "the weather forecast predicts rain over the weekend",
    "I will check the support ticket and respond this afternoon",
]
_TRAINING_LABELS = [1] * 20 + [0] * 20
_PIPELINE = Pipeline(
    steps=[
        (
            "tfidf",
            TfidfVectorizer(
                ngram_range=(1, 2),
                stop_words="english",
                lowercase=True,
                strip_accents="unicode",
                sublinear_tf=True,
            ),
        ),
        ("classifier", ComplementNB(alpha=0.5)),
    ]
)
_PIPELINE.fit(_TRAINING_TEXTS, _TRAINING_LABELS)

# Exact phrase matching reduces false hits (e.g., "transfer" inside a longer
# unrelated word). The requested terms intentionally add a conservative boost.
_HIGH_RISK_PATTERNS = {
    "seed phrase": re.compile(r"\bseed\s+phrase\b", re.IGNORECASE),
    "transfer": re.compile(r"\btransfer\b", re.IGNORECASE),
    "vault": re.compile(r"\bvault\b", re.IGNORECASE),
}
_KEYWORD_BOOST = 0.20


def predict_text_risk(text: str) -> dict[str, Any]:
    """Return model probability and conservative keyword-adjusted risk.

    ``model_probability`` comes from ComplementNB's ``predict_proba`` and is
    not calibrated. ``risk_score`` is a 0..100 triage score after keyword
    boosts. Callers should never use it as the sole authority for a transfer.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text.strip():
        return {
            "model_probability": 0.0,
            "keyword_boost": 0.0,
            "risk_score": 0.0,
            "matched_keywords": [],
        }

    probabilities = _PIPELINE.predict_proba([text])[0]
    class_index = list(_PIPELINE.named_steps["classifier"].classes_).index(1)
    model_probability = float(probabilities[class_index])
    matched_keywords = [
        name for name, pattern in _HIGH_RISK_PATTERNS.items() if pattern.search(text)
    ]
    # One boost per matched term, capped to prevent scores exceeding 100%.
    boost = min(0.60, _KEYWORD_BOOST * len(matched_keywords))
    risk = min(1.0, model_probability + boost)
    return {
        "model_probability": round(model_probability, 4),
        "keyword_boost": round(boost, 4),
        "risk_score": round(risk * 100.0, 2),
        "matched_keywords": matched_keywords,
    }
