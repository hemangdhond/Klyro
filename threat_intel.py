"""Offline mock threat intelligence for address and URL triage.

The wallet set contains reserved, intentionally invalid examples only. Replace
it with a vetted, authenticated feed before treating matches as real-world intel.
No network lookups are performed by this module.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit


# Safe mock signatures, not real wallet addresses. Exact string matching is
# intentional: fuzzy address matching could incorrectly implicate a recipient.
_BLACKLISTED_WALLETS: dict[str, set[str]] = {
    "BTC": {"1CryptoGuardMockScammerWallet0000000000"},
    "ETH": {"0x000000000000000000000000000000000000dEaD"},
}
_URL_PATTERN = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"']+"
)
_RISKY_TLDS = {"xyz", "click", "info"}
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}>'\""


def evaluate_address_risk(address: str, coin_type: str) -> dict[str, Any]:
    """Check an address against the local mock database (case-normalized)."""
    if not isinstance(address, str) or not isinstance(coin_type, str):
        raise TypeError("address and coin_type must be strings")
    symbol = coin_type.strip().upper()
    normalized = address.strip()
    matches = normalized.casefold() in {
        item.casefold() for item in _BLACKLISTED_WALLETS.get(symbol, set())
    }
    return {
        "coin_type": symbol,
        "matched_blacklist": matches,
        "risk_score": 100.0 if matches else 0.0,
        "source": "local_mock_database",
        "note": "Mock data only; a non-match does not establish safety.",
    }


def check_embedded_links(text: str) -> dict[str, Any]:
    """Extract URLs and score links whose parsed host ends in a risky TLD.

    URL host parsing uses ``urlsplit`` so text such as ``trusted.xyz.example``
    is not flagged as a .xyz host. IDNs are normalized by Python's IDNA codec.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    found: list[str] = []
    risky: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _URL_PATTERN.finditer(text):
        candidate = match.group(0).rstrip(_TRAILING_URL_PUNCTUATION)
        if candidate.lower().startswith("www."):
            candidate = "http://" + candidate
        try:
            parsed = urlsplit(candidate)
            host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            host = ""
        if not host or candidate in seen:
            continue
        seen.add(candidate)
        display_url = match.group(0).rstrip(_TRAILING_URL_PUNCTUATION)
        found.append(display_url)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in _RISKY_TLDS:
            risky.append({"url": display_url, "domain": host, "tld": tld})

    # Penalty is a risk-factor input; the orchestrator combines it with other
    # evidence and caps the final score to [0, 100].
    return {
        "urls": found,
        "risky_urls": risky,
        "risk_penalty": min(70.0, 40.0 * len(risky)),
    }
