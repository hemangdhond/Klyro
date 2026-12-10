"""Strict, local-only format triage for clipboard text.

This module identifies common address *shapes*. A matching shape is not proof
that an address is valid, belongs to a particular person, or is safe to use.
"""

from __future__ import annotations

import re
from typing import Any


# Base58 alphabet deliberately excludes 0, O, I, and l. Length limits follow
# common Bitcoin address encodings but do not perform checksum validation.
_BTC_BASE58 = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")
# Bech32/Bech32m witness address form. This enforces the HRP and character
# alphabet, but checksum / witness-version validation is outside this module.
_BTC_SEGWIT = re.compile(r"^bc1[ac-hj-np-z02-9]{11,71}$", re.IGNORECASE)
_ETHEREUM = re.compile(r"^0x[a-fA-F0-9]{40}$")
_WORD = re.compile(r"\b[\w']+\b", re.UNICODE)


def profile_clipboard_data(text: str) -> dict[str, Any]:
    """Classify a clipboard string and return a stable structured profile.

    Address classification requires the entire trimmed string to match, so a
    sentence containing an address remains conversational text. The mapping
    includes a ``category`` suitable for programmatic use and booleans for
    simple UI consumers.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    stripped = text.strip()
    word_count = len(_WORD.findall(stripped))
    profile: dict[str, Any] = {
        "category": "clean_text",
        "is_bitcoin_legacy": False,
        "is_bitcoin_segwit": False,
        "is_ethereum": False,
        "is_conversational": False,
        "word_count": word_count,
        "normalized_value": stripped,
    }

    if _BTC_BASE58.fullmatch(stripped):
        profile.update(category="bitcoin_legacy", is_bitcoin_legacy=True)
    elif _BTC_SEGWIT.fullmatch(stripped):
        profile.update(category="bitcoin_segwit", is_bitcoin_segwit=True)
    elif _ETHEREUM.fullmatch(stripped):
        profile.update(category="ethereum", is_ethereum=True)
    elif word_count > 3:
        profile.update(category="conversational_text", is_conversational=True)

    return profile
