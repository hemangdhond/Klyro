"""Klyro clipboard risk monitor and Streamlit dashboard.

Run from this directory with ``streamlit run app_core.py``. Monitoring is
explicitly opt-in and remains active only while this Python process runs.
Polling a clipboard every 500 ms is best-effort; it cannot guarantee that a
replacement happens before another application receives a paste command.
"""

from __future__ import annotations

import hashlib
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import pyperclip
import streamlit as st
from plyer import notification

from address_parser import profile_clipboard_data
from nlp_classifier import predict_text_risk
from threat_intel import check_embedded_links, evaluate_address_risk


POLL_INTERVAL_SECONDS = 0.5
HIGH_RISK_THRESHOLD = 65.0
MAX_ANALYSIS_CHARS = 100_000
MAX_LOG_ENTRIES = 500
SANITIZED_TEXT = "[Klyro blocked suspicious clipboard content]"
_POPUP_LOCK = threading.Lock()

# Reuse a bounded worker pool; text classification and deterministic checks
# can run at the same time without creating a new pool for each clipboard copy.
_ANALYSIS_POOL = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cg-check")


def _show_desktop_popup(message: str) -> None:
    """Show a native Windows warning dialog, with Plyer toast as fallback."""
    # Only one modal dialog at a time. Additional events remain visible in the
    # dashboard, avoiding a stack of dialogs if several risky copies happen.
    if not _POPUP_LOCK.acquire(blocking=False):
        return
    try:
        try:
            import ctypes
            import sys

            if sys.platform == "win32":
                # MessageBoxW is a true desktop popup. Run it from its own
                # daemon thread so the clipboard polling loop stays responsive.
                ctypes.windll.user32.MessageBoxW(
                    None,
                    message,
                    "Klyro security alert",
                    0x00000030 | 0x00010000 | 0x00040000,  # warning, foreground, topmost
                )
                return
        except Exception:
            # Fall through to the cross-platform native-notification backend.
            pass

        notification.notify(
            title="Klyro security alert",
            message=message,
            app_name="Klyro",
            timeout=10,
        )
    except Exception:
        # The dashboard event remains available even if the desktop shell has
        # disabled notifications or cannot show a popup in a headless session.
        pass
    finally:
        _POPUP_LOCK.release()


def analyze_clipboard(text: str) -> dict[str, Any]:
    """Run the independent local checks concurrently and combine their scores."""
    nlp_future = _ANALYSIS_POOL.submit(predict_text_risk, text)
    profile_future = _ANALYSIS_POOL.submit(profile_clipboard_data, text)
    links_future = _ANALYSIS_POOL.submit(check_embedded_links, text)
    nlp = nlp_future.result()
    profile = profile_future.result()
    links = links_future.result()

    address_result = None
    if profile["is_bitcoin_legacy"] or profile["is_bitcoin_segwit"]:
        address_result = evaluate_address_risk(profile["normalized_value"], "BTC")
    elif profile["is_ethereum"]:
        address_result = evaluate_address_risk(profile["normalized_value"], "ETH")

    score = min(100.0, float(nlp["risk_score"]) + float(links["risk_penalty"]))
    reasons = [f"keyword: {item}" for item in nlp["matched_keywords"]]
    reasons.extend(f"risky link: {item['domain']}" for item in links["risky_urls"])
    if address_result and address_result["matched_blacklist"]:
        score = 100.0
        reasons.append("wallet matches local mock blacklist")
    return {
        "risk_score": round(score, 2),
        "profile": profile,
        "reasons": reasons or ["high text-risk score"],
    }


class ClipboardMonitor:
    """Process-wide monitor with thread-safe controls and a bounded event log."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_LOG_ENTRIES)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sanitize = True
        self._last_digest: str | None = None
        self._last_error: str | None = None

    @property
    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def set_sanitization(self, enabled: bool) -> None:
        with self._lock:
            self._sanitize = bool(enabled)

    def start(self, sanitize: bool = True) -> bool:
        """Start polling. Returns False when a worker is already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                self._sanitize = bool(sanitize)
                return False
            self._sanitize = bool(sanitize)
            self._last_error = None
            self._stop_event.clear()
            try:
                self._last_digest = self._digest(pyperclip.paste())
            except Exception as exc:
                self._last_digest = None
                self._last_error = f"Clipboard unavailable: {type(exc).__name__}"
            self._thread = threading.Thread(
                target=self._run,
                name="CryptoGuardClipboardMonitor",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 2.0) -> bool:
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(max(0.0, timeout))
        stopped = not thread.is_alive()
        if stopped:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
        return stopped

    def events(self) -> list[dict[str, Any]]:
        """Return a newest-first snapshot; clipboard payloads are never logged."""
        with self._lock:
            return [dict(event) for event in self._events]

    @staticmethod
    def _digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    def _record(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._events.appendleft(event)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                raw_text = pyperclip.paste()
                if not isinstance(raw_text, str):
                    raw_text = ""
                digest = self._digest(raw_text)
                with self._lock:
                    is_new = digest != self._last_digest
                    if is_new:
                        self._last_digest = digest
                    sanitize = self._sanitize

                if is_new and raw_text.strip():
                    # Bound classification cost while keeping a fingerprint
                    # of the full value for the compare-before-replace check.
                    analysis = analyze_clipboard(raw_text[:MAX_ANALYSIS_CHARS])
                    score = analysis["risk_score"]
                    if score >= HIGH_RISK_THRESHOLD:
                        replaced = False
                        if sanitize:
                            try:
                                latest = pyperclip.paste()
                                if self._digest(latest) == digest:
                                    pyperclip.copy(SANITIZED_TEXT)
                                    self._last_digest = self._digest(SANITIZED_TEXT)
                                    replaced = True
                            except Exception as exc:
                                with self._lock:
                                    self._last_error = f"Clipboard replacement failed: {type(exc).__name__}"

                        event = {
                            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            "risk_score": score,
                            "category": analysis["profile"]["category"],
                            "reasons": ", ".join(analysis["reasons"]),
                            "sanitized": replaced,
                            "content_preview": f"[{len(raw_text)} characters omitted]",
                        }
                        self._record(event)
                        popup_message = (
                            "WARNING: This copied content may be unsafe.\n"
                            "Do not share your recovery phrase or private key, open the link, or send crypto until you verify it through a trusted source.\n\n"
                            + ("Clipboard replaced with a warning marker.\n" if replaced else "Clipboard was not changed. Review it before pasting.\n")
                            + f"Detected: {event['reasons'][:240]}\n\n"
                            "Klyro does not retain the copied message."
                        )
                        threading.Thread(
                            target=_show_desktop_popup,
                            args=(popup_message,),
                            name="CryptoGuardDesktopAlert",
                            daemon=True,
                        ).start()
            except Exception as exc:
                # Recover from backend errors without logging copied content.
                with self._lock:
                    self._last_error = f"Monitor error: {type(exc).__name__}"
            self._stop_event.wait(POLL_INTERVAL_SECONDS)


@st.cache_resource
def get_monitor() -> ClipboardMonitor:
    """Keep one monitor object across Streamlit reruns in this process."""
    return ClipboardMonitor()


st.set_page_config(page_title="Klyro", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
      .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] { background-color: #edf4f9 !important; color: #1b2b3a; }
      [data-testid="stSidebar"] { background-color: #e3edf4 !important; border-right: 1px solid #c4d3df; }
      [data-testid="stMainBlockContainer"] { max-width: 1200px; padding-top: 2rem; }
      h1, h2, h3 { color: #173b57; }
      h1 { border-bottom: 4px solid #c59a32; padding-bottom: .6rem; }
      div[data-testid="stMetric"] { background: #ffffff; border: 1px solid #cbd5de; border-left: 4px solid #275d7a; border-radius: 3px; padding: 12px 14px; }
      .stButton button[kind="primary"] { background: #174b6b; border-color: #174b6b; border-radius: 3px; }
      [data-testid="stAlert"] { border-radius: 3px; }
      [data-testid="stDataFrame"] { border: 1px solid #cbd5de; }
    </style>
    """,
    unsafe_allow_html=True,
)

monitor = get_monitor()
with st.sidebar:
    st.title("Klyro")
    st.caption("Local clipboard monitor")
    st.divider()
    sanitize_enabled = st.toggle(
        "Replace high-risk clipboard text",
        value=True,
        help="This replaces copied text with a warning marker and discards the original clipboard value.",
    )
    monitor.set_sanitization(sanitize_enabled)
    if monitor.running:
        if st.button("Stop monitoring", use_container_width=True):
            monitor.stop()
            st.rerun()
    elif st.button("Start monitoring", type="primary", use_container_width=True):
        monitor.start(sanitize=sanitize_enabled)
        st.rerun()
    st.caption("Checks every 500 ms. Analysis stays on this computer.")
    st.divider()
    st.caption("Clipboard polling can miss a paste. Model scores and wallet data are limited.")

st.title("Klyro")
st.caption("Checks copied text for scam language, risky links, and known address signatures.")


@st.fragment(run_every="1s")
def render_live_status() -> None:
    """Refresh dashboard status without restarting the monitor."""
    recent = monitor.events()
    replaced_count = sum(1 for item in recent if item["sanitized"])
    first, second, third = st.columns(3)
    first.metric("Monitor", "ACTIVE" if monitor.running else "STOPPED")
    second.metric("Threat events", len(recent))
    third.metric("Clipboard replacements", replaced_count)
    if monitor.last_error:
        st.warning(monitor.last_error)
    st.subheader("Recent security events")
    if not recent:
        st.info("No high-risk clipboard events recorded in this session.")
        return
    st.dataframe(
        [
            {
                "Time (UTC)": item["timestamp_utc"],
                "Risk": f"{item['risk_score']:.1f}%",
                "Profile": item["category"],
                "Reason": item["reasons"],
                "Clipboard replaced": "Yes" if item["sanitized"] else "No",
                "Payload": item["content_preview"],
            }
            for item in recent
        ],
        use_container_width=True,
        hide_index=True,
    )


render_live_status()
st.markdown(
    "Risk scores are warning signals, not proof of fraud. Verify wallet addresses through a trusted channel before sending funds. Clipboard polling cannot guarantee prevention before paste."
)
