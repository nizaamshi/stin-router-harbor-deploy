import json
import re
import time
from datetime import datetime, timezone
from typing import Any


def now() -> float:
    return time.time()


def mask(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 12:
        return secret[:3] + "***"
    return f"{secret[:7]}...{secret[-4:]}"


def mask_proxy(url: str) -> str:
    """Hide credentials embedded in a proxy URL (user:pass@host)."""
    if not url or "@" not in url:
        return url
    scheme, _, rest = url.partition("://")
    _, _, hostpart = rest.rpartition("@")
    return f"{scheme}://***@{hostpart}" if scheme else f"***@{hostpart}"


def est_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, len(text) // 4)


def content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, str):
                parts.append(p)
            elif isinstance(p, dict):
                if p.get("type") == "text":
                    parts.append(p.get("text", ""))
                elif p.get("type") == "image_url":
                    parts.append("[image]")
        return " ".join(parts)
    return str(content)


def estimate_payload_tokens(payload: dict) -> int:
    n = 0
    msgs = payload.get("messages") or []
    for m in msgs:
        n += est_tokens(content_text(m.get("content"))) + 4
        for tc in (m.get("tool_calls") or []):
            n += est_tokens(json.dumps(tc.get("function") or {}))
    for t in (payload.get("tools") or []):
        n += est_tokens(json.dumps(t))
    if isinstance(payload.get("prompt"), str):
        n += est_tokens(payload["prompt"])
    return n


def join_url(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def sse(obj) -> str:
    return "data: " + json.dumps(obj, separators=(",", ":")) + "\n\n"


NETWORK_429_MARKERS = (
    b"network rate limit",
    b"too many requests from this network",
    b"rate limit reached for requests from this ip",
)


def is_network_429(raw: bytes) -> bool:
    """True when a 429 blames the connection rather than the key.

    The distinction decides whether a key is benched. TH says "Rate limit
    reached. You can send your next request in N s." for a key's own quota and
    "Network rate limit reached. Try again in a moment." when the egress is
    throttled. Only the first is about the key; the second is a reason to try
    another route with the same key.
    """
    if not raw:
        return False
    low = raw.lower()
    return any(m in low for m in NETWORK_429_MARKERS)


_WEEKLY_429_MARKERS = (
    b"free allowance",
    b"free-allowance",
    b"free_tier_limit_reached",
    b"rolling 7-day",
    b"rolling 7 day",
    b"period's allowance",
    b"weekly allowance",
    b"used this period",
)
_HOURLY_429_MARKERS = (
    b"hourly_limit",
    b"per hour",
    b"hourly",
    b"this hour",
    b"hour limit",
    b"hour window",
    b"requests per hour",
)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"))}

_DMY_RE = re.compile(
    r"(\d{1,2})\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})"
    r"(?:[^\d]{0,16}?(\d{1,2}):(\d{2}))?")
_ISO_RE = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ](\d{1,2}):(\d{2}))?")
_MDY_RE = re.compile(
    r"([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4})"
    r"(?:[^\d]{0,16}?(\d{1,2}):(\d{2}))?")

_MONTH_ALIASES = {"sept": 9, "june": 6, "july": 7}


def limit_429_kind(raw: bytes) -> str | None:
    """Classify a 429 body by the limit it blames: 'weekly', 'hourly' or None.

    The advertised `retry-after` is only a window number, so the body is the
    only place that says how long the bench really has to last. Three cases
    exist and they need different cooldowns:

    * weekly  - the rolling 7-day free allowance is spent; TH names the reset
                date in the body, which is days out. Re-probing is pure waste.
    * hourly  - an hour-shaped quota; the wait is real, so honour it in full.
    * neither - the key's own short window, where the wait is an estimate and
                must still be capped (see `cooldown_cap`).
    """
    if not raw:
        return None
    low = raw.lower()
    if any(m in low for m in _WEEKLY_429_MARKERS):
        return "weekly"
    if any(m in low for m in _HOURLY_429_MARKERS):
        return "hourly"
    return None


def _month(raw: str) -> int:
    word = raw.strip().rstrip(".").lower()
    if word in _MONTHS:
        return _MONTHS[word]
    return _MONTH_ALIASES.get(word, 0)


def allowance_reset_at(raw: bytes, now_ts: float | None = None) -> float | None:
    """Absolute epoch when TH says the weekly free allowance returns.

    TH writes the reset into the body ("your next rolling 7-day period starts
    on 12 Dec 2026"), so benching can end exactly when the key can work again
    instead of guessing. Returns None when no plausible future date is found.
    """
    if not raw:
        return None
    now_ts = time.time() if now_ts is None else now_ts
    text = (raw.decode("utf-8", "replace")
            if isinstance(raw, (bytes, bytearray)) else str(raw))
    candidates = []
    for m in _DMY_RE.finditer(text):
        day, mon, year = int(m.group(1)), _month(m.group(2)), int(m.group(3))
        hh = int(m.group(4) or 0)
        mm = int(m.group(5) or 0)
        candidates.append((year, mon, day, hh, mm))
    for m in _ISO_RE.finditer(text):
        year, mon, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hh = int(m.group(4) or 0)
        mm = int(m.group(5) or 0)
        candidates.append((year, mon, day, hh, mm))
    for m in _MDY_RE.finditer(text):
        mon, day, year = _month(m.group(1)), int(m.group(2)), int(m.group(3))
        hh = int(m.group(4) or 0)
        mm = int(m.group(5) or 0)
        candidates.append((year, mon, day, hh, mm))
    for year, mon, day, hh, mm in candidates:
        if not (1 <= mon <= 12 and 1 <= day <= 31 and 2000 <= year <= 2100):
            continue
        try:
            ts = datetime(year, mon, day, min(hh, 23), min(mm, 59),
                          tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        if ts > now_ts - 60:
            return ts
    return None


def parse_retry_after(headers, default: float) -> float:
    """Read Retry-After plus provider-specific rate-limit reset headers."""
    for h in ("retry-after", "x-ratelimit-reset-requests", "x-ratelimit-reset",
              "x-ratelimit-reset-tokens", "x-ratelimit-reset-tokens-minute"):
        raw = headers.get(h)
        if not raw:
            continue
        raw = raw.strip()
        try:
            if raw.endswith("ms"):
                return max(0.5, float(raw[:-2]) / 1000.0)
            if raw.endswith("s"):
                return max(0.5, float(raw[:-1]))
            if raw.endswith("m"):
                return max(0.5, float(raw[:-1]) * 60)
            return max(0.5, float(raw))
        except ValueError:
            continue
    return default


def chunk_delta(vmodel: str, created: int, delta: dict, finish=None, index=0) -> str:
    return sse({
        "id": f"chatcmpl-{created}",
        "object": "chat.completion.chunk",
        "created": created,
        "model": vmodel,
        "choices": [{"index": index, "delta": delta, "finish_reason": finish}],
    })
