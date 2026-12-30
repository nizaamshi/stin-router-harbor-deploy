"""Read-only spend analysis over the retained request log.

Every number here comes from tokens the router already logs per request
(``logs.prompt_tokens`` / ``logs.completion_tokens`` / ``logs.cached_tokens``).
``cached_tokens`` is the provider-reported subset of prompt tokens that came
from a prompt cache; the remainder is reported as ``uncached_tokens``.  Nothing
in this module writes to the database or touches the request path.

Cost is optional and operator-configured via ``SPEND_PRICES`` (JSON mapping of
model name -> USD per 1M tokens, with an optional ``"*"`` fallback entry and an
optional ``cached_input`` rate for cached prompt tokens).  Models without a
configured rate count as $0, which is accurate for free providers but is
reported alongside ``pricing_configured`` so the dashboard can label the
estimate honestly.
"""
from __future__ import annotations

import json
import math
from datetime import date, datetime, timedelta, timezone

RATE_UNIT = "usd_per_million_tokens"
BUCKETS = ("day", "month")


def parse_prices(raw: str | None) -> tuple[dict, str | None]:
    """Parse SPEND_PRICES. Returns (prices, error).

    A bad config never crashes the endpoint; it yields an empty table plus a
    visible error string that the response and dashboard surface.
    """
    if raw is None or not str(raw).strip():
        return {}, None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        return {}, f"SPEND_PRICES is not valid JSON: {exc}"
    if not isinstance(data, dict):
        return {}, "SPEND_PRICES must be a JSON object"
    prices = {}
    for name, entry in data.items():
        if not isinstance(name, str) or not name.strip():
            return {}, "SPEND_PRICES keys must be non-empty model names"
        if not isinstance(entry, dict):
            return {}, f"SPEND_PRICES[{name!r}] must be an object"
        inp = entry.get("input", entry.get("prompt", 0))
        outp = entry.get("output", entry.get("completion", 0))
        cached = entry.get("cached_input", entry.get("cached"))
        nums = [inp, outp] + ([cached] if cached is not None else [])
        if any(isinstance(v, bool) for v in nums):
            return {}, f"SPEND_PRICES[{name!r}] input/output/cached_input must be numbers"
        try:
            inp_f = float(inp)
            outp_f = float(outp)
            cached_f = float(cached) if cached is not None else None
        except (TypeError, ValueError):
            return {}, f"SPEND_PRICES[{name!r}] input/output/cached_input must be numbers"
        rates = [inp_f, outp_f] + ([cached_f] if cached_f is not None else [])
        if any(not math.isfinite(v) or v < 0 for v in rates):
            return {}, (f"SPEND_PRICES[{name!r}] input/output/cached_input must be "
                        "non-negative numbers")
        price = {"input": inp_f, "output": outp_f}
        if cached_f is not None:
            price["cached_input"] = cached_f
        prices[name] = price
    return prices, None


def _parse_date(value: str | None, label: str) -> date | None:
    if value is None or str(value).strip() == "":
        return None
    s = str(value).strip()
    if len(s) != 10 or s[4] != "-" or s[7] != "-":
        raise ValueError(f"{label} must be YYYY-MM-DD")
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise ValueError(f"{label} must be YYYY-MM-DD") from None


def _local_today(tz_offset: int) -> date:
    return (datetime.now(timezone.utc) + timedelta(minutes=tz_offset)).date()


def _local_midnight_epoch(d: date, tz_offset: int) -> float:
    # Local wall time = UTC + tz_offset, so UTC instant of local midnight is
    # midnight-as-UTC minus the offset.
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc).timestamp() - tz_offset * 60


def resolve_range(from_date: str | None, to_date: str | None, tz_offset: int):
    """Validate query dates and return (from_date, to_date, start_epoch, end_epoch).

    ``from``/``to`` are inclusive local calendar dates. Defaults to the last 30
    local days ending today. ``tz_offset`` is minutes east of UTC (JS sends
    ``-new Date().getTimezoneOffset()``).
    """
    if isinstance(tz_offset, bool) or not isinstance(tz_offset, int):
        raise ValueError("tz_offset must be an integer")
    if tz_offset < -840 or tz_offset > 840:
        raise ValueError("tz_offset must be between -840 and 840 minutes")
    parsed_to = _parse_date(to_date, "to")
    parsed_from = _parse_date(from_date, "from")
    end_date = parsed_to or _local_today(tz_offset)
    start_date = parsed_from or (end_date - timedelta(days=29))
    if start_date > end_date:
        raise ValueError("from must be on or before to")
    start = _local_midnight_epoch(start_date, tz_offset)
    end = _local_midnight_epoch(end_date + timedelta(days=1), tz_offset)
    return start_date, end_date, start, end


def _int(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def _zero() -> dict:
    return {
        "requests": 0,
        "ok": 0,
        "errors": 0,
        "prompt_tokens": 0,
        "cached_tokens": 0,
        "uncached_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
    }


def _row_cost(vmodel, prompt_tokens: int, completion_tokens: int, prices: dict,
              cached_tokens: int = 0) -> float:
    if not prices:
        return 0.0
    rate = prices.get(vmodel) or prices.get("*")
    if not rate:
        return 0.0
    cached = max(0, min(cached_tokens, prompt_tokens))
    uncached = prompt_tokens - cached
    cached_rate = rate.get("cached_input", rate["input"])
    return (uncached * rate["input"] + cached * cached_rate
            + completion_tokens * rate["output"]) / 1_000_000.0


def _finish(entry: dict) -> dict:
    entry["cost_usd"] = round(entry["cost_usd"], 6)
    return entry


def summarize(rows, from_date: date, to_date: date, *, bucket: str = "day",
              tz_offset: int = 0, prices: dict | None = None,
              pricing_error: str | None = None, retention_limit: int | None = None) -> dict:
    if bucket not in BUCKETS:
        raise ValueError("bucket must be 'day' or 'month'")
    prices = prices or {}
    totals = _zero()
    buckets: dict[str, dict] = {}
    models: dict[str, dict] = {}
    providers: dict[str, dict] = {}

    for row in rows:
        ts = row.get("ts")
        if ts is None:
            continue
        try:
            local = datetime.fromtimestamp(float(ts) + tz_offset * 60, tz=timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            continue
        key = local.strftime("%Y-%m" if bucket == "month" else "%Y-%m-%d")
        vmodel = row.get("vmodel") or "(unknown)"
        provider = row.get("provider") or "(unknown)"
        pt = _int(row.get("prompt_tokens"))
        ct = _int(row.get("completion_tokens"))
        cached = min(_int(row.get("cached_tokens")), pt)
        uncached = pt - cached
        tt = pt + ct
        status = row.get("status")
        ok = (status or 500) < 400
        cost = _row_cost(vmodel, pt, ct, prices, cached)

        for target in (
            totals,
            buckets.setdefault(key, _zero()),
            models.setdefault(vmodel, _zero()),
            providers.setdefault(provider, _zero()),
        ):
            target["requests"] += 1
            target["ok" if ok else "errors"] += 1
            target["prompt_tokens"] += pt
            target["cached_tokens"] += cached
            target["uncached_tokens"] += uncached
            target["completion_tokens"] += ct
            target["total_tokens"] += tt
            target["cost_usd"] += cost

    def ranked(group: dict, name_key: str) -> list[dict]:
        items = []
        for name, entry in group.items():
            item = {name_key: name, **_finish(entry)}
            items.append(item)
        items.sort(key=lambda x: (-x["total_tokens"], -x["cost_usd"], x[name_key]))
        return items

    return {
        "from": from_date.isoformat(),
        "to": to_date.isoformat(),
        "bucket": bucket,
        "timezone_offset_minutes": tz_offset,
        "currency": "USD",
        "rate_unit": RATE_UNIT,
        "pricing_configured": bool(prices),
        "pricing_error": pricing_error,
        "prices": prices,
        "retention_limit": retention_limit,
        "totals": _finish(totals),
        "buckets": [
            {"period": period, **_finish(buckets[period])}
            for period in sorted(buckets)
        ],
        "models": ranked(models, "vmodel"),
        "providers": ranked(providers, "provider"),
    }
