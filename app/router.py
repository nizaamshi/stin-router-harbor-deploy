import asyncio
import hashlib
import json
import random
import time
from collections import OrderedDict
from dataclasses import dataclass, field

import httpx

from . import util
from .adapters import get_adapter
from .observability import (ROUTER_ATTEMPTS, ROUTER_COOLDOWNS, ROUTER_EGRESS,
                            ROUTER_FAILOVERS, ROUTER_ROUTE_FALLBACKS, log_event,
                            request_id_var)
from .wgtunnel import TunnelPool


def _route_label(eg):
    """Bounded metric label for an egress route (tunnel names vary)."""
    if eg and eg.startswith("wg"):
        return "wg"
    return eg or "primary"


class NoCapacity(Exception):
    pass


class UnknownModel(Exception):
    pass


@dataclass
class RouteResult:
    status: int
    data: dict | None
    stream: object | None
    provider: str
    key_label: str
    attempts: int
    headers: dict = field(default_factory=dict)


class Router:
    def __init__(self, store, limiter, settings, bus):
        self.store = store
        self.limiter = limiter
        self.s = settings
        self.bus = bus
        self.swrr = {}
        self._sticky_uses = OrderedDict()
        self._rr = 0        # round-robin cursor for egress rotation
        self._route_health = {}   # failed egress routes, cooled before re-probe
        self._clients = {}
        self.wg = TunnelPool(settings)
        # default client (env proxies honoured unless a global egress proxy is set)
        self.client = self.client_for(None)

    def _resolve_proxy(self, proxy):
        """Turn the ``wg`` sentinel into a concrete tunnel, if one is healthy.

        A pool with nothing healthy resolves to None, which means the request
        uses the normal egress. Falling back to the path that probably works is
        better than failing because an optional escape hatch is down.
        """
        proxy = (proxy or "").strip()
        if proxy == "wg":
            return self.wg.pick()
        return proxy or None

    def _new_client(self, proxy):
        return httpx.AsyncClient(
            timeout=httpx.Timeout(self.s.request_timeout, connect=self.s.connect_timeout),
            limits=httpx.Limits(max_connections=256, max_keepalive_connections=64),
            follow_redirects=True,
            proxy=proxy,
            trust_env=(proxy is None),
        )

    def client_for(self, proxy):
        """Return a cached httpx client for a given egress proxy.

        ``proxy=None`` yields the default client, which uses ``EGRESS_PROXY``
        when configured, otherwise standard ``HTTP(S)_PROXY`` env vars.
        """
        proxy = self._resolve_proxy(proxy)
        if proxy is None and self.s.egress_proxy:
            proxy = self.s.egress_proxy
        key = proxy or ""
        client = self._clients.get(key)
        if client is None:
            client = self._new_client(proxy)
            self._clients[key] = client
        return client

    async def aclose(self):
        for client in list(self._clients.values()):
            await client.aclose()
        self._clients.clear()

    def egress_key(self, cand) -> str:
        """Identity of the outbound path used for a candidate."""
        proxy = self._resolve_proxy(cand.get("proxy"))
        if proxy is None and self.s.egress_proxy:
            proxy = self.s.egress_proxy
        return proxy or "default"

    def _route_key(self, cand, route):
        url_base, route_proxy, eg = route
        return (cand["provider_id"], str(eg), url_base, route_proxy or "")

    def _route_is_down(self, cand, route) -> bool:
        """True while a failed route is cooling. WG has its own health loop."""
        _, _, eg = route
        if str(eg).startswith("wg"):
            return False
        st = self._route_health.get(self._route_key(cand, route))
        return bool(st and st.get("until", 0.0) > time.time())

    def _mark_route_down(self, cand, route, reason: str):
        """Sit a route out after a transport, 5xx or network-429 failure."""
        url_base, route_proxy, eg = route
        if str(eg).startswith("wg"):
            return
        key = self._route_key(cand, route)
        now = time.time()
        st = self._route_health.get(key) or {
            "provider_id": cand["provider_id"], "route": str(eg),
            "url": util.mask_proxy(url_base), "fails": 0,
        }
        fails = int(st.get("fails", 0)) + 1
        base = max(1.0, float(self.s.egress_route_cooldown))
        delay = min(max(base, 900.0), base * (2 ** min(fails - 1, 5)))
        st.update({"fails": fails, "until": now + delay, "reason": reason,
                   "last_fail": now})
        self._route_health[key] = st

    def _mark_route_up(self, cand, route):
        _, _, eg = route
        if str(eg).startswith("wg"):
            return
        key = self._route_key(cand, route)
        st = self._route_health.get(key)
        if st is not None:
            st.update({"fails": 0, "until": 0.0, "reason": "",
                       "last_ok": time.time()})

    def egress_health(self):
        """Snapshot of route failures for the admin egress endpoint."""
        now = time.time()
        return [{
            "provider_id": st.get("provider_id"),
            "route": st.get("route"),
            "url": st.get("url"),
            "down": st.get("until", 0.0) > now,
            "cooldown": round(max(0.0, st.get("until", 0.0) - now), 1),
            "fails": st.get("fails", 0),
            "last_error": st.get("reason", ""),
            "last_fail": st.get("last_fail", 0.0),
            "last_ok": st.get("last_ok", 0.0),
        } for st in self._route_health.values()]

    async def _send_upstream(self, cand, adapter, body, stream, proxy=None):
        """POST upstream, trying each egress path in order.

        Paths, in order of cost:
          1. the provider's base_url (normally the primary relay),
          2. its relay2_url (a second relay on a different network, if set),
          3. its fallback_url (the upstream directly), and
          4. the upstream directly over a WireGuard tunnel, when the pool has
             a healthy one.

        Each later path is only tried after the previous one fails, so the
        healthy case pays nothing. This is what makes an extra egress useful: it
        is a different *route*, not another proxy stacked on the same one. Two
        relays on different networks matter because the upstream flags a source
        *IP*; a second relay is a second source IP reached in one hop, before
        the direct fallback and the much slower tunnel.
        """
        wg = self.wg.pick() if self.wg.enabled else None
        all_routes = self._egress_chain(cand, proxy, wg)
        # Skip routes that recently failed. If every route is cooling, still
        # try them all: one may have recovered and there is nowhere else to go.
        live_routes = [r for r in all_routes if not self._route_is_down(cand, r)]
        routes = live_routes or all_routes

        last = None
        for i, route in enumerate(routes):
            url_base, route_proxy, eg = route
            c = dict(cand, base_url=url_base)
            url, headers, payload, _ = adapter.build(c, body, stream)
            rid = request_id_var.get()
            if rid:
                headers.setdefault("x-request-id", rid)
            client = self.client_for(route_proxy)
            req = client.build_request("POST", url, json=payload, headers=headers)
            try:
                resp = await client.send(req, stream=True)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                    httpx.RemoteProtocolError, httpx.PoolTimeout) as e:
                last = e
                self._mark_route_down(cand, route, f"connect:{type(e).__name__}")
                if i + 1 >= len(routes):
                    raise
                ROUTER_ROUTE_FALLBACKS.labels(cand["provider_name"], "connect").inc()
                log_event("warn", "egress_fallback", provider=cand["provider_name"],
                          key=cand["key_label"], error=type(e).__name__,
                          route=i + 1)
                continue
            if resp.status_code >= 500 and i + 1 < len(routes):
                await resp.aclose()
                self._mark_route_down(cand, route, f"http_{resp.status_code}")
                ROUTER_ROUTE_FALLBACKS.labels(cand["provider_name"], "http_5xx").inc()
                log_event("warn", "egress_fallback", provider=cand["provider_name"],
                          key=cand["key_label"], status=resp.status_code,
                          route=i + 1)
                continue
            if resp.status_code == 429 and i + 1 < len(routes):
                # An IP is flagged before a key is: TH answers
                # "Network rate limit reached" when the *connection* is
                # throttled. Another route can serve the same key, so try one
                # before letting the caller bench a healthy key.
                raw = await resp.aread()          # httpx caches this
                if util.is_network_429(raw):
                    await resp.aclose()
                    self._mark_route_down(cand, route, "network_429")
                    # Tell the pool this tunnel's egress is flagged so it can
                    # rotate the config behind the slot.
                    self.wg.report(route_proxy, bad=True)
                    ROUTER_ROUTE_FALLBACKS.labels(cand["provider_name"],
                                                  "network_429").inc()
                    log_event("warn", "egress_fallback", provider=cand["provider_name"],
                              key=cand["key_label"], status=429,
                              reason="network_rate_limit", route=i + 1)
                    continue
                # Key-scoped 429: the route answered correctly and is healthy
                # even though this key must cool. Clear any stale route failure
                # so the next request does not treat a recovered route as bad.
                self._mark_route_up(cand, route)
                return resp                       # key-scoped: caller benches it
            # The route carried a response; transport is healthy again.
            self._mark_route_up(cand, route)
            if resp.status_code < 400:
                self.wg.report(route_proxy, bad=False)
            # Which egress actually served the request. Surfaced as a response
            # header so a flagged egress being swapped for another is visible
            # from the client side, not just in the pool's internals.
            resp.extensions["router_egress"] = eg
            ROUTER_EGRESS.labels(cand["provider_name"], _route_label(eg)).inc()
            return resp
        raise last  # pragma: no cover - routes is never empty

    def _egress_chain(self, cand, proxy, wg):
        """Ordered egress routes for one candidate.

        The relay routes (base_url, then relay2_url) are the ones a request may
        *start* on. The direct fallback is the host's own egress -- typically the
        very IP the relays exist to avoid -- and a tunnel costs seconds, so both
        stay after the relays and are reached only when a relay fails.

        ``egress_rotation`` picks the first route:
          - ``failover`` (default): start on base_url, fall through only on
            failure. The healthy case costs nothing but load sits on one IP.
          - ``round_robin``: alternate the first pick across the relays so both
            source IPs share traffic, instead of one being driven to its
            per-IP limit before the other is used at all.
          - ``affinity``: assign each key a stable starting relay by key id.
            Each relay sees only its subset of keys on the healthy path; the
            other relay remains the first failover.
        """
        base = cand["base_url"]
        fb = (cand.get("fallback_url") or "").strip()
        r2 = (cand.get("relay2_url") or "").strip()

        relays = [(base, proxy, "primary")]
        if r2 and r2 != base:
            relays.append((r2, proxy, "relay2"))
        if len(relays) > 1:
            if self.s.egress_rotation == "affinity":
                i = int(cand.get("key_id") or 0) % len(relays)
                relays = relays[i:] + relays[:i]
            elif self.s.egress_rotation == "round_robin":
                i = self._rr % len(relays)
                self._rr += 1
                relays = relays[i:] + relays[:i]

        chain = list(relays)
        if fb and fb != base and fb != r2:
            chain.append((fb, proxy, "fallback"))
        if not wg:
            return chain
        wg_name = self.wg.name_for(wg)
        wg_route = (fb or base, wg, f"wg:{wg_name}" if wg_name else "wg")
        # A tunnel may be promoted to the first attempt only when a share is
        # configured; otherwise it stays the last resort.
        if self.s.wg_share > 0 and random.random() < self.s.wg_share:
            return [wg_route] + chain
        chain.append(wg_route)
        return chain

    # ---------------- candidate resolution ----------------
    def _cand(self, target, provider, key):
        def pick(a, b):
            a, b = int(a or 0), int(b or 0)
            if a and b:
                return min(a, b)
            return a or b
        return {
            "cid": f"k{key['id']}",
            "tid": f"t{target['id']}",
            "target_id": target["id"],
            "key_id": key["id"],
            "provider_id": provider["id"],
            "provider_name": provider["name"],
            "key_label": key["label"] or f"key#{key['id']}",
            "adapter": provider["adapter"],
            "base_url": provider["base_url"],
            "api_key": key["api_key"],
            "upstream_model": target["upstream_model"],
            "weight": max(0.01, float(target.get("weight") or 1) * float(key.get("weight") or 1)),
            "priority": min(int(target.get("priority") or 100), int(key.get("priority") or 100)),
            "key_rpm": int(key.get("max_rpm") or 0),
            "key_tpm": int(key.get("max_tpm") or 0),
            "key_conc": int(key.get("max_concurrency") or 0),
            "t_rpm": pick(target.get("max_rpm"), 0),
            "t_tpm": pick(target.get("max_tpm"), 0),
            "extra_headers": json.loads(provider.get("headers") or "{}"),
            "proxy": (provider.get("proxy") or "").strip(),
            "fallback_url": (provider.get("fallback_url") or "").strip(),
            "relay2_url": (provider.get("relay2_url") or "").strip(),
        }

    def candidates(self, vmodel: dict):
        out = []
        for t in self.store.targets:
            if t["vmodel_id"] != vmodel["id"] or not t["enabled"]:
                continue
            p = self.store.providers.get(t["provider_id"])
            if not p or not p["enabled"]:
                continue
            if t["key_id"]:
                k = self.store.keys.get(t["key_id"])
                if k and k["enabled"] and k["provider_id"] == p["id"]:
                    out.append(self._cand(t, p, k))
            else:
                for k in self.store.keys_by_provider.get(p["id"], []):
                    if k["enabled"]:
                        out.append(self._cand(t, p, k))
        return out

    def resolve(self, name: str):
        vm = self.store.vmodels.get(name)
        if vm and vm["enabled"]:
            return vm, self.candidates(vm)
        # direct "provider:model" escape hatch
        if name and ":" in name:
            pname, _, model = name.partition(":")
            prov = next((p for p in self.store.providers.values() if p["name"] == pname), None)
            if prov:
                fake = {"id": -1, "name": name, "strategy": "balanced", "sticky": 0}
                cands = []
                for k in self.store.keys_by_provider.get(prov["id"], []):
                    if k["enabled"]:
                        cands.append(self._cand({
                            "id": f"direct-{k['id']}", "upstream_model": model, "weight": 1,
                            "priority": 100, "max_rpm": 0, "max_tpm": 0, "enabled": 1}, prov, k))
                return fake, cands
        if vm:
            return vm, []
        raise UnknownModel(f"Model '{name}' is not configured on this router")

    # ---------------- ordering ----------------
    def _swrr(self, cands, limit=None, advance=True):
        """Smooth weighted round-robin (nginx style).

        The first pick is persisted back into ``self.swrr`` so successive
        requests resume where the previous one stopped; the rest of the
        ordering is computed locally. Persisting the *whole* traversal would
        land the credit state back on zero every call, which pins every
        request to the head of the list and leaves most keys unused.

        ``limit`` stops after that many picks: a caller only ever tries
        ``max_attempts`` candidates, and ordering a 1000-key pool in full
        costs O(N^2) CPU on the event loop for nothing.
        """
        if not cands:
            return []
        cur = {c["cid"] + c["tid"]: self.swrr.get(c["cid"] + c["tid"], 0.0) for c in cands}
        total = sum(c["weight"] for c in cands) or 1.0
        remaining = list(cands)
        ordered = []
        while remaining:
            for c in cands:
                cur[c["cid"] + c["tid"]] += c["weight"]
            best = max(remaining, key=lambda c: cur[c["cid"] + c["tid"]])
            key = best["cid"] + best["tid"]
            cur[key] -= total
            ordered.append(best)
            remaining.remove(best)
            if advance and len(ordered) == 1:
                for k, v in cur.items():
                    self.swrr[k] = v
            if limit and len(ordered) >= limit:
                break
        return ordered

    def order(self, cands, strategy, sticky, session, limit=None, advance=True):
        if not cands:
            return []
        if strategy == "random":
            out = list(cands)
            random.shuffle(out)
            return out[:limit] if limit else out
        if strategy == "least_latency":
            out = sorted(cands, key=lambda c: (c["priority"],
                                               self.limiter.kstate(c["cid"]).latency_ema))
            return out[:limit] if limit else out
        if strategy == "round_robin":
            out = sorted(cands, key=lambda c: c["priority"])
            out = self._rotate(out, session)
            return out[:limit] if limit else out
        if strategy == "priority":
            out = sorted(cands, key=lambda c: c["priority"])
            return out[:limit] if limit else out
        groups = {}
        for c in cands:
            groups.setdefault(c["priority"], []).append(c)
        out = []
        for p in sorted(groups):
            want = None if limit is None else limit - len(out)
            out.extend(self._swrr(groups[p], limit=want, advance=advance))
            if limit is not None and len(out) >= limit:
                break
        if sticky and session and len(out) > 1:
            top = groups[min(groups)]
            if len(top) > 1:
                h = int(hashlib.blake2b(session.encode(), digest_size=4).hexdigest(), 16)
                # Affinity is bounded per session: the pin holds for
                # ``sticky_uses`` requests, then advances one slot. Pinning a
                # session to one key forever drained that key's upstream token
                # quota (a single 170k-token conversation exhausted a key in 12
                # requests) while ~120 keys stayed idle.
                uses = max(1, int(self.s.sticky_uses))
                n = self._sticky_uses.pop(session, 0)
                self._sticky_uses[session] = n + 1
                if len(self._sticky_uses) > 4096:
                    self._sticky_uses.popitem(last=False)
                pinned = top[(h + n // uses) % len(top)]
                out = [pinned] + [c for c in out if c is not pinned]
                if limit:
                    out = out[:limit]
        return out

    @staticmethod
    def _rotate(cands, session):
        if not session or len(cands) < 2:
            return list(cands)
        h = int(hashlib.blake2b(session.encode(), digest_size=4).hexdigest(), 16)
        i = h % len(cands)
        return list(cands[i:]) + list(cands[:i])

    # ---------------- execution ----------------
    async def _soonest_free(self, cands):
        """Seconds until the earliest cooling key frees, or None if none cool."""
        now = time.time()
        best = None
        for c in cands:
            w = await self.limiter.backend.cooldown_until("k", c["cid"]) - now
            if w > 0 and (best is None or w < best):
                best = w
        return best

    async def execute(self, model_name, body, stream=False, session=None,
                      endpoint="chat", _waited=False):
        started = time.time()
        vm, cands = self.resolve(model_name)
        if not cands:
            raise NoCapacity(f"No enabled targets for model '{model_name}'")

        strategy = vm.get("strategy") or "balanced"
        sticky = vm.get("sticky", 1)
        limit = max(1, int(self.s.max_attempts))
        # Drop cooling keys *before* ordering. Ordering first and filtering
        # afterwards handed back the same narrow head window every time, so a
        # contiguous block of cooling keys starved the model (429 with most of
        # the pool idle) while the first free key in that window absorbed every
        # request. The scan is one dict/deque lookup per key (~0.2 ms at 115
        # keys), far cheaper than the ordering it protects.
        ready = [c for c in cands if await self.limiter.available(c)]
        ordered = self.order(ready or cands, strategy, sticky, session, limit=limit)
        pool = ordered
        attempts = 0
        errors = []
        rl_cids = set()

        for cand in pool[: self.s.max_attempts]:
            proxy = self._resolve_proxy(cand.get("proxy"))
            egress = proxy or (self.s.egress_proxy or "default")
            if not await self.limiter.egress_allow(egress):
                errors.append(f"{cand['provider_name']} egress rate budget reached")
                self.bus.publish({"kind": "throttle", "provider": cand["provider_name"],
                                  "key": cand["key_label"], "reason": "egress rpm budget"})
                continue
            if not await self.limiter.acquire(cand):
                continue
            attempts += 1
            adapter = get_adapter(cand["adapter"])
            t0 = time.time()
            try:
                resp = await self._send_upstream(cand, adapter, body, stream, proxy)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                    httpx.RemoteProtocolError, httpx.PoolTimeout) as e:
                self.limiter.release(cand, int((time.time() - t0) * 1000), 599)
                await self.limiter.cool(cand, self.s.short_cooldown,
                                        f"network: {type(e).__name__}", key_only=True)
                errors.append(f"{cand['provider_name']}/{cand['key_label']} net {type(e).__name__}")
                ROUTER_ATTEMPTS.labels(cand["provider_name"], "net").inc()
                ROUTER_FAILOVERS.labels(cand["provider_name"]).inc()
                log_event("warn", "upstream_network_error", provider=cand["provider_name"],
                          key=cand["key_label"], error=type(e).__name__)
                self.bus.publish({"kind": "retry", "provider": cand["provider_name"],
                                  "key": cand["key_label"], "reason": "network"})
                continue

            status = resp.status_code
            outcome = ("ok" if status < 400 else "rate_limited" if status == 429
                       else "auth" if status in (401, 403) else "not_found" if status == 404
                       else "error_5xx" if status >= 500 or status == 408 else "client_error")
            ROUTER_ATTEMPTS.labels(cand["provider_name"], outcome).inc()

            # ---- rate limited ----
            if status == 429:
                wait = util.parse_retry_after(resp.headers, self.s.default_cooldown)
                body_txt = await resp.aread()
                await resp.aclose()
                self.limiter.release(cand, int((time.time() - t0) * 1000), 429)
                await self.limiter.add_tokens(cand, util.estimate_payload_tokens(body))
                rl_cids.add(cand["cid"])
                # What the body blames decides how long the bench must be; the
                # advertised `retry-after` alone is just a window number. A
                # weekly allowance has a reset date in the body (days out), an
                # hourly quota frees in an hour, and only the key's own short
                # window is an estimate that needs capping. None of these is an
                # egress throttle -- a throttled IP does not mention a limit of
                # yours -- so they must not be swallowed by the count heuristic.
                kind = util.limit_429_kind(body_txt)
                # One key asking for a long wait is that key's own quota.
                # Several *different* keys asking for minutes inside a single
                # request is the egress being throttled: TH reports the wait on
                # the connection, not on the key. Benching each key for that
                # wait drained a 171-key pool to zero while every one of those
                # keys still answered 200 from another IP.
                egress_wide = (kind is None
                               and len(rl_cids) >= self.s.egress_rl_keys
                               and wait >= self.s.egress_rl_wait)
                if egress_wide:
                    errors.append(f"{cand['provider_name']} 429 "
                                  f"(egress-wide, {wait:.0f}s not charged)")
                elif kind == "weekly":
                    reset = util.allowance_reset_at(body_txt)
                    bench = max(60.0, min((reset - time.time()) if reset
                                          else self.s.weekly_cooldown,
                                          self.s.weekly_cooldown))
                    await self.limiter.cool(cand, bench, "429 weekly allowance spent",
                                            key_only=True, cap_s=bench)
                    errors.append(f"{cand['provider_name']} 429 "
                                  f"(weekly allowance spent, cool {bench / 3600:.1f}h"
                                  f"{'' if reset else ', no reset date'})")
                elif kind == "hourly":
                    bench = max(60.0, min(wait, self.s.hourly_cooldown))
                    await self.limiter.cool(cand, bench, "429 hourly limit",
                                            key_only=True, cap_s=bench)
                    errors.append(f"{cand['provider_name']} 429 "
                                  f"(hourly limit, cool {bench:.0f}s)")
                else:
                    applied = await self.limiter.cool(cand, wait, "429 rate limited",
                                                      key_only=True)
                    note = f" of {wait:.0f}s advertised" if applied + 0.5 < wait else ""
                    errors.append(f"{cand['provider_name']} 429 (cool {applied:.0f}s{note})")
                self.bus.publish({"kind": "cooldown", "provider": cand["provider_name"],
                                  "key": cand["key_label"], "seconds": round(wait, 1)})
                ROUTER_COOLDOWNS.labels(cand["provider_name"]).inc()
                ROUTER_FAILOVERS.labels(cand["provider_name"]).inc()
                log_event("warn", "upstream_rate_limited", provider=cand["provider_name"],
                          key=cand["key_label"], cooldown_s=round(wait, 1))
                continue

            # ---- bad / expired key ----
            if status in (401, 403):
                snippet = (await resp.aread()).decode(errors="replace")[:200]
                await resp.aclose()
                self.limiter.release(cand, int((time.time() - t0) * 1000), status)
                # 403 is ambiguous. TH uses it both for a paused model
                # ("mimo-v2.6-flash is paused for this account") and for an
                # account with free models switched off ("Free models are
                # turned off for your account"). The first is model-scoped,
                # the second is key-scoped, and benching the wrong one either
                # poisons healthy keys or takes the whole model down.
                model_scoped = status == 403 and "paused" in snippet.lower()
                account_off = (status == 403
                               and "free models are turned off" in snippet.lower())
                bench = self.s.account_off_cooldown if account_off else 120
                reason = ("auth 403 free_models_disabled" if account_off
                          else f"auth {status}")
                await self.limiter.cool(cand, bench, reason,
                                        key_only=not model_scoped,
                                        target_only=model_scoped,
                                        cap_s=bench if account_off else None)
                errors.append(f"{cand['provider_name']} auth {status}: {snippet}")
                ROUTER_FAILOVERS.labels(cand["provider_name"]).inc()
                log_event("warn", "upstream_auth_error", provider=cand["provider_name"],
                          key=cand["key_label"], status=status, detail=snippet)
                continue

            # ---- upstream broken ----
            if status >= 500 or status == 408:
                snippet = (await resp.aread()).decode(errors="replace")[:200]
                await resp.aclose()
                self.limiter.release(cand, int((time.time() - t0) * 1000), status)
                await self.limiter.cool(cand, self.s.short_cooldown, f"upstream {status}", key_only=True)
                errors.append(f"{cand['provider_name']} {status}: {snippet}")
                ROUTER_FAILOVERS.labels(cand["provider_name"]).inc()
                log_event("warn", "upstream_error", provider=cand["provider_name"],
                          key=cand["key_label"], status=status, detail=snippet)
                self.bus.publish({"kind": "retry", "provider": cand["provider_name"],
                                  "key": cand["key_label"], "reason": f"http {status}"})
                continue

            # ---- model not found on this provider -> try next ----
            if status == 404:
                txt = await resp.aread()
                await resp.aclose()
                self.limiter.release(cand, int((time.time() - t0) * 1000), 404)
                await self.limiter.cool(cand, 60, "404 model", key_only=True)
                errors.append(f"{cand['provider_name']} 404")
                ROUTER_FAILOVERS.labels(cand["provider_name"]).inc()
                log_event("warn", "upstream_model_not_found", provider=cand["provider_name"],
                          key=cand["key_label"])
                continue

            # ---- client error: pass through, do not rotate ----
            if status >= 400:
                txt = await resp.aread()
                await resp.aclose()
                self.limiter.release(cand, int((time.time() - t0) * 1000), status)
                try:
                    data = json.loads(txt)
                except ValueError:
                    data = {"error": {"message": txt.decode(errors="replace")}}
                self._log(vm, cand, status, started, attempts, errors, session, 0, 0)
                return RouteResult(status, data, None, cand["provider_name"],
                                   cand["key_label"], attempts)

            # ---- success ----
            created = int(time.time())
            headers_out = {
                "x-router-provider": cand["provider_name"],
                "x-router-key": cand["key_label"],
                "x-router-model": cand["upstream_model"],
                "x-router-attempts": str(attempts),
            }
            eg = resp.extensions.get("router_egress")
            if eg:
                headers_out["x-router-egress"] = str(eg)
            prompt_tokens = util.estimate_payload_tokens(body)

            if stream:
                stats = {"prompt_tokens": 0, "completion_tokens": 0,
                         "cached_tokens": 0, "text_len": 0}
                gen = self._wrap_stream(resp, adapter, vm, cand, created, stats,
                                        prompt_tokens, started, attempts, errors, session)
                return RouteResult(200, None, gen, cand["provider_name"],
                                   cand["key_label"], attempts, headers_out)

            try:
                raw = await resp.aread()
                await resp.aclose()
            finally:
                pass
            data = json.loads(raw) if raw else {}
            pt, ct = adapter.usage(data)
            cached = adapter.usage_cached(data)
            self.limiter.release(cand, int((time.time() - t0) * 1000), 200)
            await self.limiter.add_tokens(cand, pt or prompt_tokens)
            await self.limiter.add_tokens(cand, ct)
            self._log(vm, cand, 200, started, attempts, errors, session, pt, ct, cached)
            self.bus.publish({"kind": "ok", "provider": cand["provider_name"],
                              "key": cand["key_label"], "ms": int((time.time() - started) * 1000),
                              "model": vm["name"]})
            log_event("info", "request_ok", provider=cand["provider_name"],
                      key=cand["key_label"], model=vm["name"],
                      ms=int((time.time() - started) * 1000), attempts=attempts, stream=False)
            return RouteResult(200, adapter.parse(data, vm["name"], created), None,
                               cand["provider_name"], cand["key_label"], attempts, headers_out)

        # Every candidate was tried and the pool is momentarily empty. If the
        # earliest key frees within a few seconds, wait it out: the upstream
        # window drains in seconds, so a bounded sleep keeps the request alive
        # where an immediate error would have failed it for no reason. Retry
        # once only, so a genuinely saturated pool still returns promptly.
        if not _waited:
            soonest = await self._soonest_free(ordered)
            if soonest is not None and soonest <= self.s.short_wait:
                await asyncio.sleep(soonest + 0.25)
                return await self.execute(model_name, body, stream=stream,
                                          session=session, endpoint=endpoint,
                                          _waited=True)

        if not ready:
            detail = (f"No candidate available for '{model_name}': all "
                      f"{len(ordered)} key(s) are cooling down or at their rate limit.")
        else:
            detail = (f"No upstream capacity for '{model_name}' after {attempts} "
                      f"attempt(s) across {len(pool)} candidate(s).")
        if errors:
            detail += " Tried: " + "; ".join(errors[:6])
        if ordered:
            self._log(vm, ordered[0], 429, started, attempts, errors, session, 0, 0)
        raise NoCapacity(detail)

    async def _wrap_stream(self, resp, adapter, vm, cand, created, stats,
                           prompt_tokens, started, attempts, errors, session):
        try:
            async for piece in adapter.stream(resp, vm["name"], created, stats):
                yield piece
        finally:
            await resp.aclose()
            pt = stats.get("prompt_tokens") or prompt_tokens
            text_len = stats.get("text_len", 0)
            ct = stats.get("completion_tokens") or (max(1, text_len // 4) if text_len else 0)
            cached = stats.get("cached_tokens", 0)
            self.limiter.release(cand, int((time.time() - started) * 1000), 200)
            await self.limiter.add_tokens(cand, pt + ct)
            self._log(vm, cand, 200, started, attempts, errors, session, pt, ct, cached)
            self.bus.publish({"kind": "ok", "provider": cand["provider_name"],
                              "key": cand["key_label"], "ms": int((time.time() - started) * 1000),
                              "model": vm["name"], "stream": True})
            log_event("info", "request_ok", provider=cand["provider_name"],
                      key=cand["key_label"], model=vm["name"],
                      ms=int((time.time() - started) * 1000), attempts=attempts, stream=True)

    def _log(self, vm, cand, status, started, attempts, errors, session, pt, ct, cached=0):
        try:
            cached = max(0, min(int(cached or 0), int(pt or 0)))
        except (TypeError, ValueError):
            cached = 0
        self.store.log(ts=time.time(), vmodel=vm.get("name"), provider=cand["provider_name"],
                       key_label=cand["key_label"], status=status,
                       latency_ms=int((time.time() - started) * 1000), attempts=attempts,
                       prompt_tokens=pt, completion_tokens=ct, cached_tokens=cached,
                       error="; ".join(errors[:3]) or None, session=session)

    # ---------------- utility ----------------
    async def list_upstream_models(self, provider_id):
        p = self.store.providers.get(provider_id)
        if not p:
            return []
        keys = [k for k in self.store.keys_by_provider.get(provider_id, []) if k["enabled"]]
        if not keys:
            return []
        fake = {"base_url": p["base_url"], "api_key": keys[0]["api_key"],
                "upstream_model": "", "extra_headers": json.loads(p.get("headers") or "{}")}
        adapter = get_adapter(p["adapter"])
        url, headers = adapter.list_models_url(fake)
        if p["adapter"] == "gemini":
            url = p["base_url"].rstrip("/") + "/models"
            headers = {"x-goog-api-key": keys[0]["api_key"]}
        try:
            client = self.client_for(p.get("proxy"))
            r = await client.get(url, headers=headers, timeout=20)
            r.raise_for_status()
            data = r.json()
            if "data" in data:
                return sorted(m.get("id", "") for m in data["data"])
            if "models" in data:
                return sorted(m.get("name", "").split("/")[-1] for m in data["models"])
        except Exception:
            return []
        return []
