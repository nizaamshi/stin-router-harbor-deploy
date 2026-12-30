import os
import secrets
from pathlib import Path


def _bool(v, d=False):
    if v is None:
        return d
    return str(v).lower() in ("1", "true", "yes", "on")


class Settings:
    def __init__(self):
        # --- admin auth (never leave the admin surface unauthenticated) ---
        self.admin_token = os.getenv("ADMIN_TOKEN", "").strip()
        self.admin_token_generated = False
        if not self.admin_token:
            self.admin_token = "admin-" + secrets.token_urlsafe(24)
            self.admin_token_generated = True

        # --- runtime ---
        self.env = (os.getenv("ENV", "production") or "production").lower()
        self.db_path = Path(os.getenv("DB_PATH", "./data/router.db"))
        self.request_timeout = float(os.getenv("REQUEST_TIMEOUT", "600"))
        self.connect_timeout = float(os.getenv("CONNECT_TIMEOUT", "15"))
        self.max_attempts = int(os.getenv("MAX_ATTEMPTS", "8"))
        # A 429 on one key is that key's own quota. A 429 on several *different*
        # keys inside a single request, each asking for minutes, is the egress
        # being throttled (TH reports the wait on the connection, not the key).
        # Benching every key for that wait emptied a 171-key pool while all of
        # those keys still answered 200 from another IP.
        self.egress_rl_keys = max(2, int(os.getenv("EGRESS_RL_KEYS", "3")))
        self.egress_rl_wait = float(os.getenv("EGRESS_RL_WAIT", "300"))
        # How many consecutive requests a sticky session may reuse the same
        # key before its pin advances. Unlimited pinning burns one key's
        # upstream token quota while the rest of the pool sits idle.
        self.sticky_uses = max(1, int(os.getenv("STICKY_USES", "2")))
        self.default_cooldown = float(os.getenv("DEFAULT_COOLDOWN", "20"))
        self.short_cooldown = float(os.getenv("SHORT_COOLDOWN", "5"))
        # TH advertises the whole rate-limit window as `retry-after`, not the
        # key's real recovery time: keys told "15 min" answered 200 on the very
        # next probe, and honouring that number literally idled 77 of 171
        # healthy keys. Bench for at most `cooldown_cap` seconds and re-probe;
        # the cap doubles for a key that keeps failing, so a genuinely dead key
        # still backs off to the full advertised wait.
        self.cooldown_cap = max(5.0, float(os.getenv("COOLDOWN_CAP", "60")))
        # The bench length must match the limit the upstream names, because the
        # advertised `retry-after` is only a window number:
        #   hourly -> honour the advertised wait in full (an hourly quota really
        #             does free in an hour, so a cap of `cooldown_cap` would
        #             re-probe a key that cannot answer yet);
        #   weekly -> bench until the reset date printed in the body, falling
        #             back to `weekly_cooldown` when the body has no date.
        # Both bypass the escalating `cooldown_cap`, which exists only for the
        # key's own short window where the wait is an estimate.
        self.hourly_cooldown = max(60.0, float(os.getenv("HOURLY_COOLDOWN", "3600")))
        self.weekly_cooldown = max(3600.0, float(os.getenv("WEEKLY_COOLDOWN", "604800")))
        # "Free models are turned off for your account" is an account-level
        # dashboard toggle, not a time window. Retrying it every two minutes
        # burns attempts for days; re-check twice a day instead.
        self.account_off_cooldown = max(60.0, float(os.getenv("ACCOUNT_OFF_COOLDOWN", "43200")))
        # When every candidate is cooling but the earliest one frees within
        # this many seconds, wait for it instead of returning an error. The
        # upstream window drains in seconds, so failing the client is worse
        # than a short, bounded sleep.
        self.short_wait = max(0.0, float(os.getenv("SHORT_WAIT", "8")))

        # --- gateway surface ---
        self.require_auth = _bool(os.getenv("REQUIRE_GATEWAY_AUTH"), True)
        self.gateway_rpm = int(os.getenv("GATEWAY_RPM", "0"))  # 0 = unlimited
        self.max_body_bytes = int(os.getenv("MAX_BODY_BYTES", "524288000"))
        # Optional fixed client-facing key. Recommended on hosts with an
        # ephemeral filesystem so the gateway key survives restarts.
        self.gateway_key = os.getenv("GATEWAY_KEY", "").strip()

        # --- web hardening ---
        self.cors = os.getenv("CORS_ORIGINS", "").strip()  # empty => same-origin only
        self.trusted_hosts = [h.strip() for h in os.getenv("TRUSTED_HOSTS", "*").split(",") if h.strip()]
        self.enable_docs = _bool(os.getenv("ENABLE_DOCS"), False)
        self.force_https = _bool(os.getenv("FORCE_HTTPS"), False)
        self.admin_max_fails = int(os.getenv("ADMIN_MAX_FAILS", "10"))
        self.admin_lock_seconds = int(os.getenv("ADMIN_LOCK_SECONDS", "300"))

        # --- secrets ---
        self.secret_key = os.getenv("SECRET_KEY", "").strip()  # enables at-rest encryption
        self.block_private_upstreams = _bool(os.getenv("BLOCK_PRIVATE_UPSTREAMS"), False)

        # --- egress / static outbound IP ---
        # If set, all upstream calls leave through this proxy (must be a fixed,
        # allowlisted egress IP). Standard HTTP_PROXY/HTTPS_PROXY are also
        # honoured when this is unset.
        self.egress_proxy = os.getenv("EGRESS_PROXY", "").strip()
        # Cap upstream requests per minute per egress identity (proxy IP, or
        # the default egress). Set this BELOW the provider's per-IP limit so
        # the gateway throttles instead of tripping the limit. 0 = unlimited.
        self.egress_ip_rpm = int(os.getenv("EGRESS_IP_RPM", "0"))
        # Optional Redis URL: shares rate windows and cooldowns across
        # instances. Empty = in-process state (single instance).
        self.redis_url = os.getenv("REDIS_URL", "").strip()
        # Optional URL returning the caller's public IP (an IP echo service).
        # Used to watch the egress IP. Defaults to api.ipify.org; set to an
        # empty string to disable the watch.
        self.egress_check_url = os.getenv("EGRESS_CHECK_URL", "https://api.ipify.org").strip()
        # How often (seconds) to re-check the public egress IP.
        self.egress_check_interval = int(os.getenv("EGRESS_CHECK_INTERVAL", "900"))
        # How the first egress route is chosen when a provider has more than one
        # relay (base_url and relay2_url):
        #   "failover"    - always start on base_url and fall through only on
        #                   failure, so the healthy case costs nothing but all
        #                   load sits on one source IP.
        #   "round_robin" - alternate the first route across the relays so both
        #                   source IPs share traffic instead of one being driven
        #                   to its per-IP limit before the other is used at all.
        #   "affinity"    - pin each key to one relay (key id modulo relay
        #                   count) with the same failover order. Every relay gets
        #                   a stable subset of keys instead of seeing the whole
        #                   pool, while the healthy path still makes one hop.
        # The direct fallback and the tunnel stay failover-only either way.
        self.egress_rotation = (os.getenv("EGRESS_ROTATION", "failover")
                                or "failover").strip().lower()
        if self.egress_rotation not in ("failover", "round_robin", "affinity"):
            self.egress_rotation = "failover"
        # A route that fails transport/5xx/network-429 sits out this long before
        # being probed again; repeat failures back off up to 15 minutes. Skipping
        # a dead or flagged relay keeps the next request off the failure path.
        self.egress_route_cooldown = max(
            1.0, float(os.getenv("EGRESS_ROUTE_COOLDOWN", "60")))

        # --- optional WireGuard egress pool ---
        # A third, independent egress for when both the relay and the host's own
        # IP are throttled at once. 0 = off (the default). The configs carry
        # private keys, so they arrive as a base64 env var, never a file in the
        # repo. A provider opts in by setting proxy="wg".
        self.wg_tunnels = max(0, int(os.getenv("WG_TUNNELS", "0")))
        self.wg_confs_b64 = os.getenv("WG_CONFS_B64", "").strip()
        self.wg_port_base = int(os.getenv("WG_PORT_BASE", "25350"))
        self.wg_check_interval = max(15, int(os.getenv("WG_CHECK_INTERVAL", "60")))
        # Handshakes are rate-limited per source IP, so slots are started one at
        # a time rather than in a burst.
        self.wg_spawn_gap = max(0, int(os.getenv("WG_SPAWN_GAP", "3")))
        # How long a config sits out after its egress is flagged. It becomes
        # eligible again afterwards, so a config that recovers is reused.
        self.wg_retire_s = max(60, int(os.getenv("WG_RETIRE_S", "1800")))
        # How long a fresh tunnel gets to prove it carries traffic before the
        # config is considered dead and rotated out.
        self.wg_probe_s = max(5, int(os.getenv("WG_PROBE_S", "30")))
        # Consecutive network-scoped 429s on one tunnel before it is swapped.
        self.wg_retire_after = max(1, int(os.getenv("WG_RETIRE_AFTER", "2")))
        # Fraction of requests deliberately sent over a tunnel even when the
        # relay is healthy. 0 = tunnels are only a failover path.
        self.wg_share = min(1.0, max(0.0, float(os.getenv("WG_SHARE", "0") or 0)))

        # --- misc ---
        self.bootstrap = os.getenv("BOOTSTRAP_CONFIG", "").strip()
        # Gzipped base64 JSON bootstrap, for hosts with smaller env limits.
        self.bootstrap_gz = os.getenv("BOOTSTRAP_CONFIG_GZ", "").strip()
        # Optional URL to a JSON config restored on boot when the DB is empty
        # (survives ephemeral filesystems without a paid disk).
        self.bootstrap_url = os.getenv("BOOTSTRAP_URL", "").strip()
        # Optional URL to auto-PUT the full config to after every change
        # (paired with BOOTSTRAP_URL for durable free-tier persistence).
        self.persist_url = os.getenv("PERSIST_URL", "").strip()
        self.persist_token = os.getenv("PERSIST_TOKEN", "").strip()
        self.log_requests = _bool(os.getenv("LOG_REQUESTS"), True)
        self.max_log_rows = int(os.getenv("MAX_LOG_ROWS", "5000"))
        self.max_audit_rows = int(os.getenv("MAX_AUDIT_ROWS", "5000"))
        # Optional JSON map of model -> USD per 1M tokens: {"model": {"input": 1, "output": 2}}.
        # Used only by the read-only spend analysis; empty means estimated cost is $0.
        self.spend_prices_raw = os.getenv("SPEND_PRICES", "").strip()
        # How often the retention pass runs. Pruning only at startup is not
        # enough: a service that stays up for weeks grows its logs without
        # bound, and eventually fills the disk it is writing to.
        self.maintenance_interval = max(60, int(os.getenv("MAINTENANCE_INTERVAL", "900")))

        # --- observability ---
        self.log_format = (os.getenv("LOG_FORMAT", "text") or "text").lower()  # text|json
        self.metrics_enabled = _bool(os.getenv("METRICS_ENABLED"), True)
        self.metrics_public = _bool(os.getenv("METRICS_PUBLIC"), False)

    @property
    def is_production(self) -> bool:
        return self.env not in ("dev", "development", "local", "test")


settings = Settings()
