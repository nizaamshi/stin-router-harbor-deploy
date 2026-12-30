"""Optional WireGuard egress pool.

An escape hatch for the case where the Cloudflare relay and the host's own
egress are both being throttled by the upstream at once. ``wireproxy`` runs
userspace WireGuard and exposes each tunnel as a local SOCKS5 proxy, so httpx
uses it like any other proxy and nothing else in the router has to care.

Measured on the bundled confs: mass-spawning every config does not work. 56
tunnels started at once produced 5 usable tunnels and 1.1 GB of RSS, and the
burst then throttled the source IP so that even configs that had worked stopped
answering. The limiting factor is WireGuard handshakes per source IP, not the
number of configs. So the pool keeps a small number of *slots* warm and rotates
the config behind a slot when that slot's egress gets flagged, which reaches
more of the config list over time without the burst.

Disabled unless ``WG_TUNNELS > 0`` and ``WG_CONFS_B64`` is set. The configs
carry WireGuard private keys, so they are supplied as a base64 environment
variable and never committed to the repository.
"""
import asyncio
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time

from .observability import log_event

WIREPROXY = "wireproxy"


def sanitize(conf: str) -> str:
    """Normalise a WireGuard conf so the tunnel routes everything.

    Forces a full ``AllowedIPs`` and a real DNS pair: a conf that only routes a
    subnet, or that omits DNS, produces a tunnel that resolves nothing and looks
    like an outage.

    An explicit MTU is kept. Overriding it is not harmless: the upstream's own
    MTU is tuned for its path, and forcing Cloudflare WARP's 1280 to 1200 made
    one config answer TH and an identical one return nothing. Only a conf with
    no MTU at all gets the conservative default.
    """
    lines = []
    for ln in conf.replace("\r\n", "\n").split("\n"):
        if re.match(r"^\s*AllowedIPs\s*=", ln):
            lines.append("AllowedIPs = 0.0.0.0/0, ::/0")
        elif re.match(r"^\s*DNS\s*=", ln):
            lines.append("DNS = 1.1.1.1, 8.8.8.8")
        elif re.match(r"^\s*\[Socks5\]", ln):
            break  # drop any bundled socks block; we append our own
        else:
            lines.append(ln)
    body = "\n".join(lines).strip()
    m = re.search(r"^\s*MTU\s*=\s*(\d+)", body, re.M)
    if not m:
        body = body.replace("[Interface]", "[Interface]\nMTU = 1200", 1)
    else:
        val = int(m.group(1))
        if not 1200 <= val <= 1500:          # nonsense value: use the default
            body = body.replace(m.group(0), "MTU = 1200", 1)
    return body


def load_confs(raw_b64: str) -> list:
    """Decode ``WG_CONFS_B64`` into ``[(name, conf), ...]``.

    Accepts a base64 JSON array of conf strings, an array of
    ``{"name", "conf"}`` objects, or an object mapping name -> conf.
    """
    raw_b64 = (raw_b64 or "").strip()
    if not raw_b64:
        return []
    try:
        data = json.loads(base64.b64decode(raw_b64).decode("utf-8"))
    except Exception as e:
        raise ValueError(f"WG_CONFS_B64 is not valid base64 JSON: {e}") from e
    if isinstance(data, dict):
        data = [{"name": k, "conf": v} for k, v in data.items()]
    if not isinstance(data, list):
        raise ValueError("WG_CONFS_B64 must decode to a list or an object")
    out = []
    for i, item in enumerate(data):
        if isinstance(item, str):
            name, conf = f"wg{i}", item
        elif isinstance(item, dict) and item.get("conf"):
            name, conf = item.get("name") or f"wg{i}", item["conf"]
        else:
            continue
        if "[Peer]" in conf and "PrivateKey" in conf:
            out.append((str(name), conf))
    return out


def _socks_connect(port: int, host: str = "one.one.one.one", dest: int = 443,
                   timeout: float = 4.0) -> bool:
    """Prove a tunnel actually carries traffic, not just that its port is open.

    wireproxy binds the SOCKS port before the WireGuard handshake completes, so
    an open port says nothing about whether the tunnel works. A config with a
    dead endpoint looks healthy under a port check and then fails every request
    that is routed to it. This performs a real SOCKS5 CONNECT, and a DNS-less
    one at that, so success means the tunnel reached the internet.
    """
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", port))
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h
                  + dest.to_bytes(2, "big"))
        reply = s.recv(4)
        return len(reply) >= 2 and reply[1] == 0x00
    except OSError:
        return False
    finally:
        s.close()


class Slot:
    """One warm tunnel. The config behind it can be swapped without changing
    the port, so callers never see a slot move."""
    __slots__ = ("index", "conf_name", "conf", "port", "proc", "cfg_path",
                 "ok", "restarts", "fails", "last_ok")

    def __init__(self, index, port):
        self.index = index
        self.conf_name = ""
        self.conf = ""
        self.port = port
        self.proc = None
        self.cfg_path = ""
        self.ok = False
        self.restarts = 0
        self.fails = 0
        self.last_ok = 0.0


class TunnelPool:
    def __init__(self, settings):
        self.s = settings
        self.slots = []
        self._confs = []
        self._retired = {}          # conf name -> epoch it becomes eligible again
        self._rr = 0
        self._task = None
        self._boot = None
        self._stopping = False
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.s.wg_tunnels and self.s.wg_confs_b64)

    # ---------------- selection (pure, no I/O) ----------------
    def _in_use(self):
        return {s.conf_name for s in self.slots if s.conf_name}

    def eligible(self, now=None):
        """Configs that may be handed to a slot right now."""
        now = time.time() if now is None else now
        used = self._in_use()
        return [c for c in self._confs
                if c[0] not in used and self._retired.get(c[0], 0) <= now]

    def next_conf(self, now=None):
        """Pick the next config for a slot.

        Preference is: never-tried first, then whatever has been retired
        longest. It never returns None while a config exists, because a slot
        with a stale tunnel is still better than a slot with no egress at all.
        """
        if not self._confs:
            return None
        cand = self.eligible(now)
        if cand:
            return cand[0]
        used = self._in_use()
        rest = [c for c in self._confs if c[0] not in used] or list(self._confs)
        rest.sort(key=lambda c: self._retired.get(c[0], 0))
        return rest[0]

    def retire(self, conf_name, now=None):
        """Take a config out of rotation for a while. It comes back on its own
        when the cooldown expires, so a config that recovers is reused."""
        if not conf_name:
            return 0
        now = time.time() if now is None else now
        self._retired[conf_name] = now + max(60, self.s.wg_retire_s)
        return self.s.wg_retire_s

    def is_wg(self, proxy) -> bool:
        return bool(proxy) and str(proxy).startswith("socks5h://127.0.0.1:")

    def name_for(self, proxy):
        """The config name behind a tunnel proxy, for observability only."""
        if not self.is_wg(proxy):
            return None
        try:
            port = int(str(proxy).rsplit(":", 1)[1])
        except (IndexError, ValueError):
            return None
        for s in self.slots:
            if s.port == port:
                return s.conf_name or None
        return None

    def pick(self):
        """Return a socks URL for one healthy tunnel, or None."""
        live = [s for s in self.slots if s.ok]
        if not live:
            return None
        self._rr = (self._rr + 1) % len(live)
        return f"socks5h://127.0.0.1:{live[self._rr].port}"

    def report(self, proxy, bad=False):
        """Feedback from the router about how a tunnel's egress behaved.

        A tunnel whose IP keeps getting network-throttled is swapped for a
        different config, which is the whole point of holding 56 of them.
        """
        if not self.is_wg(proxy):
            return None
        try:
            port = int(str(proxy).rsplit(":", 1)[1])
        except (IndexError, ValueError):
            return None
        for s in self.slots:
            if s.port != port:
                continue
            if not bad:
                s.fails = 0
                s.last_ok = time.time()
                return None
            s.fails += 1
            if s.fails < max(1, self.s.wg_retire_after):
                return None
            log_event("warn", "wg_retire", name=s.conf_name, fails=s.fails)
            self.retire(s.conf_name)
            s.fails = 0
            self._respawn_soon(s)
            return s.conf_name
        return None

    def _respawn_soon(self, slot):
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return          # sync context (tests): rotation happens on next start
        loop.create_task(self._replace(slot))

    # ---------------- lifecycle ----------------
    async def start(self):
        if not self.enabled:
            return
        try:
            self._confs = load_confs(self.s.wg_confs_b64)
        except ValueError as e:
            log_event("error", "wg_confs_invalid", error=str(e)[:200])
            return
        if not self._confs:
            log_event("error", "wg_no_usable_confs")
            return
        n = min(self.s.wg_tunnels, len(self._confs))
        for i in range(n):
            self.slots.append(Slot(i, self.s.wg_port_base + i))
        # Bring the tunnels up in the background. Proving one slot can take 30s
        # and a dead config always burns the full time, so doing this before the
        # app serves traffic would delay the port binding by minutes and can
        # fail the deploy. Until a slot is up, pick() returns None and requests
        # use the normal egress, which is exactly the desired behaviour.
        self._boot = asyncio.create_task(self._bootstrap())
        log_event("info", "wg_pool_starting", slots=len(self.slots),
                  confs=len(self._confs))

    async def _bootstrap(self):
        for s in self.slots:
            await self._spawn(s)
            await asyncio.sleep(max(0, self.s.wg_spawn_gap))
        self._task = asyncio.create_task(self._watch())
        log_event("info", "wg_pool_started", slots=len(self.slots),
                  confs=len(self._confs),
                  healthy=sum(1 for s in self.slots if s.ok))

    async def _spawn(self, s, retire_current=False):
        if retire_current and s.conf_name:
            self.retire(s.conf_name)
        await self._kill(s)
        exe = shutil.which(WIREPROXY)
        if not exe:
            log_event("error", "wg_wireproxy_missing")
            return
        conf = self.next_conf()
        if conf is None:
            return
        s.conf_name, s.conf = conf
        d = tempfile.mkdtemp(prefix="wg-")
        path = os.path.join(d, "wp.conf")
        body = (sanitize(s.conf)
                + f"\n\n[Socks5]\nBindAddress = 127.0.0.1:{s.port}\n")
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(body)
        except OSError as e:
            log_event("error", "wg_conf_write_failed", name=s.conf_name,
                      error=type(e).__name__)
            return
        try:
            s.proc = subprocess.Popen([exe, "-c", path],
                                      stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
        except Exception as e:
            log_event("error", "wg_spawn_failed", name=s.conf_name,
                      error=type(e).__name__)
            s.proc = None
            return
        s.cfg_path = path
        # The SOCKS port opens before the handshake finishes, so wait for a real
        # connect rather than a listening socket: a config with a dead endpoint
        # would otherwise be reported healthy and then fail every request.
        # Bound the wait by wall-clock time, not iterations: a probe can block
        # for its full timeout, so counting attempts overshoots badly.
        deadline = time.time() + max(1, self.s.wg_probe_s)
        while time.time() < deadline:
            if _socks_connect(s.port, timeout=2.0):
                s.ok = True
                s.last_ok = time.time()
                return
            await asyncio.sleep(0.5)
        s.ok = False
        # A config that cannot carry traffic is not put back at the head of the
        # queue. Without this the walk through dead configs never converges: the
        # pool keeps re-offering the same dead ones instead of moving on. It
        # becomes eligible again when the cooldown expires.
        self.retire(s.conf_name)
        log_event("warn", "wg_tunnel_not_listening", name=s.conf_name, port=s.port)

    async def _replace(self, s):
        async with self._lock:
            await self._spawn(s)
            await asyncio.sleep(max(0, self.s.wg_spawn_gap))

    async def _kill(self, s):
        if s.proc is not None:
            try:
                s.proc.kill()
                s.proc.wait(timeout=5)
            except Exception:
                pass
            s.proc = None
        s.ok = False

    async def _watch(self):
        await asyncio.sleep(10)
        while not self._stopping:
            for s in list(self.slots):
                if _socks_connect(s.port):
                    if not s.ok:
                        log_event("info", "wg_tunnel_recovered", name=s.conf_name,
                                  port=s.port)
                    s.ok = True
                    continue
                if s.ok:
                    log_event("warn", "wg_tunnel_down", name=s.conf_name,
                              port=s.port)
                s.ok = False
                s.restarts += 1
                # A config that will not come up is not worth retrying forever;
                # rotate it out and try a different one. Space the replacements
                # out: handshakes are rate-limited per source IP.
                await self._spawn(s, retire_current=True)
                await asyncio.sleep(max(0, self.s.wg_spawn_gap))
            await asyncio.sleep(self.s.wg_check_interval)

    async def stop(self):
        self._stopping = True
        for attr in ("_boot", "_task"):
            task = getattr(self, attr)
            if task is not None:
                task.cancel()
                setattr(self, attr, None)
        for s in self.slots:
            await self._kill(s)
        self.slots = []

    def health(self):
        now = time.time()
        return [{"name": s.conf_name, "port": s.port, "ok": s.ok,
                 "restarts": s.restarts, "fails": s.fails,
                 "retired_for": max(0, round(self._retired.get(s.conf_name, 0) - now))}
                for s in self.slots]
