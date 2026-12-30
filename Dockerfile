# syntax=docker/dockerfile:1
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
# --only-binary: every dependency ships a manylinux wheel. Without this, a
# resolver miss sends pip into a source build (cryptography wants Rust), which
# balloons build memory and fails anyway -- the toolchain is not installed.
RUN pip install --only-binary=:all: -r requirements.txt

# wireproxy: userspace WireGuard -> local SOCKS5. Only used when WG_TUNNELS > 0
# and WG_CONFS_B64 is set (the confs carry private keys, so they are supplied
# as an env var rather than baked into the image).
RUN apt-get update && apt-get install -y --no-install-recommends wget ca-certificates \
    && wget -qO /tmp/wireproxy.tar.gz \
       "https://github.com/pufferffish/wireproxy/releases/download/v1.0.9/wireproxy_linux_amd64.tar.gz" \
    && tar -xzf /tmp/wireproxy.tar.gz -C /usr/local/bin wireproxy \
    && chmod +x /usr/local/bin/wireproxy \
    && rm -f /tmp/wireproxy.tar.gz \
    && apt-get purge -y wget && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

COPY app ./app
COPY docker-entrypoint.py /usr/local/bin/docker-entrypoint.py

RUN useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin appuser \
    && chmod +x /usr/local/bin/docker-entrypoint.py \
    && mkdir -p /data && chown -R appuser:appuser /data /app

ENV DB_PATH=/data/router.db \
    DATA_DIR=/data \
    PORT=7860
EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
    CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','7860')+'/health',timeout=3)"

# Starts as root so the entrypoint can hand a root-owned Railway volume mount
# to appuser, then drops to uid 10001 before exec'ing uvicorn.
ENTRYPOINT ["python", "/usr/local/bin/docker-entrypoint.py"]
CMD ["sh","-c","exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-7860} --proxy-headers --forwarded-allow-ips=* --no-access-log --log-level warning"]
