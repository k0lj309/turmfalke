# CTI Workbench: server (homelab) image. See README, "Homelab (Docker + Tailscale)".
FROM python:3.12-slim

# curl: fallback for sites that block Python's TLS fingerprint (e.g. cisa.gov)
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.11.7 /uv /usr/local/bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

# dependencies first (cached), then the app itself
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

RUN useradd --uid 1000 --create-home ctiwb && mkdir -p /data && chown ctiwb:ctiwb /data
USER ctiwb

ENV PATH="/app/.venv/bin:$PATH" \
    CTIWB_SERVER=1 \
    CTIWB_HOST=0.0.0.0 \
    CTIWB_PORT=8765 \
    PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8765
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s \
  CMD curl -fsS "http://127.0.0.1:${CTIWB_PORT}/healthz" || exit 1
CMD ["sh", "-c", "exec cti-workbench --no-browser --db /data/workbench.db"]
