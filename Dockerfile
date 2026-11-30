# syntax=docker/dockerfile:1

# ---- Stage 1: build the TypeScript dashboard ---------------------------------------------
FROM node:22-alpine AS dashboard
WORKDIR /src
# The dashboard imports the shared FR/EN catalogs from the backend at build time.
COPY backend/supply_shield/locales backend/supply_shield/locales
COPY dashboard/package.json dashboard/package-lock.json dashboard/
RUN cd dashboard && npm ci --no-audit --no-fund
COPY dashboard dashboard
RUN cd dashboard && npm run build

# ---- Stage 2: Python runtime (API + CLI + built dashboard) -------------------------------
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

COPY backend/supply_shield backend/supply_shield
COPY --from=dashboard /src/dashboard/dist dashboard/dist

# /data holds the project settings (supply-shield.json, incl. the FR/EN language) and,
# when no MySQL server is configured, the SQLite fallback database.
RUN useradd --system --uid 10001 --home-dir /data shield \
 && mkdir -p /data && chown shield /data
COPY --chown=shield supply-shield.json /data/supply-shield.json

USER shield
WORKDIR /app/backend
ENV HOME=/data \
    SUPPLY_SHIELD_CONFIG=/data/supply-shield.json

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"

ENTRYPOINT ["python", "-m", "supply_shield"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
