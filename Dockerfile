FROM python:3.12-slim AS builder

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir . \
    && /opt/venv/bin/python -m scam_guard.core.detection.train_ml --output /build/src/scam_guard/core/detection/model.joblib \
    && /opt/venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation .


FROM python:3.12-slim AS runtime

WORKDIR /app

RUN groupadd --system scamguard \
    && useradd --system --gid scamguard --home-dir /app --shell /usr/sbin/nologin scamguard

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /build/src/scam_guard/core/detection/model.joblib /app/src/scam_guard/core/detection/model.joblib

RUN mkdir -p /app/data \
    && chown -R scamguard:scamguard /app

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

USER scamguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')"]

CMD ["python", "-m", "scam_guard.main"]
