# syntax=docker/dockerfile:1.7
FROM python:3.15-slim AS builder

WORKDIR /build
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY pyproject.toml README.md* ./
COPY src ./src
RUN python -m pip install --upgrade pip wheel && \
    python -m pip wheel --wheel-dir /wheels .

FROM python:3.15-slim AS runtime

RUN groupadd --system --gid 10001 aisip && \
    useradd --system --uid 10001 --gid aisip --create-home --shell /usr/sbin/nologin aisip

WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AISIP_ENV=production \
    AISIP_HOST=0.0.0.0 \
    AISIP_PORT=8080

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

USER aisip:aisip
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)" || exit 1

CMD ["python", "-m", "aisip"]
