# Multi-stage non-root backend image (amd64 / arm64 compatible)
FROM python:3.12-slim-bookworm AS builder

WORKDIR /build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libmagic-dev && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt ./
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 ctfforge && useradd --uid 10001 --gid ctfforge --create-home --shell /usr/sbin/nologin ctfforge
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bubblewrap libmagic1 libpq5 file binutils libimage-exiftool-perl binwalk p7zip-full tshark \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/* && rm -rf /wheels

WORKDIR /app
COPY --chown=ctfforge:ctfforge backend/ /app/
RUN mkdir -p /var/lib/ctfforge/blobs /var/lib/ctfforge/work && chown -R ctfforge:ctfforge /var/lib/ctfforge

USER ctfforge
EXPOSE 8080
CMD ["uvicorn", "app.main:get_asgi_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
