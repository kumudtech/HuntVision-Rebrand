FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMP_THREAD_LIMIT=1 \
    THV_DATA_DIR=/data

WORKDIR /srv/huntvision
COPY pyproject.toml README.md UPSTREAM_NOTICE.md THIRD_PARTY_NOTICES.md ./
COPY app ./app
RUN apt-get update \
    && apt-get install --no-install-recommends -y tesseract-ocr tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir . \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin huntvision \
    && mkdir -p /data \
    && chown huntvision:huntvision /data

USER huntvision
EXPOSE 8017
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8017", "--proxy-headers", "--forwarded-allow-ips", "*"]
