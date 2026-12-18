FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    MOSVM_DATA=/data \
    MOSVM_HOST=0.0.0.0 \
    MOSVM_PORT=8080 \
    MOSVM_HTTPS_PORT=8443 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir \
      "paramiko>=3.4,<5" \
      "cryptography>=43,<46" \
      "argon2-cffi>=23,<26" \
 && useradd --uid 10001 --create-home mosvm \
 && mkdir -p /data && chown mosvm:mosvm /data

WORKDIR /app
COPY app.py /app/app.py
COPY index.html /app/index.html
COPY icon.png /app/icon.png
COPY favicon.png /app/favicon.png
COPY icon-192.png /app/icon-192.png
COPY icon-512.png /app/icon-512.png
COPY icon-maskable-512.png /app/icon-maskable-512.png
COPY apple-touch-icon.png /app/apple-touch-icon.png
RUN chmod 644 /app/app.py /app/index.html /app/icon.png /app/favicon.png /app/icon-192.png /app/icon-512.png /app/icon-maskable-512.png /app/apple-touch-icon.png

USER mosvm
VOLUME ["/data"]
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"
CMD ["python3", "/app/app.py"]
