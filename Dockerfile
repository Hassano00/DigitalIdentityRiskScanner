FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCANNER_DB=/data/scans.db \
    PORT=5000

WORKDIR /app

RUN groupadd --system scanner \
    && useradd --system --gid scanner --home-dir /app --shell /usr/sbin/nologin scanner

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=scanner:scanner . .
RUN mkdir -p /data && chown -R scanner:scanner /data /app

USER scanner

EXPOSE 5000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT', '5000'), timeout=4)" || exit 1

# Waitress reads the port from the shell; keep the server bound to all
# interfaces inside the container (compose publishes it on the host).
CMD ["sh", "-c", "exec waitress-serve --host=0.0.0.0 --port=${PORT:-5000} --threads=8 app:app"]
