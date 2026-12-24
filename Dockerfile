FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    JOCHONA_MODE=staging JOCHONA_STORE=pocketbase \
    JOCHONA_VAULT_DB=/state/owner-index.sqlite
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
 && groupadd --gid 10001 celebration \
 && useradd -M --uid 10001 --gid 10001 --shell /usr/sbin/nologin celebration \
 && install -d -m 0700 -o 10001 -g 10001 /state
COPY app.py server.py storage.py password.py VERSION OFL.txt ./
COPY public/index.html ./public/index.html
USER 10001:10001
EXPOSE 4285
HEALTHCHECK --interval=20s --timeout=4s --start-period=30s --retries=3 CMD ["python","-c","import http.client; c=http.client.HTTPConnection('127.0.0.1',4285,timeout=3); c.request('GET','/healthz'); raise SystemExit(c.getresponse().status!=200)"]
CMD ["python","app.py"]
