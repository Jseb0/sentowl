FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --home-dir /home/owl --create-home owl && mkdir /data && chown owl /data && chmod 700 /data
WORKDIR /srv
COPY hosted/requirements.txt hosted/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r hosted/requirements.txt
COPY sentowl sentowl
COPY hosted hosted
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER owl
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=8)"]
# One worker on purpose: it runs the checks as well as the pages, and two would do everything twice.
CMD ["gunicorn", "--workers", "1", "--threads", "24", "--timeout", "120", "--bind", "0.0.0.0:8000", "--worker-tmp-dir", "/dev/shm", "hosted.app:create_app()"]
