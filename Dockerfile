FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TRAPWIRE_ENV=production \
    TRAPWIRE_LAB_MODE=0 \
    TRAPWIRE_HW=off

WORKDIR /app

# Apply latest Debian security patches and create non-privileged runtime user & group
RUN apt-get update && \
    apt-get dist-upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 trapwire && \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin trapwire

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && \
    python -m pip uninstall -y pip setuptools wheel && \
    rm -rf /usr/local/lib/python3.*/ensurepip /root/.cache /tmp/*

COPY --chown=trapwire:trapwire app/ ./app/
COPY --chown=trapwire:trapwire templates/ ./templates/
COPY --chown=trapwire:trapwire static/ ./static/
COPY --chown=trapwire:trapwire run_servers.py trapwire_mysql_schema.sql ./

RUN mkdir -p /app/dpb_storage /app/submitted_reports && \
    chown -R trapwire:trapwire /app/dpb_storage /app/submitted_reports && \
    chmod 750 /app/dpb_storage /app/submitted_reports

USER trapwire

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=3).status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
