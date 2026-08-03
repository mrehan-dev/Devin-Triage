FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    TRIAGE_DB_PATH=/app/data/triage.db

WORKDIR /app

# git is needed to record the scanned commit sha; bandit is installed via requirements.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY schemas ./schemas
COPY playbooks ./playbooks
COPY fixtures ./fixtures

RUN mkdir -p /app/data /app/reports \
    && useradd --create-home --uid 10001 triage \
    && chown -R triage:triage /app
USER triage

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')"

# Defaults to simulate mode, so `docker run` is safe without any credentials.
ENV TRIAGE_MODE=simulate
CMD ["python", "-m", "triage", "serve", "--host", "0.0.0.0", "--port", "8000"]
