FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Shared volume: API writes per-segment snapshots, DNS reads/polls them.
RUN mkdir -p /data && chmod 0777 /data

EXPOSE 8080 53/udp

# Default command is overridden per service in docker-compose.yml.
CMD ["python", "-m", "app.run_api"]
