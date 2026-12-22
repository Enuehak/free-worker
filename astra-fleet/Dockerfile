# astra-fleet worker (Python 3.12 stdlib only) for PaaS free tiers (Railway / Render).
# The worker is HTTPS pull-only: it opens no inbound jobs; serve.py only adds a
# read-only /health endpoint required by PaaS web-service health checks.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY worker_agent.py serve.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

EXPOSE 8080

CMD ["./entrypoint.sh"]
