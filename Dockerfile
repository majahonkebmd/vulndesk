FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    groupadd --system vulndesk && useradd --system --gid vulndesk vulndesk
COPY --chown=vulndesk:vulndesk app/ ./app/
COPY --chown=vulndesk:vulndesk scripts/ ./scripts/
COPY --chown=vulndesk:vulndesk tests/ ./tests/
COPY --chown=vulndesk:vulndesk db/ ./db/
COPY --chown=vulndesk:vulndesk benchmarks/ ./benchmarks/
COPY --chown=vulndesk:vulndesk docs/schema_contract.json ./docs/schema_contract.json
USER vulndesk

EXPOSE 8000
CMD ["python", "-m", "flask", "--app", "app:create_app", "run", "--host=0.0.0.0", "--port=8000"]
