FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scenarios ./scenarios

RUN useradd --create-home --shell /bin/bash simuser && \
    mkdir -p /app/data && chown -R simuser:simuser /app/data
USER simuser

ENV SIM_HOST=0.0.0.0 \
    SIM_PORT=8000 \
    SIM_DATA_DIR=/app/data \
    SIM_SCENARIOS_DIR=/app/scenarios \
    AWS_CONFIG_FILE=/dev/null \
    AWS_SHARED_CREDENTIALS_FILE=/dev/null

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
