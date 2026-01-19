FROM python:3.11-slim

WORKDIR /app

COPY services/backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/backend/app /app/app
COPY web /app/web
COPY detections /app/detections
COPY data/samples /app/data/samples

ENV LOG_ROOT=/app/data
ENV RULES_PATH=/app/detections/rules.yml

EXPOSE 8000

CMD ["python", "/app/app/main.py"]
