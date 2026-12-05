FROM python:3.13-slim

RUN apt-get update \n && apt-get install -y --no-install-recommends postgresql-client \n && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY wsgi.py .
COPY certs/ certs/
COPY migrations/ migrations/
COPY entrypoint.sh .

ENV FLASK_APP=wsgi.py \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Europe/Zagreb
USER 10001
EXPOSE 8000
CMD ["sh", "/app/entrypoint.sh"]
