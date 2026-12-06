FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY wsgi.py .
COPY ipam/ ipam/
COPY migrations/ migrations/
COPY entrypoint.sh .

ENV FLASK_APP=wsgi.py \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Europe/Zagreb     HOME=/tmp
# HOME: uid 10001 has none, and gunicorn's control socket goes in $HOME/.gunicorn
USER 10001
EXPOSE 8000
CMD ["sh", "/app/entrypoint.sh"]
