FROM python:3.12-alpine

RUN apk add --no-cache docker-cli

ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY templates/ templates/
COPY static/ static/

EXPOSE 5000
# One worker on purpose: the node CPU% delta cache lives in process memory.
# Threads cover concurrency (both clusters' polls + actions in flight). gunicorn
# also handles SIGTERM, so Swarm stops/redeploys don't sit out the 10s kill timeout.
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--timeout", "150", "--bind", "0.0.0.0:5000", "--access-logfile", "-", "app:app"]
