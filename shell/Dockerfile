FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY wsgi.py apps.yml ./
COPY homelab_shell/ homelab_shell/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    TZ=Europe/Zagreb
USER 10001
EXPOSE 8000
# one worker, so the launcher has one status checker thread (homelab_shell/launcher.py); threads serve the requests
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "8", "wsgi:app"]
