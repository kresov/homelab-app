#!/bin/sh
# Wait for Postgres, apply migrations, then serve. gunicorn runs as PID-1's exec so SIGTERM works.
set -e
i=0
until flask db upgrade; do
  i=$((i + 1))
  if [ "$i" -ge 30 ]; then
    echo "database not ready after 30 tries, giving up" >&2
    exit 1
  fi
  echo "database not ready, retry $i/30" >&2
  sleep 2
done
exec gunicorn --bind 0.0.0.0:8000 --workers 2 --threads 4 --access-logfile - wsgi:app
