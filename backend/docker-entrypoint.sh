#!/bin/sh
# Runtime entrypoint for the API container.
#
# Kept as a script rather than a long multi-line CMD so that the command is
# readable, testable, and not subject to Dockerfile line-continuation quirks.
set -eu

exec gunicorn main:app \
    -w "${WEB_CONCURRENCY:-1}" \
    -k uvicorn.workers.UvicornWorker \
    --bind "0.0.0.0:${PORT:-8000}" \
    --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-127.0.0.1}" \
    --timeout 120 \
    --graceful-timeout 30 \
    --access-logfile - \
    --error-logfile -
