# syntax=docker/dockerfile:1.7
#
# TeamDynamics backend image.
#
# Build context is the repository root:
#   docker build -f backend/Dockerfile -t teamdynamics-api .
#
# Hardening notes:
#   * Multi-stage build: compilers and libpq headers never reach the runtime image.
#   * Runs as an unprivileged user (UID/GID 10001); no shell-less surface change
#     to application code.
#   * Healthcheck hits /healthz, which never discloses internals.

# ── Stage 1: build the virtualenv ──────────────────────────────────────
FROM python:3.13-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install -r requirements.txt

# ── Stage 2: runtime ───────────────────────────────────────────────────
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PORT=8000

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq5 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --home-dir /app --shell /usr/sbin/nologin app

# The runtime never installs anything: the virtualenv is the only Python
# environment on PATH. The interpreter's own pip/setuptools/wheel are dead
# weight, and Trivy flags pip's vendored copies of setuptools and wheel
# (CVE-2025-47273, CVE-2026-24049, CVE-2026-23949). Removing the unused
# tooling from the base layer removes that entire class of finding.
RUN rm -rf /usr/local/lib/python3.11/site-packages/pip \
           /usr/local/lib/python3.11/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.11/site-packages/setuptools \
           /usr/local/lib/python3.11/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.11/site-packages/wheel \
           /usr/local/lib/python3.11/site-packages/wheel-*.dist-info \
           /usr/local/lib/python3.11/site-packages/pkg_resources \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.11

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv

# pip is only needed to build the environment. Its vendored pkg_resources
# still advertises setuptools 70.3.0 (CVE-2025-47273) in pip/_vendor/vendor.txt,
# and the service never installs anything at runtime.
RUN rm -rf /opt/venv/lib/python3.11/site-packages/pip \
           /opt/venv/lib/python3.11/site-packages/pip-*.dist-info \
           /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.11

# Application source only. Tests, caches and secrets are excluded by
# .dockerignore and are not needed at runtime.
COPY --chown=app:app backend/ /app/

# Belt and braces: a Windows checkout with CRLF would otherwise make sh fail
# on the first line of the entrypoint with "set: Illegal option -".
RUN sed -i 's/\r$//' /app/docker-entrypoint.sh

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/healthz" || exit 1

# One worker by default: the simulation engine keeps process-local state and
# the scheduler must not run twice unless Redis is configured.
# FORWARDED_ALLOW_IPS keeps rate limiting keyed on the real client address
# when running behind Nginx. The command itself lives in docker-entrypoint.sh.
CMD ["sh", "docker-entrypoint.sh"]
