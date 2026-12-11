#!/usr/bin/env bash
# Deployment script executed on VM2 by SSM Run Command (AWS-RunShellScript).
#
# Two arguments are appended by the workflow:
#   main <image-tag> <image-owner>
#
# Contract:
#   /opt/teamdynamics/.env                 real secrets, mode 0600, contains
#                                          IMAGE_OWNER and IMAGE_TAG lines
#   /opt/teamdynamics/docker-compose.prod.yml
#   /opt/teamdynamics/nginx/conf.d/        nginx site config
#   /opt/teamdynamics/tls/                 fullchain.pem, privkey.pem, ca.crt
#
# The script never prints the environment file, never reads a secret out of it,
# and restores the previous IMAGE_TAG if the pull, the start or the health gate
# fails. It is idempotent: deploying the same tag twice is a no-op.

set -Eeuo pipefail

readonly ROOT=/opt/teamdynamics
readonly COMPOSE_FILE="${ROOT}/docker-compose.prod.yml"
readonly ENV_FILE="${ROOT}/.env"
readonly ENV_BACKUP="${ROOT}/.env.bak"
readonly HEALTH_URL="https://127.0.0.1/healthz"
readonly HEALTH_TIMEOUT_SECONDS=150

log() {
  printf '%s %s\n' "$(date -Is)" "$*"
}

fail() {
  log "ERROR: $*"
  exit 1
}

wait_for_health() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT_SECONDS))

  while (( SECONDS < deadline )); do
    # -k: the certificate is issued for the public name, not for 127.0.0.1.
    if curl -fsSk --max-time 5 "${HEALTH_URL}" >/dev/null 2>&1; then
      log "health gate passed"
      return 0
    fi
    sleep 5
  done

  return 1
}

restore_previous_tag() {
  if [[ -f "${ENV_BACKUP}" ]]; then
    cp -a "${ENV_BACKUP}" "${ENV_FILE}"
    log "restored ${ENV_FILE} from ${ENV_BACKUP}"
  fi
}

rollback() {
  local reason="$1"

  log "rolling back: ${reason}"
  restore_previous_tag

  if ! docker compose -f "${COMPOSE_FILE}" up -d --remove-orphans; then
    log "WARNING: rollback start failed; the previous stack may still be running"
  fi

  fail "${reason}"
}

main() {
  local image_tag="${1:-}"
  local image_owner="${2:-}"

  [[ -n "${image_tag}" ]] || fail "usage: main <image-tag> <image-owner>"
  [[ "${image_tag}" =~ ^sha-[0-9a-f]{7,40}$ ]] || fail "invalid image tag: ${image_tag}"
  [[ "${image_owner}" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || fail "invalid image owner: ${image_owner}"

  [[ -f "${COMPOSE_FILE}" ]] || fail "missing ${COMPOSE_FILE}"
  [[ -f "${ENV_FILE}" ]] || fail "missing ${ENV_FILE}"

  log "deploying ${image_tag} from ghcr.io/${image_owner} on $(hostname -f)"

  cp -a "${ENV_FILE}" "${ENV_BACKUP}"
  chmod 0600 "${ENV_BACKUP}"

  sed -i \
    -e "s|^IMAGE_OWNER=.*|IMAGE_OWNER=${image_owner}|" \
    -e "s|^IMAGE_TAG=.*|IMAGE_TAG=${image_tag}|" \
    "${ENV_FILE}"

  if ! grep -qx "IMAGE_TAG=${image_tag}" "${ENV_FILE}"; then
    restore_previous_tag
    fail "could not pin IMAGE_TAG in ${ENV_FILE}"
  fi

  cd "${ROOT}"

  log "pulling images"
  if ! docker compose -f "${COMPOSE_FILE}" pull --quiet; then
    restore_previous_tag
    fail "image pull failed; previous tag restored and nothing was restarted"
  fi

  log "starting the stack"
  if ! docker compose -f "${COMPOSE_FILE}" up -d --remove-orphans; then
    rollback "docker compose up failed"
  fi

  if ! wait_for_health; then
    rollback "health gate failed after ${HEALTH_TIMEOUT_SECONDS}s"
  fi

  docker image prune -f --filter "until=168h" >/dev/null 2>&1 || true

  log "deployment of ${image_tag} complete"
}

if [[ "${BASH_SOURCE[0]:-}" == "$0" ]]; then
  main "$@"
fi
