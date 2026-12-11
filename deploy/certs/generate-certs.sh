#!/bin/sh
#
# Generate the project's private certificate authority and the server
# certificates used by Nginx and PostgreSQL.
#
# Usage:
#   sh deploy/certs/generate-certs.sh
#
# On Windows without OpenSSL the script delegates to the `certs` compose
# service, which runs the exact same commands inside a container:
#   docker compose --profile tools run --rm certs
#
# Outputs (never committed — see .gitignore):
#   ca.crt  ca.key       private CA; install ca.crt in your trust store
#   server.crt server.key  HTTPS certificate for teamdynamics.local/localhost
#   db.crt  db.key       PostgreSQL server certificate for host `db`
#
# Certificates are valid for 825 days. Regenerating them invalidates the
# trust store entry, so re-import ca.crt afterwards.

set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$DIR/../.." && pwd)

if ! command -v openssl >/dev/null 2>&1; then
    if [ -f "$REPO_ROOT/docker-compose.yml" ] && command -v docker >/dev/null 2>&1; then
        echo "openssl not found on PATH; running generation inside a container."
        cd "$REPO_ROOT"
        exec docker compose --profile tools run --rm certs
    fi
    echo "error: openssl is required. Install OpenSSL or Docker." >&2
    exit 1
fi

cd "$DIR"

if [ -f ca.key ] && [ -f server.crt ] && [ -f db.crt ]; then
    echo "Certificates already exist in $DIR."
    echo "Delete them first if you really want to regenerate (this breaks trust)."
    exit 0
fi

echo "==> Private CA"
openssl req -x509 -new -nodes -newkey rsa:4096 \
    -keyout ca.key \
    -out ca.crt \
    -days 3650 \
    -subj "/C=XX/ST=Local/L=Local/O=TeamDynamics/OU=DevSecOps/CN=TeamDynamics Local CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "==> Nginx HTTPS certificate"
openssl req -new -nodes -newkey rsa:2048 \
    -keyout server.key \
    -out server.csr \
    -subj "/C=XX/ST=Local/L=Local/O=TeamDynamics/OU=DevSecOps/CN=teamdynamics.local"

cat > server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:teamdynamics.local,DNS:localhost,IP:127.0.0.1,IP:::1
EOF

openssl x509 -req -in server.csr \
    -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt \
    -days 825 \
    -sha256 \
    -extfile server.ext

echo "==> PostgreSQL certificate (host name: db)"
openssl req -new -nodes -newkey rsa:2048 \
    -keyout db.key \
    -out db.csr \
    -subj "/C=XX/ST=Local/L=Local/O=TeamDynamics/OU=DevSecOps/CN=db"

cat > db.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:db,DNS:localhost
EOF

openssl x509 -req -in db.csr \
    -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out db.crt \
    -days 825 \
    -sha256 \
    -extfile db.ext

rm -f server.csr db.csr server.ext db.ext ca.srl

chmod 600 ca.key server.key db.key
chmod 644 ca.crt server.crt db.crt

echo
echo "Done. Files in $DIR:"
ls -1 ca.crt ca.key server.crt server.key db.crt db.key
echo
echo "Import ca.crt into your browser/OS trust store to avoid warnings."
