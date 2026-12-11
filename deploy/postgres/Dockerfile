# syntax=docker/dockerfile:1.7
#
# PostgreSQL image with TLS material baked in.
#
# Bind-mounting private keys into the official image is unreliable: the server
# refuses to start when the key is group/world readable, and Docker Desktop
# bind mounts on Windows do not preserve ownership. Copying the key at build
# time lets us set the exact ownership and 0600 mode the server requires.
#
# Generate the certificates first:
#   bash deploy/certs/generate-certs.sh
#
# Build context is the repository root:
#   docker build -f deploy/postgres/Dockerfile -t teamdynamics-db .

FROM postgres:16-alpine

COPY deploy/certs/db.crt /var/lib/postgresql/server.crt
COPY deploy/certs/db.key /var/lib/postgresql/server.key
COPY deploy/certs/ca.crt /var/lib/postgresql/root.crt

RUN chown postgres:postgres \
        /var/lib/postgresql/server.crt \
        /var/lib/postgresql/server.key \
        /var/lib/postgresql/root.crt \
    && chmod 600 /var/lib/postgresql/server.key \
    && chmod 644 /var/lib/postgresql/server.crt /var/lib/postgresql/root.crt

COPY deploy/postgres/pg_hba.conf /etc/postgresql/pg_hba.conf
RUN chmod 644 /etc/postgresql/pg_hba.conf

# The role-creation script is baked in rather than bind-mounted so that a
# Windows checkout cannot hand the entrypoint a CRLF file. It still only runs
# on an empty data directory.
COPY deploy/postgres/init/ /docker-entrypoint-initdb.d/
RUN sed -i 's/\r$//' /docker-entrypoint-initdb.d/*.sh \
    && chmod 755 /docker-entrypoint-initdb.d/*.sh
