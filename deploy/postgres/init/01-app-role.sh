#!/bin/sh
# Create the least-privilege application role.
#
# The application never connects as the PostgreSQL superuser. This runs once,
# on an empty data directory, before the API starts.
set -eu

: "${TD_DB_USER:?TD_DB_USER must be set}"
: "${TD_DB_PASSWORD:?TD_DB_PASSWORD must be set}"
: "${POSTGRES_DB:?POSTGRES_DB must be set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${TD_DB_USER}') THEN
            CREATE ROLE "${TD_DB_USER}" LOGIN PASSWORD '${TD_DB_PASSWORD}';
        END IF;
    END
    \$\$;

    -- The application runs its own schema migrations, so it needs CREATE on
    -- the schema, but it is not a superuser and cannot create databases or
    -- roles.
    GRANT CONNECT ON DATABASE "${POSTGRES_DB}" TO "${TD_DB_USER}";
    GRANT USAGE, CREATE ON SCHEMA public TO "${TD_DB_USER}";

    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "${TD_DB_USER}";
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${TD_DB_USER}";

    ALTER DEFAULT PRIVILEGES IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "${TD_DB_USER}";
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
        GRANT USAGE, SELECT ON SEQUENCES TO "${TD_DB_USER}";
EOSQL

echo "Application role ${TD_DB_USER} is ready."
