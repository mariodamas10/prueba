#!/bin/sh
set -eu

backend_user="${POSTGRES_BACKEND_USER:-cipherbit_backend}"
ingestor_user="${POSTGRES_INGESTOR_USER:-cipherbit_ingestor}"
backend_password="$(cat /run/secrets/backend_db_password)"
ingestor_password="$(cat /run/secrets/ingestor_db_password)"

if [ -z "${backend_password}" ]; then
    echo "backend_db_password is empty" >&2
    exit 1
fi
if [ -z "${ingestor_password}" ]; then
    echo "ingestor_db_password is empty" >&2
    exit 1
fi

psql \
    --set=ON_ERROR_STOP=1 \
    --set=backend_user="${backend_user}" \
    --set=backend_password="${backend_password}" \
    --set=ingestor_user="${ingestor_user}" \
    --set=ingestor_password="${ingestor_password}" \
    --set=db_name="${POSTGRES_DB}" \
    --username "${POSTGRES_USER}" \
    --dbname "${POSTGRES_DB}" <<-'SQL'
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE :"backend_user"
    LOGIN PASSWORD :'backend_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    CONNECTION LIMIT 30;
CREATE ROLE :"ingestor_user"
    LOGIN PASSWORD :'ingestor_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    CONNECTION LIMIT 5;

GRANT CONNECT ON DATABASE :"db_name" TO :"backend_user", :"ingestor_user";
GRANT USAGE ON SCHEMA public TO :"backend_user", :"ingestor_user";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO :"backend_user", :"ingestor_user";

GRANT INSERT, UPDATE, DELETE ON
    manual_component,
    finding_triage,
    security_control_manual_assessment
TO :"backend_user";

GRANT INSERT ON ai_recommendation, sca_deterministic_assessment TO :"backend_user";

GRANT INSERT, UPDATE ON
    project,
    vulnerability_bundle,
    analysis_execution,
    tool_run,
    artifact,
    product_component,
    component_source_evidence,
    vulnerability,
    sca_finding,
    sast_finding,
    sast_finding_location,
    compliance_finding,
    secret_finding,
    fuzzing_result,
    fuzzing_crash,
    firmware_analysis_result,
    hardening_result
TO :"ingestor_user";

ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO :"backend_user", :"ingestor_user";

ALTER ROLE :"backend_user" IN DATABASE :"db_name" SET statement_timeout = '30s';
ALTER ROLE :"backend_user" IN DATABASE :"db_name" SET lock_timeout = '5s';
ALTER ROLE :"backend_user" IN DATABASE :"db_name"
    SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE :"backend_user" IN DATABASE :"db_name" SET search_path = pg_catalog, public;

ALTER ROLE :"ingestor_user" IN DATABASE :"db_name" SET statement_timeout = '15min';
ALTER ROLE :"ingestor_user" IN DATABASE :"db_name" SET lock_timeout = '10s';
ALTER ROLE :"ingestor_user" IN DATABASE :"db_name"
    SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE :"ingestor_user" IN DATABASE :"db_name" SET search_path = pg_catalog, public;
SQL
