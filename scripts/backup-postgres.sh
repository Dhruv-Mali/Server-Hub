#!/usr/bin/env bash
set -euo pipefail

# Production PostgreSQL backup script for ServerHub.
# Extracts connection parameters to libpq environment variables (avoiding
# credential exposure in /proc/*/cmdline), writes compressed custom dumps
# with SHA-256 digests, validates archive TOC, and supports ephemeral restore testing.

BACKUP_DIR="${BACKUP_DIR:-/var/backups/serverhub}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
PREFIX="${BACKUP_PREFIX:-serverhub}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP_FILE="${BACKUP_DIR}/${PREFIX}-${TIMESTAMP}.dump"
CHECKSUM_FILE="${DUMP_FILE}.sha256"
VERIFY_TEMP_DB="${VERIFY_TEMP_DB:-false}"

if ! [[ "${RETENTION_DAYS}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: RETENTION_DAYS must be a non-negative integer" >&2
  exit 1
fi

for bin in pg_dump pg_restore; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: ${bin} is required on PATH" >&2
    exit 1
  fi
done

parse_database_url_into_pg_env() {
  local uri="$1"
  local rest="${uri#*://}"
  local query=""
  if [[ "${rest}" == *"?"* ]]; then
    query="${rest#*\?}"
    rest="${rest%%\?*}"
  fi
  local authority="${rest%%/*}"
  local db="${rest#*/}"
  if [[ "${authority}" == *"@"* ]]; then
    local userinfo="${authority%@*}"
    local hostport="${authority#*@}"
    export PGUSER="${userinfo%%:*}"
    if [[ "${userinfo}" == *":"* ]]; then
      export PGPASSWORD="${userinfo#*:}"
    fi
    authority="${hostport}"
  fi
  export PGHOST="${authority%%:*}"
  if [[ "${authority}" == *":"* ]]; then
    export PGPORT="${authority#*:}"
  fi
  export PGDATABASE="${db:-serverhub}"
  if [[ "${query}" =~ sslmode=([a-z-]+) ]]; then
    export PGSSLMODE="${BASH_REMATCH[1]}"
  fi
}

if [[ -n "${DATABASE_URL:-}" ]]; then
  parse_database_url_into_pg_env "${DATABASE_URL}"
  unset DATABASE_URL
else
  export PGHOST="${PGHOST:-localhost}"
  export PGPORT="${PGPORT:-5432}"
  export PGUSER="${PGUSER:-serverhub}"
  export PGDATABASE="${PGDATABASE:-serverhub}"
fi

mkdir -p "${BACKUP_DIR}"
umask 077

echo "[backup] Dumping PostgreSQL database ${PGDATABASE}@${PGHOST}:${PGPORT:-5432} to ${DUMP_FILE}..."
pg_dump \
  --format=custom \
  --compress=9 \
  --no-owner \
  --no-privileges \
  --file="${DUMP_FILE}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${BACKUP_DIR}" && sha256sum "$(basename "${DUMP_FILE}")" > "$(basename "${CHECKSUM_FILE}")")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${BACKUP_DIR}" && shasum -a 256 "$(basename "${DUMP_FILE}")" > "$(basename "${CHECKSUM_FILE}")")
else
  echo "ERROR: sha256sum or shasum is required" >&2
  exit 1
fi

echo "[backup] Validating archive contents with pg_restore --list..."
pg_restore --list "${DUMP_FILE}" >/dev/null

if [[ "${VERIFY_TEMP_DB}" == "true" ]]; then
  if ! command -v psql >/dev/null 2>&1; then
    echo "ERROR: psql is required when VERIFY_TEMP_DB=true" >&2
    exit 1
  fi
  VERIFY_DB="serverhub_restore_verify_${TIMESTAMP}"
  ORIG_DB="${PGDATABASE}"
  echo "[backup] Verifying restore into ephemeral database ${VERIFY_DB}..."
  PGDATABASE="postgres" psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${VERIFY_DB}\";"
  cleanup_verify_db() {
    PGDATABASE="postgres" psql -c "DROP DATABASE IF EXISTS \"${VERIFY_DB}\" WITH (FORCE);" >/dev/null 2>&1 || true
  }
  trap cleanup_verify_db EXIT

  PGDATABASE="${VERIFY_DB}" pg_restore --no-owner --no-privileges --exit-on-error --dbname="${VERIFY_DB}" "${DUMP_FILE}"
  TENANT_COUNT="$(PGDATABASE="${VERIFY_DB}" psql -tAc "SELECT COUNT(*) FROM tenants;")"
  export PGDATABASE="${ORIG_DB}"
  echo "[backup] Ephemeral restore verified successfully (tenants=${TENANT_COUNT})."
fi

echo "[backup] Pruning backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -maxdepth 1 -type f -name "${PREFIX}-*.dump*" -mtime "+${RETENTION_DAYS}" -delete

echo "[backup] Completed: ${DUMP_FILE}"
echo "[backup] Checksum:  $(cat "${CHECKSUM_FILE}")"
