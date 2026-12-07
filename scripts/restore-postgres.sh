#!/usr/bin/env bash
set -euo pipefail

# Verified PostgreSQL restore script for ServerHub.
# Verifies non-symlink dump path, SHA-256 digest, and archive TOC before restore,
# while passing database credentials strictly through libpq environment variables.

usage() {
  cat <<'EOF'
Usage: restore-postgres.sh --file <path/to/serverhub-*.dump> [--yes]

Environment:
  DATABASE_URL     Target PostgreSQL connection URI (or set PGHOST/PGPORT/PGUSER/PGDATABASE)
  CONFIRM_RESTORE  Set to "true" to bypass interactive safety gate (--yes also sets this)
EOF
}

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

DUMP_FILE=""
AUTO_CONFIRM="${CONFIRM_RESTORE:-false}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --file)
      DUMP_FILE="${2:-}"
      shift 2
      ;;
    --yes)
      AUTO_CONFIRM="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "${DUMP_FILE}" || ! -f "${DUMP_FILE}" || -L "${DUMP_FILE}" ]]; then
  echo "ERROR: Dump file must exist as a regular non-symlink file: ${DUMP_FILE}" >&2
  exit 1
fi

for bin in pg_restore psql; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: ${bin} is required on PATH" >&2
    exit 1
  fi
done

CHECKSUM_FILE="${DUMP_FILE}.sha256"
if [[ -f "${CHECKSUM_FILE}" && ! -L "${CHECKSUM_FILE}" ]]; then
  echo "[restore] Verifying SHA-256 checksum from ${CHECKSUM_FILE}..."
  DUMP_DIR="$(dirname "${DUMP_FILE}")"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${DUMP_DIR}" && sha256sum -c "$(basename "${CHECKSUM_FILE}")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "${DUMP_DIR}" && shasum -a 256 -c "$(basename "${CHECKSUM_FILE}")")
  else
    echo "ERROR: sha256sum or shasum is required to verify checksum" >&2
    exit 1
  fi
else
  echo "ERROR: Valid checksum file ${CHECKSUM_FILE} is required for verified restore." >&2
  exit 1
fi

echo "[restore] Checking archive integrity with pg_restore --list..."
pg_restore --list "${DUMP_FILE}" >/dev/null

if [[ "${AUTO_CONFIRM}" != "true" ]]; then
  echo "Refusing destructive restore without --yes or CONFIRM_RESTORE=true." >&2
  exit 1
fi

if [[ -n "${DATABASE_URL:-}" ]]; then
  parse_database_url_into_pg_env "${DATABASE_URL}"
  unset DATABASE_URL
else
  export PGHOST="${PGHOST:-localhost}"
  export PGPORT="${PGPORT:-5432}"
  export PGUSER="${PGUSER:-serverhub}"
  export PGDATABASE="${PGDATABASE:-serverhub}"
fi

echo "[restore] Restoring ${DUMP_FILE} into ${PGDATABASE}@${PGHOST}:${PGPORT:-5432}..."
pg_restore \
  --clean \
  --if-exists \
  --no-owner \
  --no-privileges \
  --single-transaction \
  --exit-on-error \
  --dbname="${PGDATABASE}" \
  "${DUMP_FILE}"

echo "[restore] Running post-restore verification queries..."
psql -v ON_ERROR_STOP=1 -c "
  SELECT
    (SELECT COUNT(*) FROM tenants) AS tenants,
    (SELECT COUNT(*) FROM users) AS users,
    (SELECT COUNT(*) FROM servers) AS servers,
    (SELECT COUNT(*) FROM pg_policies WHERE schemaname = 'public') AS rls_policies;
"

echo "[restore] PostgreSQL restore and verification completed."
