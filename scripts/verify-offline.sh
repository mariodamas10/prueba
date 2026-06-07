#!/usr/bin/env bash
# Propósito: verificar que los artefactos mínimos existen antes de compilar en modo air-gap.
# Entradas: REGISTRY, PIP_INDEX_URL y NPM_REGISTRY pueden sobrescribirse por entorno.
# Salidas: muestra estado por dependencia y devuelve 0 solo si todas las comprobaciones pasan.
# Efectos laterales: no modifica ficheros ni registros; solo consulta servicios locales.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
PIP_INDEX="${PIP_INDEX_URL:-http://pypi.internal/simple/}"
NPM_REGISTRY="${NPM_REGISTRY:-http://npm.internal/}"

FAILED=0

check() {
  # Ejecuta una comprobación aislada y acumula fallo sin abortar el resto del informe.
  local label="$1"
  local cmd="$2"
  if eval "${cmd}" &>/dev/null; then
    echo "[OK]      ${label}"
  else
    echo "[MISSING] ${label}"
    FAILED=1
  fi
}

echo "=== CipherBit offline pre-flight check ==="
echo ""

echo "-- Docker images in internal registry --"
check "python:3.11-slim"  "docker manifest inspect ${REGISTRY}/python:3.11-slim"
check "node:20-alpine"    "docker manifest inspect ${REGISTRY}/node:20-alpine"
check "nginx:alpine"      "docker manifest inspect ${REGISTRY}/nginx:alpine"
check "postgres:16-alpine" "docker manifest inspect ${REGISTRY}/postgres:16-alpine"

echo ""
echo "-- Internal PyPI mirror reachable --"
check "PyPI mirror (${PIP_INDEX})" "curl -sf --max-time 5 '${PIP_INDEX}'"

echo ""
echo "-- Internal npm mirror reachable --"
check "npm mirror (${NPM_REGISTRY})" "curl -sf --max-time 5 '${NPM_REGISTRY}'"

echo ""
echo "-- Lockfiles present --"
check "ingestor/requirements.txt.lock" "[[ -s ingestor/requirements.txt.lock ]]"
check "backend/requirements.txt.lock"  "[[ -s backend/requirements.txt.lock ]]"
check "frontend/package-lock.json"     "[[ -s frontend/package-lock.json ]]"

echo ""
if [[ "${FAILED}" -eq 0 ]]; then
  echo "All checks passed. Safe to run the offline build."
  exit 0
else
  echo "One or more checks FAILED. Resolve missing artifacts before building."
  exit 1
fi
