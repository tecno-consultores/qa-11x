#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Suite real de validación Compose (config en los 13 manifiestos + boot/healthcheck real
#            PG17 + KeyDB + rls_hardening.sql + example/backend/frontend/Karate UI/Playwright+Axe).

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

echo "🐳 [Compose Real 1/3] Validando sintaxis e interpolación real con 'docker compose config -q'..."
compose_count=0
while IFS= read -r compose_file; do
  [ -n "${compose_file}" ] || continue
  docker compose -f "${compose_file}" config -q
  echo "  ✔ ${compose_file}"
  compose_count=$((compose_count + 1))
done < <(find . -maxdepth 4 -name "docker-compose*.yml" -not -path "*/.git/*" -not -path "*/node_modules/*" | sort)

if [ "${compose_count}" -lt 18 ]; then
  echo "❌ Se esperaban >= 18 manifiestos docker-compose*.yml, encontrados: ${compose_count}" >&2
  exit 1
fi
echo "✔ [Compose Real 1/3] ${compose_count} manifiestos validados con docker compose config -q."

echo "🐘 [Compose Real 2/3] Arrancando PG17 + KeyDB (read_only + cap_drop ALL + --dir /tmp) y ejecutando rls_hardening.sql..."
PG_PROJ="qa11x_real_pg_$$"
cleanup_pg() {
  docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup_pg EXIT

docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" up -d --wait --wait-timeout 60 postgres keydb
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T keydb keydb-cli ping | grep -q PONG
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T postgres \
  psql -U qa_user -d qa_db -v ON_ERROR_STOP=1 <"${REPO_ROOT}/vibe-rescue/templates/rls_hardening.sql" >/dev/null
cleanup_pg
trap - EXIT
echo "✔ [Compose Real 2/3] PG17 + KeyDB healthcheck y vibe-rescue/templates/rls_hardening.sql verificados."

echo "🌐 [Compose Real 3/3] Verificando mcp-server/example/ (frontend lint/unit/build + live uvicorn/Vite proxy + Karate UI BDD + Playwright/Axe)..."
EX_DIR="${REPO_ROOT}/mcp-server/example"
EX_PROJ="qa11x_real_ex_$$"
NODE_IMG="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4}"
PW_IMG="${QA_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.52.0-noble@sha256:a021500a801bab0611049217ffad6b9697d827205c15babb86a53bc1a61c02d5}"

cleanup_ex() {
  docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" -f "${EX_DIR}/docker-compose.qa.yml" --profile "*" down -v --remove-orphans >/dev/null 2>&1 ||
    docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" -f "${EX_DIR}/docker-compose.qa.yml" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${EX_DIR}/frontend/node_modules" "${EX_DIR}/frontend/dist" "${EX_DIR}/frontend/test-results" "${EX_DIR}/frontend/coverage" 2>/dev/null || true
}
trap cleanup_ex EXIT

docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store \
  -e pnpm_config_manage_package_manager_versions=false \
  -v "${EX_DIR}/frontend:/app:rw" -w /app "${NODE_IMG}" \
  sh -c 'pnpm install --frozen-lockfile --prefer-offline --silent && pnpm run lint && pnpm run typecheck && pnpm run test:unit && pnpm run build'

# Live Playwright + Axe WCAG 2.1 AA on example/frontend
docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true --ipc=host \
  -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "${EX_DIR}/frontend:/app:rw" -w /app "${PW_IMG}" \
  npx playwright test

# Live Compose stack (qa-backend uvicorn + qa-frontend Vite preview proxy + OSHP) + Karate UI BDD
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" \
  -f "${EX_DIR}/docker-compose.qa.yml" up -d --wait --wait-timeout 90 qa-backend qa-frontend
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" \
  -f "${EX_DIR}/docker-compose.qa.yml" run --rm -T karate-ui mvn -B -o clean test

cleanup_ex
trap - EXIT
echo "✅ [Compose Real] ${compose_count} manifiestos + PG17/KeyDB/RLS + example/frontend (Vitest/Playwright+Axe/Karate UI) certificados."
