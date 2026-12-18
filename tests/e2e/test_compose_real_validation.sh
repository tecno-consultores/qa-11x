#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Suite real de validación Compose (config en los 18 manifiestos + boot/healthcheck real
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
  if grep -q "/var/run/docker.sock" "${compose_file}"; then
    echo "❌ [M-02] ${compose_file} no debe montar /var/run/docker.sock (aislar en docker-compose.chaos.yml.example)" >&2
    exit 1
  fi
  docker compose -f "${compose_file}" config -q
  echo "  ✔ ${compose_file}"
  compose_count=$((compose_count + 1))
done < <(find . -maxdepth 4 -name "docker-compose*.yml" -not -path "*/.git/*" -not -path "*/node_modules/*" | sort)

if [ "${compose_count}" -lt 18 ]; then
  echo "❌ Se esperaban >= 18 manifiestos docker-compose*.yml, encontrados: ${compose_count}" >&2
  exit 1
fi
for chaos_stack in fastapi node-backend php; do
  docker compose -f "${chaos_stack}/docker-compose.qa.yml" -f "${chaos_stack}/docker-compose.chaos.yml.example" --profile chaos config -q
  echo "  ✔ ${chaos_stack}/docker-compose.chaos.yml.example (overlay --profile chaos)"
done
echo "✔ [Compose Real 1/3] ${compose_count} manifiestos QA (0 docker.sock) + 3 overlays chaos validados con docker compose config -q."

echo "🐘 [Compose Real 2/3] Arrancando PG17 + KeyDB (read_only + cap_drop ALL + --dir /tmp) y ejecutando initdb + rls_hardening.sql + aserciones negativas..."
PG_PROJ="qa11x_real_pg_$$"
INITDB_SQL="${REPO_ROOT}/fastapi/initdb/01-init-rls-role.sql"
INITDB_CREATED=0
cleanup_pg() {
  docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "${INITDB_CREATED}" -eq 1 ]; then
    rm -f "${INITDB_SQL}" 2>/dev/null || true
  fi
}
trap cleanup_pg EXIT

if [ ! -f "${INITDB_SQL}" ]; then
  cp "${REPO_ROOT}/fastapi/initdb/01-init-rls-role.sql.example" "${INITDB_SQL}"
  INITDB_CREATED=1
fi

docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" up -d --wait --wait-timeout 60 postgres keydb
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T keydb keydb-cli ping | grep -q PONG
# KeyDB QA hardening (B-009): CONFIG bloqueado, EVAL habilitado
keydb_cfg_out="$(docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T keydb keydb-cli CONFIG GET save 2>&1 || true)"
if ! printf '%s\n' "${keydb_cfg_out}" | grep -qE "unknown command|ERR"; then
  echo "❌ [KeyDB] CONFIG debe estar deshabilitado en docker-compose.qa.yml (recibido: '${keydb_cfg_out}')" >&2
  exit 1
fi
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T keydb keydb-cli EVAL "return 1" 0 | grep -q '^1$'

# Verificar rol no-root app_runtime_user aprovisionado con NOBYPASSRLS y NOSUPERUSER
role_flags="$(docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T postgres \
  psql -U qa_user -d qa_db -tAc "SELECT rolbypassrls::text || ':' || rolsuper::text FROM pg_catalog.pg_roles WHERE rolname = 'app_runtime_user';")"
if [ "${role_flags}" != "false:false" ]; then
  echo "❌ [PG17 RLS] Se esperaba app_runtime_user rolbypassrls:rolsuper=false:false, recibido: '${role_flags}'" >&2
  exit 1
fi

docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T postgres \
  psql -U qa_user -d qa_db -v ON_ERROR_STOP=1 <"${REPO_ROOT}/vibe-rescue/templates/rls_hardening.sql" >/dev/null

# Sembrar registro en tenant A y probar aislamiento estricto + WORM como app_runtime_user
TENANT_A="11111111-1111-4111-8111-111111111111"
TENANT_B="22222222-2222-4222-8222-222222222222"
REC_A="33333333-3333-4333-8333-333333333333"
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T postgres \
  psql -U qa_user -d qa_db -v ON_ERROR_STOP=1 -c "INSERT INTO public.tenant_records (id, tenant_id, payload) VALUES ('${REC_A}', '${TENANT_A}', '{\"secret\":true}');" >/dev/null

cnt_unscoped="$(docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -q -U app_runtime_user -d qa_db -tAc "SELECT COUNT(*) FROM public.tenant_records;" | tr -d '[:space:]')"
cnt_cross="$(docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -q -U app_runtime_user -d qa_db -tAc "BEGIN; SET LOCAL app.current_tenant_id = '${TENANT_B}'; SELECT COUNT(*) FROM public.tenant_records; COMMIT;" | tr -d '[:space:]')"
cnt_owner="$(docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -q -U app_runtime_user -d qa_db -tAc "BEGIN; SET LOCAL app.current_tenant_id = '${TENANT_A}'; SELECT COUNT(*) FROM public.tenant_records; COMMIT;" | tr -d '[:space:]')"
if [ "${cnt_unscoped}" != "0" ] || [ "${cnt_cross}" != "0" ] || [ "${cnt_owner}" != "1" ]; then
  echo "❌ [PG17 RLS] Aislamiento fallido: unscoped=${cnt_unscoped}, cross=${cnt_cross}, owner=${cnt_owner}" >&2
  exit 1
fi

# WORM negativo: actor_username con UUID crudo debe fallar cerrado
if docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -U app_runtime_user -d qa_db -v ON_ERROR_STOP=1 -c "BEGIN; SET LOCAL app.current_tenant_id = '${TENANT_A}'; SELECT public.append_worm_audit_entry('${REC_A}', '${TENANT_A}', '${REC_A}', 'Router Core', 'UPDATE', NULL, '{}'::jsonb); COMMIT;" >/dev/null 2>&1; then
  echo "❌ [PG17 WORM] append_worm_audit_entry acepto UUID crudo en actor_username" >&2
  exit 1
fi

# WORM positivo + inmutabilidad: DELETE directo por app_runtime_user debe fallar
docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -U app_runtime_user -d qa_db -v ON_ERROR_STOP=1 -c "BEGIN; SET LOCAL app.current_tenant_id = '${TENANT_A}'; SELECT public.append_worm_audit_entry('${REC_A}', '${TENANT_A}', 'noc_operator', 'Router Core', 'UPDATE', NULL, '{}'::jsonb); COMMIT;" >/dev/null
if docker compose -p "${PG_PROJ}" -f "${REPO_ROOT}/fastapi/docker-compose.qa.yml" exec -T -e PGPASSWORD=app_password postgres \
  psql -U app_runtime_user -d qa_db -v ON_ERROR_STOP=1 -c "DELETE FROM public.audit_log_worm;" >/dev/null 2>&1; then
  echo "❌ [PG17 WORM] DELETE directo sobre audit_log_worm no fue bloqueado" >&2
  exit 1
fi

cleanup_pg
trap - EXIT
echo "✔ [Compose Real 2/3] PG17 (app_runtime_user NOBYPASSRLS + RLS/WORM negativos) y KeyDB hardening verificados."

echo "🌐 [Compose Real 3/3] Verificando mcp-server/example/ (frontend lint/unit/build + live uvicorn/Vite proxy + Karate UI BDD + Playwright/Axe)..."
EX_DIR="${REPO_ROOT}/mcp-server/example"
EX_PROJ="qa11x_real_ex_$$"
NODE_IMG="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9}"
PW_IMG="${QA_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5}"

cleanup_ex() {
  docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" -f "${EX_DIR}/docker-compose.qa.yml" --profile "*" down -v --remove-orphans >/dev/null 2>&1 ||
    docker compose -p "${EX_PROJ}" --project-directory "${EX_DIR}" -f "${EX_DIR}/docker-compose.qa.yml" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${EX_DIR}/frontend/node_modules" "${EX_DIR}/frontend/dist" "${EX_DIR}/frontend/test-results" "${EX_DIR}/frontend/coverage" 2>/dev/null || true
}
trap cleanup_ex EXIT

COMPOSE_NET_ARGS=()
PNPM_OFFLINE_FLAG="--prefer-offline"
if [ "${QA_OFFLINE:-0}" = "1" ] || [ "${QA_OFFLINE:-}" = "true" ]; then
  COMPOSE_NET_ARGS=(--network none)
  PNPM_OFFLINE_FLAG="--offline"
fi

docker run --rm --restart=no "${COMPOSE_NET_ARGS[@]}" --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store \
  -e pnpm_config_manage_package_manager_versions=false \
  -e PNPM_OFFLINE_FLAG="${PNPM_OFFLINE_FLAG}" \
  -v "${EX_DIR}/frontend:/app:rw" -w /app "${NODE_IMG}" \
  sh -c 'pnpm install --frozen-lockfile "${PNPM_OFFLINE_FLAG}" --trust-lockfile --silent && pnpm run lint && pnpm run typecheck && pnpm run test:unit && pnpm run build'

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
