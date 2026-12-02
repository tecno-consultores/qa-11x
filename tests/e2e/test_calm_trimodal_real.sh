#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Suite Trimodal Real (Virgen / Nominal / Degradado) de validate_calm_architecture.sh
#            ejecutada contra Node.js y @finos/calm-cli reales dentro de sinfallas/base-node-ionic:26.

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
NODE_IMG="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4}"

run_trimodal_inside_node() {
  local work
  work="$(mktemp -d /tmp/qa11x-calm-real-XXXXXX)"
  trap 'rm -rf "${work}"' RETURN

  mkdir -p "${work}/.agents/scripts" "${work}/architecture" "${work}/scripts"
  cp "${REPO_ROOT}/.agents/scripts/validate_calm_architecture.sh" "${work}/.agents/scripts/validate_calm_architecture.sh"
  cp "${REPO_ROOT}/architecture/qa-11x.calm.json" "${work}/architecture/qa-11x.calm.json"
  touch "${work}/scripts/generar-manifiesto.py"
  chmod +x "${work}/.agents/scripts/validate_calm_architecture.sh"

  if ! command -v node >/dev/null 2>&1 || ! command -v calm >/dev/null 2>&1; then
    echo "❌ [CALM Real] Se requieren node y @finos/calm-cli reales en PATH." >&2
    return 1
  fi

  local out="" rc=0

  # 1. Virgen: archivo inexistente
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --arch architecture/missing.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ] || ! printf '%s' "${out}" | grep -q '\[FILE_NOT_FOUND\]'; then
    echo "❌ [CALM Real 1] Esperado FILE_NOT_FOUND, rc=${rc}: ${out}" >&2
    return 1
  fi

  # 2. Nominal: arquitectura real contra @finos/calm-cli real
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" architecture/qa-11x.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -ne 0 ] || ! printf '%s' "${out}" | grep -q 'validado'; then
    echo "❌ [CALM Real 2] Fallo validando qa-11x.calm.json real (rc=${rc}): ${out}" >&2
    return 1
  fi

  # 3. Degradado: path traversal
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --arch ../escape.json 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ] || ! printf '%s' "${out}" | grep -q '\[PATH_TRAVERSAL\]'; then
    echo "❌ [CALM Real 3] Esperado PATH_TRAVERSAL, rc=${rc}: ${out}" >&2
    return 1
  fi

  # 4. Degradado: clave JSON duplicada
  printf '{"nodes":[],"nodes":[]}\n' >"${work}/architecture/dup.calm.json"
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --arch architecture/dup.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ] || ! printf '%s' "${out}" | grep -q '\[DUPLICATE_JSON_KEY\]'; then
    echo "❌ [CALM Real 4] Esperado DUPLICATE_JSON_KEY, rc=${rc}: ${out}" >&2
    return 1
  fi

  # 5. Degradado: nodo huérfano / nodos requeridos ausentes
  printf '{"nodes":[{"unique-id":"only-one","node-type":"service","name":"Only","description":"Orphan"}],"relationships":[],"controls":{}}\n' >"${work}/architecture/orphan.calm.json"
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --arch architecture/orphan.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ] || ! printf '%s' "${out}" | grep -q '\[MISSING_REQUIRED_NODE\]' || ! printf '%s' "${out}" | grep -q '\[ORPHAN_CRITICAL_NODE\]'; then
    echo "❌ [CALM Real 5] Esperado MISSING_REQUIRED_NODE + ORPHAN_CRITICAL_NODE, rc=${rc}: ${out}" >&2
    return 1
  fi

  # 6. Perfil consumidor genérico (válido contra @finos/calm-cli real)
  rm -f "${work}/scripts/generar-manifiesto.py"
  cat >"${work}/architecture/consumer.calm.json" <<'JSON'
{
  "$schema": "https://calm.finos.org/release/1.2/meta/calm.json",
  "unique-id": "consumer-arch-demo",
  "name": "Consumer Demo Architecture",
  "description": "Generic consumer architecture for real CALM CLI validation",
  "nodes": [
    {
      "unique-id": "svc-api",
      "node-type": "service",
      "name": "Service API",
      "description": "Primary API boundary service"
    },
    {
      "unique-id": "svc-db",
      "node-type": "database",
      "name": "Primary DB",
      "description": "Tenant isolated datastore"
    }
  ],
  "relationships": [
    {
      "unique-id": "rel-1",
      "description": "API connects to DB",
      "relationship-type": {
        "connects": {
          "source": {"node": "svc-api"},
          "destination": {"node": "svc-db"}
        }
      }
    }
  ],
  "controls": {
    "tenant-isolation": {
      "description": "Consumer tenant isolation",
      "nodes": ["svc-api", "svc-db"],
      "requirements": [
        {
          "requirement-url": "https://calm.finos.org/release/1.2/meta/control-requirement.json",
          "config": {
            "control-id": "TENANT-RLS",
            "name": "Tenant RLS Isolation",
            "description": "Strict multi-tenant isolation between API and database"
          }
        }
      ]
    }
  }
}
JSON
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --profile generic architecture/consumer.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -ne 0 ] || ! printf '%s' "${out}" | grep -q 'validado'; then
    echo "❌ [CALM Real 6] Fallo perfil generic (rc=${rc}): ${out}" >&2
    return 1
  fi

  # 7. Degradado real @finos/calm-cli: esquema CALM inválido rechazado por calm CLI real
  cat >"${work}/architecture/invalid_schema.calm.json" <<'JSON'
{
  "$schema": "https://calm.finos.org/release/1.2/meta/calm.json",
  "unique-id": "bad-schema",
  "name": "Invalid Schema",
  "description": "Missing config inside requirement must fail real @finos/calm-cli",
  "nodes": [
    {"unique-id": "svc-a", "node-type": "service", "name": "A", "description": "Service A"},
    {"unique-id": "svc-b", "node-type": "database", "name": "B", "description": "DB B"}
  ],
  "relationships": [
    {"unique-id": "rel-ab", "description": "A to B", "relationship-type": {"connects": {"source": {"node": "svc-a"}, "destination": {"node": "svc-b"}}}}
  ],
  "controls": {
    "bad-ctl": {
      "description": "Broken control",
      "nodes": ["svc-a"],
      "requirements": [{"requirement-url": "https://calm.finos.org/release/1.2/meta/control-requirement.json"}]
    }
  }
}
JSON
  rc=0
  out="$(QA_IN_CONTAINER=1 bash "${work}/.agents/scripts/validate_calm_architecture.sh" --profile generic architecture/invalid_schema.calm.json 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    echo "❌ [CALM Real 7] @finos/calm-cli debía rechazar esquema inválido, pero devolvió rc=0: ${out}" >&2
    return 1
  fi

  echo "✅ [CALM Trimodal Real] 7/7 escenarios trimodales verificados contra Node.js y @finos/calm-cli reales."
}

if [ "${QA_CALM_REAL_INSIDE:-0}" = "1" ]; then
  run_trimodal_inside_node
  exit $?
fi

exec docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -e HOME=/tmp -e QA_CALM_REAL_INSIDE=1 \
  -v "${REPO_ROOT}:/repo:ro" -w /repo "${NODE_IMG}" \
  bash /repo/tests/e2e/test_calm_trimodal_real.sh
