#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Validar ejecución real en Docker de externalScannerRunner (Trivy offline,
#            Semgrep/CodeQL fail-closed) y sinfallas/remote-graphify (zero-footprint)
#            100% bajo Rule Zero (sin node en host).

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
NODE_IMG="sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9"
PY_IMG="sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"
TRIVY_IMG="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
TRIVY_DB_REPOS="public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2"
TRIVY_CACHE_HOST_DIR="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"

TMP_WORK="$(mktemp -d /tmp/qa11x-real-scanners-XXXXXX)"
cleanup() {
  rm -rf "${TMP_WORK}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [ ! -f "${REPO_ROOT}/mcp-server/dist/index.js" ]; then
  echo "❌ Falta mcp-server/dist/index.js (ejecuta build antes de test_real_docker_scanners_and_graphify.sh)." >&2
  exit 1
fi

if [ ! -f "${TRIVY_CACHE_HOST_DIR}/db/trivy.db" ] || [ ! -f "${TRIVY_CACHE_HOST_DIR}/db/metadata.json" ]; then
  if ! mkdir -p "${TRIVY_CACHE_HOST_DIR}" 2>/dev/null || [ ! -w "${TRIVY_CACHE_HOST_DIR}" ]; then
    TRIVY_CACHE_HOST_DIR="${TMP_WORK}/trivy-cache"
    mkdir -p "${TRIVY_CACHE_HOST_DIR}"
  fi
  echo "⬇️ [Real Scanners 0/3] Hidratando caché offline trivy.db en ${TRIVY_CACHE_HOST_DIR}..."
  docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
    -v "${TRIVY_CACHE_HOST_DIR}:/tmp/trivy-cache:rw" \
    "${TRIVY_IMG}" image --download-db-only --db-repository "${TRIVY_DB_REPOS}" --timeout 10m
fi

echo "🛡️ [Real Scanners 1/3] Generando argumentos Docker exactos desde código compilado (Rule Zero)..."
docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -e HOME=/tmp -e QA11X_WORKSPACE_ROOTS=/work-tmp \
  -v "${REPO_ROOT}:/repo:ro" -v "${TMP_WORK}:/work-tmp:rw" \
  -w /repo "${NODE_IMG}" \
  node /repo/tests/e2e/verify_real_docker_scanners_and_graphify.mjs --emit-specs /work-tmp

extract_args() {
  local key="$1"
  docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -e SPEC_KEY="${key}" -e HOST_TMP="${TMP_WORK}" \
    -e TRIVY_CACHE_HOST="${TRIVY_CACHE_HOST_DIR}" \
    -v "${TMP_WORK}:/work-tmp:ro" "${PY_IMG}" \
    python3 -c 'import json, os, sys; d = json.load(open("/work-tmp/specs.json")); src = d["containerWorkDir"]; dst = os.environ["HOST_TMP"]; tc_src = f"{src}/scan-ws/.trivycache"; tc_dst = os.environ["TRIVY_CACHE_HOST"]; [sys.stdout.write(a.replace(tc_src, tc_dst).replace(src, dst) + "\0") for a in d[os.environ["SPEC_KEY"]]]'
}

echo "🔍 [Real Scanners 2/3] Ejecutando Trivy offline SARIF y sinfallas/remote-graphify reales en Docker..."
TRIVY_ARGS=()
while IFS= read -r -d '' arg; do
  TRIVY_ARGS+=("${arg}")
done < <(extract_args trivyArgs)
docker "${TRIVY_ARGS[@]}"

GRAPHIFY_ARGS=()
while IFS= read -r -d '' arg; do
  GRAPHIFY_ARGS+=("${arg}")
done < <(extract_args graphifyArgs)
docker "${GRAPHIFY_ARGS[@]}"

echo "✅ [Real Scanners 3/3] Verificando SARIF v2.1.0 real y grafo AST zero-footprint..."
docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "${REPO_ROOT}:/repo:ro" -v "${TMP_WORK}:/work-tmp:ro" \
  -w /repo "${NODE_IMG}" \
  node /repo/tests/e2e/verify_real_docker_scanners_and_graphify.mjs --verify /work-tmp
