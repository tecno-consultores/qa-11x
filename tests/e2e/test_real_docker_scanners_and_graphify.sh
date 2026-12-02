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
NODE_IMG="sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4"
PY_IMG="sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d"

TMP_WORK="$(mktemp -d /tmp/qa11x-real-scanners-XXXXXX)"
cleanup() {
  rm -rf "${TMP_WORK}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [ ! -f "${REPO_ROOT}/mcp-server/dist/index.js" ]; then
  echo "❌ Falta mcp-server/dist/index.js (ejecuta build antes de test_real_docker_scanners_and_graphify.sh)." >&2
  exit 1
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
    -v "${TMP_WORK}:/work-tmp:ro" "${PY_IMG}" \
    python3 -c 'import json, os, sys; d = json.load(open("/work-tmp/specs.json")); src = d["containerWorkDir"]; dst = os.environ["HOST_TMP"]; [sys.stdout.write(a.replace(src, dst) + "\0") for a in d[os.environ["SPEC_KEY"]]]'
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
