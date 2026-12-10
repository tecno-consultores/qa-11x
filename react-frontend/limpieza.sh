#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Script de limpieza y purga profunda para el entorno QA React (Estándar 11X)
# Erradica bloqueos de permisos generados por Docker (UID 0 / UID 10001 / UID no-coincidente) sin requerir sudo mediante Alpine efímero.

export LC_ALL=C
set -Eeuo pipefail
shopt -s inherit_errexit

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

QUIET=false
INCLUDE_REPORTS=false
DEEP_PRUNE=false
DOCKER_PRUNE=false
PRUNE_YES=false
for arg in "$@"; do
  case "${arg}" in
    -h | --help)
      echo "Uso: ./limpieza.sh [-q|--quiet] [--include-reports] [--deep] [--docker-prune] [-y|--yes]"
      exit 0
      ;;
    -q | --quiet) QUIET=true ;;
    --include-reports) INCLUDE_REPORTS=true ;;
    --deep)
      DEEP_PRUNE=true
      INCLUDE_REPORTS=true
      ;;
    --docker-prune) DOCKER_PRUNE=true ;;
    -y | --yes) PRUNE_YES=true ;;
    *)
      echo "❌ ERROR: Opción no reconocida en limpieza.sh: ${arg}" >&2
      exit 1
      ;;
  esac
done
if [ "${DOCKER_PRUNE}" = true ]; then
  if [ "${PRUNE_YES}" != true ]; then
    echo "❌ [Clean 11X] --docker-prune rechazado: añade -y|--yes para confirmar la poda Docker." >&2
    exit 1
  fi
  DEEP_PRUNE=true
  INCLUDE_REPORTS=true
fi

if command -v docker >/dev/null 2>&1; then
  down_flags=(--remove-orphans)
  if [ "${DEEP_PRUNE}" = true ]; then
    down_flags+=(-v)
  fi
  docker compose --profile "*" -f docker-compose.qa.yml down "${down_flags[@]}" >/dev/null 2>&1 ||
    docker compose -f docker-compose.qa.yml down "${down_flags[@]}" >/dev/null 2>&1 || true
fi

CURRENT_UID="$(id -u)"
CURRENT_GID="$(id -g)"
tmp_base="${TMPDIR:-/tmp}"
rm -rf "${tmp_base}/qa-11x-last-failure.json" /tmp/qa-11x-last-failure.json \
  "${tmp_base}/qa11x-certify."* /tmp/qa11x-certify.* 2>/dev/null || true
find "${tmp_base}" -maxdepth 1 -user "${CURRENT_UID}" \( -name 'qa-11x-last-failure.json' -o -name 'qa11x-certify.*' \) -exec rm -rf {} + 2>/dev/null || true

rm -f ./ACTIVE_TASK.md ./*.tsbuildinfo .pnp .pnp.js .pnp.cjs .pnp.loader.mjs \
  .task_scratchpad.md .agents/*.scratchpad.md 2>/dev/null || true
rm -rf .pnpm-store .turbo .nuxt .next .output .svelte-kit .angular .vite .vite-ssg-temp .parcel-cache storybook-static \
  playwright/.cache .nyc_output .stryker-tmp .lhcache .lighthouseci .eslintcache .stylelintcache .trivycache \
  karate.jar karate-*.jar .deepeval/ .promptfoo/ .agents/tmp/ 2>/dev/null || true

if [ "${INCLUDE_REPORTS}" = true ]; then
  rm -f ./*.log ./*.heapsnapshot ./*.cpuprofile \
    npm-debug.log* yarn-debug.log* yarn-error.log* pnpm-debug.log* \
    trivy-results* sbom.cyclonedx.json sbom-*.cdx.json cbom.cyclonedx.json cbom-*.cdx.json \
    zap-report.html zap-report.json release-readiness.json release-readiness.md psi-report.json \
    promptfoo-output.json promptfoo-output.html deepeval-results.json qa-11x-last-failure.json 2>/dev/null || true
  rm -rf test-results playwright-report blob-report cypress/videos cypress/screenshots nginx-logs \
    target test/target coverage lhci-reports psi-reports allure-results/ allure-report/ .allure/ reports/ .agents/artifacts/ 2>/dev/null || true
fi

if [ -d "graphify-out" ]; then
  find graphify-out/ -mindepth 1 -maxdepth 1 ! -name 'GRAPH_REPORT.md' ! -name 'graph.html' ! -name 'graph.json' ! -name 'manifest.json' -exec rm -rf {} + 2>/dev/null || true
fi

find . \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune \
  -o -type f \( -name ".DS_Store" -o -name "._*" -o -name "Thumbs.db" -o -name "ehthumbs.db" -o -name "Desktop.ini" -o -name "*.swp" -o -name "*.swo" -o -name "*.swn" -o -name "*~" -o -name ".#*" -o -name "#*#" -o -name "*.orig" -o -name "*.rej" \) -exec rm -f {} + 2>/dev/null || true

if command -v docker >/dev/null 2>&1; then
  docker run --rm --network none --restart=no --security-opt=no-new-privileges:true \
    --cap-drop=ALL --cap-add=CHOWN --cap-add=FOWNER --cap-add=DAC_OVERRIDE \
    --cpus=1.0 --memory=256m --pids-limit=64 \
    -v "${SCRIPT_DIR}:/work" alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab sh -c '
    rm -rf /work/.pnpm-store /work/.turbo /work/.nuxt /work/.next /work/.output /work/.svelte-kit /work/.angular /work/.vite /work/.vite-ssg-temp /work/.parcel-cache /work/storybook-static \
      /work/playwright/.cache /work/.nyc_output /work/.stryker-tmp /work/.lhcache /work/.lighthouseci \
      /work/.eslintcache /work/.stylelintcache /work/.trivycache /work/karate.jar /work/karate-*.jar \
      /work/.deepeval /work/.promptfoo /work/.agents/tmp 2>/dev/null || true
    if [ "$4" = "true" ]; then
      rm -rf /work/test-results /work/playwright-report /work/blob-report /work/cypress/videos /work/cypress/screenshots /work/nginx-logs \
        /work/target /work/test/target /work/coverage /work/lhci-reports /work/psi-reports \
        /work/coverage.xml /work/junit.xml /work/trivy-results* /work/sbom.cyclonedx.json /work/sbom-*.cdx.json /work/cbom.cyclonedx.json /work/cbom-*.cdx.json \
        /work/zap-report.html /work/zap-report.json /work/promptfoo-output.json /work/promptfoo-output.html /work/deepeval-results.json \
        /work/psi-report.json /work/release-readiness.json /work/release-readiness.md /work/qa-11x-last-failure.json /work/*.log \
        /work/allure-results /work/allure-report /work/.allure /work/reports /work/.agents/artifacts 2>/dev/null || true
    fi
    if [ "$3" = "true" ]; then
      rm -rf /work/node_modules /work/.venv /work/venv /work/dist /work/dist-ssr /work/prometheus_data \
        /work/.agents/backups /work/.agents/proposals /work/.agents/.qa-evidence.json \
        /work/.agents/.cache/coverage /work/.agents/.cache/sarif 2>/dev/null || true
    fi
    find /work \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" \) -prune -o -type f \( -name ".DS_Store" -o -name "Thumbs.db" -o -name "*.swp" -o -name "*.swo" -o -name "*~" -o -name "*.orig" -o -name "*.rej" \) -exec rm -f {} + 2>/dev/null || true
    chown -hR "$1:$2" /work/src /work/tests /work/test /work/scripts /work/docs 2>/dev/null || true
    find /work \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune -o \( -user 0 -o -user 10001 -o ! -user "$1" -o ! -group "$2" \) -exec chown -h "$1:$2" {} + 2>/dev/null || true
  ' _ "${CURRENT_UID}" "${CURRENT_GID}" "${DEEP_PRUNE}" "${INCLUDE_REPORTS}" >/dev/null 2>&1 || true
fi

if [ "${DEEP_PRUNE}" = true ]; then
  rm -rf node_modules .venv venv dist dist-ssr reports prometheus_data .agents/backups .agents/proposals .agents/.qa-evidence.json .agents/.cache/coverage .agents/.cache/sarif 2>/dev/null || true
  find . \( -name ".git" -o -name "node_modules" -o -name ".venv" -o -name "venv" -o -name "vendor" \) -prune \
    -o -type f \( -name "*.11x-backup" -o -name "*.11x-incoming" \) -exec rm -f {} + 2>/dev/null || true
  for bak_dir in .agents scripts; do
    if [ -d "${bak_dir}" ] && [ ! -L "${bak_dir}" ]; then
      find "${bak_dir}" -type f -name "*.bak" -exec rm -f {} + 2>/dev/null || true
    fi
  done
fi

if [ "${DOCKER_PRUNE}" = true ] && command -v docker >/dev/null 2>&1; then
  docker compose --profile "*" -f docker-compose.qa.yml down -v --rmi local --remove-orphans >/dev/null 2>&1 ||
    docker compose -f docker-compose.qa.yml down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
fi

if [ -f "${SCRIPT_DIR}/.agents/limpieza.local.sh" ] && [ ! -L "${SCRIPT_DIR}/.agents/limpieza.local.sh" ]; then
  # shellcheck source=/dev/null
  . "${SCRIPT_DIR}/.agents/limpieza.local.sh"
fi

if [ "${QUIET}" = false ]; then
  echo "✔ [Clean React 11X] Contenedores, cachés y permisos saneados (UID ${CURRENT_UID}:${CURRENT_GID})."
fi
exit 0
