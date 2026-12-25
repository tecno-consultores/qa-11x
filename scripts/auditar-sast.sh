#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: SAST semántico multi-lenguaje 100% offline con OpenGrep en Docker no-root (M48).
# Cumple Regla Cero (--rm --restart=no --network none --cap-drop=ALL, QA_MAX_CONCURRENT_CONTAINERS=1),
# sanitización SARIF 2.1.0 obligatoria (I4 + SEC-06) y soporte de Baseline Brownfield (Paso 14).

export LC_ALL=C
set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OPENGREP_IMAGE="${QA_SAST_IMAGE:-sinfallas/base-sast-opengrep:2.2.0@sha256:759284e4b46faf12393d8308d470a32a73894bb957571e11a2992646f5608449}"
PY_IMAGE="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
QA_CPU_LIMIT="${QA_CPU_LIMIT:-2}"
QA_MEM_LIMIT="${QA_MEM_LIMIT:-2g}"
QA_PIDS_LIMIT="${QA_PIDS_LIMIT:-256}"

WORKSPACE="${REPO_ROOT}"
TIER_OVERRIDE=""
FAIL_ON_HIGH="false"
SARIF_OUT=".agents/.cache/sarif/opengrep.sarif"
BASELINE_REL=".agents/sarif-baseline.json"
JSON_OUTPUT="false"

usage() {
  cat <<'EOF'
Usage: ./scripts/auditar-sast.sh [options]

Offline multi-language semantic SAST via pinned sinfallas/base-sast-opengrep (M48).
Emits I4-sanitized zero-snippet SARIF 2.1.0 and evaluates optional .agents/sarif-baseline.json.

Options:
  --workspace <dir>         Target workspace directory (default: repo root).
  --tier <starter|standard|enterprise>
                            Override tier detected from .qa-11x.json.
  --fail-on-high            Block (exit 1) on unbaselined HIGH/CRITICAL even in standard tier.
  --sarif-out <rel-path>    Workspace-relative SARIF output (default: .agents/.cache/sarif/opengrep.sarif).
  --baseline <rel-path>     Workspace-relative SARIF baseline JSON (default: .agents/sarif-baseline.json).
  --json                    Emit deterministic JSON summary.
  -h, --help                Show this help message.

Examples:
  ./scripts/auditar-sast.sh --workspace . --json
  ./scripts/auditar-sast.sh --workspace . --tier enterprise --fail-on-high

Exit codes:
  0  PASS (0 active blocking findings, or warning-only in standard tier)
  1  BLOCKED (active unbaselined HIGH/CRITICAL finding or invalid/expired baseline)
  2  CLI / Docker / SEC-PATH-01 / sanitizer error
EOF
}

die_cli() {
  local msg="$1"
  if [ "${JSON_OUTPUT}" = "true" ]; then
    printf '{"status":"ERROR","exit_code":2,"error":"%s"}\n' "${msg//\"/\'}"
  else
    printf '❌ [auditar-sast] %s\n' "${msg}" >&2
  fi
  exit 2
}

for _arg in "$@"; do
  [ "${_arg}" = "--json" ] && JSON_OUTPUT="true"
done

while [ "$#" -gt 0 ]; do
  case "$1" in
    --workspace)
      [ "$#" -ge 2 ] || die_cli "--workspace requiere un directorio."
      WORKSPACE="$2"
      shift 2
      ;;
    --tier)
      [ "$#" -ge 2 ] || die_cli "--tier requiere starter|standard|enterprise."
      TIER_OVERRIDE="$2"
      shift 2
      ;;
    --fail-on-high)
      FAIL_ON_HIGH="true"
      shift
      ;;
    --sarif-out)
      [ "$#" -ge 2 ] || die_cli "--sarif-out requiere una ruta relativa."
      SARIF_OUT="$2"
      shift 2
      ;;
    --baseline)
      [ "$#" -ge 2 ] || die_cli "--baseline requiere una ruta relativa."
      BASELINE_REL="$2"
      shift 2
      ;;
    --json)
      JSON_OUTPUT="true"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die_cli "Opción no reconocida: $1"
      ;;
  esac
done

[ -d "${WORKSPACE}" ] || die_cli "Directorio workspace no encontrado: ${WORKSPACE}"
WORKSPACE_ABS="$(cd "${WORKSPACE}" && pwd -P)"

case "${SARIF_OUT}" in
  /* | *..* | "")
    die_cli "SEC-PATH-01: --sarif-out debe ser ruta relativa sin '..': ${SARIF_OUT}"
    ;;
esac

if [ "${QA_MAX_CONCURRENT_CONTAINERS:-1}" != "1" ]; then
  die_cli "Regla Cero requiere QA_MAX_CONCURRENT_CONTAINERS=1."
fi

if ! command -v docker >/dev/null 2>&1; then
  die_cli "Docker Engine es obligatorio en PATH (Regla Cero)."
fi

detect_tier() {
  if [ -n "${TIER_OVERRIDE}" ]; then
    printf '%s' "${TIER_OVERRIDE}"
    return 0
  fi
  if [ -f "${WORKSPACE_ABS}/.qa-11x.json" ]; then
    local parsed=""
    if command -v jq >/dev/null 2>&1; then
      parsed="$(jq -r 'if type=="object" and (.tier=="starter" or .tier=="standard" or .tier=="enterprise") then .tier else "" end' "${WORKSPACE_ABS}/.qa-11x.json" 2>/dev/null || true)"
    elif { [ -f /.dockerenv ] || [ "${QA_IN_CONTAINER:-0}" = "1" ]; } && command -v python3 >/dev/null 2>&1; then
      parsed="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); t=d.get("tier") if isinstance(d,dict) else None; print(t if t in {"starter","standard","enterprise"} else "")' "${WORKSPACE_ABS}/.qa-11x.json" 2>/dev/null || true)"
    else
      parsed="$(docker run --rm --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -v "${WORKSPACE_ABS}/.qa-11x.json:/cfg.json:ro" "${PY_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}" python3 -c 'import json; d=json.load(open("/cfg.json",encoding="utf-8")); t=d.get("tier") if isinstance(d,dict) else None; print(t if t in {"starter","standard","enterprise"} else "")' 2>/dev/null || true)"
    fi
    if [ -n "${parsed}" ]; then
      printf '%s' "${parsed}"
      return 0
    fi
  fi
  printf 'standard'
}

EFFECTIVE_TIER="$(detect_tier)"
case "${EFFECTIVE_TIER}" in
  starter | standard | enterprise) : ;;
  *) die_cli "Tier inválido: ${EFFECTIVE_TIER} (esperado starter|standard|enterprise)." ;;
esac

SCRIPTS_DIR="${WORKSPACE_ABS}/.agents/scripts"
if [ ! -f "${SCRIPTS_DIR}/_sarif_sanitizer.py" ]; then
  SCRIPTS_DIR="${REPO_ROOT}/.agents/scripts"
fi
[ -f "${SCRIPTS_DIR}/_sarif_sanitizer.py" ] || die_cli "No se encontró _sarif_sanitizer.py."
[ -f "${SCRIPTS_DIR}/sarif_baseline.py" ] || die_cli "No se encontró sarif_baseline.py."

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/qa11x-sast.XXXXXX")"
# shellcheck disable=SC2329
cleanup() {
  rm -rf "${TMP_DIR}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

# 1. Execute OpenGrep strictly offline (--network none, --read-only, non-root, zero docker.sock)
RAW_SARIF="${TMP_DIR}/raw-opengrep.sarif"
OG_RC=0
docker run --rm --restart=no --init \
  --network none --read-only \
  --cpus="${QA_CPU_LIMIT}" --memory="${QA_MEM_LIMIT}" --pids-limit="${QA_PIDS_LIMIT}" \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,exec,nosuid,nodev \
  -u "${HOST_UID}:${HOST_GID}" \
  -e HOME=/tmp \
  -v "${WORKSPACE_ABS}:/src:ro" \
  -v "${TMP_DIR}:/out:rw" \
  -w /src \
  "${OPENGREP_IMAGE}" \
  opengrep scan \
  --config /opt/opengrep-rules \
  --sarif \
  --sarif-output /out/raw-opengrep.sarif \
  --quiet \
  /src >/dev/null || OG_RC=$?

if [ "${OG_RC}" -ne 0 ] && [ "${OG_RC}" -ne 1 ]; then
  die_cli "OpenGrep finalizó con error inesperado (rc=${OG_RC})."
fi
[ -s "${RAW_SARIF}" ] || die_cli "OpenGrep no produjo salida SARIF en ${RAW_SARIF}."

# 2. Sanitize SARIF (I4 + SEC-06) and evaluate Step 14 baseline inside pinned Python container (serialized)
cat >"${TMP_DIR}/eval_sast.py" <<'PY'
import json
import sys
from pathlib import Path

sys.path.insert(0, "/qa_scripts")
import _sarif_sanitizer as san
import sarif_baseline as sb

sarif_out, baseline_rel, tier, fail_on_high_raw = sys.argv[1:5]
fail_on_high = fail_on_high_raw == "true" or tier == "enterprise"
ws = Path("/workspace")

raw_doc = json.loads(
    Path("/raw_in/raw-opengrep.sarif").read_text(encoding="utf-8"),
    object_pairs_hook=san.reject_duplicate_json_keys,
)
clean_doc = san.sanitize_sarif_document(raw_doc, ws, tool_name="opengrep")
out_path = san.write_sanitized_sarif(clean_doc, sarif_out, ws)
rel_out = out_path.relative_to(ws.resolve()).as_posix()

base_eval = sb.evaluate_sarif_baseline(ws, [rel_out], baseline_rel=baseline_rel)
active = base_eval.new_or_unbaselined
active_critical = sum(1 for item in active if item.severity == "CRITICAL")
active_high = sum(1 for item in active if item.severity in ("CRITICAL", "HIGH"))
active_med = sum(1 for item in active if item.severity == "MEDIUM")
blocked = (not base_eval.baseline_valid) or (fail_on_high and active_high > 0)
payload = {
    "status": "BLOCKED" if blocked else "PASSED",
    "exit_code": 1 if blocked else 0,
    "tier": tier,
    "blocking_policy": "enforce" if fail_on_high else "advisory",
    "sarif_path": rel_out,
    "total_findings": sum(len(r.get("results", [])) for r in clean_doc["runs"]),
    "active_critical_count": active_critical,
    "active_high_count": active_high,
    "active_medium_count": active_med,
    "baselined_count": len(base_eval.baselined),
    "baseline_valid": base_eval.baseline_valid,
    "diagnostics": [f"[{d.code}] {d.message}" for d in base_eval.diagnostics],
}
print(json.dumps(payload, indent=2, ensure_ascii=False))
raise SystemExit(1 if blocked else 0)
PY

SAN_OUT=""
SAN_RC=0
SAN_OUT="$(docker run --rm --restart=no --init \
  --network none --read-only \
  --cpus="${QA_CPU_LIMIT}" --memory="${QA_MEM_LIMIT}" --pids-limit="${QA_PIDS_LIMIT}" \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,nosuid,nodev \
  -u "${HOST_UID}:${HOST_GID}" \
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "${WORKSPACE_ABS}:/workspace:rw" \
  -v "${SCRIPTS_DIR}:/qa_scripts:ro" \
  -v "${TMP_DIR}:/raw_in:ro" \
  -w /workspace \
  "${PY_IMAGE}" \
  python3 /raw_in/eval_sast.py "${SARIF_OUT}" "${BASELINE_REL}" "${EFFECTIVE_TIER}" "${FAIL_ON_HIGH}")" || SAN_RC=$?

if [ "${SAN_RC}" -ne 0 ] && [ "${SAN_RC}" -ne 1 ]; then
  die_cli "Fallo de sanitización SARIF/baseline (rc=${SAN_RC}): ${SAN_OUT}"
fi

if [ "${JSON_OUTPUT}" = "true" ]; then
  printf '%s\n' "${SAN_OUT}"
  exit "${SAN_RC}"
fi

if [ "${SAN_RC}" -eq 0 ]; then
  printf '✔ [auditar-sast] PASS (tier=%s, sarif=%s)\n' "${EFFECTIVE_TIER}" "${SARIF_OUT}"
else
  printf '❌ [auditar-sast] BLOCKED (tier=%s, sarif=%s)\n' "${EFFECTIVE_TIER}" "${SARIF_OUT}" >&2
  printf '%s\n' "${SAN_OUT}" >&2
  printf '  💡 Remediación: corrige los hallazgos HIGH/CRITICAL o registra excepción temporal <=90d en %s.\n' "${BASELINE_REL}" >&2
fi
exit "${SAN_RC}"
