#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Ensambla el bundle nativo de plugin para Google Antigravity sin duplicar .agents/skills/ en raíz.

set -Eeuo pipefail
shopt -s inherit_errexit

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR=""

usage() {
  cat <<'EOF'
Uso: package-antigravity-plugin.sh [--repo-root <dir>] --out <dir>

Opciones:
  --repo-root <dir>  Raíz del repositorio qa-11x (por defecto: padre de scripts/)
  --out <dir>        Directorio destino del bundle Antigravity (obligatorio)
  -h, --help         Muestra esta ayuda
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repo-root)
        [ "$#" -ge 2 ] || {
          echo "ERROR: falta argumento para --repo-root" >&2
          return 2
        }
        REPO_ROOT="$2"
        shift 2
        ;;
      --out)
        [ "$#" -ge 2 ] || {
          echo "ERROR: falta argumento para --out" >&2
          return 2
        }
        OUT_DIR="$2"
        shift 2
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: opción desconocida '$1'" >&2
        return 2
        ;;
    esac
  done
  if [ -z "${OUT_DIR}" ]; then
    echo "ERROR: debe indicar --out <dir>" >&2
    return 2
  fi
}

extract_plugin_version() {
  local manifest_file="$1"
  local version_line=""
  version_line="$(grep -E '"version"[[:space:]]*:[[:space:]]*"[^"]+"' "${manifest_file}" | head -n 1 || true)"
  version_line="${version_line#*\"version\"*:}"
  version_line="${version_line#*\"}"
  printf '%s' "${version_line%%\"*}"
}

validate_inputs() {
  local manifest="${REPO_ROOT}/.antigravity-plugin/plugin.json"
  local skills_src="${REPO_ROOT}/.agents/skills"
  local logo_src="${REPO_ROOT}/assets/qa-logo.jpeg"
  [ -f "${manifest}" ] || {
    echo "ERROR: falta ${manifest}" >&2
    return 1
  }
  [ -d "${skills_src}" ] || {
    echo "ERROR: falta ${skills_src}" >&2
    return 1
  }
  [ -f "${logo_src}" ] || {
    echo "ERROR: falta ${logo_src}" >&2
    return 1
  }
  case "${OUT_DIR}" in
    *".."* | "." | "./" | "/")
      echo "ERROR: [SEC-PATH-01] ruta --out inválida: ${OUT_DIR}" >&2
      return 1
      ;;
  esac
  if [ -L "${OUT_DIR}" ]; then
    echo "ERROR: [SEC-PATH-01] --out no puede ser un enlace simbólico: ${OUT_DIR}" >&2
    return 1
  fi
  local real_out=""
  local out_parent=""
  out_parent="$(dirname "${OUT_DIR}")"
  if [ -d "${out_parent}" ]; then
    local parent_real=""
    parent_real="$(cd "${out_parent}" && pwd)"
    [ "${parent_real}" = "/" ] && parent_real=""
    real_out="${parent_real}/$(basename "${OUT_DIR}")"
  else
    real_out="${OUT_DIR}"
  fi
  local real_home=""
  if [ -n "${HOME:-}" ] && [ -d "${HOME}" ]; then
    real_home="$(cd "${HOME}" && pwd)"
  fi
  case "${real_out}" in
    "/" | "/etc" | "/etc/"* | "/usr" | "/usr/"* | "/var" | "/var/"* | "/bin" | "/bin/"* | "/sbin" | "/sbin/"* | "/lib" | "/lib/"* | "/lib64" | "/lib64/"* | "/boot" | "/boot/"* | "/root" | "/root/"* | "/proc" | "/proc/"* | "/sys" | "/sys/"* | "/dev" | "/dev/"*)
      echo "ERROR: [SEC-PATH-01] ruta --out en prefijo de sistema prohibido: ${real_out}" >&2
      return 1
      ;;
  esac
  if [ -n "${real_home}" ] && [ "${real_out}" = "${real_home}" ]; then
    echo "ERROR: [SEC-PATH-01] --out no puede apuntar directamente a HOME: ${real_out}" >&2
    return 1
  fi
  if [ "${real_out}" = "$(pwd)" ]; then
    echo "ERROR: [SEC-PATH-01] --out no puede ser el directorio actual: ${real_out}" >&2
    return 1
  fi
  if [ -e "${OUT_DIR}" ] && [ ! -d "${OUT_DIR}" ]; then
    echo "ERROR: [SEC-PATH-01] --out existe y no es un directorio: ${OUT_DIR}" >&2
    return 1
  fi
}

write_bundle() {
  local manifest="${REPO_ROOT}/.antigravity-plugin/plugin.json"
  local version=""
  version="$(extract_plugin_version "${manifest}")"
  [ -n "${version}" ] || {
    echo "ERROR: no se pudo leer 'version' en ${manifest}" >&2
    return 1
  }
  if ! [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "ERROR: [CWE-78] versión SemVer inválida en ${manifest}: ${version}" >&2
    return 1
  fi

  rm -rf "${OUT_DIR}"
  mkdir -p "${OUT_DIR}/assets" "${OUT_DIR}/rules" "${OUT_DIR}/skills"

  cp "${manifest}" "${OUT_DIR}/plugin.json"
  cp "${REPO_ROOT}/assets/qa-logo.jpeg" "${OUT_DIR}/assets/qa-logo.jpeg"
  cp -R "${REPO_ROOT}/.agents/skills/." "${OUT_DIR}/skills/"

  cat >"${OUT_DIR}/mcp_config.json" <<EOF
{
  "mcpServers": {
    "qa-11x": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-qa-11x@${version}", "--stdio"]
    }
  }
}
EOF

  cat >"${OUT_DIR}/rules/AGENTS.md" <<'EOF'
# QA-11X Plugin Directives (Antigravity)

- Route QA, security, SDD/EARS, and debugging tasks through the bundled `qa-11x-architect` skill.
- Enforce Rule Zero: run tests, linters, and installs strictly inside serialized non-root Docker (`run_ephemeral_qa` / `make`; 1 container at a time; `--rm --restart=no --network none`).
- Query `inspect_ast_blast_radius` before grep/edits and keep reads windowed (40-80L).
- Enforce `QA-GIT-GATE-01`: verify fresh evidence before claiming PASS and stop at certified local `git commit` (NEVER auto `git push`).
EOF

  echo "✔ [Antigravity Plugin] Bundle ensamblado en ${OUT_DIR} (v${version})"
}

main() {
  parse_args "$@"
  validate_inputs
  write_bundle
}

main "$@"
