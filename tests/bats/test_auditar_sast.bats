#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# BATS tests for scripts/auditar-sast.sh (Milestone 48 — Offline OpenGrep SAST)
# SDD Traceability: REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/auditar-sast.sh"
  TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/bats-sast.XXXXXX")"
  BIN_STUB="${TEST_TMP}/bin"
  WORK_WS="${TEST_TMP}/ws"
  mkdir -p "${BIN_STUB}" "${WORK_WS}"
  export DOCKER_CALLS_LOG="${TEST_TMP}/docker_calls.log"
}

teardown() {
  rm -rf "${TEST_TMP}"
}

_install_docker_stub() {
  cat >"${BIN_STUB}/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${DOCKER_CALLS_LOG}"
case "$*" in
  *opengrep\ scan*)
    if [ "${STUB_OG_RC:-0}" -ne 0 ]; then
      exit "${STUB_OG_RC}"
    fi
    out_dir=""
    prev=""
    for a in "$@"; do
      if [ "${prev}" = "-v" ] && [[ "${a}" == *":/out:rw" ]]; then
        out_dir="${a%:/out:rw}"
      fi
      prev="${a}"
    done
    if [ "${STUB_OG_EMPTY:-0}" = "1" ]; then
      exit 0
    fi
    cat >"${out_dir}/raw-opengrep.sarif" <<'JSON'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","semanticVersion":"2.2.0","rules":[{"id":"qa11x.python.security.cmd","defaultConfiguration":{"level":"error"}}]}},"results":[{"ruleId":"qa11x.python.security.cmd","level":"error","message":{"text":"Unsafe shell"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/app.py"},"region":{"startLine":5,"snippet":{"text":"os.system(x)"}}}}]}]}]}
JSON
    exit 0
    ;;
  *python3*)
    if [ "${STUB_SAN_RC:-0}" = "2" ]; then
      printf 'sanitizer boom\n'
      exit 2
    fi
    if [ "${STUB_SAST_BLOCK:-0}" = "1" ]; then
      printf '{"status":"BLOCKED","exit_code":1,"active_critical_count":1,"active_high_count":1}\n'
      exit 1
    fi
    printf '{"status":"PASSED","exit_code":0,"active_critical_count":0,"active_high_count":1,"blocking_policy":"advisory"}\n'
    exit 0
    ;;
esac
exit 0
STUB
  chmod +x "${BIN_STUB}/docker"
}

@test "auditar-sast.sh --help shows usage, examples, and exit codes (QA-CLI-DUAL-UX-01)" {
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--workspace"* ]]
  [[ "${output}" == *"--json"* ]]
  [[ "${output}" == *"Examples:"* ]]
  [[ "${output}" == *"Exit codes:"* ]]
}

@test "auditar-sast.sh rejects unknown flags, invalid tiers, SEC-PATH-01 escapes, missing docker, and parallel containers" {
  run bash "${SCRIPT}" --bogus-flag
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Opción no reconocida"* ]]

  run bash "${SCRIPT}" --bogus-flag --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"status":"ERROR"'* ]]

  run bash "${SCRIPT}" --workspace "${WORK_WS}" --sarif-out "/etc/evil.sarif" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"SEC-PATH-01"* ]]

  run env QA_MAX_CONCURRENT_CONTAINERS=2 bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"QA_MAX_CONCURRENT_CONTAINERS=1"* ]]

  _install_docker_stub
  run env PATH="${BIN_STUB}:${PATH}" bash "${SCRIPT}" --workspace "${WORK_WS}" --tier bogus --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Tier inválido"* ]]

  NO_DOCKER_BIN="${TEST_TMP}/no-docker-bin"
  mkdir -p "${NO_DOCKER_BIN}"
  ln -s "$(command -v dirname)" "${NO_DOCKER_BIN}/dirname"
  run env PATH="${NO_DOCKER_BIN}" /bin/bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Docker Engine"* ]]
}

@test "auditar-sast.sh invokes pinned OpenGrep offline without docker.sock and covers JSON, human, and error paths" {
  _install_docker_stub

  # 1. Default standard tier (no .qa-11x.json) human-readable PASS + explicit flags
  run env PATH="${BIN_STUB}:${PATH}" STUB_SAST_BLOCK=0 bash "${SCRIPT}" \
    --workspace "${WORK_WS}" \
    --fail-on-high \
    --sarif-out ".agents/.cache/sarif/custom-opengrep.sarif" \
    --baseline ".agents/sarif-baseline.json"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"PASS"* ]]

  # 2. Detected standard tier JSON PASS
  printf '{"schema_version":3,"tier":"standard"}\n' >"${WORK_WS}/.qa-11x.json"
  run env PATH="${BIN_STUB}:${PATH}" STUB_SAST_BLOCK=0 bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"status":"PASSED"'* ]]

  # Verify Rule Zero flags & zero docker.sock in recorded docker calls
  grep -q -- "--network none" "${DOCKER_CALLS_LOG}"
  grep -q -- "--read-only" "${DOCKER_CALLS_LOG}"
  grep -q -- "--cap-drop=ALL" "${DOCKER_CALLS_LOG}"
  grep -q -- "no-new-privileges:true" "${DOCKER_CALLS_LOG}"
  grep -q -- "sinfallas/base-sast-opengrep:2.2.0@sha256:" "${DOCKER_CALLS_LOG}"
  ! grep -q -- "docker.sock" "${DOCKER_CALLS_LOG}"

  # 3. Enterprise tier blocks in JSON and human mode (and preserves active_critical_count)
  grep -q -- "active_critical_count" "${SCRIPT}"
  run env PATH="${BIN_STUB}:${PATH}" STUB_SAST_BLOCK=1 bash "${SCRIPT}" --workspace "${WORK_WS}" --tier enterprise --json
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'"status":"BLOCKED"'* ]]
  [[ "${output}" == *'"active_critical_count":1'* ]]

  run env PATH="${BIN_STUB}:${PATH}" STUB_SAST_BLOCK=1 bash "${SCRIPT}" --workspace "${WORK_WS}" --tier enterprise
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"BLOCKED"* ]]
  [[ "${output}" == *"Remediación"* ]]

  # 4. OpenGrep empty SARIF, unexpected error rc=2, and sanitizer rc=2
  run env PATH="${BIN_STUB}:${PATH}" STUB_OG_EMPTY=1 bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"no produjo salida SARIF"* ]]

  run env PATH="${BIN_STUB}:${PATH}" STUB_OG_RC=2 bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"OpenGrep finalizó"* ]]

  run env PATH="${BIN_STUB}:${PATH}" STUB_SAN_RC=2 bash "${SCRIPT}" --workspace "${WORK_WS}" --json
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Fallo de sanitización"* ]]

  # 5. Gate 7 chaining in certify_task_completion.sh (ORM fail + Squawk pass/fail, traced by kcov)
  local g7_ws="${TEST_TMP}/g7-ws"
  mkdir -p "${g7_ws}/.agents/scripts" "${g7_ws}/scripts" "${g7_ws}/graphify-out"
  printf '{"nodes":[],"links":[]}\n' >"${g7_ws}/graphify-out/graph.json"
  cp "${REPO_ROOT}/.agents/scripts/certify_task_completion.sh" "${g7_ws}/.agents/scripts/certify_task_completion.sh"
  chmod +x "${g7_ws}/.agents/scripts/certify_task_completion.sh"
  cat >"${g7_ws}/scripts/auditar-infra.sh" <<'EOF'
#!/usr/bin/env bash
echo "✔ [Trivy] stub OK"
EOF
  chmod +x "${g7_ws}/scripts/auditar-infra.sh"
  printf 'print("✔ [Manifest] stub OK")\n' >"${g7_ws}/scripts/generar-manifiesto.py"
  local stub_py
  for stub_py in \
    verify_json_no_duplicate_keys.py \
    verify_zero_orphan_vue_components.py \
    verify_no_orphan_api_endpoints.py \
    verify_topological_health.py \
    verify_roadmap_consistency.py; do
    printf 'print("✔ [%s] stub OK")\n' "${stub_py}" >"${g7_ws}/.agents/scripts/${stub_py}"
  done
  cat >"${g7_ws}/.agents/scripts/verify_alembic_orm_parity.py" <<'PY'
import os, sys
sys.exit(int(os.environ.get("STUB_ORM_RC", "20")))
PY
  cat >"${g7_ws}/.agents/scripts/verify_pg_migration_safety.py" <<'PY'
import os, sys
sys.exit(int(os.environ.get("STUB_MIG_RC", "0")))
PY
  run env STUB_ORM_RC=1 STUB_MIG_RC=0 LC_ALL=C bash "${g7_ws}/.agents/scripts/certify_task_completion.sh"
  [ "${status}" -eq 1 ]
  run env STUB_ORM_RC=20 STUB_MIG_RC=1 LC_ALL=C bash "${g7_ws}/.agents/scripts/certify_task_completion.sh"
  [ "${status}" -eq 1 ]
  run env STUB_ORM_RC=20 STUB_MIG_RC=0 LC_ALL=C bash "${g7_ws}/.agents/scripts/certify_task_completion.sh"
  [ "${status}" -eq 0 ]
}
