# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

setup() {
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'
  load '/opt/bats-libs/bats-mock/load.bash'

  if [ -f "${BATS_TEST_DIRNAME}/../../scripts/limpieza.sh" ]; then
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  elif [ -f "/repo/scripts/limpieza.sh" ]; then
    REPO_ROOT="/repo"
  else
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  fi
  CLEAN_SCRIPT="${REPO_ROOT}/scripts/limpieza.sh"

  FAKE_ROOT="${BATS_TEST_TMPDIR}/workspace"
  FAKE_HOME="${BATS_TEST_TMPDIR}/home"
  FAKE_TMP="${BATS_TEST_TMPDIR}/tmp"
  FAKE_BIN="${BATS_TEST_TMPDIR}/bin"

  mkdir -p "${FAKE_ROOT}/scripts" "${FAKE_HOME}/.cache" "${FAKE_TMP}" "${FAKE_BIN}"
  cp "${CLEAN_SCRIPT}" "${FAKE_ROOT}/scripts/limpieza.sh"
  chmod +x "${FAKE_ROOT}/scripts/limpieza.sh"

  for tool in bash dirname cd pwd find rm id; do
    resolved="$(command -v "${tool}" || true)"
    if [ -n "${resolved}" ]; then
      ln -sf "${resolved}" "${FAKE_BIN}/${tool}"
    fi
  done
}

@test "limpieza.sh: purga Nivel 1 preservando reportes humanos Nivel 2 e invariantes 11X, y purga Nivel 2 con --include-reports" {
  mkdir -p "${FAKE_ROOT}/allure-results" "${FAKE_ROOT}/.pytest_cache" "${FAKE_ROOT}/.ruff_cache" \
    "${FAKE_ROOT}/.deepeval" "${FAKE_ROOT}/.promptfoo" "${FAKE_ROOT}/src" "${FAKE_ROOT}/reports" \
    "${FAKE_ROOT}/.angular/cache" "${FAKE_ROOT}/.svelte-kit" "${FAKE_ROOT}/.next" "${FAKE_ROOT}/.output" \
    "${FAKE_ROOT}/react-frontend/.angular" "${FAKE_ROOT}/react-frontend/.svelte-kit" \
    "${FAKE_ROOT}/vue3/.nuxt" "${FAKE_ROOT}/vue3/.svelte-kit" \
    "${FAKE_ROOT}/prometheus_data" "${FAKE_ROOT}/mcp-server/dist" "${FAKE_ROOT}/.agents/proposals" \
    "${FAKE_ROOT}/.agents/backups" "${FAKE_ROOT}/.agents/.cache/coverage" "${FAKE_ROOT}/.agents/artifacts" \
    "${FAKE_ROOT}/graphify-out/cache" "${FAKE_TMP}/qa11x-certify.xyz" "${FAKE_ROOT}/mobile-appium/.pnpm-store"
  touch "${FAKE_ROOT}/sbom.cyclonedx.json" "${FAKE_ROOT}/.DS_Store" "${FAKE_ROOT}/src/Thumbs.db" \
    "${FAKE_ROOT}/src/edit.swp" "${FAKE_ROOT}/src/old.bak" "${FAKE_ROOT}/ACTIVE_TASK.md" \
    "${FAKE_ROOT}/.agents/.cache/coverage/py.xml" "${FAKE_ROOT}/.agents/artifacts/PR_VERDICT.md" \
    "${FAKE_ROOT}/reports/summary.json" "${FAKE_ROOT}/app.log" \
    "${FAKE_ROOT}/graphify-out/junk.tmp" "${FAKE_TMP}/qa-11x-last-failure.json" \
    "${FAKE_TMP}/graphify_ast.test123.log" "${FAKE_ROOT}/mobile-appium/.pnpm-store/v3"

  echo "// dist" >"${FAKE_ROOT}/mcp-server/dist/index.js"
  echo '{"version":"2.20.3"}' >"${FAKE_ROOT}/.qa-11x-version"
  echo "env: {}" >"${FAKE_ROOT}/zap.yaml"
  echo "# active" >"${FAKE_ROOT}/.agents/ACTIVE_TASK.md"
  echo '{"evidence":true}' >"${FAKE_ROOT}/.agents/.qa-evidence.json"
  echo '{"status":"IN_PROGRESS"}' >"${FAKE_ROOT}/.agents/.cache/session_checkpoint.json"
  echo '{"sessions":{}}' >"${FAKE_ROOT}/.agents/.cache/certify_state.json"
  echo '{"status":"failed"}' >"${FAKE_ROOT}/.agents/.cache/qa-11x-last-failure.json"
  echo "{}" >"${FAKE_ROOT}/graphify-out/graph.json"
  echo "# report" >"${FAKE_ROOT}/graphify-out/GRAPH_REPORT.md"
  echo "<html/>" >"${FAKE_ROOT}/graphify-out/graph.html"
  echo "{}" >"${FAKE_ROOT}/graphify-out/manifest.json"

  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --quiet
  assert_success

  # Nivel 1 purgado en modo normal
  [ ! -d "${FAKE_ROOT}/.pytest_cache" ]
  [ ! -d "${FAKE_ROOT}/.ruff_cache" ]
  [ ! -d "${FAKE_ROOT}/.deepeval" ]
  [ ! -d "${FAKE_ROOT}/.promptfoo" ]
  [ ! -d "${FAKE_ROOT}/.angular" ]
  [ ! -d "${FAKE_ROOT}/.svelte-kit" ]
  [ ! -d "${FAKE_ROOT}/.next" ]
  [ ! -d "${FAKE_ROOT}/.output" ]
  [ ! -d "${FAKE_ROOT}/react-frontend/.angular" ]
  [ ! -d "${FAKE_ROOT}/react-frontend/.svelte-kit" ]
  [ ! -d "${FAKE_ROOT}/vue3/.nuxt" ]
  [ ! -d "${FAKE_ROOT}/vue3/.svelte-kit" ]
  [ ! -f "${FAKE_ROOT}/.DS_Store" ]
  [ ! -f "${FAKE_ROOT}/src/Thumbs.db" ]
  [ ! -f "${FAKE_ROOT}/src/edit.swp" ]
  [ -f "${FAKE_ROOT}/src/old.bak" ]
  [ ! -f "${FAKE_ROOT}/ACTIVE_TASK.md" ]
  [ ! -f "${FAKE_ROOT}/graphify-out/junk.tmp" ]
  [ ! -d "${FAKE_ROOT}/graphify-out/cache" ]
  [ ! -f "${FAKE_TMP}/qa-11x-last-failure.json" ]
  [ ! -f "${FAKE_TMP}/graphify_ast.test123.log" ]
  [ ! -d "${FAKE_TMP}/qa11x-certify.xyz" ]

  # Nivel 2 (reportes y logs humanos) preservado en modo normal
  [ -d "${FAKE_ROOT}/allure-results" ]
  [ -f "${FAKE_ROOT}/sbom.cyclonedx.json" ]
  [ -d "${FAKE_ROOT}/.agents/artifacts" ]
  [ -f "${FAKE_ROOT}/.agents/artifacts/PR_VERDICT.md" ]
  [ -d "${FAKE_ROOT}/reports" ]
  [ -f "${FAKE_ROOT}/app.log" ]
  [ -d "${FAKE_ROOT}/prometheus_data" ]

  # Invariantes preservados
  [ -f "${FAKE_ROOT}/.agents/.cache/coverage/py.xml" ]
  [ -f "${FAKE_ROOT}/.agents/ACTIVE_TASK.md" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/session_checkpoint.json" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/certify_state.json" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/qa-11x-last-failure.json" ]
  [ -f "${FAKE_ROOT}/mcp-server/dist/index.js" ]
  [ -f "${FAKE_ROOT}/.qa-11x-version" ]
  [ -f "${FAKE_ROOT}/zap.yaml" ]
  [ -f "${FAKE_ROOT}/graphify-out/graph.json" ]
  [ -f "${FAKE_ROOT}/graphify-out/GRAPH_REPORT.md" ]
  [ -f "${FAKE_ROOT}/graphify-out/graph.html" ]
  [ -f "${FAKE_ROOT}/graphify-out/manifest.json" ]
  [ -f "${FAKE_ROOT}/.agents/.qa-evidence.json" ]
  [ -d "${FAKE_ROOT}/.agents/proposals" ]

  # --include-reports purga Nivel 2 preservando Nivel 3 e invariantes
  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --include-reports --quiet
  assert_success
  [ ! -d "${FAKE_ROOT}/allure-results" ]
  [ ! -f "${FAKE_ROOT}/sbom.cyclonedx.json" ]
  [ ! -d "${FAKE_ROOT}/.agents/artifacts" ]
  [ ! -d "${FAKE_ROOT}/reports" ]
  [ ! -f "${FAKE_ROOT}/app.log" ]
  [ -d "${FAKE_ROOT}/prometheus_data" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/coverage/py.xml" ]
  [ -f "${FAKE_ROOT}/.agents/.qa-evidence.json" ]
  [ -d "${FAKE_ROOT}/.agents/proposals" ]
}

@test "limpieza.sh --deep: purga Nivel 2 + Nivel 3 preservando BREAKER-42, last-failure, ACTIVE_TASK.md y mcp-server/dist" {
  mkdir -p "${FAKE_ROOT}/mcp-server/dist" "${FAKE_ROOT}/prometheus_data" "${FAKE_ROOT}/reports" \
    "${FAKE_ROOT}/.agents/proposals" "${FAKE_ROOT}/.agents/backups" "${FAKE_ROOT}/.agents/.cache/coverage" "${FAKE_ROOT}/.agents/.cache/sarif"
  echo "// dist" >"${FAKE_ROOT}/mcp-server/dist/index.js"
  echo "# active" >"${FAKE_ROOT}/.agents/ACTIVE_TASK.md"
  echo '{"evidence":true}' >"${FAKE_ROOT}/.agents/.qa-evidence.json"
  echo '{"status":"IN_PROGRESS"}' >"${FAKE_ROOT}/.agents/.cache/session_checkpoint.json"
  echo '{"sessions":{}}' >"${FAKE_ROOT}/.agents/.cache/certify_state.json"
  echo '{"status":"failed"}' >"${FAKE_ROOT}/.agents/.cache/qa-11x-last-failure.json"
  echo "<cov/>" >"${FAKE_ROOT}/.agents/.cache/coverage/py.xml"
  echo "{}" >"${FAKE_ROOT}/.agents/.cache/sarif/scan.sarif"
  echo "# draft" >"${FAKE_ROOT}/.agents/proposals/p.md"
  echo "bak" >"${FAKE_ROOT}/.agents/backups/b.md"
  echo "scoped-bak" >"${FAKE_ROOT}/.agents/old.bak"
  mkdir -p "${FAKE_ROOT}/src"
  echo "user-bak" >"${FAKE_ROOT}/src/keep.bak"

  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --quiet --deep
  assert_success
  [ ! -f "${FAKE_ROOT}/.agents/old.bak" ]
  [ -f "${FAKE_ROOT}/src/keep.bak" ]

  [ ! -d "${FAKE_ROOT}/reports" ]
  [ ! -d "${FAKE_ROOT}/prometheus_data" ]
  [ ! -d "${FAKE_ROOT}/.agents/proposals" ]
  [ ! -d "${FAKE_ROOT}/.agents/backups" ]
  [ ! -f "${FAKE_ROOT}/.agents/.qa-evidence.json" ]
  [ ! -d "${FAKE_ROOT}/.agents/.cache/coverage" ]
  [ ! -d "${FAKE_ROOT}/.agents/.cache/sarif" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/certify_state.json" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/session_checkpoint.json" ]
  [ -f "${FAKE_ROOT}/.agents/.cache/qa-11x-last-failure.json" ]
  [ -f "${FAKE_ROOT}/.agents/ACTIVE_TASK.md" ]
  [ -f "${FAKE_ROOT}/mcp-server/dist/index.js" ]
}

@test "limpieza.sh: purga caches v3 en normal y reportes v3 (playwright-report, wdio-logs, errorShots) solo con --include-reports" {
  mkdir -p "${FAKE_ROOT}/playwright-report" "${FAKE_ROOT}/.mutmut-cache" "${FAKE_ROOT}/.trivycache" \
    "${FAKE_ROOT}/mobile-appium/wdio-logs" "${FAKE_ROOT}/mobile-appium/errorShots"
  touch "${FAKE_ROOT}/playwright-report/index.html" "${FAKE_ROOT}/.mutmut-cache/cache.sqlite" \
    "${FAKE_ROOT}/mobile-appium/wdio-logs/wdio.log" "${FAKE_ROOT}/mobile-appium/errorShots/err.png"

  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --quiet
  assert_success

  [ ! -d "${FAKE_ROOT}/.mutmut-cache" ]
  [ ! -d "${FAKE_ROOT}/.trivycache" ]
  [ -d "${FAKE_ROOT}/playwright-report" ]
  [ -d "${FAKE_ROOT}/mobile-appium/wdio-logs" ]
  [ -d "${FAKE_ROOT}/mobile-appium/errorShots" ]

  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --include-reports --quiet
  assert_success

  [ ! -d "${FAKE_ROOT}/playwright-report" ]
  [ ! -d "${FAKE_ROOT}/mobile-appium/wdio-logs" ]
  [ ! -d "${FAKE_ROOT}/mobile-appium/errorShots" ]
}

@test "limpieza.sh stacks (10 stacks): 3 niveles sin borrar imagenes Docker en --deep y --rmi local solo con --docker-prune --yes" {
  local stack_docker_log="${BATS_TEST_TMPDIR}/stack_docker.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${stack_docker_log}"
if [ "\${1:-}" = "compose" ] && [ "\${2:-}" = "--profile" ]; then
  exit 1
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  for stack in ai-evals bash-scripts fastapi mobile-appium node-backend php python react-frontend vibe-rescue vue3; do
    stack_dir="${BATS_TEST_TMPDIR}/${stack}"
    mkdir -p "${stack_dir}/graphify-out/cache" "${stack_dir}/.trivycache" \
      "${stack_dir}/.pytest_cache" "${stack_dir}/wdio-logs" "${stack_dir}/coverage" \
      "${stack_dir}/htmlcov" "${stack_dir}/coverage_report" "${stack_dir}/.eslintcache" \
      "${stack_dir}/.wdio-cache" "${stack_dir}/.bats-battery" \
      "${stack_dir}/.agents/proposals" "${stack_dir}/.agents/backups" \
      "${stack_dir}/node_modules" "${stack_dir}/.venv" "${stack_dir}/vendor" "${stack_dir}/.phpunit.cache" \
      "${stack_dir}/reports" "${stack_dir}/prometheus_data" "${stack_dir}/dist"
    cp "${REPO_ROOT}/${stack}/limpieza.sh" "${stack_dir}/limpieza.sh"
    chmod +x "${stack_dir}/limpieza.sh"
    echo "{}" >"${stack_dir}/graphify-out/graph.json"
    echo "tmp" >"${stack_dir}/graphify-out/junk.tmp"
    echo "log" >"${stack_dir}/wdio-logs/run.log"
    echo "cov" >"${stack_dir}/.coverage"
    echo "v" >"${stack_dir}/.trivycache/db"
    echo "nm" >"${stack_dir}/node_modules/pkg.txt"
    echo "vn" >"${stack_dir}/vendor/pkg.txt"
    echo "rep" >"${stack_dir}/reports/r.txt"
    echo "prom" >"${stack_dir}/prometheus_data/p.db"
    echo "dist" >"${stack_dir}/dist/app.js"

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --help
    assert_success
    assert_output --partial "--include-reports"

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --opcion-invalida
    assert_failure 1

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --docker-prune --quiet
    assert_failure 1

    # Nivel 1: purga cachés técnicas, preserva reportes humanos e imágenes Docker
    : >"${stack_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --quiet
    assert_success
    [ ! -d "${stack_dir}/.trivycache" ]
    case "${stack}" in
      ai-evals | fastapi | python | vibe-rescue)
        [ ! -d "${stack_dir}/.pytest_cache" ]
        [ ! -f "${stack_dir}/.coverage" ]
        [ -d "${stack_dir}/htmlcov" ]
        ;;
      node-backend | react-frontend | vue3)
        [ ! -d "${stack_dir}/.eslintcache" ]
        [ -d "${stack_dir}/coverage" ]
        ;;
      mobile-appium)
        [ ! -d "${stack_dir}/.wdio-cache" ]
        [ -d "${stack_dir}/wdio-logs" ]
        [ -d "${stack_dir}/coverage" ]
        ;;
      bash-scripts)
        [ ! -d "${stack_dir}/.bats-battery" ]
        [ -d "${stack_dir}/coverage_report" ]
        ;;
      php)
        [ ! -d "${stack_dir}/.phpunit.cache" ]
        [ -d "${stack_dir}/htmlcov" ]
        ;;
    esac
    [ ! -f "${stack_dir}/graphify-out/junk.tmp" ]
    [ -f "${stack_dir}/graphify-out/graph.json" ]
    [ -d "${stack_dir}/.agents/proposals" ]
    [ -d "${stack_dir}/node_modules" ]
    [ -d "${stack_dir}/vendor" ]
    [ -d "${stack_dir}/reports" ]
    [ -d "${stack_dir}/prometheus_data" ]
    [ -d "${stack_dir}/dist" ]
    run grep -F -- "--rmi local" "${stack_docker_log}"
    assert_failure

    # Nivel 2: --include-reports purga reportes humanos preservando Nivel 3 e imágenes Docker
    : >"${stack_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --include-reports --quiet
    assert_success
    [ ! -d "${stack_dir}/reports" ]
    case "${stack}" in
      ai-evals | fastapi | python | vibe-rescue | php)
        [ ! -d "${stack_dir}/htmlcov" ]
        ;;
      mobile-appium | node-backend | react-frontend | vue3)
        [ ! -d "${stack_dir}/coverage" ]
        ;;
      bash-scripts)
        [ ! -d "${stack_dir}/coverage_report" ]
        ;;
    esac
    if [ "${stack}" = "mobile-appium" ]; then
      [ ! -d "${stack_dir}/wdio-logs" ]
    fi
    [ -d "${stack_dir}/.agents/proposals" ]
    [ -d "${stack_dir}/node_modules" ]
    [ -d "${stack_dir}/prometheus_data" ]
    [ -d "${stack_dir}/dist" ]
    run grep -F -- "--rmi local" "${stack_docker_log}"
    assert_failure

    # Nivel 3: --deep purga estado persistente SIN borrar imágenes Docker (--rmi local)
    : >"${stack_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --deep --quiet
    assert_success
    [ ! -d "${stack_dir}/.agents/proposals" ]
    [ ! -d "${stack_dir}/.agents/backups" ]
    [ ! -d "${stack_dir}/prometheus_data" ]
    [ ! -d "${stack_dir}/dist" ]
    if [ "${stack}" = "php" ]; then
      [ ! -d "${stack_dir}/vendor" ]
      [ -d "${stack_dir}/node_modules" ]
      [ -d "${stack_dir}/.venv" ]
    else
      [ ! -d "${stack_dir}/node_modules" ]
      [ ! -d "${stack_dir}/.venv" ]
    fi
    run grep -F -- "--rmi local" "${stack_docker_log}"
    assert_failure

    # Solo --docker-prune --yes aplica --rmi local + hook local seguro (sin symlink)
    printf 'printf "stack-hook-ok\\n" >"%s/.stack_hook_ran"\n' "${stack_dir}" >"${stack_dir}/.agents/limpieza.local.sh"
    : >"${stack_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --docker-prune --yes --quiet
    assert_success
    run grep -F -- "--rmi local" "${stack_docker_log}"
    assert_success
    [ -f "${stack_dir}/.stack_hook_ran" ]
    rm -f "${stack_dir}/.stack_hook_ran" "${stack_dir}/.agents/limpieza.local.sh"
    printf 'printf "pwned"\n' >"${BATS_TEST_TMPDIR}/outside_${stack}_hook.sh"
    ln -s "${BATS_TEST_TMPDIR}/outside_${stack}_hook.sh" "${stack_dir}/.agents/limpieza.local.sh"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --quiet
    assert_success
    [ ! -f "${stack_dir}/.stack_hook_ran" ]
  done
}

@test "limpieza.sh stacks poliglotas (dotnet, java, go, flutter, rust, iac): 3 niveles, preservacion target/ L2 y --docker-prune --yes" {
  local poly_docker_log="${BATS_TEST_TMPDIR}/poly_docker.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${poly_docker_log}"
if [ "\${1:-}" = "compose" ] && [ "\${2:-}" = "--profile" ]; then
  exit 1
fi
if [ "\${1:-}" = "run" ]; then
  exit 1
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  for stack in dotnet java go flutter rust iac; do
    stack_dir="${BATS_TEST_TMPDIR}/${stack}"
    mkdir -p "${stack_dir}/graphify-out/cache" "${stack_dir}/.trivycache" \
      "${stack_dir}/.agents/proposals" "${stack_dir}/.agents/backups" \
      "${stack_dir}/reports" "${stack_dir}/coverage" "${stack_dir}/TestResults" \
      "${stack_dir}/bin" "${stack_dir}/obj" "${stack_dir}/StrykerOutput" \
      "${stack_dir}/.gradle" "${stack_dir}/target/classes" "${stack_dir}/target/site/jacoco" \
      "${stack_dir}/target/pit-reports" "${stack_dir}/target/karate-reports" \
      "${stack_dir}/build/tmp" "${stack_dir}/build/reports" \
      "${stack_dir}/.gocache" "${stack_dir}/.golangci-cache" \
      "${stack_dir}/.dart_tool" "${stack_dir}/mutation-report" \
      "${stack_dir}/mutants.out" "${stack_dir}/.terraform"
    cp "${REPO_ROOT}/${stack}/limpieza.sh" "${stack_dir}/limpieza.sh"
    chmod +x "${stack_dir}/limpieza.sh"
    echo "{}" >"${stack_dir}/graphify-out/graph.json"
    echo "tmp" >"${stack_dir}/graphify-out/junk.tmp"
    echo "rep" >"${stack_dir}/reports/r.txt"
    echo "jac" >"${stack_dir}/target/site/jacoco/jacoco.xml"

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --help
    assert_success
    assert_output --partial "--include-reports"

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --opcion-invalida
    assert_failure 1

    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --docker-prune --quiet
    assert_failure 1

    # Nivel 1: purga cachés técnicas, preserva reportes humanos (incl. target/site/jacoco en Java/Rust)
    : >"${poly_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --quiet
    assert_success
    [ ! -d "${stack_dir}/.trivycache" ]
    [ ! -f "${stack_dir}/graphify-out/junk.tmp" ]
    [ -f "${stack_dir}/graphify-out/graph.json" ]
    [ -d "${stack_dir}/reports" ]
    case "${stack}" in
      dotnet)
        [ ! -d "${stack_dir}/bin" ]
        [ ! -d "${stack_dir}/obj" ]
        [ ! -d "${stack_dir}/StrykerOutput" ]
        [ -d "${stack_dir}/TestResults" ]
        ;;
      java)
        [ ! -d "${stack_dir}/.gradle" ]
        [ ! -d "${stack_dir}/target/classes" ]
        [ -f "${stack_dir}/target/site/jacoco/jacoco.xml" ]
        [ -d "${stack_dir}/target/pit-reports" ]
        [ -d "${stack_dir}/build/reports" ]
        ;;
      go)
        [ ! -d "${stack_dir}/.gocache" ]
        [ ! -d "${stack_dir}/.golangci-cache" ]
        [ -d "${stack_dir}/coverage" ]
        ;;
      flutter)
        [ ! -d "${stack_dir}/.dart_tool" ]
        [ -d "${stack_dir}/coverage" ]
        [ -d "${stack_dir}/mutation-report" ]
        ;;
      rust)
        [ ! -d "${stack_dir}/mutants.out" ]
        [ ! -d "${stack_dir}/target/classes" ]
        [ -d "${stack_dir}/target/karate-reports" ]
        [ -d "${stack_dir}/coverage" ]
        ;;
      iac)
        [ ! -d "${stack_dir}/.terraform" ]
        [ -d "${stack_dir}/reports" ]
        ;;
    esac
    run grep -F -- "--rmi local" "${poly_docker_log}"
    assert_failure

    # Nivel 2: --include-reports purga reportes humanos preservando Nivel 3 e imágenes Docker
    : >"${poly_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --include-reports --quiet
    assert_success
    [ ! -d "${stack_dir}/reports" ]
    [ -d "${stack_dir}/.agents/proposals" ]
    run grep -F -- "--rmi local" "${poly_docker_log}"
    assert_failure

    # Nivel 3: --deep purga estado persistente SIN --rmi local
    : >"${poly_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --deep --quiet
    assert_success
    [ ! -d "${stack_dir}/.agents/proposals" ]
    [ ! -d "${stack_dir}/.agents/backups" ]
    run grep -F -- "--rmi local" "${poly_docker_log}"
    assert_failure

    # --docker-prune --yes aplica --rmi local + hook local no-symlink
    printf 'printf "poly-hook-ok\\n" >"%s/.poly_hook_ran"\n' "${stack_dir}" >"${stack_dir}/.agents/limpieza.local.sh"
    : >"${poly_docker_log}"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --docker-prune --yes
    assert_success
    run grep -F -- "--rmi local" "${poly_docker_log}"
    assert_success
    [ -f "${stack_dir}/.poly_hook_ran" ]
    rm -f "${stack_dir}/.poly_hook_ran" "${stack_dir}/.agents/limpieza.local.sh"
    printf 'printf "pwned"\n' >"${BATS_TEST_TMPDIR}/outside_poly_${stack}_hook.sh"
    ln -s "${BATS_TEST_TMPDIR}/outside_poly_${stack}_hook.sh" "${stack_dir}/.agents/limpieza.local.sh"
    run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${stack_dir}/limpieza.sh" --quiet
    assert_success
    [ ! -f "${stack_dir}/.poly_hook_ran" ]
  done
}

@test "limpieza.sh: --deep desacoplado de poda Docker, --docker-prune fail-fast sin --yes y poda acotada al proyecto con --yes" {
  local docker_log="${BATS_TEST_TMPDIR}/limpieza_docker.log"
  : >"${docker_log}"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${docker_log}"
if [ "\${1:-}" = "compose" ] && [[ "\$*" == *"--rmi local"* ]]; then
  exit 1
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  mkdir -p "${FAKE_ROOT}/.agents/proposals" "${FAKE_ROOT}/mobile-appium/.pnpm-store" "${FAKE_ROOT}/fastapi"
  printf 'p\n' >"${FAKE_ROOT}/.agents/proposals/p.md"
  printf 'services:\n  api:\n    image: alpine\n' >"${FAKE_ROOT}/fastapi/docker-compose.qa.yml"

  # Fail-fast: --docker-prune sin --yes no borra nada ni ejecuta docker
  : >"${docker_log}"
  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --docker-prune --quiet
  assert_failure 1
  assert_output --partial "--yes"
  [ -d "${FAKE_ROOT}/.agents/proposals" ]
  [ -d "${FAKE_ROOT}/mobile-appium/.pnpm-store" ]
  [ ! -s "${docker_log}" ]

  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --deep --quiet
  assert_success
  [ ! -d "${FAKE_ROOT}/.agents/proposals" ]
  [ ! -d "${FAKE_ROOT}/mobile-appium/.pnpm-store" ]
  run grep -F "system prune" "${docker_log}"
  assert_failure
  run grep -F -- "--rmi local" "${docker_log}"
  assert_failure

  : >"${docker_log}"
  run env HOME="${FAKE_HOME}" TMPDIR="${FAKE_TMP}" PATH="${FAKE_BIN}:/usr/bin:/bin" LC_ALL=C "${FAKE_ROOT}/scripts/limpieza.sh" --docker-prune --yes --quiet
  assert_success
  run grep -F -- "--rmi local" "${docker_log}"
  assert_success
  run grep -F "system prune" "${docker_log}"
  assert_failure

  run grep -F -- "--network none" "${FAKE_ROOT}/scripts/limpieza.sh"
  assert_success
  run grep -F -- "chown -hR" "${FAKE_ROOT}/scripts/limpieza.sh"
  assert_success
}

@test "limpieza.sh: cubre parada de compose, contenedores exited con working_dir coincidente, example/ y banner sin --quiet" {
  local cid_ws="${BATS_TEST_TMPDIR}/limp_compose_ws"
  local cid_bin="${BATS_TEST_TMPDIR}/limp_compose_bin"
  local cid_log="${BATS_TEST_TMPDIR}/limp_compose.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_compose_home"
  mkdir -p "${cid_ws}/scripts" "${cid_ws}/fastapi" "${cid_ws}/mcp-server/example/node_modules" "${cid_bin}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${cid_ws}/scripts/limpieza.sh"
  chmod +x "${cid_ws}/scripts/limpieza.sh"
  printf 'services:\n  api:\n    image: alpine\n' >"${cid_ws}/fastapi/docker-compose.qa.yml"
  printf 'x\n' >"${cid_ws}/mcp-server/example/node_modules/mod.js"

  cat >"${cid_bin}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${cid_log}"
case "\$1" in
  ps)
    printf 'cid_match\ncid_other\n'
    ;;
  inspect)
    if [[ "\$*" == *"cid_match"* ]]; then
      printf '%s|proj_match\n' "${cid_ws}"
    else
      printf '/unrelated/path|proj_other\n'
    fi
    ;;
  compose)
    exit 0
    ;;
esac
exit 0
EOF
  chmod +x "${cid_bin}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${cid_bin}:/usr/bin:/bin" LC_ALL=C "${cid_ws}/scripts/limpieza.sh"
  assert_success
  assert_output --partial "[Clean 11X]"
  [ ! -d "${cid_ws}/mcp-server/example/node_modules" ]
  run grep -F "compose --profile * -f docker-compose.qa.yml down" "${cid_log}"
  assert_success
  run grep -F "rm -fv cid_match" "${cid_log}"
  assert_success
  run grep -F "network rm proj_match_default" "${cid_log}"
  assert_success
  run grep -F "rm -fv cid_other" "${cid_log}"
  assert_failure
}

@test "limpieza.sh: fallback docker compose down sin --profile y omite etiqueta vacía" {
  local fb_ws="${BATS_TEST_TMPDIR}/limp_fb_ws"
  local fb_bin="${BATS_TEST_TMPDIR}/limp_fb_bin"
  local fb_log="${BATS_TEST_TMPDIR}/limp_fb.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_fb_home"
  mkdir -p "${fb_ws}/scripts" "${fb_ws}/fastapi" "${fb_bin}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${fb_ws}/scripts/limpieza.sh"
  chmod +x "${fb_ws}/scripts/limpieza.sh"
  printf 'services:\n  api:\n    image: alpine\n' >"${fb_ws}/fastapi/docker-compose.qa.yml"

  cat >"${fb_bin}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${fb_log}"
case "\$1" in
  ps) printf 'cid_empty\n' ;;
  inspect) printf '<no value>|<no value>\n' ;;
  compose)
    if [[ "\$*" == *"--profile"* ]]; then exit 1; fi
    exit 1
    ;;
esac
exit 0
EOF
  chmod +x "${fb_bin}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${fb_bin}:/usr/bin:/bin" LC_ALL=C "${fb_ws}/scripts/limpieza.sh" --quiet
  assert_success
  run grep -F "compose -f docker-compose.qa.yml down" "${fb_log}"
  assert_success
  run grep -F "rm -fv cid_empty" "${fb_log}"
  assert_failure
}

@test "limpieza.sh: excluye docs/examples, borra *.11x-backup/*.11x-incoming en --deep y ejecuta hook local sin symlink" {
  local d4_ws="${BATS_TEST_TMPDIR}/limp_d4_ws"
  local d4_bin="${BATS_TEST_TMPDIR}/limp_d4_bin"
  local d4_log="${BATS_TEST_TMPDIR}/limp_d4.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_d4_home"
  mkdir -p "${d4_ws}/scripts" "${d4_ws}/docs/examples/fastapi" "${d4_ws}/.agents" "${d4_bin}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${d4_ws}/scripts/limpieza.sh"
  chmod +x "${d4_ws}/scripts/limpieza.sh"
  printf 'services:\n  demo:\n    image: alpine\n' >"${d4_ws}/docs/examples/fastapi/docker-compose.qa.yml"
  printf 'old\n' >"${d4_ws}/AGENTS.md.11x-backup"
  printf 'new\n' >"${d4_ws}/scripts/limpieza.sh.11x-incoming"
  printf 'printf "custom-hook-ran\\n" >"%s"\n' "${d4_ws}/.hook_ran" >"${d4_ws}/.agents/limpieza.local.sh"

  cat >"${d4_bin}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${d4_log}"
exit 0
EOF
  chmod +x "${d4_bin}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${d4_bin}:/usr/bin:/bin" LC_ALL=C "${d4_ws}/scripts/limpieza.sh" --deep --quiet
  assert_success
  [ ! -f "${d4_ws}/AGENTS.md.11x-backup" ]
  [ ! -f "${d4_ws}/scripts/limpieza.sh.11x-incoming" ]
  [ -f "${d4_ws}/.hook_ran" ]
  run grep -F "docs/examples" "${d4_log}"
  assert_failure

  rm -f "${d4_ws}/.hook_ran" "${d4_ws}/.agents/limpieza.local.sh"
  printf 'printf "pwned"\n' >"${BATS_TEST_TMPDIR}/outside_hook.sh"
  ln -s "${BATS_TEST_TMPDIR}/outside_hook.sh" "${d4_ws}/.agents/limpieza.local.sh"
  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${d4_bin}:/usr/bin:/bin" LC_ALL=C "${d4_ws}/scripts/limpieza.sh" --quiet
  assert_success
  [ ! -f "${d4_ws}/.hook_ran" ]
}

@test "limpieza.sh: soporta --help no destructivo y rechaza banderas desconocidas" {
  local ws="${BATS_TEST_TMPDIR}/limp_help_ws"
  mkdir -p "${ws}/scripts"
  cp "${CLEAN_SCRIPT}" "${ws}/scripts/limpieza.sh"
  chmod +x "${ws}/scripts/limpieza.sh"
  printf 'keep\n' >"${ws}/junit.xml"

  run bash "${ws}/scripts/limpieza.sh" --help
  assert_success
  assert_output --partial "Uso: ./scripts/limpieza.sh"
  [ -f "${ws}/junit.xml" ]

  run bash "${ws}/scripts/limpieza.sh" --bandera-invalida
  assert_failure 1
  assert_output --partial "Opción no reconocida"
  [ -f "${ws}/junit.xml" ]
}

@test "limpieza.sh: frena contenedores en restarting con update --restart=no y poda redes huerfanas del proyecto" {
  local ws="${BATS_TEST_TMPDIR}/limp_restart_ws"
  local bin_dir="${BATS_TEST_TMPDIR}/limp_restart_bin"
  local log_file="${BATS_TEST_TMPDIR}/limp_restart.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_restart_home"
  mkdir -p "${ws}/scripts" "${bin_dir}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${ws}/scripts/limpieza.sh"
  chmod +x "${ws}/scripts/limpieza.sh"

  cat >"${bin_dir}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${log_file}"
case "\$1" in
  ps) printf 'cid_loop\n' ;;
  inspect) printf '%s|proj_loop|restarting\n' "${ws}" ;;
  network)
    if [[ "\$2" == "ls" ]]; then printf 'net_orphan_1\n'; fi
    ;;
esac
exit 0
EOF
  chmod +x "${bin_dir}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${bin_dir}:/usr/bin:/bin" LC_ALL=C "${ws}/scripts/limpieza.sh" --quiet
  assert_success
  run grep -F "status=restarting" "${log_file}"
  assert_success
  run grep -F "update --restart=no cid_loop" "${log_file}"
  assert_success
  run grep -F "rm -fv cid_loop" "${log_file}"
  assert_success
  run grep -F "network rm net_orphan_1" "${log_file}"
  assert_success
}

@test "limpieza.sh: fallback Alpine limpia cachés SSR en raíz, frontend/, vue3/ (.nuxt) y react-frontend/ (.svelte-kit/.angular/.next) sin vue3/.svelte-kit" {
  local ws="${BATS_TEST_TMPDIR}/limp_alpine_ws"
  local bin_dir="${BATS_TEST_TMPDIR}/limp_alpine_bin"
  local log_file="${BATS_TEST_TMPDIR}/limp_alpine.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_alpine_home"
  mkdir -p "${ws}/scripts" "${bin_dir}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${ws}/scripts/limpieza.sh"
  chmod +x "${ws}/scripts/limpieza.sh"

  cat >"${bin_dir}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${log_file}"
exit 0
EOF
  chmod +x "${bin_dir}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${bin_dir}:/usr/bin:/bin" LC_ALL=C "${ws}/scripts/limpieza.sh" --quiet
  assert_success
  run grep -F "/workspace/.next" "${log_file}"
  assert_success
  run grep -F "/workspace/.nuxt" "${log_file}"
  assert_success
  run grep -F "/workspace/.svelte-kit" "${log_file}"
  assert_success
  run grep -F "/workspace/.angular" "${log_file}"
  assert_success
  run grep -F "/workspace/frontend/.svelte-kit" "${log_file}"
  assert_success
  run grep -F "/workspace/vue3/.nuxt" "${log_file}"
  assert_success
  run grep -F "/workspace/react-frontend/.svelte-kit" "${log_file}"
  assert_success
  run grep -F "/workspace/vue3/.svelte-kit" "${log_file}"
  assert_failure
}

@test "limpieza.sh: purga .NET bin/ con .csproj y preserva target/site/jacoco en Nivel 1 eliminando target vacío" {
  local ws="${BATS_TEST_TMPDIR}/limp_poly_lvl1"
  local ws_empty="${BATS_TEST_TMPDIR}/limp_poly_empty"
  local bin_dir="${BATS_TEST_TMPDIR}/limp_poly_bin"
  local fake_home="${BATS_TEST_TMPDIR}/limp_poly_home"
  mkdir -p "${ws}/scripts" "${ws}/bin" "${ws}/target/classes" "${ws}/target/site/jacoco" "${ws}/target/site/junk" "${ws_empty}/scripts" "${ws_empty}/target/classes" "${ws_empty}/target/site/junk" "${bin_dir}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${ws}/scripts/limpieza.sh"
  cp "${CLEAN_SCRIPT}" "${ws_empty}/scripts/limpieza.sh"
  chmod +x "${ws}/scripts/limpieza.sh" "${ws_empty}/scripts/limpieza.sh"
  echo "<Project/>" >"${ws}/App.csproj"
  echo "dll" >"${ws}/bin/App.dll"
  echo "cls" >"${ws}/target/classes/A.class"
  echo "html" >"${ws}/target/site/jacoco/index.html"
  echo "tmp" >"${ws}/target/site/junk/a.tmp"
  echo "cls" >"${ws_empty}/target/classes/B.class"
  echo "tmp" >"${ws_empty}/target/site/junk/b.tmp"

  cat >"${bin_dir}/docker" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${bin_dir}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${bin_dir}:/usr/bin:/bin" LC_ALL=C "${ws}/scripts/limpieza.sh" --quiet
  assert_success
  [ ! -d "${ws}/bin" ]
  [ ! -d "${ws}/target/classes" ]
  [ ! -d "${ws}/target/site/junk" ]
  [ -f "${ws}/target/site/jacoco/index.html" ]

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${bin_dir}:/usr/bin:/bin" LC_ALL=C "${ws_empty}/scripts/limpieza.sh" --quiet
  assert_success
  [ ! -d "${ws_empty}/target" ]
}

@test "limpieza.sh: fallo de rm en host activa fallback Alpine endurecido (--cap-drop=ALL, --cpus, --memory, --pids-limit, --network none)" {
  local ws="${BATS_TEST_TMPDIR}/limp_rm_fail_ws"
  local bin_dir="${BATS_TEST_TMPDIR}/limp_rm_fail_bin"
  local docker_log="${BATS_TEST_TMPDIR}/limp_rm_fail_docker.log"
  local fake_home="${BATS_TEST_TMPDIR}/limp_rm_fail_home"
  local real_rm
  real_rm="$(command -v rm)"
  mkdir -p "${ws}/scripts" "${ws}/.pytest_cache" "${ws}/src" "${bin_dir}" "${fake_home}"
  cp "${CLEAN_SCRIPT}" "${ws}/scripts/limpieza.sh"
  chmod +x "${ws}/scripts/limpieza.sh"
  printf 'locked\n' >"${ws}/.pytest_cache/root_owned.tmp"
  printf 'user-backup\n' >"${ws}/src/keep.bak"

  cat >"${bin_dir}/rm" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
  if [[ "\$arg" == *".pytest_cache"* ]]; then
    exit 1
  fi
done
exec "${real_rm}" "\$@"
EOF
  chmod +x "${bin_dir}/rm"

  cat >"${bin_dir}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${docker_log}"
exit 0
EOF
  chmod +x "${bin_dir}/docker"

  run env HOME="${fake_home}" TMPDIR="${BATS_TEST_TMPDIR}" PATH="${bin_dir}:/usr/bin:/bin" LC_ALL=C "${ws}/scripts/limpieza.sh" --quiet
  assert_success
  [ -f "${ws}/src/keep.bak" ]
  run grep -F -- "--cap-drop=ALL" "${docker_log}"
  assert_success
  run grep -F -- "--network none" "${docker_log}"
  assert_success
  run grep -F -- "--cpus=" "${docker_log}"
  assert_success
  run grep -F -- "--memory=" "${docker_log}"
  assert_success
  run grep -F -- "--pids-limit=" "${docker_log}"
  assert_success
}
