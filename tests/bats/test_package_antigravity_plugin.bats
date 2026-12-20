# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Verifies REQ-001 (Antigravity native plugin bundler)

setup() {
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'

  if [ -f "${BATS_TEST_DIRNAME}/../../scripts/package-antigravity-plugin.sh" ]; then
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  elif [ -f "/repo/scripts/package-antigravity-plugin.sh" ]; then
    REPO_ROOT="/repo"
  else
    REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  fi
  BUNDLER="${REPO_ROOT}/scripts/package-antigravity-plugin.sh"
}

@test "REQ-001: --help muestra uso y retorna 0" {
  run bash "${BUNDLER}" --help
  assert_success
  assert_output --partial "package-antigravity-plugin.sh"
}

@test "REQ-001: argumentos inválidos o faltantes retornan exit 2" {
  run bash "${BUNDLER}"
  assert_failure 2
  assert_output --partial "debe indicar --out"

  run bash "${BUNDLER}" --repo-root
  assert_failure 2
  assert_output --partial "falta argumento para --repo-root"

  run bash "${BUNDLER}" --out
  assert_failure 2
  assert_output --partial "falta argumento para --out"

  run bash "${BUNDLER}" --unknown
  assert_failure 2
  assert_output --partial "opción desconocida"
}

@test "REQ-001: rechaza insumos ausentes, versión vacía y path traversal [SEC-PATH-01]" {
  local empty_repo="${BATS_TEST_TMPDIR}/empty_repo"
  mkdir -p "${empty_repo}"

  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/out1"
  assert_failure 1
  assert_output --partial "plugin.json"

  mkdir -p "${empty_repo}/.antigravity-plugin"
  printf '{"name":"qa-11x"}\n' >"${empty_repo}/.antigravity-plugin/plugin.json"
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/out2"
  assert_failure 1
  assert_output --partial ".agents/skills"

  mkdir -p "${empty_repo}/.agents/skills"
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/out3"
  assert_failure 1
  assert_output --partial "qa-logo.jpeg"

  mkdir -p "${empty_repo}/assets"
  printf 'img' >"${empty_repo}/assets/qa-logo.jpeg"
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/../escape"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/out4"
  assert_failure 1
  assert_output --partial "no se pudo leer 'version'"

  # SEG-06: reject /, ., $HOME, symlink, and non-SemVer version
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "/"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "."
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${HOME}"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  local sym_target="${BATS_TEST_TMPDIR}/sym_real"
  mkdir -p "${sym_target}"
  ln -s "${sym_target}" "${BATS_TEST_TMPDIR}/sym_out"
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/sym_out"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  printf '{"name":"qa-11x","version":"1.0.0;rm -rf /"}\n' >"${empty_repo}/.antigravity-plugin/plugin.json"
  run bash "${BUNDLER}" --repo-root "${empty_repo}" --out "${BATS_TEST_TMPDIR}/out_bad_ver"
  assert_failure 1
  assert_output --partial "SemVer"
}

@test "REQ-001: ensambla bundle Antigravity completo con skills, mcp_config, logo y rules/AGENTS.md" {
  local out_dir="${BATS_TEST_TMPDIR}/agy-bundle"
  run bash "${BUNDLER}" --repo-root "${REPO_ROOT}" --out "${out_dir}"
  assert_success
  assert_output --partial "Bundle ensamblado"

  [ -f "${out_dir}/plugin.json" ]
  [ -f "${out_dir}/mcp_config.json" ]
  [ -f "${out_dir}/assets/qa-logo.jpeg" ]
  [ -f "${out_dir}/rules/AGENTS.md" ]
  [ -f "${out_dir}/skills/qa-11x-architect/SKILL.md" ]

  run grep -F "@sinfallas/mcp-qa-11x@" "${out_dir}/mcp_config.json"
  assert_success
}
