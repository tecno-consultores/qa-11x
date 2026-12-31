// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: [
      'tests/mutation-hardening-m05.unit.ts',
      'tests/sarif-baseline.unit.ts',
      'tests/companion-sarif-toolset.unit.ts',
      'tests/certify-gate.unit.ts',
      'tests/certify-spec-conformance.unit.ts',
      'tests/audit-hardening.unit.ts',
      'tests/audit-remediation-wave-c.unit.ts',
      'tests/red-green-evidence.unit.ts',
      'tests/ola0-remediations.unit.ts',
      'tests/ola1b-diff-and-branch-closure.unit.ts',
      'tests/ola1b-gates-cli-gov-junit.unit.ts',
      'tests/ola2a-auditors-hardening.unit.ts',
      'tests/ola2b-high-fanin.unit.ts',
      'tests/ola3-core-remediations.unit.ts',
      'tests/ola3-review-and-guards.unit.ts',
      'tests/security-auditor.unit.ts',
      'tests/v319-ci-rls-rsc-mobile.unit.ts',
      'tests/v319-unicode-and-mcp-pinning.unit.ts',
      'tests/prepush-ci-parity.unit.ts',
      'tests/workspace-path-validator.unit.ts',
      'tests/path-real-resolver.unit.ts',
      'tests/promptGuard.test.ts',
      'tests/docker-guardrails.unit.ts',
      'tests/tmsSyncCli.test.ts',
      'tests/github-fetcher.unit.ts',
      'tests/stryker-calm-ci-config-hardening.unit.ts',
      'tests/v329-p0-l14-metagates.unit.ts',
      'tests/remote-workspace-runner.unit.ts',
    ],
  },
});
