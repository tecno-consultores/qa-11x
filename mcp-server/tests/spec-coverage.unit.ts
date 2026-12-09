// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { evaluateSpecCoverage } from '../src/tools/test-pyramid/specCoverage.js';

const tempDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('specCoverage (informational Just-In-Time spec coverage in audit_test_pyramid_gaps)', () => {
  it('classifies APPROVED vs DRAFT/BACKFILL specs, identifies unspecced modules, and respects maxItems', () => {
    const dir = mkTmp('qa11x-spec-cov-');
    fs.mkdirSync(path.join(dir, 'docs', 'specs', 'features'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src', 'orders'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src', 'billing'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'workers'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'docs', 'specs', 'features', 'orders.spec.md'),
      '```md\n- **Status:** DRAFT\n```\n- **Status:** APPROVED\n- **Origin:** FORWARD\n- **Scope:** `src/orders/`\n'
    );
    fs.writeFileSync(
      path.join(dir, 'docs', 'specs', 'features', 'billing.spec.md'),
      '- **Status:** DRAFT\n- **Origin:** BACKFILL_AS_BUILT\n- **Scope:** `src/billing/`\n'
    );
    fs.writeFileSync(path.join(dir, 'src', 'orders', 'service.ts'), 'export const o = 1;\n');
    fs.writeFileSync(path.join(dir, 'src', 'billing', 'pay.ts'), 'export const p = 1;\n');
    fs.writeFileSync(path.join(dir, 'workers', 'sync.ts'), 'export const s = 1;\n');
    fs.writeFileSync(path.join(dir, 'index.ts'), 'export const idx = 1;\n');

    const files = [
      'docs/specs/features/orders.spec.md',
      'docs/specs/features/billing.spec.md',
      'src/orders/service.ts',
      'src/billing/pay.ts',
      'workers/sync.ts',
      'index.ts',
      'tests/orders.unit.ts',
    ];

    const summary = evaluateSpecCoverage(dir, files, 1);
    expect(summary.specs_dir).toBe('docs/specs/features');
    expect(summary.spec_files_count).toBe(2);
    expect(summary.approved_specs_count).toBe(1);
    expect(summary.draft_specs_count).toBe(1);
    expect(summary.backfill_draft_count).toBe(1);
    expect(summary.total_unspecced_modules_count).toBe(3);
    expect(summary.unspecced_modules).toHaveLength(1);
    expect(summary.recommended_action).toContain('DRAFT');
    expect(summary.recommended_action).toContain('qa-11x-spec-driven');
  });

  it('handles draft-only, unspecced-only, fully-covered, and symlinked specs safely inside auditTestPyramidGaps', async () => {
    const dir = mkTmp('qa11x-spec-cov-full-');
    fs.mkdirSync(path.join(dir, 'custom', 'specs'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src', 'core'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', specsDir: 'custom/specs' })
    );
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
    fs.writeFileSync(path.join(dir, 'src', 'core', 'app.ts'), 'export const ok = true;\n');

    // 1. Unspecced only
    const res1 = await auditTestPyramidGaps(dir);
    expect(res1.spec_coverage?.specs_dir).toBe('custom/specs');
    expect(res1.spec_coverage?.unspecced_modules).toContain('src/core');
    expect(res1.spec_coverage?.recommended_action).toContain('backfill');

    // 2. Approved covers src/core -> all covered
    fs.writeFileSync(
      path.join(dir, 'custom', 'specs', 'core.spec.md'),
      '- **Status:** APPROVED\n- **Origin:** FORWARD\n- **Scope:** `src/core/app.ts`\n'
    );
    const res2 = evaluateSpecCoverage(dir, ['custom/specs/core.spec.md', 'src/core/app.ts']);
    expect(res2.total_unspecced_modules_count).toBe(0);
    expect(res2.recommended_action).toContain('al día');

    // 3. Draft only (module already covered by approved spec)
    fs.writeFileSync(
      path.join(dir, 'custom', 'specs', 'extra.spec.md'),
      '- **Status:** DRAFT\n- **Origin:** FORWARD\n'
    );
    fs.symlinkSync(
      path.join(dir, 'custom', 'specs', 'core.spec.md'),
      path.join(dir, 'custom', 'specs', 'link.spec.md')
    );
    const res3 = evaluateSpecCoverage(dir, [
      'custom/specs/core.spec.md',
      'custom/specs/extra.spec.md',
      'custom/specs/link.spec.md',
      'src/core/app.ts',
    ]);
    expect(res3.draft_specs_count).toBe(1);
    expect(res3.backfill_draft_count).toBe(0);
    expect(res3.recommended_action).toContain('Status: APPROVED');

    // 4. Unreadable .spec.md falls back safely without throwing
    const unreadable = path.join(dir, 'custom', 'specs', 'locked.spec.md');
    fs.writeFileSync(unreadable, '- **Status:** APPROVED\n');
    fs.chmodSync(unreadable, 0o000);
    try {
      const res4 = evaluateSpecCoverage(dir, ['custom/specs/locked.spec.md', 'src/core/app.ts']);
      expect(res4.spec_files_count).toBe(1);
      expect(res4.approved_specs_count).toBe(0);
      expect(res4.draft_specs_count).toBe(0);
    } finally {
      fs.chmodSync(unreadable, 0o600);
    }
  });
});
