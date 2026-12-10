// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_SPECS_DIR,
  ROADMAP_POLICY_CUMULATIVE,
  ROADMAP_POLICY_LIVING,
  buildQa11xConfigV3Payload,
  parseRoadmapPolicy,
  parseSafeSpecsDir,
  readQa11xConfig,
} from '../src/services/qa11xConfig.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  collectRoadmapGraduationWarnings,
  validateSingleRoadmapFile,
} from '../src/tools/certifyHelpers.js';
import {
  checkActiveSpecConformance,
  validateSingleFeatureSpec,
} from '../src/tools/certifySpecConformance.js';

const tempDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const GIT_BIN = ['/usr/bin/git', '/usr/local/bin/git', '/bin/git'].find((p) => fs.existsSync(p)) ?? '/usr/bin/git';

function initGit(dir: string): void {
  execFileSync(GIT_BIN, ['init', '-q'], { cwd: dir });
  execFileSync(GIT_BIN, ['config', 'user.email', 'qa@example.com'], { cwd: dir });
  execFileSync(GIT_BIN, ['config', 'user.name', 'QA'], { cwd: dir });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('qa11xConfig v3 SDD & Living Roadmap fields', () => {
  it('parses specsDir, requireFeatureSpecs, roadmapPolicy safely and defaults new configs to living', () => {
    const dir = mkTmp('qa11x-cfg-');
    expect(parseSafeSpecsDir('../escape')).toBeUndefined();
    expect(parseSafeSpecsDir('/abs/path')).toBeUndefined();
    expect(parseSafeSpecsDir('C:/win')).toBeUndefined();
    expect(parseSafeSpecsDir(123)).toBeUndefined();
    expect(parseSafeSpecsDir('./specs/custom/')).toBe('specs/custom');
    expect(parseRoadmapPolicy('LIVING')).toBe(ROADMAP_POLICY_LIVING);
    expect(parseRoadmapPolicy('cumulative')).toBe(ROADMAP_POLICY_CUMULATIVE);
    expect(parseRoadmapPolicy('invalid')).toBeUndefined();
    expect(parseRoadmapPolicy(null)).toBeUndefined();

    const empty = readQa11xConfig(dir);
    expect(empty.specsDir).toBe(DEFAULT_SPECS_DIR);
    expect(empty.requireFeatureSpecs).toBe(false);
    expect(empty.roadmapPolicy).toBeUndefined();

    // Fresh config defaults roadmapPolicy to 'living'
    const fresh = buildQa11xConfigV3Payload({
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'es',
      stacks: ['python'],
    });
    expect(fresh.canonical.roadmapPolicy).toBe(ROADMAP_POLICY_LIVING);

    // Existing config preserves specsDir, requireFeatureSpecs, roadmapPolicy unless forced
    const existingRaw = {
      schemaVersion: 3,
      tier: 'standard',
      specsDir: 'specs/features',
      requireFeatureSpecs: true,
      roadmapPolicy: 'cumulative',
    };
    fs.writeFileSync(path.join(dir, '.qa-11x.json'), JSON.stringify(existingRaw), 'utf8');
    const loaded = readQa11xConfig(dir);
    expect(loaded.specsDir).toBe('specs/features');
    expect(loaded.requireFeatureSpecs).toBe(true);
    expect(loaded.roadmapPolicy).toBe(ROADMAP_POLICY_CUMULATIVE);

    const preserved = buildQa11xConfigV3Payload({
      tier: 'enterprise',
      tierConfirmedByUser: true,
      lang: 'en',
      stacks: ['fastapi'],
      existingRaw,
    });
    expect(preserved.canonical.specsDir).toBe('specs/features');
    expect(preserved.canonical.requireFeatureSpecs).toBe(true);
    expect(preserved.canonical.roadmapPolicy).toBe(ROADMAP_POLICY_CUMULATIVE);

    const overridden = buildQa11xConfigV3Payload({
      tier: 'enterprise',
      tierConfirmedByUser: true,
      lang: 'en',
      stacks: ['fastapi'],
      specsDir: 'docs/custom-specs',
      requireFeatureSpecs: false,
      roadmapPolicy: 'living',
      existingRaw,
      force: true,
    });
    expect(overridden.canonical.specsDir).toBe('docs/custom-specs');
    expect(overridden.canonical.requireFeatureSpecs).toBe(false);
    expect(overridden.canonical.roadmapPolicy).toBe(ROADMAP_POLICY_LIVING);
  });
});

describe('certifySpecConformance (REQ-NNN physical traceability & DRAFT guardrails)', () => {
  it('returns SKIPPED on clean repo, emits SPEC-MISSING-01 warning by default and FAILED when requireFeatureSpecs=true', () => {
    const dir = mkTmp('qa11x-spec-miss-');
    initGit(dir);
    expect(checkActiveSpecConformance(dir).status).toBe('SKIPPED');

    fs.mkdirSync(path.join(dir, 'src', 'routes'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'routes', 'pay.ts'), 'export const pay = () => 200;\n');

    const warnRes = checkActiveSpecConformance(dir);
    expect(warnRes.status).toBe('SKIPPED');
    expect(warnRes.warnings.some((w) => w.includes('SPEC-MISSING-01'))).toBe(true);

    fs.writeFileSync(
      path.join(dir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireFeatureSpecs: true })
    );
    const strictRes = checkActiveSpecConformance(dir);
    expect(strictRes.status).toBe('FAILED');
    expect(strictRes.blockers.some((b) => b.includes('SPEC-MISSING-01'))).toBe(true);
  });

  it('passes APPROVED spec with real code:line and REQ-NNN tagged test, and enforces DRAFT guardrails', () => {
    const dir = mkTmp('qa11x-spec-pass-');
    initGit(dir);
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs', 'specs', 'features'), { recursive: true });

    fs.writeFileSync(path.join(dir, 'src', 'orders.ts'), 'export const ok = 201;\nexport const dup = 409;\n');
    fs.writeFileSync(path.join(dir, 'tests', 'orders.unit.ts'), '// REQ-001 REQ-002\nexport const t = true;\n');
    fs.writeFileSync(
      path.join(dir, 'docs', 'specs', 'features', 'orders.spec.md'),
      [
        '- **Status:** APPROVED',
        '- **Origin:** FORWARD',
        '- **REQ-001** `[MUST]`: WHEN client posts order THE SYSTEM SHALL respond in <= 250ms.',
        '- **REQ-002** `[MUST]` (`Unwanted`): IF duplicate THEN THE SYSTEM SHALL return 409.',
        '| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |',
        '| :--- | :---: | :---: | :--- | :--- | :--- |',
        '| REQ-001 | MUST | PASS | `src/orders.ts:L1` | `tests/orders.unit.ts:L1` | ok |',
        '| REQ-002 | MUST | PASS | `src/orders.ts:L2` | `tests/orders.unit.ts:L2` | ok |',
      ].join('\n')
    );

    const passed = checkActiveSpecConformance(dir);
    expect(passed.status).toBe('PASSED');
    expect(passed.specsChecked).toEqual(['docs/specs/features/orders.spec.md']);

    // DRAFT spec with no prod changes -> warning; with active checkpoint -> blocker
    const draftDir = mkTmp('qa11x-spec-draft-');
    initGit(draftDir);
    fs.mkdirSync(path.join(draftDir, 'docs', 'specs', 'features'), { recursive: true });
    fs.writeFileSync(
      path.join(draftDir, 'docs', 'specs', 'features', 'legacy.spec.md'),
      '- **Status:** DRAFT\n- **Origin:** BACKFILL_AS_BUILT\n- **REQ-001**: THE SYSTEM SHALL keep ID.\n'
    );
    const draftOnly = checkActiveSpecConformance(draftDir);
    expect(draftOnly.status).toBe('PASSED');
    expect(draftOnly.warnings.some((w) => w.includes('DRAFT_PENDING_HUMAN_REVIEW'))).toBe(true);

    fs.mkdirSync(path.join(draftDir, '.agents', '.cache'), { recursive: true });
    fs.writeFileSync(
      path.join(draftDir, '.agents', '.cache', 'session_checkpoint.json'),
      JSON.stringify({ status: 'IN_PROGRESS', spec_path: 'docs/specs/features/legacy.spec.md' })
    );
    const draftBlocked = checkActiveSpecConformance(draftDir);
    expect(draftBlocked.status).toBe('FAILED');
    expect(draftBlocked.blockers.some((b) => b.includes('BACKFILL_AS_BUILT'))).toBe(true);

    // Corrupt checkpoint ignored safely
    fs.writeFileSync(path.join(draftDir, '.agents', '.cache', 'session_checkpoint.json'), '{bad');
    expect(checkActiveSpecConformance(draftDir).status).toBe('PASSED');
  });

  it('flags traversal, symlinks, missing files, invalid headers, vague adverbs, out-of-range lines, and missing REQ tokens', () => {
    const dir = mkTmp('qa11x-spec-bad-');
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'a.ts'), 'export const a = 1;\n');
    fs.writeFileSync(path.join(dir, 'tests', 'a.unit.ts'), 'export const t = 1;\n');

    expect(
      validateSingleFeatureSpec(dir, '../escape.spec.md', { hasProdChanges: true, fromCheckpoint: false }).blockers[0]
    ).toContain('SEC-PATH-01');
    expect(
      validateSingleFeatureSpec(dir, 'docs/missing.spec.md', { hasProdChanges: false, fromCheckpoint: false }).blockers[0]
    ).toContain('no encontrada');

    const realSpec = path.join(dir, 'real.md');
    fs.writeFileSync(realSpec, '- **Status:** SUPERSEDED\n- **REQ-001**: THE SYSTEM SHALL retire.\n');
    fs.symlinkSync(realSpec, path.join(dir, 'sym.spec.md'));
    expect(
      validateSingleFeatureSpec(dir, 'sym.spec.md', { hasProdChanges: false, fromCheckpoint: false }).blockers[0]
    ).toContain('Symlink no permitido');
    expect(
      validateSingleFeatureSpec(dir, 'real.md', { hasProdChanges: false, fromCheckpoint: false }).blockers
    ).toEqual([]);

    const badSpec = path.join(dir, 'bad.spec.md');
    fs.writeFileSync(
      badSpec,
      [
        '```md',
        '- **REQ-999**: ignored inside fence',
        '```',
        '- **Status:** APPROVED',
        '- **Origin:** WRONG',
        'DELTA_PENDING',
        '- **REQ-001** `[MUST]`: fast without modal',
        '- **REQ-001** `[MUST]`: THE SYSTEM SHALL dup',
        '- **REQ-002** `[MUST]`: THE SYSTEM SHALL miss matrix',
        '- **REQ-003** `[MUST]`: THE SYSTEM SHALL bad line & missing token',
        '- **REQ-004** `[MUST]`: THE SYSTEM SHALL unapproved deviation',
        '- **REQ-005** `[MUST]`: THE SYSTEM SHALL missing file & TBD',
        '- **REQ-006** `[MUST]`: THE SYSTEM SHALL retired id',
        '- **REQ-007** `[MUST]`: THE SYSTEM SHALL bogus status',
        '- **REQ-008** `[SHOULD]`: THE SYSTEM SHALL optional',
        '- **REQ-009** `[MUST]`: THE SYSTEM SHALL test TBD and malformed line ref',
        '- **REQ-010** `[MUST]`: THE SYSTEM SHALL test file-only ref without line',
        '- **REQ-011** `[MUST]`: THE SYSTEM SHALL block priority spoof downgrade',
        '- **REQ-012** `[MUST]`: THE SYSTEM SHALL block self-citation of spec',
        '- **REQ-013** `[MUST]`: THE SYSTEM SHALL catch trailing-newline off-by-one',
        '| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |',
        '| :--- | :---: | :---: | :--- | :--- | :--- |',
        '| REQ-001 | MUST | PENDING | `TBD` | `TBD` | |',
        '| REQ-003 | MUST | PASS | `src/a.ts:L99` | `tests/a.unit.ts:L1` | |',
        '| REQ-004 | MUST | DEVIATION | `src/a.ts:L1` | `tests/a.unit.ts:L1` | nope |',
        '| REQ-005 | MUST | PASS | `../escape.ts:L1` | `tests/nope.ts:L1` | |',
        '| REQ-006 | MUST | RETIRED | `src/a.ts:L1` | `tests/a.unit.ts:L1` | |',
        '| REQ-007 | MUST | BOGUS | `src/a.ts:L1` | `tests/a.unit.ts:L1` | |',
        '| REQ-008 | SHOULD | PENDING | `TBD` | `TBD` | |',
        '| REQ-009 | MUST | PASS | `TBD` | `src/a.ts:notanumber` | |',
        '| REQ-010 | MUST | PASS | `src/a.ts` | `tests/a.unit.ts` | |',
        '| REQ-011 | SHOULD | MISSING | `TBD` | `TBD` | |',
        '| REQ-012 | MUST | PASS | `src/a.ts:L1` | `bad.spec.md:L1` | |',
        '| REQ-013 | MUST | PASS | `src/a.ts:L2` | `tests/empty.unit.ts:L1` | |',
      ].join('\n')
    );
    fs.writeFileSync(path.join(dir, 'tests', 'empty.unit.ts'), '');
    const badRes = validateSingleFeatureSpec(dir, 'bad.spec.md', { hasProdChanges: true, fromCheckpoint: false });
    const joined = badRes.blockers.join('\n');
    expect(joined).toContain("Origin");
    expect(joined).toContain('DELTA_PENDING');
    expect(joined).toContain("ID duplicado 'REQ-001'");
    expect(joined).toContain('sintaxis EARS');
    expect(joined).toContain('adverbio no medible');
    expect(joined).toContain('Unwanted');
    expect(joined).toContain("'REQ-002' falta en la Matriz");
    expect(joined).toContain('fuera de rango');
    expect(joined).toContain("no contiene token literal 'REQ-003'");
    expect(joined).toContain('deriva sin aprobar');
    expect(joined).toContain('SEC-PATH-01');
    expect(joined).toContain('archivo no encontrado');
    expect(joined).toContain("ID retirado 'REQ-006'");
    expect(joined).toContain("estado inválido 'BOGUS'");
    expect(joined).toContain("referencia inválida 'TBD'");
    expect(joined).toContain("referencia inválida 'src/a.ts:notanumber'");
    expect(joined).toContain("no contiene token literal 'REQ-010'");
    expect(joined).toContain("requisito MUST 'REQ-011' incompleto");
    expect(joined).toContain('propia especificación');
    expect(joined).toContain("línea L2 fuera de rango en 'src/a.ts' (1 líneas)");
    expect(joined).toContain("línea L1 fuera de rango en 'tests/empty.unit.ts' (0 líneas)");

    // Missing Status and 0 REQs
    fs.writeFileSync(path.join(dir, 'empty.spec.md'), '# Empty\n');
    const emptyRes = validateSingleFeatureSpec(dir, 'empty.spec.md', { hasProdChanges: false, fromCheckpoint: false });
    expect(emptyRes.blockers.some((b) => b.includes('Status:'))).toBe(true);
    expect(emptyRes.blockers.some((b) => b.includes('ningún requisito'))).toBe(true);
  });

  it('enforces Pattern A living roadmap blocking, deleted spec ignore, and surfaces certify_11x_gate warnings', async () => {
    const dir = mkTmp('qa11x-roadmap-living-');
    initGit(dir);
    const rm = path.join(dir, 'ROADMAP.md');
    const rmEs = path.join(dir, 'ROADMAP.es.md');
    fs.writeFileSync(
      rm,
      [
        '| Milestone | Name | Spec | Status | Progress |',
        '| :--- | :--- | :--- | :---: | :---: |',
        '| **Milestone 1** | Done | `spec` | ✅ Completed | `100%` |',
        '| **Milestone 2** | EmptyDone | `spec` | ✅ Completed | `100%` |',
        '',
        '## ✅ Milestone 1: Done',
        '- [x] Task 1',
        '',
        '## ✅ Milestone 2: EmptyDone',
      ].join('\n')
    );
    fs.writeFileSync(
      rmEs,
      [
        '| Hito | Nombre | Spec | Estado | Progreso |',
        '| :--- | :--- | :--- | :---: | :---: |',
        '| **Hito 1** | Listo | `spec` | ✅ Completado | `100%` |',
        '| **Hito 2** | Vacio | `spec` | ✅ Completado | `100%` |',
        '',
        '## ✅ Hito 1: Listo',
        '- [x] Tarea 1',
        '',
        '## ✅ Hito 2: Vacio',
      ].join('\n')
    );
    fs.writeFileSync(path.join(dir, 'TESTING.md'), '# Testing\n');
    fs.writeFileSync(path.join(dir, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n');
    fs.writeFileSync(path.join(dir, 'SECURITY.md'), '# Security\n');

    // Cumulative mode (default): 0 errors, emits graduation warnings
    expect(validateSingleRoadmapFile(rm, 'ROADMAP.md', false)).toEqual([]);
    expect(collectRoadmapGraduationWarnings(rm, 'ROADMAP.md')).toHaveLength(2);
    expect(collectRoadmapGraduationWarnings(path.join(dir, 'MISSING.md'), 'MISSING.md')).toEqual([]);
    // Living mode: blocks both 100% milestones with ROADMAP-GRADUATE-01
    const livingErrs = validateSingleRoadmapFile(rm, 'ROADMAP.md', true);
    expect(livingErrs).toHaveLength(2);
    expect(livingErrs[0]).toContain('ROADMAP-GRADUATE-01');

    // Deleted .spec.md in git status is ignored rather than blocking as missing file
    const oldSpec = path.join(dir, 'docs', 'specs', 'features', 'old.spec.md');
    fs.mkdirSync(path.dirname(oldSpec), { recursive: true });
    fs.writeFileSync(oldSpec, '- **Status:** SUPERSEDED\n- **REQ-001**: THE SYSTEM SHALL retire.\n');
    execFileSync(GIT_BIN, ['add', 'docs/specs/features/old.spec.md'], { cwd: dir });
    execFileSync(GIT_BIN, ['commit', '-qm', 'add superseded spec'], { cwd: dir });
    execFileSync(GIT_BIN, ['rm', '-q', 'docs/specs/features/old.spec.md'], { cwd: dir });
    expect(checkActiveSpecConformance(dir).status).toBe('SKIPPED');

    // certify11xGate surfaces cumulative ROADMAP-GRADUATE-01 + SPEC-MISSING-01 warnings without failing
    fs.mkdirSync(path.join(dir, 'src', 'routes'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'routes', 'pay.ts'), 'export const pay = () => 200;\n');
    const gateRes = await certify11xGate(dir, { requireLintEvidence: false, requireUnitEvidence: false });
    expect(gateRes.warnings?.some((w) => w.includes('ROADMAP-GRADUATE-01'))).toBe(true);
    expect(gateRes.warnings?.some((w) => w.includes('SPEC-MISSING-01'))).toBe(true);
  });

  it('RX-06: soporta referencias file:Line separadas por coma y rechaza self-spec o refs vacias en listas', () => {
    const dir = mkTmp('qa11x-rx06-');
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'first.ts'), 'export const one = 1;\nexport const two = 2;\n');
    fs.writeFileSync(path.join(dir, 'src', 'second.ts'), 'export const sec = 2;\n');
    fs.writeFileSync(path.join(dir, 'tests', 'multi.test.ts'), '// REQ-001\nexpect(true).toBe(true);\n');

    const specRel = 'docs/specs/features/multi-ref.spec.md';
    const specFile = path.join(dir, specRel);
    fs.mkdirSync(path.dirname(specFile), { recursive: true });
    const opts = { hasProdChanges: false, fromCheckpoint: false } as const;
    const makeSpec = (implRef: string, testRef: string): string =>
      [
        '# Multi Ref Spec',
        '- **Status:** APPROVED',
        '- **Origin:** FORWARD',
        '',
        '## Requirements',
        '- **REQ-001** `[MUST]`: THE SYSTEM SHALL enforce multi-file traceability.',
        '',
        '## Conformance Matrix',
        '| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |',
        '| :--- | :---: | :---: | :--- | :--- | :--- |',
        `| REQ-001 | MUST | PASS | ${implRef} | ${testRef} | ok |`,
      ].join('\n');

    // Valid comma-separated multi-file implementation refs
    fs.writeFileSync(specFile, makeSpec('`src/first.ts:L1`, `src/second.ts:L1`', '`tests/multi.test.ts:L1`'));
    expect(validateSingleFeatureSpec(dir, specRel, opts).blockers).toEqual([]);

    // Invalid second reference fails
    fs.writeFileSync(specFile, makeSpec('`src/first.ts:L1`, `src/missing.ts:L1`', '`tests/multi.test.ts:L1`'));
    expect(
      validateSingleFeatureSpec(dir, specRel, opts).blockers.some((b) => b.includes('src/missing.ts'))
    ).toBe(true);

    // Self-spec citation in second test ref fails
    fs.writeFileSync(specFile, makeSpec('`src/first.ts:L1`', `\`tests/multi.test.ts:L1\`, \`${specRel}:L1\``));
    expect(
      validateSingleFeatureSpec(dir, specRel, opts).blockers.some((b) => b.includes('propia especificación'))
    ).toBe(true);

    // Empty and comma-only refs fail cleanly without silent bypass
    for (const emptyRef of ['   ', ' , ', '`` , ``']) {
      fs.writeFileSync(specFile, makeSpec(emptyRef, '`tests/multi.test.ts:L1`'));
      expect(
        validateSingleFeatureSpec(dir, specRel, opts).blockers.some((b) =>
          b.includes('referencia inválida')
        )
      ).toBe(true);
    }
  });
});
