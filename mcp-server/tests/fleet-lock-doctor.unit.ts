// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// REQ-001, REQ-002, REQ-003, REQ-004, REQ-005 — Milestone 44: qa-11x doctor --fleet-lock <path>

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DOCTOR_HELP_TEXT, type DoctorReport, runDoctorCli } from '../src/cli/doctor.js';
import {
  findDuplicateJsonKey,
  formatFleetLockBlocker,
  verifyProjectAgainstFleetLock,
} from '../src/cli/fleetLockCheck.js';

const DIGEST_PY =
  'sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653';
const DIGEST_NODE =
  'sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9';
const DIGEST_DRIFT =
  'sha256:1111111111111111111111111111111111111111111111111111111111111111';
const MANIFEST_SHA =
  'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

function makeLockPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: '1.0',
    manifest_sha256: MANIFEST_SHA,
    certified_at: '2026-12-15T12:00:00Z',
    images: [
      {
        id: 'python-uv-3.15',
        group: 'qa-11x',
        repo: 'sinfallas/base-python-uv',
        tag: '3.15',
        digest: DIGEST_PY,
        platforms: ['linux/amd64', 'linux/arm64'],
        certified: true,
      },
      {
        id: 'node-ionic-26',
        group: 'qa-11x',
        repo: 'sinfallas/base-node-ionic',
        tag: '26',
        digest: DIGEST_NODE,
        platforms: ['linux/amd64', 'linux/arm64'],
        certified: true,
      },
    ],
    ...overrides,
  };
}

describe('Milestone 44 (REQ-001..REQ-005): qa-11x doctor --fleet-lock', () => {
  let tmpRoot: string;
  let homeDir: string;
  let projDir: string;
  let lockFile: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-m44-fleet-lock-'));
    homeDir = path.join(tmpRoot, 'home');
    projDir = path.join(tmpRoot, 'project');
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });
    lockFile = path.join(tmpRoot, 'fleet.lock.json');
    fs.writeFileSync(lockFile, JSON.stringify(makeLockPayload(), null, 2), 'utf-8');
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('REQ-003: exposes --fleet-lock in EN/ES doctor help text without adding MCP tools', async () => {
    expect(DOCTOR_HELP_TEXT).toContain('--fleet-lock');
    const esHelp = await runDoctorCli(['--help', '--lang', 'es']);
    expect(esHelp.exitCode).toBe(0);
    expect(esHelp.output).toContain('--fleet-lock');
  });

  it('REQ-001 & REQ-004 (Virgin): passes cleanly with 0 fleet images and leaves workspace unmodified', async () => {
    fs.writeFileSync(path.join(projDir, 'README.md'), '# Virgin repo\n', 'utf-8');

    const res = await runDoctorCli(
      ['--dir', projDir, '--fleet-lock', lockFile, '--offline', '--json'],
      { cwd: tmpRoot, homeDir, dockerProbeFn: () => '27.5.1' }
    );
    expect(res.exitCode).toBe(0);
    const report = JSON.parse(res.output) as DoctorReport;
    expect(report.fleet_lock?.status).toBe('PASSED');
    expect(report.fleet_lock?.matched_count).toBe(0);
    expect(report.fleet_lock?.scanned_files).toBe(0);
    expect(report.fleet_lock?.drifted).toEqual([]);
    expect(report.fleet_lock?.unpinned).toEqual([]);
    expect(report.fleet_lock?.uncertified).toEqual([]);
    expect(fs.readdirSync(projDir)).toEqual(['README.md']);
  });

  it('REQ-002 & REQ-004 (Nominal): matches pinned digests across Compose, Makefile, Dockerfile, and .agents/docker-compose.qa.yml', async () => {
    fs.writeFileSync(
      path.join(projDir, 'docker-compose.qa.yml'),
      `# comment sinfallas/base-python-uv:3.15\nservices:\n  py:\n    image: sinfallas/base-python-uv:3.15@${DIGEST_PY}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(projDir, 'Makefile'),
      `NODE_IMG := docker.io/sinfallas/base-node-ionic:26@${DIGEST_NODE}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(projDir, 'Dockerfile.dev'),
      `FROM sinfallas/base-python-uv:3.15@${DIGEST_PY}\n# ignore bad ref\nLABEL x="sinfallas/base-python-uv:3.15@sha256:short" y="noslash:tag" z="bad/colon:"\n`,
      'utf-8'
    );
    fs.mkdirSync(path.join(projDir, '.agents'), { recursive: true });
    fs.writeFileSync(
      path.join(projDir, '.agents', 'docker-compose.qa.yml'),
      `services:\n  node:\n    image: sinfallas/base-node-ionic:26@${DIGEST_NODE}\n`,
      'utf-8'
    );

    const resJson = await runDoctorCli(
      ['--dir', projDir, `--fleet-lock=${lockFile}`, '--offline', '--json'],
      { cwd: tmpRoot, homeDir, dockerProbeFn: () => '27.5.1' }
    );
    expect(resJson.exitCode).toBe(0);
    const report = JSON.parse(resJson.output) as DoctorReport;
    expect(report.fleet_lock?.status).toBe('PASSED');
    expect(report.fleet_lock?.matched_count).toBe(4);
    expect(report.fleet_lock?.scanned_files).toBe(4);

    const resText = await runDoctorCli(
      ['--dir', projDir, '--fleet-lock', lockFile, '--offline', '--lang', 'en'],
      { cwd: tmpRoot, homeDir, dockerProbeFn: () => '27.5.1' }
    );
    expect(resText.exitCode).toBe(0);
    expect(resText.output).toContain('Fleet lock parity: PASSED (matched=4');
  });

  it('REQ-002 & REQ-004 (Drifted + Unpinned + Uncertified): fails closed in EN/ES text and --json', async () => {
    const uncertLock = path.join(tmpRoot, 'uncertified.lock.json');
    fs.writeFileSync(
      uncertLock,
      JSON.stringify(
        makeLockPayload({
          images: [
            {
              id: 'python-uv-3.15',
              repo: 'sinfallas/base-python-uv',
              tag: '3.15',
              digest: DIGEST_PY,
              certified: true,
            },
            {
              id: 'node-ionic-26',
              repo: 'sinfallas/base-node-ionic',
              tag: '26',
              digest: DIGEST_NODE,
              certified: false,
            },
          ],
        }),
        null,
        2
      ),
      'utf-8'
    );

    fs.writeFileSync(
      path.join(projDir, 'docker-compose.yml'),
      [
        'services:',
        `  drifted:\n    image: sinfallas/base-python-uv:3.15@${DIGEST_DRIFT}`,
        '  unpinned:\n    image: sinfallas/base-python-uv:3.15',
        `  uncert:\n    image: sinfallas/base-node-ionic:26@${DIGEST_NODE}`,
      ].join('\n'),
      'utf-8'
    );

    const resJson = await runDoctorCli(
      ['--dir', projDir, '--fleet-lock', uncertLock, '--offline', '--json', '--lang', 'en'],
      { cwd: tmpRoot, homeDir, dockerProbeFn: () => '27.5.1' }
    );
    expect(resJson.exitCode).toBe(1);
    const report = JSON.parse(resJson.output) as DoctorReport;
    expect(report.fleet_lock?.status).toBe('FAILED');
    expect(report.fleet_lock?.drifted).toHaveLength(1);
    expect(report.fleet_lock?.unpinned).toHaveLength(1);
    expect(report.fleet_lock?.uncertified).toHaveLength(1);
    expect(report.blockers.some((b) => b.includes('[FLEET-LOCK]'))).toBe(true);

    const resTextEs = await runDoctorCli(
      ['--dir', projDir, '--fleet-lock', uncertLock, '--offline', '--lang', 'es'],
      { cwd: tmpRoot, homeDir, dockerProbeFn: () => '27.5.1' }
    );
    expect(resTextEs.exitCode).toBe(1);
    expect(resTextEs.output).toContain('Paridad fleet.lock: FAILED');
    expect(resTextEs.output).toContain('DRIFT docker-compose.yml:');
    expect(resTextEs.output).toContain('UNPINNED docker-compose.yml:');
    expect(resTextEs.output).toContain('UNCERTIFIED docker-compose.yml:');
    expect(resTextEs.output).toContain('[FLEET-LOCK] Fallo de paridad de digests');
  });

  it('REQ-001 & REQ-004 (Degraded + SEC-PATH-01 + duplicate keys): fails closed on all invalid lockfiles', async () => {
    // 1. Relative path traversal (SEC-PATH-01)
    const travRes = verifyProjectAgainstFleetLock(projDir, '../escape.json', projDir);
    expect(travRes.status).toBe('INVALID');
    expect(travRes.error).toContain('SEC-PATH-01');
    expect(formatFleetLockBlocker(travRes, 'en')).toContain('[FLEET-LOCK] Invalid fleet lockfile');
    expect(formatFleetLockBlocker(travRes, 'es')).toContain('[FLEET-LOCK] Archivo fleet.lock.json inválido');

    // 2. Empty & NUL byte path
    expect(verifyProjectAgainstFleetLock(projDir, '   ', projDir).error).toContain('SEC-PATH-01');
    expect(verifyProjectAgainstFleetLock(projDir, 'a\0b.json', projDir).error).toContain('SEC-PATH-01');

    // 3. Symlink lockfile rejected via lstat / O_NOFOLLOW
    const symLock = path.join(tmpRoot, 'sym.lock.json');
    fs.symlinkSync(lockFile, symLock);
    const symRes = verifyProjectAgainstFleetLock(projDir, symLock, tmpRoot);
    expect(symRes.status).toBe('INVALID');
    expect(symRes.error).toContain('SEC-PATH-01');

    // 4. Directory passed instead of file
    const dirRes = verifyProjectAgainstFleetLock(projDir, projDir, tmpRoot);
    expect(dirRes.status).toBe('INVALID');
    expect(dirRes.error).toContain('regular file');

    // 5. Duplicate JSON keys (root and nested)
    const dupLock = path.join(tmpRoot, 'dup.lock.json');
    fs.writeFileSync(
      dupLock,
      `{"schema_version":"1.0","schema_version":"1.0","manifest_sha256":"${MANIFEST_SHA}","images":[]}`,
      'utf-8'
    );
    const dupRes = verifyProjectAgainstFleetLock(projDir, dupLock, tmpRoot);
    expect(dupRes.status).toBe('INVALID');
    expect(dupRes.error).toContain("Duplicate JSON key 'schema_version'");

    const nestedDup = '{"esc":"a\\"b","empty":{},"arr":[],"a":[{"k":"v","k":"v2"}]}';
    expect(findDuplicateJsonKey(nestedDup)).toBe('k');

    // 5b. Oversized infra file rejected by maxBytes budget
    const bigProj = path.join(tmpRoot, 'big-proj');
    fs.mkdirSync(bigProj, { recursive: true });
    fs.writeFileSync(path.join(bigProj, 'Makefile'), 'x'.repeat(1024 * 1024 + 16), 'utf-8');
    const bigRes = verifyProjectAgainstFleetLock(bigProj, lockFile, tmpRoot);
    expect(bigRes.status).toBe('INVALID');
    expect(bigRes.error).toContain('maximum size budget');
    expect(findDuplicateJsonKey('{"ok":true,"n":123,"empty":{},"arr":[]}')).toBeNull();
    expect(() => findDuplicateJsonKey('{"unterminated')).toThrow('Unterminated JSON string');
    expect(() => findDuplicateJsonKey('{123:1}')).toThrow('Expected JSON object key');
    expect(() => findDuplicateJsonKey('{"a" 1}')).toThrow('Expected colon');
    expect(() => findDuplicateJsonKey('{"a":1 2}')).toThrow('Expected comma or closing brace');
    expect(() => findDuplicateJsonKey('{"a":1,')).toThrow('Unterminated JSON object');
    expect(() => findDuplicateJsonKey('[1 2]')).toThrow('Expected comma or closing bracket');
    expect(() => findDuplicateJsonKey('[1,')).toThrow('Unterminated JSON array');

    // 6. Invalid schema_version, manifest_sha256, empty images[], malformed image item
    const badCases: Array<{ name: string; body: unknown; expected: string }> = [
      { name: 'root-array', body: [], expected: 'JSON object' },
      { name: 'bad-ver', body: makeLockPayload({ schema_version: 1 }), expected: 'schema_version' },
      { name: 'bad-sha', body: makeLockPayload({ manifest_sha256: 'bad' }), expected: 'manifest_sha256' },
      { name: 'empty-imgs', body: makeLockPayload({ images: [] }), expected: 'non-empty images[]' },
      { name: 'bad-item', body: makeLockPayload({ images: ['bad'] }), expected: 'Invalid images[0]' },
      {
        name: 'missing-repo',
        body: makeLockPayload({ images: [{ repo: '', tag: '1', digest: DIGEST_PY, certified: true }] }),
        expected: 'missing non-empty repo/tag',
      },
      {
        name: 'bad-digest',
        body: makeLockPayload({ images: [{ repo: 'a/b', tag: '1', digest: 'sha256:1234', certified: true }] }),
        expected: 'invalid digest format',
      },
      {
        name: 'bad-cert',
        body: makeLockPayload({ images: [{ repo: 'a/b', tag: '1', digest: DIGEST_PY, certified: 'yes' }] }),
        expected: 'missing boolean certified flag',
      },
    ];
    for (const tc of badCases) {
      const p = path.join(tmpRoot, `${tc.name}.json`);
      fs.writeFileSync(p, JSON.stringify(tc.body), 'utf-8');
      const r = verifyProjectAgainstFleetLock(projDir, p, tmpRoot);
      expect(r.status).toBe('INVALID');
      expect(r.error).toContain(tc.expected);
    }

    // 7. Missing --fleet-lock value fails cleanly in runDoctorCli
    const missingVal = await runDoctorCli(['--dir', projDir, '--fleet-lock', '--offline'], {
      cwd: tmpRoot,
      homeDir,
      dockerProbeFn: () => '27.5.1',
    });
    expect(missingVal.exitCode).toBe(1);
    expect(missingVal.isError).toBe(true);

    // 8. Missing project path returns 0 scanned_files cleanly
    const missingProj = verifyProjectAgainstFleetLock(
      path.join(tmpRoot, 'does-not-exist'),
      lockFile,
      tmpRoot
    );
    expect(missingProj.status).toBe('PASSED');
    expect(missingProj.scanned_files).toBe(0);
    expect(formatFleetLockBlocker(missingProj, 'en')).toBeNull();
  });
});
