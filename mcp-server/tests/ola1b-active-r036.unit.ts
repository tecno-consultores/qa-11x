// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildAgentCard } from '../src/a2a/agentCard.js';
import { BlueprintResources } from '../src/resources/blueprint-resources.js';
import { readTacticalPatternsSkillResource } from '../src/resources/tacticalPatternsSkill.js';
import type { GitHubFetcher } from '../src/services/github-fetcher.js';
import { applyGovernanceDocuments } from '../src/services/governanceTemplates.js';

const tempDirs: string[] = [];

function createTempProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-ola1b5-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 1B.5 — R-036 active TypeScript surfaces (OWASP ASVS 5.0 / MASVS v2.1 / SEC-01..17)', () => {
  it('governanceTemplates emite TESTING.md y SECURITY.md (EN/ES) con ASVS 5.0 y SEC-01..17', () => {
    const projectDir = createTempProject();
    applyGovernanceDocuments({
      projectPath: projectDir,
      tier: 'enterprise',
      lang: 'en',
      stacks: ['fastapi'],
      governanceDocs: ['TESTING.md', 'SECURITY.md'],
      bilingualMirrors: true,
      dryRun: false,
      gitOwnerProbeFn: () => '@sec-team',
    });

    for (const rel of ['TESTING.md', 'TESTING.es.md']) {
      const content = fs.readFileSync(path.join(projectDir, rel), 'utf8');
      expect(content).toContain('SEC-01..17');
      expect(content).not.toContain('SEC-01..16');
    }

    for (const rel of ['SECURITY.md', 'SECURITY.es.md']) {
      const content = fs.readFileSync(path.join(projectDir, rel), 'utf8');
      expect(content).toContain('OWASP ASVS 5.0');
      expect(content).not.toContain('OWASP v4.2');
    }
  });

  it('agentCard describe qa-11x-devsecops-hardener con OWASP ASVS 5.0 / MASVS v2.1', () => {
    const card = buildAgentCard();
    const hardener = card.skills.find((s) => s.id === 'qa-11x-devsecops-hardener');
    expect(hardener).toBeDefined();
    expect(hardener?.description).toContain('OWASP ASVS 5.0');
    expect(hardener?.description).toContain('MASVS v2.1');
    expect(hardener?.description).not.toContain('OWASP v4.2');
  });

  it('blueprint-resources (fallback y banner ES) usan OWASP ASVS 5.0 sin referencias OWASP v4.2', async () => {
    const emptyManifest = {
      schema_version: '2.0',
      version: '3.19.0',
      stacks: {},
      common_files: [],
      agent_governance_files: [],
    };
    const fakeFetcher = {
      fetchManifest: vi.fn().mockResolvedValue(emptyManifest),
      fetchFileContent: vi.fn().mockResolvedValue('# Body\n'),
    } as unknown as GitHubFetcher;
    const resources = new BlueprintResources(fakeFetcher);

    const enRes = await resources.getSecurityResource('en');
    const esRes = await resources.getSecurityResource('es');
    expect(enRes.text).toContain('OWASP ASVS 5.0');
    expect(enRes.text).not.toContain('OWASP v4.2');
    expect(esRes.text).toContain('OWASP ASVS 5.0');
    expect(esRes.text).not.toContain('OWASP v4.2');

    const withRefFetcher = {
      fetchManifest: vi.fn().mockResolvedValue({
        ...emptyManifest,
        agent_governance_files: [
          {
            path: '.agents/skills/qa-11x-architect/references/02-security-disa-owasp-22.md',
            sha256: 'abc',
          },
        ],
      }),
      fetchFileContent: vi.fn().mockResolvedValue('# Security Ref Body\n'),
    } as unknown as GitHubFetcher;
    const withRefResources = new BlueprintResources(withRefFetcher);
    const esBannerRes = await withRefResources.getSecurityResource('es');
    expect(esBannerRes.text).toContain('OWASP ASVS 5.0');
    expect(esBannerRes.text).not.toContain('OWASP v4.2');
  });

  it('tacticalPatternsSkill embebido usa OWASP ASVS 5.0 y clave multi-tenant con user_id', () => {
    const emptyDir = createTempProject();
    const enRes = readTacticalPatternsSkillResource(emptyDir, 'en');
    const esRes = readTacticalPatternsSkillResource(emptyDir, 'es');

    expect(enRes.text).toContain('OWASP ASVS 5.0');
    expect(enRes.text).toContain('(tenant_id, user_id, idempotency_key)');
    expect(enRes.text).not.toContain('OWASP v4.2');

    expect(esRes.text).toContain('OWASP ASVS 5.0');
    expect(esRes.text).toContain('(tenant_id, user_id, idempotency_key)');
    expect(esRes.text).not.toContain('OWASP v4.2');
  });
});
