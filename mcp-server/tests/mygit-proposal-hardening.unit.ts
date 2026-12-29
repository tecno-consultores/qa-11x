// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { reconcileAgentsGovernance } from '../src/cli/reconcile-agents.js';
import { MCP_SERVER_VERSION } from '../src/services/github-fetcher.js';
import {
  QA_EVIDENCE_REL_PATH,
  checkLintEvidenceForDirtyCode,
  checkUnitEvidenceForDirtyCode,
  recordQaStageEvidence,
} from '../src/services/qa-evidence.js';
import { writeVersionStamp } from '../src/services/version-manager.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { checkPythonCliSecRules } from '../src/tools/security-auditor/pythonCliSecRules.js';
import { hasStaticDocsSite } from '../src/tools/test-pyramid/shared.js';
import {
  evaluateLayer09A11yLighthouse,
  evaluateLayer11DastZap,
  evaluateLayer12ChaosRed,
} from '../src/tools/test-pyramid/bddAndQualityLayers.js';
import { evaluateLayer04OrmParity } from '../src/tools/test-pyramid/staticAndUnitLayers.js';

const GIT_BIN = fs.existsSync('/usr/bin/git') ? '/usr/bin/git' : '/bin/git';

function initTempGitRepo(rootDir: string): void {
  execFileSync(GIT_BIN, ['init', '-b', 'main'], { cwd: rootDir, stdio: 'ignore' });
  execFileSync(GIT_BIN, ['config', 'user.email', 'qa11x-test@example.invalid'], {
    cwd: rootDir,
    stdio: 'ignore',
  });
  execFileSync(GIT_BIN, ['config', 'user.name', 'QA 11X Test'], { cwd: rootDir, stdio: 'ignore' });
}

function commitAll(rootDir: string, message: string): void {
  execFileSync(GIT_BIN, ['add', '-A'], { cwd: rootDir, stdio: 'ignore' });
  execFileSync(GIT_BIN, ['commit', '-m', message], { cwd: rootDir, stdio: 'ignore' });
}

describe('mygit Proposal Hardening — 5 Blind-Spot Remediations', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-mygit-prop-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('Block 1: site/ & gitignored generated static-site bundles', () => {
    it('ignores site/ and _site/ generated Zensical/MkDocs bundles to prevent SEC-06 false positives', async () => {
      fs.mkdirSync(path.join(tmpDir, 'site', 'assets', 'javascripts'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, '_site', 'assets'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'site', 'assets', 'javascripts', 'bundle.min.js'),
        'el.innerHTML = data; obj.__proto__ = {};',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, '_site', 'assets', 'app.min.js'),
        'node.innerHTML = html;',
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      expect(res.findings.filter((f) => f.rule_id === 'SEC-06')).toHaveLength(0);
    });

    it('excludes untracked gitignored minified bundles in custom dirs while still scanning tracked bundles and source files', async () => {
      initTempGitRepo(tmpDir);
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'docs_out/\nsrc/ignored_src.py\n', 'utf8');
      fs.mkdirSync(path.join(tmpDir, 'docs_out', 'assets', 'javascripts'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'web', 'assets', 'javascripts'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });

      fs.writeFileSync(
        path.join(tmpDir, 'web', 'assets', 'javascripts', 'tracked.min.js'),
        'el.innerHTML = userInput;',
        'utf8'
      );
      commitAll(tmpDir, 'chore: init tracked assets');

      // Untracked gitignored generated bundle -> excluded
      fs.writeFileSync(
        path.join(tmpDir, 'docs_out', 'assets', 'javascripts', 'theme.min.js'),
        'el.innerHTML = userInput;',
        'utf8'
      );
      // Untracked gitignored Python source -> MUST NOT be skipped (no security bypass)
      fs.writeFileSync(
        path.join(tmpDir, 'src', 'ignored_src.py'),
        'import subprocess\nsubprocess.run("ls", shell=True)\n',
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      const files = res.findings.map((f) => f.file);
      expect(files).not.toContain('docs_out/assets/javascripts/theme.min.js');
      expect(files).toContain('web/assets/javascripts/tracked.min.js');
      expect(files).toContain('src/ignored_src.py');
    });

    it('falls back to .gitignore parsing for generated bundles in non-git workspaces', async () => {
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'public_out/\n', 'utf8');
      fs.mkdirSync(path.join(tmpDir, 'public_out', 'assets', 'javascripts'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'public_out', 'assets', 'javascripts', 'zensical.min.js'),
        'el.innerHTML = payload;',
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      expect(res.findings.filter((f) => f.file.includes('zensical.min.js'))).toHaveLength(0);
    });
  });

  describe('Block 2: Python CLI SAST heuristics (SEC-03, SEC-04, SEC-12)', () => {
    it('flags git subprocess calls missing -- separator and ext:: helper injection, but accepts guarded calls', () => {
      const vuln = [
        'import subprocess',
        'def clone_repo(repo_url: str, dest: str):',
        '    subprocess.run(["git", "clone", repo_url, dest], check=True)',
        '    subprocess.run(["git", "clone", "ext::sh -c id", dest], check=True)',
      ];
      const findings = checkPythonCliSecRules('src/git_ops.py', vuln);
      expect(findings.filter((f) => f.rule_id === 'SEC-03')).toHaveLength(2);

      const safe = [
        'import subprocess',
        'def clone_repo(repo_url: str, dest: str):',
        '    subprocess.run(["git", "-c", "protocol.ext.allow=never", "clone", "--", repo_url, dest], check=True)',
        '    subprocess.run(["git", "status", "--porcelain"], check=True)',
      ];
      expect(checkPythonCliSecRules('src/git_ops.py', safe)).toHaveLength(0);
    });

    it('flags urllib/http.client pagination loops lacking same-origin and link-local SSRF guards', () => {
      const vuln = [
        'import urllib.request',
        'def fetch_pages(next_url: str):',
        '    while next_url:',
        '        with urllib.request.urlopen(next_url) as resp:',
        '            next_url = resp.headers.get("Link")',
      ];
      const findings = checkPythonCliSecRules('src/github_client.py', vuln);
      expect(findings.some((f) => f.rule_id === 'SEC-04' && f.message.includes('169.254'))).toBe(
        true
      );

      const safe = [
        'import ipaddress',
        'import urllib.request',
        'def fetch_pages(next_url: str):',
        '    # reject 169.254.0.0/16 & is_link_local',
        '    while next_url:',
        '        assert not ipaddress.ip_address("169.254.169.254").is_link_local',
        '        with urllib.request.urlopen(next_url) as resp:',
        '            next_url = resp.headers.get("Link")',
      ];
      expect(checkPythonCliSecRules('src/github_client.py', safe)).toHaveLength(0);
    });

    it('flags sensitive token/credential file reads lacking O_NOFOLLOW or is_symlink() guard', () => {
      const vuln = [
        'from pathlib import Path',
        'def load_token(token_path: Path) -> str:',
        '    return token_path.read_text(encoding="utf-8")',
        'def load_netrc() -> str:',
        '    return Path("/home/user/.netrc").read_text()',
      ];
      const findings = checkPythonCliSecRules('src/auth.py', vuln);
      expect(findings.filter((f) => f.rule_id === 'SEC-04')).toHaveLength(2);

      const safe = [
        'import os',
        'from pathlib import Path',
        'def load_token(token_path: Path) -> str:',
        '    if token_path.is_symlink(): raise ValueError("symlink")',
        '    fd = os.open(token_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))',
        '    return token_path.read_text(encoding="utf-8")',
        'def read_readme(readme_path: Path) -> str:',
        '    return readme_path.read_text(encoding="utf-8")',
      ];
      expect(checkPythonCliSecRules('src/auth.py', safe)).toHaveLength(0);
    });

    it('flags fail-open bool(mapping.get(...)) on TOML/JSON/security keys while sparing strict parsers and generic counters', () => {
      const vuln = [
        'import tomllib',
        'def load_cfg(raw: bytes) -> dict:',
        '    cfg = tomllib.loads(raw.decode())',
        '    allow_force = bool(cfg.get("allow_force", False))',
        '    custom_flag = bool(cfg.get("custom_mode", False))',
        '    return {"allow_force": allow_force, "custom_flag": custom_flag}',
      ];
      const findings = checkPythonCliSecRules('src/config.py', vuln);
      expect(findings.filter((f) => f.rule_id === 'SEC-12')).toHaveLength(2);

      const safe = [
        'def summarize(counts: dict) -> bool:',
        '    has_items = bool(counts.get("items", 0))',
        '    strict = val if isinstance(val, bool) else False',
        '    return has_items and strict',
      ];
      expect(checkPythonCliSecRules('src/metrics.py', safe)).toHaveLength(0);
    });

    it('produces zero false positives across upstream .agents/scripts/ Python modules', () => {
      const upstreamScriptsDir = path.resolve(process.cwd(), '..', '.agents', 'scripts');
      if (!fs.existsSync(upstreamScriptsDir)) return;
      const pyFiles = fs
        .readdirSync(upstreamScriptsDir)
        .filter((name) => name.endsWith('.py'));
      const unexpected: string[] = [];
      for (const name of pyFiles) {
        const lines = fs.readFileSync(path.join(upstreamScriptsDir, name), 'utf8').split('\n');
        const hits = checkPythonCliSecRules(`.agents/scripts/${name}`, lines);
        for (const h of hits) {
          unexpected.push(`${h.file}:${h.line} ${h.rule_id}: ${h.message}`);
        }
      }
      expect(unexpected).toEqual([]);
    });

    it('covers edge branches in Python CLI SAST heuristics (non-py, comments, multiline, indexed dict, header pagination, isinstance)', () => {
      expect(checkPythonCliSecRules('src/app.ts', ['subprocess.run(["git", "clone", x])'])).toEqual(
        []
      );
      expect(
        checkPythonCliSecRules('src/app.py.example', ['subprocess.run(["git", "clone", x])'])
      ).toEqual([]);
      expect(
        checkPythonCliSecRules('tests/test_cli.py', ['subprocess.run(["git", "clone", x])'])
      ).toEqual([]);

      // Multiline git subprocess call with unclosed bracket / f-string / function call / non-list arg
      const gitEdge = [
        '# comment line skipped',
        'subprocess.run(cmd_var)',
        'subprocess.run(["ls", target])',
        'subprocess.run(["git", "status", branch])',
        'subprocess.run(["git", "clone", f"{repo_url}"])',
        'subprocess.run(["git", "fetch", get_ref()])',
        'subprocess.run([\n  "git",\n  "checkout",\n  branch',
        '])',
      ];
      expect(checkPythonCliSecRules('src/git_edge.py', gitEdge).length).toBeGreaterThanOrEqual(2);

      // Header-only pagination without loop keyword + comment line + urllib without pagination
      const headerOnly = [
        '# pagination comment',
        'import urllib.request',
        'resp = urllib.request.urlopen(url)',
        'nxt = resp.headers.get("Link")',
      ];
      expect(checkPythonCliSecRules('src/pager.py', headerOnly)).toHaveLength(1);
      expect(
        checkPythonCliSecRules('src/simple_http.py', [
          'import urllib.request',
          'urllib.request.urlopen("https://example.org/status")',
        ])
      ).toHaveLength(0);

      // Indexed mapping bool(...) and inline isinstance guard
      const boolEdges = [
        'val_a = bool(cfg["sec"].get("allow_force", False))',
        'val_b = bool(cfg.get("allow_force")) if isinstance(cfg.get("allow_force"), bool) else False',
      ];
      expect(checkPythonCliSecRules('src/cfg_edge.py', boolEdges)).toHaveLength(1);
    });
  });

  describe('Block 3: Explicit STALE_EVIDENCE detection in certify_11x_gate', () => {
    it('flags [STALE_EVIDENCE] on dirty tree when prior stamp predates code changes and emits warning on clean tree after new commit', async () => {
      initTempGitRepo(tmpDir);
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'src', 'app.py'), 'def ok() -> int:\n    return 1\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, 'CHANGELOG.md'), '## [Unreleased]\n- init\n', 'utf8');
      commitAll(tmpDir, 'feat: initial commit');

      // Dirty change #1 -> record fresh lint & unit evidence (saves head_sha + fingerprint)
      fs.writeFileSync(path.join(tmpDir, 'src', 'app.py'), 'def ok() -> int:\n    return 2\n', 'utf8');
      recordQaStageEvidence(tmpDir, 'lint', 'PASSED');
      recordQaStageEvidence(tmpDir, 'unit', 'PASSED');
      expect(checkLintEvidenceForDirtyCode(tmpDir).status).toBe('PASSED');
      expect(checkUnitEvidenceForDirtyCode(tmpDir).status).toBe('PASSED');

      // Dirty change #2 -> stamp is now STALE against modified tree
      fs.writeFileSync(path.join(tmpDir, 'src', 'app.py'), 'def ok() -> int:\n    return 3\n', 'utf8');
      const staleDirty = checkLintEvidenceForDirtyCode(tmpDir);
      expect(staleDirty.status).toBe('FAILED');
      expect(staleDirty.blockers[0]).toContain('[STALE_EVIDENCE]');

      // Commit change -> tree is clean, but .agents/.qa-evidence.json head_sha predates new HEAD
      commitAll(tmpDir, 'feat: second commit');
      const staleClean = checkLintEvidenceForDirtyCode(tmpDir);
      expect(staleClean.status).toBe('SKIPPED');
      expect(staleClean.warnings?.[0]).toContain('[STALE_EVIDENCE]');

      const gate = await certify11xGate(tmpDir, {
        astGraphBuilder: () => false,
        updateOptions: { allowNetworkCheck: false },
      });
      expect(gate.warnings?.some((w) => w.includes('[STALE_EVIDENCE]'))).toBe(true);
    });

    it('emits zero STALE_EVIDENCE warnings on clean repo with no .qa-evidence.json file', () => {
      initTempGitRepo(tmpDir);
      fs.writeFileSync(path.join(tmpDir, 'app.py'), 'x = 1\n', 'utf8');
      commitAll(tmpDir, 'chore: clean');

      const lint = checkLintEvidenceForDirtyCode(tmpDir);
      expect(lint.status).toBe('SKIPPED');
      expect(lint.warnings).toBeUndefined();
      expect(fs.existsSync(path.join(tmpDir, QA_EVIDENCE_REL_PATH))).toBe(false);
    });

    it('detects legacy timestamp-only STALE_EVIDENCE without head_sha and handles git log error safely', () => {
      initTempGitRepo(tmpDir);
      fs.writeFileSync(path.join(tmpDir, 'app.py'), 'x = 1\n', 'utf8');
      commitAll(tmpDir, 'chore: base');

      // Legacy stamp without head_sha and recorded_at predating HEAD commit timestamp
      const evidencePath = path.join(tmpDir, QA_EVIDENCE_REL_PATH);
      fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
      fs.writeFileSync(
        evidencePath,
        JSON.stringify({
          schema_version: 1,
          stages: {
            lint: {
              stage: 'lint',
              recorded_at: '2020-01-01T00:00:00.000Z',
              dirty_tree_sha256: 'abc',
              dirty_files: [],
            },
          },
        }),
        'utf8'
      );

      const staleLegacy = checkLintEvidenceForDirtyCode(tmpDir);
      expect(staleLegacy.status).toBe('SKIPPED');
      expect(staleLegacy.warnings?.[0]).toContain('[STALE_EVIDENCE]');

      // Simulate git log failure in readHeadCommitTimestampMs while rev-parse returns matching head
      const failingExec = ((file: string, args: readonly string[], opts?: unknown) => {
        if (args.includes('--format=%ct')) {
          throw new Error('git log unavailable');
        }
        return execFileSync(file, args as string[], opts as Parameters<typeof execFileSync>[2]);
      }) as typeof execFileSync;

      const noCrash = checkLintEvidenceForDirtyCode(tmpDir, failingExec);
      expect(noCrash.status).toBe('SKIPPED');
      expect(noCrash.warnings).toBeUndefined();
    });
  });

  describe('Block 4: Static docs sites (L09/L11) & vendored .agents/scripts/ exclusion (L04/L12)', () => {
    it('evaluates L09 and L11 on Python CLI repos shipping static docs (zensical.toml / website/_headers)', () => {
      fs.mkdirSync(path.join(tmpDir, 'website', 'docs'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'zensical.toml'), '[project]\nsite_name = "mygit"\n', 'utf8');
      fs.writeFileSync(
        path.join(tmpDir, 'website', '_headers'),
        '/*\n  Content-Security-Policy: default-src \'self\'\n  X-Content-Type-Options: nosniff\n',
        'utf8'
      );
      fs.writeFileSync(path.join(tmpDir, 'audit-edge.sh'), '#!/usr/bin/env bash\n', 'utf8');

      const files = ['zensical.toml', 'website/_headers', 'website/docs/index.md', 'audit-edge.sh'];
      const l09 = evaluateLayer09A11yLighthouse(tmpDir, files, ['python']);
      expect(l09.status).not.toBe('NOT_APPLICABLE');
      expect(l09.detected_evidence.some((e) => e.includes('Sitio estático'))).toBe(true);

      const l11 = evaluateLayer11DastZap(tmpDir, files, ['python']);
      expect(l11.status).toBe('COVERED');
      expect(l11.detected_evidence.some((e) => e.includes('audit-edge.sh'))).toBe(true);

      // Pure CLI without static docs remains NOT_APPLICABLE
      expect(evaluateLayer09A11yLighthouse(tmpDir, ['src/cli.py'], ['python']).status).toBe(
        'NOT_APPLICABLE'
      );
      expect(evaluateLayer11DastZap(tmpDir, ['src/cli.py'], ['python']).status).toBe(
        'NOT_APPLICABLE'
      );
    });

    it('excludes vendored .agents/scripts/ from L04 ORM and L12 RED metrics heuristics', () => {
      fs.mkdirSync(path.join(tmpDir, '.agents', 'scripts', 'models'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'models', 'helper.py'),
        'import sqlalchemy\n# prometheus /metrics\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'release_readiness_gate.py'),
        '# prometheus Pushgateway /metrics\n',
        'utf8'
      );
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'src', 'cli.py'), 'print("ok")\n', 'utf8');

      const files = [
        '.agents/scripts/models/helper.py',
        '.agents/scripts/release_readiness_gate.py',
        'src/cli.py',
      ];
      expect(evaluateLayer04OrmParity(tmpDir, files, ['python']).status).toBe('NOT_APPLICABLE');
      const l12 = evaluateLayer12ChaosRed(tmpDir, files, ['python']);
      expect(l12.status).toBe('MISSING');
      expect(l12.detected_evidence).toEqual([]);

      // Direct branch coverage for hasStaticDocsSite helper
      expect(hasStaticDocsSite(['mkdocs.yml'])).toBe(true);
      expect(hasStaticDocsSite(['website/_headers'])).toBe(true);
      expect(hasStaticDocsSite(['website/docs/guide.md'])).toBe(true);
      expect(hasStaticDocsSite(['website/README.md'])).toBe(false);
      expect(hasStaticDocsSite(['src/cli.py'])).toBe(false);
    });
  });

  describe('Block 5: reconcile_agents_governance pre-2.20.0 scripts drift & Makefile/debian/copyright awareness', () => {
    it('flags pre-2.20.0 .agents/scripts/ drift and distinguishes scripts referenced by Makefile and debian/copyright', async () => {
      fs.mkdirSync(path.join(tmpDir, '.agents', 'scripts'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'debian'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'certify_task_completion.sh'),
        '#!/usr/bin/env bash\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'verify_roadmap_consistency.py'),
        'print("ok")\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'legacy_unused.py'),
        'print("legacy")\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, 'Makefile'),
        'certify:\n\t./.agents/scripts/certify_task_completion.sh\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(tmpDir, 'debian', 'copyright'),
        'Files: .agents/scripts/verify_roadmap_consistency.py\nLicense: MIT\n',
        'utf8'
      );

      const res = await reconcileAgentsGovernance({ projectPath: tmpDir, dryRun: true });
      const scriptItem = res.reconciled_items.find((i) => i.file === '.agents/scripts');
      expect(scriptItem?.classification).toBe('ADVISORY_REPORT_ONLY');
      expect(scriptItem?.details).toContain('pre-2.20.0');
      expect(scriptItem?.details).toContain('3 archivo(s)');
      expect(scriptItem?.details).toContain('2 referenciado(s)');
      expect(scriptItem?.details).toContain('1 sin referencia local');
      expect(res.advisories?.some((a) => a.includes('pre-2.20.0'))).toBe(true);
    });

    it('emits no scripts drift advisory when .agents/.qa-11x-version matches current CLI version', async () => {
      fs.mkdirSync(path.join(tmpDir, '.agents', 'scripts'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, '.agents', 'scripts', 'certify_task_completion.sh'),
        '#!/usr/bin/env bash\n',
        'utf8'
      );
      writeVersionStamp(path.join(tmpDir, '.agents'), MCP_SERVER_VERSION, 'qa-11x-scripts');

      const res = await reconcileAgentsGovernance({ projectPath: tmpDir, dryRun: true });
      expect(res.reconciled_items.find((i) => i.file === '.agents/scripts')).toBeUndefined();
    });

    it('handles >4 referenced scripts (ellipsis), 0 referenced scripts, outdated stamp, hidden/.pyc files, and CI workflow references', async () => {
      fs.mkdirSync(path.join(tmpDir, '.agents', 'scripts', 'nested'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, '.github', 'workflows'), { recursive: true });
      for (const name of ['s1.py', 's2.py', 's3.py', 's4.py', 's5.py', '.hidden.py', 'cache.pyc']) {
        fs.writeFileSync(path.join(tmpDir, '.agents', 'scripts', name), '# script\n', 'utf8');
      }
      writeVersionStamp(path.join(tmpDir, '.agents'), '2.20.0', 'qa-11x-scripts');
      fs.writeFileSync(
        path.join(tmpDir, '.github', 'workflows', 'ci.yml'),
        'run: s1.py s2.py s3.py s4.py s5.py\n',
        'utf8'
      );

      const resMany = await reconcileAgentsGovernance({ projectPath: tmpDir, dryRun: true });
      const itemMany = resMany.reconciled_items.find((i) => i.file === '.agents/scripts');
      expect(itemMany?.details).toContain('2.20.0');
      expect(itemMany?.details).toContain('5 referenciado(s)');
      expect(itemMany?.details).toContain(', ...');

      // Now remove workflow reference -> 0 referenced scripts branch
      fs.unlinkSync(path.join(tmpDir, '.github', 'workflows', 'ci.yml'));
      const resZero = await reconcileAgentsGovernance({ projectPath: tmpDir, dryRun: true });
      const itemZero = resZero.reconciled_items.find((i) => i.file === '.agents/scripts');
      expect(itemZero?.details).toContain('0 referenciados');
    });
  });
});
