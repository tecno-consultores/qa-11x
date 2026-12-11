// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { resolveSubcommandHelpText } from '../src/cli.js';
import {
  ANTIGRAVITY_CANONICAL_MCP_REL_PATH,
  ANTIGRAVITY_FALLBACK_MCP_REL_PATH,
  AMAZON_Q_MCP_REL_PATH,
  AUGMENT_MCP_REL_PATH,
  CLAUDE_CODE_MCP_REL_PATH,
  CODEX_MCP_REL_PATH,
  CONTINUE_MCP_REL_PATH,
  CURSOR_MCP_REL_PATH,
  detectInstalledMcpClients,
  getBrowserMcpCandidatePaths,
  getDoctorIdeMcpTargets,
  hasAnyQa11xMcpConfig,
  HERMES_CANONICAL_MCP_REL_PATH,
  HERMES_FALLBACK_MCP_REL_PATH,
  JUNIE_MCP_REL_PATH,
  OPENCODE_CANONICAL_MCP_REL_PATH,
  OPENCODE_FALLBACK_MCP_REL_PATH,
  resolveActiveJsonMcpClientRelPath,
  resolveClaudeDesktopMcpRelPath,
  resolveClineMcpRelPath,
  resolveDevinMcpRelPath,
  resolveGooseMcpRelPath,
  resolveJsonMcpClientRelPath,
  resolveKiloCodeMcpRelPath,
  resolveRooCodeMcpRelPath,
  resolveZedMcpRelPath,
  TRAE_MCP_REL_PATH,
  WINDSURF_MCP_REL_PATH,
} from '../src/utils/ideConfigPaths.js';

describe('ideConfigPaths & CLI help loaders', () => {
  it('resolves Claude Desktop and JSON MCP client paths across darwin, win32, and linux', () => {
    expect(resolveClaudeDesktopMcpRelPath('darwin')).toBe(
      path.join('Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
    );
    expect(resolveClaudeDesktopMcpRelPath('win32')).toBe(
      path.join('AppData', 'Roaming', 'Claude', 'claude_desktop_config.json')
    );
    expect(resolveClaudeDesktopMcpRelPath('linux')).toBe(
      path.join('.config', 'Claude', 'claude_desktop_config.json')
    );

    expect(resolveJsonMcpClientRelPath('antigravity', 'linux')).toBe(
      ANTIGRAVITY_CANONICAL_MCP_REL_PATH
    );
    expect(resolveJsonMcpClientRelPath('cursor', 'darwin')).toBe(CURSOR_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('windsurf', 'win32')).toBe(WINDSURF_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('hermes', 'linux')).toBe(HERMES_CANONICAL_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('claude-desktop', 'darwin')).toContain('Library');
    expect(resolveJsonMcpClientRelPath('claude-desktop', 'win32')).toContain('AppData');
    expect(resolveJsonMcpClientRelPath('cline', 'linux')).toBe(resolveClineMcpRelPath('linux'));
    expect(resolveJsonMcpClientRelPath('roo-code', 'darwin')).toBe(resolveRooCodeMcpRelPath('darwin'));
    expect(resolveJsonMcpClientRelPath('kilo-code', 'win32')).toBe(resolveKiloCodeMcpRelPath('win32'));
    expect(resolveJsonMcpClientRelPath('amazon-q', 'linux')).toBe(AMAZON_Q_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('jetbrains-ai', 'linux')).toBe(JUNIE_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('devin', 'win32')).toBe(resolveDevinMcpRelPath('win32'));
    expect(resolveJsonMcpClientRelPath('devin', 'linux')).toBe(resolveDevinMcpRelPath('linux'));
    expect(resolveJsonMcpClientRelPath('augment', 'linux')).toBe(AUGMENT_MCP_REL_PATH);
    expect(resolveJsonMcpClientRelPath('trae', 'linux')).toBe(TRAE_MCP_REL_PATH);
    expect(resolveZedMcpRelPath('win32')).toContain('AppData');
    expect(resolveZedMcpRelPath('linux')).toContain('.config');
    expect(resolveGooseMcpRelPath('win32')).toContain('Block');
    expect(resolveGooseMcpRelPath('linux')).toContain('goose');
    expect(CONTINUE_MCP_REL_PATH).toContain('mcpServers');
  });

  it('returns all 21 IDE doctor specs (including zed, cline, roo-code, kilo-code, continue & goose) and 26 browser MCP candidate paths', () => {
    const targets = getDoctorIdeMcpTargets('linux');
    expect(targets.map((t) => t.client)).toEqual([
      'antigravity',
      'claude-code',
      'claude-desktop',
      'cursor',
      'vscode',
      'windsurf',
      'codex',
      'gemini-cli',
      'hermes',
      'opencode',
      'zed',
      'cline',
      'roo-code',
      'kilo-code',
      'amazon-q',
      'jetbrains-ai',
      'devin',
      'augment',
      'trae',
      'continue',
      'goose',
    ]);
    expect(targets[0]?.relPaths).toEqual([
      ANTIGRAVITY_CANONICAL_MCP_REL_PATH,
      ANTIGRAVITY_FALLBACK_MCP_REL_PATH,
    ]);
    expect(targets[1]?.relPaths).toEqual([CLAUDE_CODE_MCP_REL_PATH]);
    expect(targets[6]?.relPaths).toEqual([CODEX_MCP_REL_PATH]);
    expect(targets[8]?.relPaths).toEqual([
      HERMES_CANONICAL_MCP_REL_PATH,
      HERMES_FALLBACK_MCP_REL_PATH,
    ]);
    expect(targets[9]?.relPaths).toEqual([
      OPENCODE_CANONICAL_MCP_REL_PATH,
      OPENCODE_FALLBACK_MCP_REL_PATH,
    ]);

    const fakeHome = path.join('/tmp', 'qa-ide-home');
    const winCandidates = getBrowserMcpCandidatePaths(fakeHome, 'win32');
    expect(winCandidates).toHaveLength(26);
    expect(winCandidates.some((candidate) => candidate.endsWith(CODEX_MCP_REL_PATH))).toBe(true);
    expect(winCandidates.every((candidate) => candidate.startsWith(fakeHome))).toBe(true);
    expect(winCandidates.some((candidate) => candidate.includes('AppData'))).toBe(true);
  });

  it('loads help text for all 16 CLI help-loader keys and returns null for unknown tokens', async () => {
    const tokens = [
      'quickstart',
      'install-skill',
      'init-agents',
      'reconcile-agents',
      'tms-sync',
      'doctor',
      'upgrade',
      'certify',
      'audit',
      'blast-radius',
      'mcp-config',
      'completion',
      'uninstall',
      'diagnose-session',
      'help',
      'version',
    ];
    for (const token of tokens) {
      const helpText = await resolveSubcommandHelpText(token);
      expect(typeof helpText).toBe('string');
      expect((helpText ?? '').length).toBeGreaterThan(20);
    }
    expect(await resolveSubcommandHelpText('unknown-cmd')).toBeNull();
  });

  it('resolves resolveActiveJsonMcpClientRelPath with Antigravity legacy fallback only when canonical is absent', () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-active-ide-path-'));
    try {
      // Neither canonical nor fallback exists -> canonical path
      expect(resolveActiveJsonMcpClientRelPath('antigravity', tmpHome, 'linux')).toBe(
        ANTIGRAVITY_CANONICAL_MCP_REL_PATH
      );

      // Only fallback exists -> fallback path
      const fallbackPath = path.join(tmpHome, ANTIGRAVITY_FALLBACK_MCP_REL_PATH);
      fs.mkdirSync(path.dirname(fallbackPath), { recursive: true });
      fs.writeFileSync(fallbackPath, '{}', 'utf8');
      expect(resolveActiveJsonMcpClientRelPath('antigravity', tmpHome, 'linux')).toBe(
        ANTIGRAVITY_FALLBACK_MCP_REL_PATH
      );

      // Both canonical and fallback exist -> canonical path takes precedence
      const canonicalPath = path.join(tmpHome, ANTIGRAVITY_CANONICAL_MCP_REL_PATH);
      fs.mkdirSync(path.dirname(canonicalPath), { recursive: true });
      fs.writeFileSync(canonicalPath, '{}', 'utf8');
      expect(resolveActiveJsonMcpClientRelPath('antigravity', tmpHome, 'linux')).toBe(
        ANTIGRAVITY_CANONICAL_MCP_REL_PATH
      );

      // Other JSON clients always return canonical path
      expect(resolveActiveJsonMcpClientRelPath('cursor', tmpHome, 'linux')).toBe(CURSOR_MCP_REL_PATH);
      expect(resolveActiveJsonMcpClientRelPath('hermes', tmpHome, 'linux')).toBe(
        HERMES_CANONICAL_MCP_REL_PATH
      );
      expect(resolveActiveJsonMcpClientRelPath('claude-desktop', tmpHome, 'darwin')).toContain(
        'Library'
      );
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it('detects installed MCP clients and existing qa-11x registrations without false positives', () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-detect-ide-clients-'));
    try {
      expect(detectInstalledMcpClients(tmpHome, 'linux')).toEqual([]);
      expect(hasAnyQa11xMcpConfig(tmpHome, 'linux')).toBe(false);

      // Antigravity dir must NOT false-positive gemini-cli when settings.json is absent
      fs.mkdirSync(path.join(tmpHome, '.gemini', 'antigravity'), { recursive: true });
      fs.mkdirSync(path.join(tmpHome, '.cursor'), { recursive: true });
      fs.mkdirSync(path.join(tmpHome, '.claude'), { recursive: true });
      fs.mkdirSync(path.join(tmpHome, '.junie'), { recursive: true });
      fs.mkdirSync(path.join(tmpHome, '.continue'), { recursive: true });
      const detected = detectInstalledMcpClients(tmpHome, 'linux');
      expect(detected).toContain('antigravity');
      expect(detected).toContain('cursor');
      expect(detected).toContain('claude-code');
      expect(detected).toContain('jetbrains-ai');
      expect(detected).toContain('continue');
      expect(detected).not.toContain('gemini-cli');

      // Directory where a file is expected fails open cleanly
      fs.mkdirSync(path.join(tmpHome, '.claude.json'), { recursive: true });
      expect(hasAnyQa11xMcpConfig(tmpHome, 'linux')).toBe(false);

      // Regular file where an IDE parent dir is expected must NOT false-positive
      fs.mkdirSync(path.join(tmpHome, '.config'), { recursive: true });
      fs.writeFileSync(path.join(tmpHome, '.config', 'zed'), 'not-a-directory\n', 'utf8');
      expect(detectInstalledMcpClients(tmpHome, 'linux')).not.toContain('zed');

      // Seed gemini-cli settings.json without qa-11x -> detected, still no qa-11x
      fs.writeFileSync(path.join(tmpHome, '.gemini', 'settings.json'), '{"theme":"dark"}\n', 'utf8');
      expect(detectInstalledMcpClients(tmpHome, 'linux')).toContain('gemini-cli');
      expect(hasAnyQa11xMcpConfig(tmpHome, 'linux')).toBe(false);

      // Seed cursor mcp.json containing qa-11x -> hasAnyQa11xMcpConfig true
      const cursorPath = path.join(tmpHome, '.cursor', 'mcp.json');
      fs.writeFileSync(cursorPath, '{"mcpServers":{"qa-11x":{"command":"npx"}}}\n', 'utf8');
      expect(hasAnyQa11xMcpConfig(tmpHome, 'linux')).toBe(true);

      // Unreadable file fails open gracefully
      fs.chmodSync(cursorPath, 0o000);
      try {
        expect(hasAnyQa11xMcpConfig(tmpHome, 'linux')).toBe(false);
      } finally {
        fs.chmodSync(cursorPath, 0o600);
      }
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
