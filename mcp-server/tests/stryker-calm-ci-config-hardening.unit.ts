// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CANONICAL_GITIGNORE_ENTRIES,
  DEFAULT_SPECS_DIR,
  QA_11X_CONFIG_FILENAME,
  QA_11X_CONFIG_SCHEMA_VERSION,
  ROADMAP_POLICY_CUMULATIVE,
  ROADMAP_POLICY_LIVING,
  buildQa11xConfigV3Payload,
  deriveActiveGatesForTier,
  findMissingCanonicalGitignoreEntries,
  formatQa11xStatusBanner,
  isTierAtLeast,
  parseRoadmapPolicy,
  parseSafeSpecsDir,
  parseStandardTier,
  readQa11xConfig,
  writeQa11xConfig,
} from '../src/services/qa11xConfig.js';
import {
  checkExecutableScriptsModeParity,
  isCandidateOperationalScriptPath,
  parseLsFilesStageOutput,
} from '../src/tools/certifyExecModeParity.js';
import {
  SEC_CI_ARTIPACKED_RULE,
  SEC_CI_INJECT_RULE,
  SEC_CI_PR_TARGET_RULE,
  checkQaCiEscape01WorkflowExpansion,
  checkQaMakeCurdir01SubMakefile,
  checkQaStrykerCfg01,
  checkSecCiActionRef,
  checkSecCiZizmorRules,
  checkSecWsPubsub01,
} from '../src/tools/security-auditor/ciStrykerWsRules.js';
import {
  REQUIRED_CALM_CONTROL_IDS,
  REQUIRED_CALM_NODE_IDS,
  REQUIRED_CALM_RELATIONSHIP_EDGES,
  handleValidateCalmArchitecture,
  validateCalmArchitecture,
} from '../src/tools/validateCalmArchitecture.js';

const createdDirs: string[] = [];
const SHA40 = '0123456789abcdef0123456789abcdef01234567';
const BUNDLED_REQ_URL = 'https://calm.finos.org/release/1.2/meta/control-requirement.json';
const WF_PATH = '.github/workflows/ci.yml';

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  createdDirs.push(dir);
  return dir;
}

function writeFile(root: string, rel: string, content: string): string {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

function makeControl(controlId: string, reqUrl = BUNDLED_REQ_URL, targetField?: Record<string, unknown>) {
  return {
    description: `Control ${controlId}`,
    requirements: [
      {
        'requirement-url': reqUrl,
        config: { 'control-id': controlId },
      },
    ],
    ...(targetField ?? {}),
  };
}

function makeGenericCalmDoc() {
  return {
    nodes: [
      {
        'unique-id': 'web-app',
        'node-type': 'service',
        name: 'Web App',
        description: 'Frontend service',
      },
      {
        'unique-id': 'api-db',
        'node-type': 'database',
        name: 'API DB',
        description: 'Primary store',
      },
    ],
    relationships: [
      {
        'unique-id': 'rel-web-db',
        'relationship-type': {
          connects: {
            source: { node: 'web-app' },
            destination: { node: 'api-db' },
          },
        },
      },
    ],
    controls: {
      'ctrl-tls': makeControl('ctrl-tls', BUNDLED_REQ_URL, { node: 'web-app' }),
    },
  };
}

function makeQa11xSelfCalmDoc() {
  const nodes = REQUIRED_CALM_NODE_IDS.map((id) => ({
    'unique-id': id,
    'node-type': 'service',
    name: id,
    description: `Canonical node ${id}`,
  }));
  const relationships = REQUIRED_CALM_RELATIONSHIP_EDGES.map(([src, dst], idx) => ({
    'unique-id': `rel-${idx}`,
    'relationship-type': {
      connects: {
        source: { node: src },
        destination: { node: dst },
      },
    },
  }));
  const controls: Record<string, unknown> = {};
  for (const cid of REQUIRED_CALM_CONTROL_IDS) {
    controls[cid] = makeControl(cid, BUNDLED_REQ_URL, { node: REQUIRED_CALM_NODE_IDS[0] });
  }
  return { nodes, relationships, controls };
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('ciStrykerWsRules mutation hardening', () => {
  it('checkSecCiActionRef covers file gating, header/inline/prev pragmas, quotes, comments, and all ref shapes', () => {
    expect(checkSecCiActionRef('src/index.ts', ['uses: actions/checkout@v4'])).toEqual([]);
    expect(
      checkSecCiActionRef(WF_PATH, ['# sec-ci-action-ref-ok', 'uses: actions/checkout@v4'])
    ).toEqual([]);

    const line6Pragma = checkSecCiActionRef(WF_PATH, [
      'name: ci',
      'on: push',
      'jobs:',
      '  t:',
      '    steps:',
      '      # sec-ci-action-ref-ok',
      '      - uses: actions/checkout@v4',
      '      - uses: actions/setup-node@v4',
    ]);
    // Line 6 pragma suppresses line 7 (prevLine) but NOT line 8 (not in first 5 lines).
    expect(line6Pragma.map((f) => f.line)).toEqual([8]);

    const lines = [
      '',
      '      # uses: actions/checkout@v4',
      '      - uses: ./local-action',
      '      - uses: ../parent-action',
      '      - uses: docker://alpine:3.20',
      '      - uses:',
      '      - usesx: actions/checkout@v4',
      '      - uses actions/checkout@v4',
      `      - uses: actions/checkout@${SHA40} # v4`,
      '      - uses: actions/checkout@v4 # sec-ci-action-ref-ok',
      '      - run: echo separator',
      '      - uses: "owner/repo@v2" # inline comment',
      "      - uses: 'owner/repo@main'",
      '      - uses: aquasecurity/trivy-action@0.28.0',
      '      - uses: aquasecurity/trivy-action@v0.28.0',
      '      - uses: owner/no-at-ref',
      '      - uses: @only-ref',
      '      uses : "owner/quoted#notcomment@HEAD"',
      "      - uses: 'mismatched/quote@develop\"",
      '      - uses: "',
    ];
    const findings = checkSecCiActionRef(WF_PATH, lines);
    expect(findings.every((f) => f.rule_id === 'SEC-CI-ACTION-REF' && f.severity === 'HIGH')).toBe(
      true
    );
    expect(findings.map((f) => f.line)).toEqual([12, 13, 14, 15, 16, 17, 18, 19, 20]);
    expect(findings[0]?.message).toContain('etiqueta semántica mutable (@v2)');
    expect(findings[1]?.message).toContain('rama/etiqueta mutable (@main)');
    expect(findings[2]?.message).toContain("sin prefijo 'v' (@0.28.0)");
    expect(findings[3]?.message).toContain('etiqueta semántica mutable (@v0.28.0)');
    expect(findings[4]?.message).toContain('omite referencia inmutable');
    expect(findings[5]?.message).toContain('omite referencia inmutable');
    expect(findings[6]?.message).toContain('rama/etiqueta mutable (@HEAD)');
    expect(findings[7]?.message).toContain('etiqueta semántica mutable');
  });

  it('checkQaCiEscape01WorkflowExpansion covers gating, pragmas, comments, and $$( / $${ detection', () => {
    expect(checkQaCiEscape01WorkflowExpansion('Makefile', ['run: $$(pwd)'])).toEqual([]);
    expect(
      checkQaCiEscape01WorkflowExpansion(WF_PATH, ['# qa-ci-escape-ok', 'run: $$(pwd)'])
    ).toEqual([]);

    const findings = checkQaCiEscape01WorkflowExpansion(WF_PATH, [
      'name: ci',
      'on: push',
      'jobs:',
      '  t:',
      '    steps:',
      '      # qa-ci-escape-ok',
      '      - run: echo $$(pwd)',
      '      - run: echo $$(pwd) # qa-ci-escape-ok',
      '      # echo $${HOME}',
      '      ',
      '      - run: echo $(pwd) ${HOME}',
      '      - run: echo $$(pwd)',
      '      - run: echo $${WORKSPACE}',
    ]);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.line)).toEqual([12, 13]);
    expect(findings[0]?.rule_id).toBe('QA-CI-ESCAPE-01');
    expect(findings[0]?.severity).toBe('HIGH');
  });

  it('checkQaStrykerCfg01 covers JSON and JS configs, concurrency bounds, mutate rules, and pragmas', () => {
    expect(checkQaStrykerCfg01('package.json', ['{}'])).toEqual([]);
    expect(checkQaStrykerCfg01('tests/stryker.conf.json', ['{}'])).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', ['// qa-stryker-cfg-ok', '{}'])
    ).toEqual([]);

    // Valid JSON configs: negated unit/spec/test globs, explicit non-test list, or omitted mutate
    expect(
      checkQaStrykerCfg01('sub\\stryker.config.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 1, mutate: ['src/**/*.ts', '!src/**/*.unit.ts'] }),
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 4, mutate: ['src/**/*.ts', '!src/**/*.spec.ts'] }),
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/**/*.ts', '!src/**/*.test.ts'] }),
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/a.ts', 'src/b.ts'] }),
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2 }),
      ])
    ).toEqual([]);

    // Failing JSON configs: bounds 0, 5, non-number, ignoreStatic false, empty mutate, wildcard/test mutate
    const allMissing = checkQaStrykerCfg01('stryker.conf.json', [
      JSON.stringify({ ignoreStatic: false, concurrency: 0, mutate: [] }),
    ]);
    expect(allMissing).toHaveLength(1);
    expect(allMissing[0]?.rule_id).toBe('QA-STRYKER-CFG-01');
    expect(allMissing[0]?.severity).toBe('MEDIUM');
    expect(allMissing[0]?.line).toBe(1);
    expect(allMissing[0]?.message).toContain('"ignoreStatic": true');
    expect(allMissing[0]?.message).toContain('"concurrency"');
    expect(allMissing[0]?.message).toContain('mutate');

    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 5, mutate: ['src/a.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: '2', mutate: ['src/a.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/a?.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/a.unit.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['tests/a.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['pkg/test/a.ts'] }),
      ])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.json', [
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/**/*.ts', '!src/other.ts'] }),
      ])
    ).toHaveLength(1);

    // JS/MJS/CJS regex fallback paths
    expect(
      checkQaStrykerCfg01('stryker.conf.mjs', [
        'export default { ignoreStatic: true, concurrency: Number(process.env.STRYKER_CONCURRENCY), mutate: ["src/**/*.ts", "!src/**/*.spec.ts"] };',
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.cjs', [
        'module.exports = { ignoreStatic: true, concurrency: 4 };',
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.js', [
        'module.exports = { ignoreStatic: true, concurrency: 1, mutate: ["src/**/*.ts", "!src/**/*.unit.ts"] };',
      ])
    ).toEqual([]);
    expect(
      checkQaStrykerCfg01('stryker.conf.js', [
        'module.exports = { ignoreStatic: true, concurrency: 1, mutate: ["src/**/*.ts", "!src/**/*.test.ts"] };',
      ])
    ).toEqual([]);

    const jsFail = checkQaStrykerCfg01('stryker.conf.js', [
      'module.exports = { ignoreStatic: false, concurrency: 5, mutate: ["src/**/*.ts", "!src/foo.ts"] };',
    ]);
    expect(jsFail).toHaveLength(1);
    expect(jsFail[0]?.message).toContain('"ignoreStatic": true');
    expect(jsFail[0]?.message).toContain('"concurrency"');
    expect(jsFail[0]?.message).toContain('mutate');

    expect(
      checkQaStrykerCfg01('stryker.conf.js', ['module.exports = { ignoreStatic: true, concurrency: 0 };'])
    ).toHaveLength(1);
    expect(
      checkQaStrykerCfg01('stryker.conf.js', ['module.exports = { ignoreStatic: true };'])
    ).toHaveLength(1);
  });

  it('checkSecWsPubsub01 covers sinks, tenant window boundaries (-12/+24), and Python finally leak', () => {
    expect(checkSecWsPubsub01('README.md', ['pubsub.subscribe("events")'])).toEqual([]);
    expect(checkSecWsPubsub01('tests/ws.py', ['pubsub.subscribe("events")'])).toEqual([]);

    // Comments and pragmas ignored
    expect(
      checkSecWsPubsub01('src/ws.ts', [
        '// ws_manager.broadcast(msg)',
        '# pubsub.subscribe("a")',
        '  // sec-ws-pubsub-ok',
        'ws_manager.broadcast(msg)',
        'manager.broadcast(msg) // sec-ws-pubsub-ok',
      ])
    ).toEqual([]);

    // All 7 sinks without tenant marker
    const sinks = [
      'pubsub.subscribe("ch")',
      'pubsub.psubscribe("ch*")',
      'client.psubscribe("ch*")',
      'ws_manager.broadcast(data)',
      'manager.broadcast(data)',
      'broadcast_all(data)',
      'wss.clients.forEach(send)',
    ];
    const allSinkFindings = checkSecWsPubsub01('src/realtime.ts', sinks);
    expect(allSinkFindings).toHaveLength(7);
    expect(allSinkFindings.every((f) => f.rule_id === 'SEC-WS-PUBSUB-01' && f.severity === 'HIGH')).toBe(
      true
    );

    // Exact tenant window boundaries: -12 inside, -13 outside; +24 inside, +25 outside
    const filler = (n: number): string[] => Array.from({ length: n }, () => 'const x = 1;');
    expect(
      checkSecWsPubsub01('src/w1.ts', ['const t = tenant_id;', ...filler(11), 'broadcast_all(m)'])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('src/w2.ts', ['const t = tenant_id;', ...filler(12), 'broadcast_all(m)'])
    ).toHaveLength(1);
    expect(
      checkSecWsPubsub01('src/w3.ts', ['broadcast_all(m)', ...filler(23), 'const o = orgId;'])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('src/w4.ts', ['broadcast_all(m)', ...filler(24), 'const o = orgId;'])
    ).toHaveLength(1);

    // Python WebSocket + .pubsub() finally leak checks
    const pyLeak = checkSecWsPubsub01('app/ws.py', [
      'async def handler(ws: WebSocket):',
      '    ps = redis.pubsub()',
      '    await ps.aclose()',
      '    try:',
      '        pass',
      '    finally:',
      '        pass',
    ]);
    expect(pyLeak).toHaveLength(1);
    expect(pyLeak[0]?.line).toBe(2);
    expect(pyLeak[0]?.message).toContain('try/finally');

    expect(
      checkSecWsPubsub01('app/ws_ok_aclose.py', [
        'async def handler(ws: WebSocket):',
        '    ps = redis.pubsub()',
        '    try:',
        '        pass',
        '    finally:',
        '        await ps.aclose()',
      ])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('app/ws_ok_close.py', [
        'async def handler(ws: WebSocket):',
        '    ps = redis.pubsub()',
        '    try:',
        '        pass',
        '    finally:',
        '        ps.close()',
      ])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('app/ws_pragma.py', [
        '# sec-ws-pubsub-ok',
        'async def handler(ws: WebSocket):',
        '    ps = redis.pubsub()',
      ])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('app/ws_no_pubsub.py', ['async def handler(ws: WebSocket):', '    pass'])
    ).toEqual([]);
    expect(
      checkSecWsPubsub01('app/ws.ts', ['function h(ws: WebSocket) { redis.pubsub(); }'])
    ).toEqual([]);
  });

  it('checkSecCiZizmorRules covers template injection (inline + block scalar) and checkout hardening', () => {
    expect(checkSecCiZizmorRules('src/app.ts', ['run: ${{ github.head_ref }}'])).toEqual([]);

    // Header pragmas suppress respective rules
    expect(
      checkSecCiZizmorRules(WF_PATH, [
        '# sec-ci-inject-ok',
        '# sec-ci-pr-target-ok',
        '# sec-ci-artipacked-ok',
        'on: pull_request_target',
        'jobs:',
        '  j:',
        '    steps:',
        `      - uses: actions/checkout@${SHA40}`,
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - run: echo ${{ github.head_ref }}',
      ])
    ).toEqual([]);

    // Inline + block scalar template injection with indent exit + blank lines + pragma
    const injectLines = [
      'name: ci',
      'on: pull_request',
      'jobs:',
      '  j:',
      '    steps:',
      '      - run: echo ${{ github.head_ref }}',
      '      - run: echo ${{ github.event.pull_request.title }} # sec-ci-inject-ok',
      '      - run: echo "$SAFE"',
      '      - runx: echo ${{ github.head_ref }}',
      '      - run echo ${{ github.head_ref }}',
      '      - name: multi',
      '        run: |-',
      '          echo "start"',
      '',
      '          echo ${{ github.event.issue.body }}',
      '          # sec-ci-inject-ok',
      '          echo ${{ github.event.comment.body }}',
      '        env:',
      '          SAFE_REF: ${{ github.head_ref }}',
    ];
    const injectFindings = checkSecCiZizmorRules(WF_PATH, injectLines);
    expect(injectFindings).toHaveLength(2);
    expect(injectFindings.map((f) => [f.rule_id, f.severity, f.line])).toEqual([
      [SEC_CI_INJECT_RULE, 'CRITICAL', 6],
      [SEC_CI_INJECT_RULE, 'CRITICAL', 15],
    ]);

    // pull_request_target + checkout Pwn Request + artipacked + non-dash uses + with exit
    const checkoutLines = [
      'name: pr',
      'on:',
      '  pull_request_target:',
      'jobs:',
      '  j:',
      '    steps:',
      '      - name: Safe checkout',
      `        uses: actions/checkout@${SHA40}`,
      '        # comment inside step',
      '        with:',
      '          PERSIST-CREDENTIALS: FALSE',
      '        env:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - name: Pwn checkout',
      `        uses: actions/checkout@${SHA40}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '          persist-credentials: false',
      `      - uses: actions/checkout@${SHA40}`,
      '        with:',
      '          ref: ${{ github.head_ref }}',
      '          persist-credentials: true',
      `      - uses: actions/setup-node@${SHA40}`,
    ];
    const checkoutFindings = checkSecCiZizmorRules(WF_PATH, checkoutLines);
    expect(checkoutFindings.map((f) => [f.rule_id, f.severity, f.line])).toEqual([
      [SEC_CI_PR_TARGET_RULE, 'CRITICAL', 15],
      [SEC_CI_PR_TARGET_RULE, 'CRITICAL', 19],
      [SEC_CI_ARTIPACKED_RULE, 'MEDIUM', 19],
    ]);

    // Commented pull_request_target does NOT trigger PR-TARGET
    const commentedPrTarget = checkSecCiZizmorRules(WF_PATH, [
      '# pull_request_target',
      'on: push',
      'jobs:',
      '  j:',
      '    steps:',
      `      - uses: actions/checkout@${SHA40}`,
      '        with:',
      '          ref: ${{ github.head_ref }}',
      '          persist-credentials: false',
    ]);
    expect(commentedPrTarget).toEqual([]);
  });

  it('checkQaMakeCurdir01SubMakefile covers subdir filtering, dollar parity, and pragmas', () => {
    expect(checkQaMakeCurdir01SubMakefile('Makefile', ['DIR := $(PWD)'])).toEqual([]);
    expect(checkQaMakeCurdir01SubMakefile('./Makefile', ['DIR := $(PWD)'])).toEqual([]);
    expect(checkQaMakeCurdir01SubMakefile('sub/build.mk', ['DIR := $(PWD)'])).toEqual([]);
    expect(checkQaMakeCurdir01SubMakefile('tests/Makefile', ['DIR := $(PWD)'])).toEqual([]);
    expect(
      checkQaMakeCurdir01SubMakefile('sub/Makefile', ['# qa-make-curdir-ok', 'DIR := $(PWD)'])
    ).toEqual([]);

    const lines = [
      'A := $(CURDIR)',
      'B := $$(PWD)',
      'C := $$$$(PWD)',
      '# $(PWD)',
      'SEP := 1',
      'D := $(PWD) # qa-make-curdir-ok',
      'SEP2 := 2',
      '# qa-make-curdir-ok',
      'E := ${PWD}',
      'F := $(PWD)',
      'G := ${PWD}',
      'H := $$$(PWD)',
    ];
    const findings = checkQaMakeCurdir01SubMakefile('services\\api\\GNUmakefile', lines);
    expect(findings.map((f) => f.line)).toEqual([10, 11, 12]);
    expect(findings.every((f) => f.rule_id === 'QA-MAKE-CURDIR-01' && f.severity === 'HIGH')).toBe(
      true
    );
    expect(checkQaMakeCurdir01SubMakefile('sub/Makefile.example', ['X := $(PWD)'])).toHaveLength(1);
  });
});

describe('validateCalmArchitecture mutation hardening', () => {
  it('blocks null bytes, path traversal, symlinks escaping root, symlink cycles, and missing files', () => {
    const root = mkTmp('qa-calm-sec-');
    const outside = mkTmp('qa-calm-out-');
    const outsideFile = writeFile(outside, 'secret.calm.json', JSON.stringify(makeGenericCalmDoc()));

    const nullPath = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'a\0b.json' });
    expect(nullPath.valid).toBe(false);
    expect(nullPath.violations).toHaveLength(1);
    expect(nullPath.violations[0]?.code).toBe('PATH_TRAVERSAL');
    expect(nullPath.violations[0]?.message).toContain('bytes nulos');

    const nullRoot = validateCalmArchitecture({ workspaceRoot: `${root}\0`, architecturePath: 'a.json' });
    expect(nullRoot.violations).toHaveLength(1);
    expect(nullRoot.violations[0]?.code).toBe('PATH_TRAVERSAL');
    expect(nullRoot.violations[0]?.message).toContain('bytes nulos');

    const traversal = validateCalmArchitecture({ workspaceRoot: root, architecturePath: '../escape.json' });
    expect(traversal.violations).toHaveLength(1);
    expect(traversal.violations[0]?.code).toBe('PATH_TRAVERSAL');
    expect(traversal.violations[0]?.message).toContain('escapa los límites');

    const escLink = path.join(root, 'escape.calm.json');
    fs.symlinkSync(outsideFile, escLink);
    const symlinkRes = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'escape.calm.json' });
    expect(symlinkRes.violations).toHaveLength(1);
    expect(symlinkRes.violations[0]?.code).toBe('PATH_TRAVERSAL');
    expect(symlinkRes.violations[0]?.message).toContain('Enlace simbólico fuera');

    const cycA = path.join(root, 'cyc-a.json');
    const cycB = path.join(root, 'cyc-b.json');
    fs.symlinkSync(cycB, cycA);
    fs.symlinkSync(cycA, cycB);
    const cycRes = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'cyc-a.json' });
    expect(cycRes.violations).toHaveLength(1);
    expect(cycRes.violations[0]?.code).toBe('PATH_TRAVERSAL');
    expect(cycRes.violations[0]?.message).toContain('Ciclo o enlace simbólico inválido');

    const missing = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'nope.json' });
    expect(missing.violations).toHaveLength(1);
    expect(missing.violations[0]?.code).toBe('FILE_NOT_FOUND');
    expect(missing.violations[0]?.message).toContain('no encontrado');

    fs.mkdirSync(path.join(root, 'adir'));
    const dirTarget = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'adir' });
    expect(dirTarget.violations).toHaveLength(1);
    expect(dirTarget.violations[0]?.code).toBe('FILE_NOT_FOUND');
  });

  it('rejects invalid JSON, duplicate keys, non-object root, malformed/duplicate nodes & relationships', () => {
    const root = mkTmp('qa-calm-parse-');
    writeFile(root, 'bad.json', '{not valid');
    expect(
      validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'bad.json' }).violations[0]?.code
    ).toBe('INVALID_JSON');

    writeFile(root, 'dup.json', '{"nodes": [], "nodes": []}');
    const dupRes = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'dup.json' });
    expect(dupRes.violations[0]?.code).toBe('INVALID_JSON');
    expect(dupRes.violations[0]?.message).toContain('QA-JSON-DUP-01');

    writeFile(root, 'arr.json', '[]');
    const arrRes = validateCalmArchitecture({ workspaceRoot: root, architecturePath: 'arr.json' });
    expect(arrRes.violations[0]?.code).toBe('INVALID_DOCUMENT_ROOT');

    writeFile(root, 'non-arrays.json', JSON.stringify({ nodes: 'bad', relationships: 'bad', controls: {} }));
    const nonArrRes = validateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'non-arrays.json',
      profile: 'generic',
    });
    expect(nonArrRes.nodeCount).toBe(0);
    expect(nonArrRes.relationshipCount).toBe(0);
    expect(nonArrRes.violations.some((v) => v.code === 'MISSING_NODE_FIELD' && v.subject === 'nodes')).toBe(
      true
    );
    expect(
      nonArrRes.violations.some((v) => v.code === 'MISSING_RELATIONSHIP_FIELD' && v.subject === 'relationships')
    ).toBe(true);

    writeFile(
      root,
      'broken.json',
      JSON.stringify({
        nodes: [
          null,
          { 'unique-id': 'n1', 'node-type': 'service', name: '   ', description: 'blank name' },
          { 'unique-id': 'n2', 'node-type': 'service', name: 'N2', description: 'ok' },
          { 'unique-id': ' n2 ', 'node-type': 'service', name: 'N2 dup', description: 'dup' },
          { 'unique-id': 'orphan', 'node-type': 'service', name: 'Orphan', description: 'alone' },
        ],
        relationships: [
          'bad',
          { 'unique-id': 'r1', 'relationship-type': 'bad' },
          { 'unique-id': 'r1', 'relationship-type': {} },
          { 'unique-id': 'r2', 'relationship-type': {} },
          { 'unique-id': 'r-bad-conn', 'relationship-type': { connects: { source: 'bad', destination: { node: 'n2' } } } },
          { 'unique-id': 'r-bad-int', 'relationship-type': { interacts: { actor: '', nodes: 'bad' } } },
          { 'unique-id': 'r-bad-dep', 'relationship-type': { 'deployed-in': { container: '', nodes: ['n2'] } } },
          {
            'unique-id': 'r3',
            'relationship-type': {
              connects: { source: { node: 'n2' }, destination: { node: 'ghost' } },
            },
          },
        ],
        controls: 'not-an-object',
      })
    );
    const broken = validateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'broken.json',
      profile: 'generic',
    });
    const codes = new Set(broken.violations.map((v) => v.code));
    expect(codes.has('MISSING_NODE_FIELD')).toBe(true);
    expect(broken.violations.some((v) => v.subject === 'n1' && v.message.includes('name'))).toBe(true);
    expect(broken.violations.some((v) => v.subject === 'nodes[0]')).toBe(true);
    expect(broken.violations.some((v) => v.subject === 'r-bad-conn')).toBe(true);
    expect(broken.violations.some((v) => v.subject === 'r-bad-int')).toBe(true);
    expect(broken.violations.some((v) => v.subject === 'r-bad-dep')).toBe(true);
    expect(codes.has('DUPLICATE_NODE_ID')).toBe(true);
    expect(codes.has('MISSING_RELATIONSHIP_FIELD')).toBe(true);
    expect(codes.has('DUPLICATE_RELATIONSHIP_ID')).toBe(true);
    expect(codes.has('DANGLING_RELATIONSHIP_NODE')).toBe(true);
    expect(codes.has('ORPHAN_CRITICAL_NODE')).toBe(true);
    expect(codes.has('MISSING_REQUIRED_CONTROL')).toBe(true);
  });

  it('supports interacts, deployed-in, composed-of, requirement-url checks, and control target coverage', () => {
    const root = mkTmp('qa-calm-rel-');
    const outside = mkTmp('qa-calm-schema-out-');
    const outsideSchema = writeFile(outside, 'ext.json', '{}');
    writeFile(root, 'schemas/local.json', '{}');
    fs.symlinkSync(outsideSchema, path.join(root, 'schemas/escape.json'));

    writeFile(
      root,
      'arch.calm.json',
      JSON.stringify({
        nodes: [
          {
            'unique-id': 'actor-1',
            'node-type': 'actor',
            name: 'User',
            description: 'Actor',
            controls: { 'ctrl-inline-node': {} },
          },
          { 'unique-id': 'svc-1', 'node-type': 'service', name: 'Svc', description: 'Service' },
          { 'unique-id': 'cluster-1', 'node-type': 'system', name: 'K8s', description: 'Cluster' },
          { 'unique-id': 'comp-1', 'node-type': 'system', name: 'Comp', description: 'Parent' },
        ],
        relationships: [
          {
            'unique-id': 'rel-interacts',
            'relationship-type': { interacts: { actor: 'actor-1', nodes: ['svc-1'] } },
            controls: { 'ctrl-inline-rel': {} },
          },
          {
            'unique-id': 'rel-deploy',
            'relationship-type': { 'deployed-in': { container: 'cluster-1', nodes: ['svc-1'] } },
          },
          {
            'unique-id': 'rel-comp',
            'relationship-type': { 'composed-of': { container: 'comp-1', nodes: ['cluster-1'] } },
          },
        ],
        controls: {
          'ctrl-inline-node': makeControl('ctrl-inline-node', 'schemas/local.json'),
          'ctrl-inline-rel': makeControl(
            'ctrl-inline-rel',
            'https://calm.finos.org/draft/2025-03/meta/control.json'
          ),
          'ctrl-direct': makeControl('ctrl-direct', BUNDLED_REQ_URL, {
            relationship: 'rel-deploy',
            target: 'svc-1',
            nodes: ['actor-1'],
            relationships: ['rel-comp'],
            'applies-to': ['cluster-1'],
          }),
        },
      })
    );
    const validRes = handleValidateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'arch.calm.json',
      profile: 'generic',
    });
    expect(validRes.isError).toBe(false);
    expect(validRes.content).toHaveLength(1);
    const validFirst = validRes.content[0];
    expect(validFirst?.type).toBe('text');
    expect(validFirst?.type === 'text' ? validFirst.text : '').toContain(
      '✅ [CALM] arch.calm.json validado'
    );
    expect((validRes.structuredContent as { valid: boolean }).valid).toBe(true);

    // Invalid controls: disabled, non-object, bad requirements, external URL, symlink escape schema, abs/traversal local URL, dangling target, unreferenced
    writeFile(
      root,
      'bad-controls.calm.json',
      JSON.stringify({
        ...makeGenericCalmDoc(),
        controls: {
          'c-non-obj': 'bad',
          'c-disabled': { enabled: false, description: 'd', requirements: [] },
          'c-no-reqs': { description: 'd', requirements: [] },
          'c-missing-url': { description: 'd', requirements: [{ config: { 'control-id': 'x' } }] },
          'c-bad-req': { description: 'd', requirements: [{ 'requirement-url': BUNDLED_REQ_URL }] },
          'c-ext-url': makeControl('c-ext-url', 'https://example.com/schema.json', { node: 'web-app' }),
          'c-dotdot-url': makeControl(
            'c-dotdot-url',
            'https://calm.finos.org/release/1.2/meta/../evil.json',
            { node: 'web-app' }
          ),
          'c-abs-local': makeControl('c-abs-local', '/etc/passwd', { node: 'web-app' }),
          'c-rel-escape': makeControl('c-rel-escape', '../outside.json', { node: 'web-app' }),
          'c-null-local': makeControl('c-null-local', 'schemas/a\0b.json', { node: 'web-app' }),
          'c-escape-local': makeControl('c-escape-local', 'schemas/escape.json', { node: 'web-app' }),
          'c-missing-local': makeControl('c-missing-local', 'schemas/missing.json', { node: 'web-app' }),
          'c-dangling': makeControl('c-dangling', BUNDLED_REQ_URL, {
            node: 'no-such-node',
            'applies-to': ['no-such-target'],
          }),
          'c-unreferenced': makeControl('c-unreferenced', BUNDLED_REQ_URL),
        },
      })
    );
    const badCtrl = handleValidateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'bad-controls.calm.json',
      profile: 'generic',
    });
    expect(badCtrl.isError).toBe(true);
    expect(badCtrl.content).toHaveLength(1);
    const badFirst = badCtrl.content[0];
    expect(badFirst?.type).toBe('text');
    expect(badFirst?.type === 'text' ? badFirst.text : '').toContain(
      '❌ [CALM] bad-controls.calm.json rechazado'
    );
    const badData = badCtrl.structuredContent as {
      violations: Array<{ code: string; subject: string }>;
      remediationHint?: string;
    };
    expect(badData.remediationHint).toBeTruthy();
    const unbundledSubjects = badData.violations
      .filter((v) => v.code === 'UNBUNDLED_REQUIREMENT_URL')
      .map((v) => v.subject);
    expect(unbundledSubjects).toEqual(
      expect.arrayContaining([
        'c-ext-url',
        'c-dotdot-url',
        'c-abs-local',
        'c-rel-escape',
        'c-null-local',
        'c-escape-local',
        'c-missing-local',
      ])
    );
    const badCodes = badData.violations.map((v) => v.code);
    expect(badCodes).toContain('INACTIVE_CONTROL');
    expect(badCodes).toContain('DANGLING_CONTROL_TARGET');
    expect(badCodes).toContain('UNREFERENCED_CONTROL');
  });

  it('enforces qa-11x-self profile (explicit & auto-detected) and validates extra control URLs', () => {
    const root = mkTmp('qa-calm-self-');
    writeFile(root, 'architecture/qa-11x.calm.json', JSON.stringify(makeQa11xSelfCalmDoc()));
    const selfOk = validateCalmArchitecture({ workspaceRoot: root, profile: 'auto' });
    expect(selfOk.valid).toBe(true);
    expect(selfOk.nodeCount).toBe(6);
    expect(selfOk.relationshipCount).toBe(5);
    expect(selfOk.controlCount).toBe(7);

    // Extra non-required control with unbundled URL + non-record req item fails in qa-11x-self
    const withExtra = makeQa11xSelfCalmDoc();
    withExtra.controls['custom-extra'] = {
      description: 'Extra',
      requirements: [
        'ignored-non-record',
        { 'requirement-url': 'https://evil.example/x.json', config: { 'control-id': 'custom-extra' } },
      ],
      node: REQUIRED_CALM_NODE_IDS[0],
    };
    writeFile(root, 'architecture/extra.calm.json', JSON.stringify(withExtra));
    const extraRes = validateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'architecture/extra.calm.json',
      profile: 'qa-11x-self',
    });
    expect(extraRes.valid).toBe(false);
    expect(extraRes.violations.some((v) => v.code === 'UNBUNDLED_REQUIREMENT_URL')).toBe(true);

    // Generic doc fails under auto when scripts/generar-manifiesto.py exists
    writeFile(root, 'scripts/generar-manifiesto.py', '# self marker\n');
    writeFile(root, 'architecture/gen.calm.json', JSON.stringify(makeGenericCalmDoc()));
    const selfFail = validateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'architecture/gen.calm.json',
      profile: 'auto',
    });
    expect(selfFail.valid).toBe(false);
    expect(selfFail.violations.some((v) => v.code === 'MISSING_REQUIRED_NODE')).toBe(true);
    expect(selfFail.violations.some((v) => v.code === 'MISSING_REQUIRED_RELATIONSHIP')).toBe(true);
    expect(selfFail.violations.some((v) => v.code === 'MISSING_REQUIRED_CONTROL')).toBe(true);

    // Generic doc with empty nodes/relationships/controls
    writeFile(root, 'empty.calm.json', JSON.stringify({ nodes: [], relationships: [], controls: {} }));
    const emptyGen = validateCalmArchitecture({
      workspaceRoot: root,
      architecturePath: 'empty.calm.json',
      profile: 'generic',
    });
    expect(emptyGen.violations.map((v) => v.code)).toEqual([
      'MISSING_REQUIRED_NODE',
      'MISSING_REQUIRED_RELATIONSHIP',
      'MISSING_REQUIRED_CONTROL',
    ]);
  });
});

describe('qa11xConfig mutation hardening', () => {
  it('validates tier ordering, active gates, banners, and scalar parsers', () => {
    expect(isTierAtLeast('starter', 'starter')).toBe(true);
    expect(isTierAtLeast('starter', 'standard')).toBe(false);
    expect(isTierAtLeast('standard', 'starter')).toBe(true);
    expect(isTierAtLeast('standard', 'enterprise')).toBe(false);
    expect(isTierAtLeast('enterprise', 'enterprise')).toBe(true);

    expect(deriveActiveGatesForTier('starter')).toHaveLength(3);
    expect(deriveActiveGatesForTier('standard')).toHaveLength(9);
    expect(deriveActiveGatesForTier('enterprise')).toHaveLength(17);

    expect(formatQa11xStatusBanner('standard')).toBe('[QA-11X | Tier: standard | Path: AUTO]');
    expect(formatQa11xStatusBanner('enterprise', 'FULL_11X')).toBe(
      '[QA-11X | Tier: enterprise | Path: FULL_11X]'
    );

    expect(parseStandardTier(' STARTER ')).toBe('starter');
    expect(parseStandardTier('Standard')).toBe('standard');
    expect(parseStandardTier('ENTERPRISE')).toBe('enterprise');
    expect(parseStandardTier('gold')).toBeNull();
    expect(parseStandardTier(123)).toBeNull();

    expect(parseSafeSpecsDir('docs/specs/features')).toBe('docs/specs/features');
    expect(parseSafeSpecsDir('./docs\\specs///')).toBe('docs/specs');
    expect(parseSafeSpecsDir('a'.repeat(180))).toBe('a'.repeat(180));
    expect(parseSafeSpecsDir('a'.repeat(181))).toBeUndefined();
    expect(parseSafeSpecsDir('')).toBeUndefined();
    expect(parseSafeSpecsDir('/abs/path')).toBeUndefined();
    expect(parseSafeSpecsDir('a\0b')).toBeUndefined();
    expect(parseSafeSpecsDir('docs/../specs')).toBeUndefined();
    expect(parseSafeSpecsDir('docs/./specs')).toBeUndefined();
    expect(parseSafeSpecsDir('docs//specs')).toBeUndefined();
    expect(parseSafeSpecsDir('C:specs')).toBeUndefined();
    expect(parseSafeSpecsDir(null)).toBeUndefined();

    expect(parseRoadmapPolicy(' LIVING ')).toBe(ROADMAP_POLICY_LIVING);
    expect(parseRoadmapPolicy('cumulative')).toBe(ROADMAP_POLICY_CUMULATIVE);
    expect(parseRoadmapPolicy('other')).toBeUndefined();
    expect(parseRoadmapPolicy(42)).toBeUndefined();
  });

  it('readQa11xConfig, buildQa11xConfigV3Payload, writeQa11xConfig, and gitignore matching', () => {
    const root = mkTmp('qa-cfg-');

    // Missing config defaults
    const missing = readQa11xConfig(root);
    expect(missing.exists).toBe(false);
    expect(missing.effectiveTier).toBe('standard');
    expect(missing.specsDir).toBe(DEFAULT_SPECS_DIR);
    expect(missing.raw).toBeNull();

    // Corrupt JSON, array JSON, and directory named .qa-11x.json rejected
    writeFile(root, QA_11X_CONFIG_FILENAME, '{corrupt');
    expect(readQa11xConfig(root).exists).toBe(false);
    writeFile(root, QA_11X_CONFIG_FILENAME, '[]');
    expect(readQa11xConfig(root).exists).toBe(false);
    const dirCfg = mkTmp('qa-cfg-dir-');
    fs.mkdirSync(path.join(dirCfg, QA_11X_CONFIG_FILENAME));
    expect(readQa11xConfig(dirCfg).exists).toBe(false);

    // Numeric schemaVersion truncation, invalid lang/governanceDocs/vibePrototypeDetected/specsDir fallback
    const edgeCfg = mkTmp('qa-cfg-edge-');
    writeFile(
      edgeCfg,
      QA_11X_CONFIG_FILENAME,
      JSON.stringify({
        schemaVersion: 3.9,
        tier: 'unknown',
        lang: 'fr',
        stacks: 'not-array',
        governanceDocs: ['not-object'],
        vibePrototypeDetected: 'yes',
        requireRedGreenEvidence: 'yes',
        specsDir: '../unsafe',
        requireFeatureSpecs: 1,
        roadmapPolicy: 'invalid',
      })
    );
    const edgeLoaded = readQa11xConfig(edgeCfg);
    expect(edgeLoaded.exists).toBe(true);
    expect(edgeLoaded.schemaVersion).toBe(3);
    expect(edgeLoaded.declaredTier).toBeNull();
    expect(edgeLoaded.effectiveTier).toBe('standard');
    expect(edgeLoaded.lang).toBeUndefined();
    expect(edgeLoaded.stacks).toEqual([]);
    expect(edgeLoaded.governanceDocs).toEqual({});
    expect(edgeLoaded.vibePrototypeDetected).toBeUndefined();
    expect(edgeLoaded.requireRedGreenEvidence).toBe(false);
    expect(edgeLoaded.specsDir).toBe(DEFAULT_SPECS_DIR);
    expect(edgeLoaded.requireFeatureSpecs).toBe(false);
    expect(edgeLoaded.roadmapPolicy).toBeUndefined();

    // Valid legacy-compatible config with detectedStacks, string schemaVersion, bad lang, extras
    writeFile(
      root,
      QA_11X_CONFIG_FILENAME,
      JSON.stringify({
        schemaVersion: '3.2',
        tier: 'enterprise',
        tierConfirmedByUser: true,
        lang: 'ES',
        detectedStacks: [' python ', 'python', '', 99],
        governanceDocs: { 'AGENTS.md': 'enabled', 'BAD.md': 'nope', '': 'enabled' },
        vibePrototypeDetected: true,
        requireRedGreenEvidence: true,
        specsDir: 'specs/v2/',
        requireFeatureSpecs: true,
        roadmapPolicy: 'cumulative',
        customFlag: 'keep-me',
        activeGates: ['legacy-drop'],
      })
    );
    const loaded = readQa11xConfig(root);
    expect(loaded.exists).toBe(true);
    expect(loaded.schemaVersion).toBe(3);
    expect(loaded.declaredTier).toBe('enterprise');
    expect(loaded.effectiveTier).toBe('enterprise');
    expect(loaded.tierConfirmedByUser).toBe(true);
    expect(loaded.lang).toBe('es');
    expect(loaded.stacks).toEqual(['python']);
    expect(loaded.governanceDocs).toEqual({ 'AGENTS.md': 'enabled' });
    expect(loaded.vibePrototypeDetected).toBe(true);
    expect(loaded.requireRedGreenEvidence).toBe(true);
    expect(loaded.specsDir).toBe('specs/v2');
    expect(loaded.requireFeatureSpecs).toBe(true);
    expect(loaded.roadmapPolicy).toBe('cumulative');

    // buildQa11xConfigV3Payload preserves extras & optional fields unless force: true
    const preserved = buildQa11xConfigV3Payload({
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'auto',
      stacks: ['node', 'node'],
      governanceDocs: { 'ROADMAP.md': 'declined' },
      existingRaw: loaded.raw,
      force: false,
    });
    expect(preserved.canonical.schemaVersion).toBe(QA_11X_CONFIG_SCHEMA_VERSION);
    expect(preserved.canonical.governanceDocs).toEqual({
      'AGENTS.md': 'enabled',
      'ROADMAP.md': 'declined',
    });
    expect(preserved.canonical.vibePrototypeDetected).toBe(true);
    expect(preserved.canonical.specsDir).toBe('specs/v2');
    expect(preserved.canonical.roadmapPolicy).toBe('cumulative');
    const parsedPreserved = JSON.parse(preserved.serialized) as Record<string, unknown>;
    expect(parsedPreserved.customFlag).toBe('keep-me');
    expect(parsedPreserved.activeGates).toBeUndefined();
    expect(parsedPreserved.detectedStacks).toBeUndefined();

    const forced = buildQa11xConfigV3Payload({
      tier: 'starter',
      tierConfirmedByUser: false,
      lang: 'en',
      stacks: ['node'],
      existingRaw: loaded.raw,
      force: true,
    });
    expect(forced.canonical.governanceDocs).toEqual({});
    expect(forced.canonical.vibePrototypeDetected).toBeUndefined();
    expect(forced.canonical.specsDir).toBeUndefined();
    expect(forced.canonical.roadmapPolicy).toBe(ROADMAP_POLICY_LIVING);
    expect((JSON.parse(forced.serialized) as Record<string, unknown>).customFlag).toBeUndefined();

    // writeQa11xConfig lifecycle: planned -> created -> preserved -> updated
    const fresh = mkTmp('qa-cfg-write-');
    const input = {
      tier: 'standard' as const,
      tierConfirmedByUser: true,
      lang: 'en' as const,
      stacks: ['ts'],
    };
    expect(writeQa11xConfig(fresh, input, { dryRun: true }).action).toBe('planned');
    expect(fs.existsSync(path.join(fresh, QA_11X_CONFIG_FILENAME))).toBe(false);
    expect(writeQa11xConfig(fresh, input).action).toBe('created');
    expect(writeQa11xConfig(fresh, input).action).toBe('preserved');
    expect(writeQa11xConfig(fresh, { ...input, tier: 'enterprise' }).action).toBe('updated');

    // Symlink config rejected by readQa11xConfig and writeQa11xConfig
    const symDir = mkTmp('qa-cfg-sym-');
    const targetFile = writeFile(symDir, 'real.json', '{}');
    fs.symlinkSync(targetFile, path.join(symDir, QA_11X_CONFIG_FILENAME));
    expect(readQa11xConfig(symDir).exists).toBe(false);
    expect(() => writeQa11xConfig(symDir, input)).toThrow();

    // findMissingCanonicalGitignoreEntries
    expect(findMissingCanonicalGitignoreEntries(null)).toEqual([...CANONICAL_GITIGNORE_ENTRIES]);
    const partial = [
      '/graphify-out/',
      '**/.qa-11x-version',
      '*.bak',
      '.agents/ACTIVE_TASK.md',
    ].join('\n');
    const missingEntries = findMissingCanonicalGitignoreEntries(partial);
    expect(missingEntries).not.toContain('graphify-out/');
    expect(missingEntries).not.toContain('.agents/.qa-11x-version');
    expect(missingEntries).not.toContain('.agents/**/*.bak');
    expect(missingEntries).not.toContain('.agents/ACTIVE_TASK.md');
    expect(missingEntries).toContain('.agents/.cache/');
  });
});

describe('certifyExecModeParity mutation hardening', () => {
  it('classifies operational script paths and parses git ls-files -z --stage output', () => {
    expect(isCandidateOperationalScriptPath('')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/a.sh~')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/a.sh.example')).toBe(false);
    expect(isCandidateOperationalScriptPath('.agents/other/run.sh')).toBe(false);
    expect(isCandidateOperationalScriptPath('tests/run.sh')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/_private.py')).toBe(false);
    expect(isCandidateOperationalScriptPath('src/app.py')).toBe(false);
    expect(isCandidateOperationalScriptPath('scripts/readme.txt')).toBe(false);

    expect(isCandidateOperationalScriptPath('deploy.sh')).toBe(true);
    expect(isCandidateOperationalScriptPath('docker/docker-entrypoint')).toBe(true);
    expect(isCandidateOperationalScriptPath('./scripts\\run.py')).toBe(true);
    expect(isCandidateOperationalScriptPath('.agents/scripts/check.mjs')).toBe(true);
    expect(isCandidateOperationalScriptPath('harness/eval.js')).toBe(true);
    expect(isCandidateOperationalScriptPath('benchmarks/bench.py')).toBe(true);

    const rawStage = [
      '100644 abc 0\tscripts/b.sh',
      '100755 def 0\tscripts/a.sh',
      '120000 ghi 0\tscripts/link.sh',
      'malformed-entry',
      '100755 jkl 0\t./scripts/b.sh',
    ].join('\0');
    expect(parseLsFilesStageOutput(rawStage)).toEqual([
      { mode: '100755', relPath: 'scripts/a.sh' },
      { mode: '100755', relPath: 'scripts/b.sh' },
    ]);
  });

  it('detects git-index and disk mode mismatches without spawning git', () => {
    const noGit = mkTmp('qa-nogit-');
    expect(checkExecutableScriptsModeParity(noGit).status).toBe('SKIPPED');

    const repo = mkTmp('qa-execmode-');
    fs.mkdirSync(path.join(repo, '.git'));
    const okSh = writeFile(repo, 'scripts/ok.sh', '#!/bin/sh\necho ok\n');
    fs.chmodSync(okSh, 0o700);
    const badBoth = writeFile(repo, 'scripts/both.sh', '#!/bin/sh\necho bad\n');
    fs.chmodSync(badBoth, 0o600);
    const badGitOnly = writeFile(repo, 'scripts/gitonly.sh', '#!/bin/sh\necho g\n');
    fs.chmodSync(badGitOnly, 0o700);
    const badDiskOnly = writeFile(repo, 'scripts/diskonly.sh', '#!/bin/sh\necho d\n');
    fs.chmodSync(badDiskOnly, 0o600);
    const noShebang = writeFile(repo, 'scripts/lib.py', 'x = 1\n');
    fs.chmodSync(noShebang, 0o600);
    const entrypoint = writeFile(repo, 'docker/docker-entrypoint.sh', 'echo ep\n');
    fs.chmodSync(entrypoint, 0o600);

    const stagePayload = [
      '100755 111 0\tscripts/ok.sh',
      '100644 222 0\tscripts/both.sh',
      '100644 333 0\tscripts/gitonly.sh',
      '100755 444 0\tscripts/diskonly.sh',
      '100644 555 0\tscripts/lib.py',
      '100644 666 0\tdocker/docker-entrypoint.sh',
    ].join('\0');

    const capturedArgs: string[][] = [];
    const fakeExec = ((_cmd: string, args: string[]) => {
      capturedArgs.push(args);
      return stagePayload;
    }) as unknown as typeof execFileSync;

    const linuxRes = checkExecutableScriptsModeParity(repo, fakeExec, 'linux');
    expect(linuxRes.passed).toBe(false);
    expect(linuxRes.status).toBe('FAILED');
    expect(linuxRes.blockers).toHaveLength(4);
    expect(linuxRes.blockers.some((b) => b.includes('both.sh') && b.includes('and missing +x'))).toBe(
      true
    );
    expect(linuxRes.blockers.some((b) => b.includes('gitonly.sh') && !b.includes('on disk'))).toBe(
      true
    );
    expect(linuxRes.blockers.some((b) => b.includes('diskonly.sh') && b.includes('on disk'))).toBe(
      true
    );
    expect(linuxRes.blockers.some((b) => b.includes('docker-entrypoint.sh'))).toBe(true);

    // On win32, disk +x check is skipped (diskonly.sh passes)
    const winRes = checkExecutableScriptsModeParity(
      repo,
      (() => '100755 444 0\tscripts/diskonly.sh') as unknown as typeof execFileSync,
      'win32'
    );
    expect(winRes.passed).toBe(true);
    expect(winRes.status).toBe('PASSED');

    // Subdirectory passes `-- <subRel>` and throwing exec returns SKIPPED
    const subDir = path.join(repo, 'scripts');
    checkExecutableScriptsModeParity(subDir, fakeExec, 'linux');
    expect(capturedArgs[1]?.slice(-2)).toEqual(['--', 'scripts']);

    const failExec = (() => {
      throw new Error('git failed');
    }) as unknown as typeof execFileSync;
    expect(checkExecutableScriptsModeParity(repo, failExec, 'linux').status).toBe('SKIPPED');
  });
});
