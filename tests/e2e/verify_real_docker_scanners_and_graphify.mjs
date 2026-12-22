#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
//
// Helper invoked inside sinfallas/base-node-ionic:26 (Rule Zero, --network none):
//   --emit-specs <workDir>  -> exercises compiled runExternalSarifScannerInDocker &
//                              runZeroFootprintGraphifyDocker, verifies fail-closed BLOCKED
//                              for Semgrep/CodeQL, and emits exact Docker argv arrays.
//   --verify <workDir>      -> parses real Trivy SARIF output + runs analyzeAstGraphFile
//                              on real sinfallas/remote-graphify graph.json & asserts zero-footprint.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runExternalSarifScannerInDocker } from '../../mcp-server/dist/tools/ephemeral-runner/externalScannerRunner.js';
import { ingestSingleSarifReport } from '../../mcp-server/dist/utils/sarifIngester.js';
import {
  analyzeAstGraphFile,
  runZeroFootprintGraphifyDocker,
} from '../../mcp-server/dist/tools/ecosystem-specs/graphBuilder.js';

const mode = process.argv[2];
const workDir = process.argv[3];
assert.ok(mode === '--emit-specs' || mode === '--verify', 'Usage: --emit-specs|--verify <workDir>');
assert.ok(workDir && fs.existsSync(workDir), `Missing workDir: ${workDir}`);

const scanWs = path.join(workDir, 'scan-ws');
const graphWs = path.join(workDir, 'graph-ws');
const graphOut = path.join(workDir, 'graph-out');
const specsFile = path.join(workDir, 'specs.json');

if (mode === '--emit-specs') {
  fs.mkdirSync(path.join(scanWs, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(scanWs, 'src', 'app.py'),
    'def add(a: int, b: int) -> int:\n    return a + b\n',
    'utf8'
  );
  fs.mkdirSync(path.join(graphWs, 'src'), { recursive: true });
  fs.mkdirSync(graphOut, { recursive: true });
  fs.writeFileSync(
    path.join(graphWs, 'src', 'billing.py'),
    [
      'def compute_tax(amount: float) -> float:',
      '    return amount * 0.16',
      '',
      'def invoice_total(amount: float) -> float:',
      '    return amount + compute_tax(amount)',
      '',
    ].join('\n'),
    'utf8'
  );

  const guardrails = { enabled: false };
  let trivyArgs = [];
  const captureTrivy = (_file, args, _opts, cb) => {
    const callback = typeof _opts === 'function' ? _opts : cb;
    trivyArgs = [...args];
    callback(null, '', '');
    return {};
  };

  const trivyBlocked = await runExternalSarifScannerInDocker(scanWs, {
    scanner: 'trivy',
    timeoutSeconds: 90,
    guardrails,
    execFileFn: captureTrivy,
  });
  assert.equal(
    trivyBlocked.status,
    'BLOCKED',
    `Expected Trivy BLOCKED without offline trivy.db, got ${trivyBlocked.status}`
  );
  fs.mkdirSync(path.join(scanWs, '.agents', '.cache', 'trivy', 'db'), { recursive: true });
  fs.writeFileSync(path.join(scanWs, '.agents', '.cache', 'trivy', 'db', 'trivy.db'), 'sqlite');
  const trivyPlan = await runExternalSarifScannerInDocker(scanWs, {
    scanner: 'trivy',
    timeoutSeconds: 90,
    guardrails,
    execFileFn: captureTrivy,
  });
  assert.equal(trivyPlan.status, 'PASSED', `Trivy plan failed: ${trivyPlan.summary}`);
  assert.ok(trivyArgs.includes('--restart=no'), 'Trivy missing --restart=no');
  assert.ok(trivyArgs.includes('--read-only'), 'Trivy missing --read-only');
  assert.ok(trivyArgs.includes('--cap-drop=ALL'), 'Trivy missing --cap-drop=ALL');
  assert.ok(trivyArgs.includes('--offline-scan'), 'Trivy missing --offline-scan');
  assert.ok(trivyArgs.includes('vuln,misconfig,secret'), 'Trivy with DB must run vuln,misconfig,secret');

  const semgrepBlocked = await runExternalSarifScannerInDocker(scanWs, {
    scanner: 'semgrep',
    timeoutSeconds: 30,
    guardrails,
    execFileFn: captureTrivy,
  });
  assert.equal(
    semgrepBlocked.status,
    'BLOCKED',
    `Expected Semgrep BLOCKED without local rules, got ${semgrepBlocked.status}`
  );

  const codeqlBlocked = await runExternalSarifScannerInDocker(scanWs, {
    scanner: 'codeql',
    timeoutSeconds: 30,
    guardrails,
    execFileFn: captureTrivy,
  });
  assert.equal(
    codeqlBlocked.status,
    'BLOCKED',
    `Expected CodeQL BLOCKED without DB, got ${codeqlBlocked.status}`
  );

  let graphifyArgs = [];
  const captureGraphify = (_file, args, _opts, cb) => {
    const callback = typeof _opts === 'function' ? _opts : cb;
    graphifyArgs = [...args];
    callback(null, '', '');
    return {};
  };
  const graphPlan = await runZeroFootprintGraphifyDocker(
    { projectAbsPath: graphWs, graphOutAbsDir: graphOut, refreshGraphs: true },
    captureGraphify
  );
  assert.equal(graphPlan.ok, true, `Graphify plan failed: ${graphPlan.error ?? ''}`);
  assert.ok(graphifyArgs.includes('--restart=no'), 'Graphify missing --restart=no');
  const netIdx = graphifyArgs.indexOf('--network');
  assert.ok(
    (netIdx >= 0 && graphifyArgs[netIdx + 1] === 'none') ||
      graphifyArgs.includes('--network=none'),
    `Graphify missing --network none (args=${graphifyArgs.join(' ')})`
  );

  fs.writeFileSync(
    specsFile,
    JSON.stringify({ containerWorkDir: workDir, trivyArgs, graphifyArgs }, null, 2),
    'utf8'
  );
  process.stdout.write('✔ [emit-specs] Trivy + Graphify Docker args emitted; Semgrep/CodeQL BLOCKED verified.\n');
} else {
  const sarifPath = path.join(scanWs, '.agents', '.cache', 'sarif', 'trivy.sarif');
  assert.ok(fs.existsSync(sarifPath), `Real Trivy SARIF missing: ${sarifPath}`);
  const sarifJson = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
  assert.equal(sarifJson.version, '2.1.0', 'Invalid SARIF version');
  assert.ok(Array.isArray(sarifJson.runs) && sarifJson.runs.length >= 1, 'SARIF runs empty');
  const ingested = ingestSingleSarifReport(scanWs, sarifPath);
  assert.equal(ingested.length, 0, `Expected 0 findings on clean fixture, got ${ingested.length}`);

  const graphFile = path.join(graphOut, 'graph.json');
  assert.ok(fs.existsSync(graphFile), `Real remote-graphify graph.json missing: ${graphFile}`);
  const metrics = analyzeAstGraphFile(graphFile);
  assert.ok(metrics.nodesCount >= 2, `Expected >= 2 AST nodes, got ${metrics.nodesCount}`);
  assert.equal(
    fs.existsSync(path.join(graphWs, 'graphify-out')),
    false,
    'Source workspace must remain zero-footprint (no graphify-out created)'
  );
  process.stdout.write(
    `✅ [Real Docker Scanners & Graphify] Trivy offline SARIF (v${sarifJson.version}, 0 findings) + Semgrep/CodeQL fail-closed + remote-graphify AST (${metrics.nodesCount} nodes, ${metrics.linksCount} links, zero-footprint) verified.\n`
  );
}
