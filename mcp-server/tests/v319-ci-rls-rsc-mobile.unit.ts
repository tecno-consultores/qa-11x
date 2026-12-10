// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditVibePrototype, VIBE_RULE_QA, VIBE_RULE_RLS, VIBE_RULE_SEC, VIBE_RULE_TYPE } from '../src/tools/auditVibePrototype.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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

describe('REQ-004: GitHub Actions zizmor rules (SEC-CI-INJECT-01, PR-TARGET-01, ARTIPACKED-01)', () => {
  it('REQ-004: flags template injection in run:, pwn-request pull_request_target, and missing persist-credentials: false', async () => {
    const dir = makeTempDir('qa11x-ci-zizmor-');
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, '.github', 'workflows', 'pwn.yml'),
      [
        'name: Unsafe PR CI',
        'on:',
        '  pull_request_target:',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - name: Greet',
        '        run: |',
        '          echo "Branch: ${{ github.head_ref }}"',
        '          echo "Title: ${{ github.event.pull_request.title }}"',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const inject = res.findings.filter((f) => f.rule_id === 'SEC-CI-INJECT-01');
    const prTarget = res.findings.filter((f) => f.rule_id === 'SEC-CI-PR-TARGET-01');
    const artipacked = res.findings.filter((f) => f.rule_id === 'SEC-CI-ARTIPACKED-01');

    expect(inject.length).toBeGreaterThanOrEqual(2);
    expect(inject.every((f) => f.severity === 'CRITICAL' && f.confidence === 'HIGH')).toBe(true);
    expect(prTarget).toHaveLength(1);
    expect(prTarget[0]?.severity).toBe('CRITICAL');
    expect(prTarget[0]?.confidence).toBe('HIGH');
    expect(artipacked).toHaveLength(1);
    expect(artipacked[0]?.severity).toBe('MEDIUM');
    expect(artipacked[0]?.confidence).toBe('HIGH');
  });

  it('REQ-004: emits 0 CI zizmor findings on hardened workflow and enforces ARTIPACKED only as blocker in enterprise tier', async () => {
    const cleanDir = makeTempDir('qa11x-ci-clean-');
    fs.mkdirSync(path.join(cleanDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(cleanDir, '.github', 'workflows', 'safe.yml'),
      [
        'name: Safe CI',
        'on:',
        '  pull_request:',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
        '        with:',
        '          persist-credentials: false',
        '      - name: Safe env usage',
        '        env:',
        '          PR_TITLE: ${{ github.event.pull_request.title }}',
        '        run: echo "$PR_TITLE"',
      ].join('\n'),
      'utf8'
    );
    const cleanRes = await auditSecurityStigOwasp(cleanDir);
    expect(
      cleanRes.findings.filter((f) =>
        ['SEC-CI-INJECT-01', 'SEC-CI-PR-TARGET-01', 'SEC-CI-ARTIPACKED-01'].includes(f.rule_id)
      )
    ).toEqual([]);

    const entDir = makeTempDir('qa11x-ci-ent-');
    fs.mkdirSync(path.join(entDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(entDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'enterprise', tierConfirmedByUser: true }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(entDir, '.github', 'workflows', 'ci.yml'),
      [
        'name: Missing persist-credentials',
        'on: [push]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
      ].join('\n'),
      'utf8'
    );
    const entGate = await certify11xGate(entDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      requireRedGreenEvidence: false,
    });
    expect(entGate.blockers.some((b) => b.includes('SEC-CI-ARTIPACKED-01'))).toBe(true);

    fs.writeFileSync(
      path.join(entDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', tierConfirmedByUser: true }),
      'utf8'
    );
    const stdGate = await certify11xGate(entDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      requireRedGreenEvidence: false,
    });
    expect(stdGate.blockers.some((b) => b.includes('SEC-CI-ARTIPACKED-01'))).toBe(false);
  });
});

describe('REQ-005: PostgreSQL 17 RLS View Hardening (QA-PG17-RLS & VIBE-RLS-002)', () => {
  it('REQ-005: flags CREATE VIEW without security_invoker in multi-tenant workspace and exempts MATERIALIZED/TEMP/ignore', async () => {
    const dir = makeTempDir('qa11x-pg17-views-');
    fs.mkdirSync(path.join(dir, 'migrations'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'migrations', '001_tables.sql'),
      [
        'CREATE TABLE orders (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);',
        'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE orders FORCE ROW LEVEL SECURITY;',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'migrations', '002_views.sql'),
      [
        'CREATE OR REPLACE VIEW v_orders_unsafe AS SELECT id, tenant_id FROM orders;',
        'CREATE VIEW v_orders_safe WITH (security_invoker = true) AS SELECT id FROM orders;',
        'CREATE VIEW v_orders_safe_on WITH (security_invoker = on) AS SELECT id FROM orders;',
        'CREATE MATERIALIZED VIEW mv_orders_summary AS SELECT count(*) FROM orders;',
        'CREATE TEMP VIEW tmp_orders AS SELECT id FROM orders;',
        'CREATE VIEW v_legacy AS SELECT id FROM orders; -- qa-11x-ignore QA-PG17-RLS: legacy read-only aggregate view',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const pgViews = res.findings.filter((f) => f.rule_id === 'QA-PG17-RLS');
    expect(pgViews).toHaveLength(1);
    expect(pgViews[0]?.severity).toBe('HIGH');
    expect(pgViews[0]?.line).toBe(1);
    expect(pgViews[0]?.message).toMatch(/security_invoker/i);

    const vibe = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    const vibeViews = vibe.findings.filter(
      (f) => f.ruleId === VIBE_RULE_RLS && /security_invoker/i.test(f.message)
    );
    expect(vibeViews).toHaveLength(1);
    expect(vibeViews[0]?.severity).toBe('HIGH');
  });
});

describe('REQ-006: Full-Stack RSC (SEC-RSC-01) & SSR Global Reactive State (QA-SSR-HYDRATION-01)', () => {
  it('REQ-006: enforces schema validation and session guard on use server actions while exempting pre-auth session check', async () => {
    const dir = makeTempDir('qa11x-rsc-');
    fs.mkdirSync(path.join(dir, 'src', 'actions'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'unsafe.ts'),
      [
        "'use server';",
        'export async function updateBilling(input: { amount: number }) {',
        '  return { ok: true, amount: input.amount };',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'preauth-no-zod.ts'),
      [
        "'use server';",
        'export async function loginAction(email: string) {',
        '  return { email };',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'safe.ts'),
      [
        "'use server';",
        "import { z } from 'zod';",
        'const LoginSchema = z.object({ email: z.string().email() });',
        'export async function loginAction(raw: unknown) {',
        '  const data = LoginSchema.safeParse(raw);',
        '  return data.success;',
        '}',
        'export async function deleteInvoice(raw: unknown) {',
        '  const session = await verifySession();',
        '  const parsed = LoginSchema.parse(raw);',
        '  return { session, parsed };',
        '}',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'inline-destructured.ts'),
      [
        'export async function saveItem({ id }: { id: string }): Promise<{ ok: boolean }> {',
        "  'use server';",
        '  return { ok: Boolean(id) };',
        '}',
        'export const typedArrow: (x: string) => Promise<void> = async (x) => {',
        "  'use server';",
        '  void x;',
        '};',
        'const notAnArrow => {};',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const rsc = res.findings.filter((f) => f.rule_id === 'SEC-RSC-01');
    expect(rsc.some((f) => f.file.endsWith('/unsafe.ts'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/preauth-no-zod.ts'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/inline-destructured.ts') && f.message.includes('saveItem'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/inline-destructured.ts') && f.message.includes('typedArrow'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/safe.ts'))).toBe(false);
    expect(rsc.every((f) => f.severity === 'MEDIUM' && f.confidence === 'HEURISTIC')).toBe(true);

    const vibe = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    const vibeRsc = vibe.findings.filter(
      (f) => f.ruleId === VIBE_RULE_TYPE && /use server|Server Action/i.test(f.message)
    );
    expect(vibeRsc.some((f) => f.file.endsWith('/unsafe.ts'))).toBe(true);
    expect(vibeRsc.some((f) => f.file.endsWith('/inline-destructured.ts') && f.message.includes('saveItem'))).toBe(true);
    expect(vibeRsc.some((f) => f.file.endsWith('/inline-destructured.ts') && f.message.includes('typedArrow'))).toBe(true);
    expect(vibeRsc.some((f) => f.file.endsWith('/safe.ts'))).toBe(false);
    expect(vibeRsc.every((f) => f.severity === 'HIGH')).toBe(true);
  });

  it('REQ-006: detects module-level export ref()/reactive() in SSR projects outside defineStore', async () => {
    const dir = makeTempDir('qa11x-ssr-ref-');
    fs.mkdirSync(path.join(dir, 'composables'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'stores'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { nuxt: '3.15.0', vue: '3.5.0' } }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'composables', 'leakedState.ts'),
      [
        "import { ref, reactive } from 'vue';",
        'export const leakedUser = ref<string | null>(null);',
        'export const leakedBag = reactive({ items: [] as string[] });',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'stores', 'safeStore.ts'),
      [
        "import { defineStore } from 'pinia';",
        "import { ref } from 'vue';",
        "export const useSafeStore = defineStore('safe', () => {",
        '  const count = ref(0);',
        '  return { count };',
        '});',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const ssr = res.findings.filter((f) => f.rule_id === 'QA-SSR-HYDRATION-01');
    expect(ssr.filter((f) => f.file.endsWith('leakedState.ts')).length).toBeGreaterThanOrEqual(2);
    expect(ssr.some((f) => f.file.endsWith('safeStore.ts'))).toBe(false);
  });
});

describe('REQ-007: Vibe-Rescue Webhooks HMAC (VIBE-SEC-001) & Lockfile/Anti-Slopsquatting (VIBE-QA-005)', () => {
  it('REQ-007: detects unsigned webhook handlers and missing lockfile or wildcard deps', () => {
    const dir = makeTempDir('qa11x-vibe-webhooks-');
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { stripe: '^17.0.0', evilpkg: '*', axios: 'latest' } }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'webhook.ts'),
      [
        "app.post('/api/webhook/stripe', async (req, res) => {",
        "  const key = req.headers['Idempotency-Key'];",
        '  return res.json({ received: true, key });',
        '});',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'tests', 'ok.test.ts'), 'export const ok = true;\n', 'utf8');

    const res = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_SEC && /webhook|HMAC/i.test(f.message))).toBe(true);
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_QA && /lockfile/i.test(f.message))).toBe(true);
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_QA && /\*|latest/i.test(f.message))).toBe(true);

    // Harden webhook + add lockfile + pin versions -> 0 webhook/lockfile/wildcard findings
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { stripe: '17.0.0', axios: '1.7.9' } }),
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'src', 'webhook.ts'),
      [
        "app.post('/api/webhook/stripe', async (req, res) => {",
        "  const key = req.headers['Idempotency-Key'];",
        '  const event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], secret);',
        '  return res.json({ event, key });',
        '});',
      ].join('\n'),
      'utf8'
    );
    const clean = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    expect(clean.findings.filter((f) => /webhook|HMAC|lockfile|\*|latest/i.test(f.message))).toEqual([]);
  });
});

describe('REQ-008: Spring Actuator, Go Slowloris (SEC-07) & Mobile MASVS v2.1 (SEC-MOB-01)', () => {
  it('REQ-008: detects Spring Boot Actuator wildcard/env/heapdump and Go http.ListenAndServe without ReadHeaderTimeout', async () => {
    const dir = makeTempDir('qa11x-sec07-poly-');
    fs.mkdirSync(path.join(dir, 'src', 'main', 'resources'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'cmd', 'api'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'src', 'main', 'resources', 'application.yml'),
      [
        'management:',
        '  endpoints:',
        '    web:',
        '      exposure:',
        '        include: "*"',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'main', 'resources', 'application.properties'),
      'management.endpoints.web.exposure.include=health,env,heapdump\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'main', 'resources', 'application-test.yml'),
      'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'cmd', 'api', 'main.go'),
      [
        'package main',
        'import "net/http"',
        'func main() {',
        '  _ = http.ListenAndServe(":8080", nil)',
        '}',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const sec07 = res.findings.filter((f) => f.rule_id === 'SEC-07');
    expect(sec07.some((f) => f.file.endsWith('application.yml') && f.severity === 'HIGH')).toBe(true);
    expect(sec07.some((f) => f.file.endsWith('application.properties') && f.severity === 'HIGH')).toBe(true);
    expect(sec07.some((f) => f.file.endsWith('application-test.yml'))).toBe(false);
    expect(sec07.some((f) => f.file.endsWith('main.go') && f.severity === 'HIGH')).toBe(true);
  });

  it('REQ-008: detects SEC-MOB-01 cleartext traffic, insecure WebView file access, and AsyncStorage/SharedPreferences secrets', async () => {
    const dir = makeTempDir('qa11x-sec-mob-');
    fs.mkdirSync(path.join(dir, 'android', 'app', 'src', 'main'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'ios', 'App'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'lib'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
      '<manifest><application android:usesCleartextTraffic="true"></application></manifest>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'ios', 'App', 'Info.plist'),
      '<dict><key>NSAllowsArbitraryLoads</key>\n<true/></dict>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'capacitor.config.ts'),
      'export default { server: { cleartext: true } };\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'android', 'app', 'src', 'main', 'MainActivity.kt'),
      'webView.settings.setAllowUniversalAccessFromFileURLs(true)\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'session.ts'),
      "await AsyncStorage.setItem('access_token', jwt);\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'lib', 'auth_store.dart'),
      "final prefs = await SharedPreferences.getInstance();\nawait prefs.setString('refresh_token', token);\n",
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    const mob = res.findings.filter((f) => f.rule_id === 'SEC-MOB-01');
    expect(mob.length).toBeGreaterThanOrEqual(6);
    expect(mob.every((f) => f.severity === 'HIGH' && f.confidence === 'HIGH')).toBe(true);
  });

  it('REQ-004/REQ-006/REQ-008: covers pragma & clean edge branches in CI, SSR, Spring YAML, and Go', async () => {
    const dir = makeTempDir('qa11x-v319-clean-edges-');
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src', 'main', 'resources'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'composables'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'cmd', 'api'), { recursive: true });

    // actions/checkout followed by sibling step key at same indent (no with: block)
    fs.writeFileSync(
      path.join(dir, '.github', 'workflows', 'ci.yml'),
      [
        'name: Checkout No With',
        'on: [push]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 5',
        '    steps:',
        '      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
        '      run: echo ok',
      ].join('\n'),
      'utf8'
    );
    // Spring YAML without management/exposure section
    fs.writeFileSync(
      path.join(dir, 'src', 'main', 'resources', 'application.yml'),
      'server:\n  port: 8080\n',
      'utf8'
    );
    // Go comments and sec-07-ok pragma
    fs.writeFileSync(
      path.join(dir, 'cmd', 'api', 'main.go'),
      [
        'package main',
        '// http.ListenAndServe(":8080", nil)',
        'func localOnly() { _ = http.ListenAndServe("127.0.0.1:8080", nil) } // sec-07-ok',
      ].join('\n'),
      'utf8'
    );
    // Nuxt SSR module-level ref exempted via qa-ssr-hydration-ok pragma
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'nuxt-demo', dependencies: { nuxt: '3.15.0' } }),
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'nuxt.config.ts'), 'export default defineNuxtConfig({});\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'composables', 'exempt.ts'),
      'export const shared = ref(0); // qa-ssr-hydration-ok\n',
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    expect(res.findings.filter((f) => f.rule_id === 'SEC-07')).toEqual([]);
    expect(res.findings.filter((f) => f.rule_id === 'QA-SSR-HYDRATION-01')).toEqual([]);
    expect(res.findings.filter((f) => f.rule_id === 'SEC-CI-ARTIPACKED-01')).toHaveLength(1);

    // Vibe-Rescue edge branches: Svix Webhook().verify() safe vs Stripe provider handler without route literal
    const vibeDir = makeTempDir('qa11x-vibe-edges-');
    fs.mkdirSync(path.join(vibeDir, 'src', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(vibeDir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(vibeDir, 'tests', 'ok.unit.ts'), 'export const ok = true;\n', 'utf8');
    fs.writeFileSync(
      path.join(vibeDir, 'src', 'hooks', 'svix_ok.ts'),
      "import { Webhook } from 'svix';\nexport function handleWebhook(p: string, h: Record<string, string>) { return new Webhook(secret).verify(p, h); }\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(vibeDir, 'src', 'hooks', 'stripe_raw.ts'),
      "export async function onStripeWebhookEvent(stripePayload: unknown) { return stripe.events.handle(stripePayload); }\n",
      'utf8'
    );
    const vibeReport = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: vibeDir });
    expect(vibeReport.findings.some((f) => f.ruleId === VIBE_RULE_SEC && f.file === 'src/hooks/stripe_raw.ts')).toBe(
      true
    );
    expect(vibeReport.findings.some((f) => f.ruleId === VIBE_RULE_SEC && f.file === 'src/hooks/svix_ok.ts')).toBe(
      false
    );

    // PG17 SQL views: single-tenant repo skips check; cross-file Python tenant_id activates view check
    const singleTenantDir = makeTempDir('qa11x-pg17-single-');
    fs.mkdirSync(path.join(singleTenantDir, 'sql'), { recursive: true });
    fs.writeFileSync(
      path.join(singleTenantDir, 'sql', 'public_view.sql'),
      'CREATE VIEW public.v_public_metrics AS SELECT 1 AS ok;\n',
      'utf8'
    );
    const singleRes = await auditSecurityStigOwasp(singleTenantDir);
    expect(singleRes.findings.filter((f) => f.rule_id === 'QA-PG17-RLS')).toEqual([]);

    fs.mkdirSync(path.join(singleTenantDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(singleTenantDir, 'src', 'db.py'),
      'SET_TENANT = "SET LOCAL app.current_tenant_id = :tenant_id"\n',
      'utf8'
    );
    const crossTenantRes = await auditSecurityStigOwasp(singleTenantDir);
    expect(crossTenantRes.findings.filter((f) => f.rule_id === 'QA-PG17-RLS')).toHaveLength(1);
  });
});

describe('Ola 1B (R-009..R-011): unified suppressions, CI/WS parity, and SAST anti-bypass/anti-FP', () => {
  it('R-009: applies unified qa-11x-ignore + QA-IGNORE-EXPIRED to project-level rules and restricts prev-line ignore to pure comments', async () => {
    const dir = makeTempDir('qa11x-r009-');
    fs.mkdirSync(path.join(dir, 'migrations'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });

    // Multi-tenant SQL with expired ignore on QA-PG17-RLS AND valid prev-line pure comment ignore
    fs.writeFileSync(
      path.join(dir, 'migrations', '001_rls.sql'),
      [
        'CREATE TABLE orders (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);',
        'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;',
        '-- qa-11x-ignore QA-PG17-RLS: legacy aggregate view expires=2020-01-01',
        'CREATE VIEW v_expired_view AS SELECT id FROM orders;',
        '-- qa-11x-ignore QA-PG17-RLS: approved readonly view expires=2099-12-31',
        'CREATE VIEW v_valid_prev_comment AS SELECT id FROM orders;',
      ].join('\n'),
      'utf8'
    );

    // Project-level SEC-17 on AGENTS.md with expired ignore + valid ignore
    fs.writeFileSync(
      path.join(dir, 'AGENTS.md'),
      [
        '<!-- qa-11x-ignore SEC-17: legacy fixture docs expires=2020-01-01 -->',
        'Unsafe \u202e bidi expired',
        '<!-- qa-11x-ignore SEC-17: approved security test vector expires=2099-12-31 -->',
        'Documented \u202e bidi vector',
      ].join('\n'),
      'utf8'
    );

    // Inline code + comment on line N-1 MUST NOT suppress line N
    fs.writeFileSync(
      path.join(dir, 'src', 'no_leak.py'),
      [
        'import subprocess',
        'subprocess.run(a, shell=True)  # qa-11x-ignore SEC-03: approved isolated script expires=2099-12-31',
        'subprocess.run(b, shell=True)',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir, {
      referenceDate: new Date('2026-06-01T00:00:00Z'),
      strictIgnoreTriggers: true,
    });

    // Expired project-level suppressions MUST emit QA-IGNORE-EXPIRED and leave underlying finding active
    expect(
      res.findings.some((f) => f.rule_id === 'QA-IGNORE-EXPIRED' && f.file.endsWith('001_rls.sql'))
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-PG17-RLS' && f.file.endsWith('001_rls.sql') && f.line === 4)
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-IGNORE-EXPIRED' && f.file === 'AGENTS.md')
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-17' && f.file === 'AGENTS.md' && f.line === 2)
    ).toBe(true);

    // Valid prev-line pure comment suppressions MUST be recorded in suppressed_findings (and not active)
    expect(
      res.suppressed_findings?.some(
        (s) => s.rule_id === 'QA-PG17-RLS' && s.file.endsWith('001_rls.sql') && s.line === 6
      )
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-PG17-RLS' && f.line === 6)
    ).toBe(false);
    expect(
      res.suppressed_findings?.some((s) => s.rule_id === 'SEC-17' && s.file === 'AGENTS.md' && s.line === 4)
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-17' && f.file === 'AGENTS.md' && f.line === 4)
    ).toBe(false);

    // Code + inline ignore on line 2 MUST NOT suppress line 3
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-03' && f.file.endsWith('no_leak.py') && f.line === 3)
    ).toBe(true);
  });

  it('R-010: fixes - run: | followed by sibling env:, github.head_ref in pull_request_target, with: before uses:, and SEC-WS-PUBSUB-01 startsWith bypass', async () => {
    const dir = makeTempDir('qa11x-r010-');
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, '.github', 'workflows', 'safe_run_env.yml'),
      [
        'name: Safe Run Then Env',
        'on: [pull_request]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  ci:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - with:',
        '          persist-credentials: false',
        '        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
        '      - run: |',
        '          echo "$PR_TITLE"',
        '        env:',
        '          PR_TITLE: ${{ github.event.pull_request.title }}',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, '.github', 'workflows', 'pwn_head_ref.yml'),
      [
        'name: Pwn Head Ref',
        'on:',
        '  pull_request_target:',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  ci:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - with:',
        '          ref: ${{ github.head_ref }}',
        '          persist-credentials: false',
        '        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, 'src', 'ws_bypass.ts'),
      [
        'export function relay(url: string, ws_manager: { broadcast: (p: unknown) => void }, msg: unknown) {',
        "  if (url.startsWith('https://')) {",
        '    ws_manager.broadcast(msg);',
        '  }',
        '}',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    expect(
      res.findings.filter((f) => f.file.endsWith('safe_run_env.yml'))
    ).toEqual([]);
    expect(
      res.findings.some(
        (f) => f.rule_id === 'SEC-CI-PR-TARGET-01' && f.file.endsWith('pwn_head_ref.yml')
      )
    ).toBe(true);
    expect(
      res.findings.some(
        (f) => f.rule_id === 'SEC-CI-ARTIPACKED-01' && f.file.endsWith('pwn_head_ref.yml')
      )
    ).toBe(false);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-WS-PUBSUB-01' && f.file.endsWith('ws_bypass.ts'))
    ).toBe(true);
  });

  it('R-011: closes npx -p, RUN ENV=val pnpm, single-line/partial SSR script, EncryptedSharedPreferences, Dart dedup, cookies()/JSON.parse, Flask ternary, and polyglot SEC-08', async () => {
    const dir = makeTempDir('qa11x-r011-');
    fs.mkdirSync(path.join(dir, 'pages'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src', 'actions'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'android'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'lib'), { recursive: true });

    // 1. npx -y -p evil-pkg -c evil-pkg & --package=evil2
    fs.writeFileSync(
      path.join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          bad1: { command: 'npx', args: ['-y', '-p', 'evil-pkg', '-c', 'evil-pkg'] },
          bad2: { command: 'npx', args: ['--package=evil-inline-pkg', '-c', 'run'] },
          good: { command: 'npx', args: ['-y', '-p', '@scope/safe@1.2.3', '-c', 'safe'] },
        },
      }),
      'utf8'
    );

    // 2. RUN CI=true pnpm install
    fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'Dockerfile'),
      [
        'FROM sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4',
        'RUN CI=true NODE_ENV=production pnpm install',
      ].join('\n'),
      'utf8'
    );

    // 3. Single-line <script> and multi-line <script> with separate onMounted()
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { nuxt: '3.15.0' } }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'pages', 'inline.vue'),
      '<script setup>window.localStorage.setItem("k", "v")</script>\n<template><div/></template>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'pages', 'partial.vue'),
      [
        '<script setup>',
        'const leaked = window.localStorage.getItem("k");',
        'onMounted(() => { document.title = "ok"; });',
        '</script>',
      ].join('\n'),
      'utf8'
    );

    // 4. EncryptedSharedPreferences anti-FP + Dart dedup (SEC-MOB-01 only, no duplicate SEC-10)
    fs.writeFileSync(
      path.join(dir, 'android', 'SecureStore.kt'),
      [
        'val prefs = EncryptedSharedPreferences.create(ctx, "sec", masterKey, keyScheme, valScheme)',
        'prefs.edit().putString("access_token", jwt).apply()',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'lib', 'dart_store.dart'),
      [
        'final prefs = await SharedPreferences.getInstance();',
        "await prefs.setString('refresh_token', tok);",
      ].join('\n'),
      'utf8'
    );

    // 5. SEC-RSC-01: cookies() and JSON.parse() must NOT satisfy guards; ArkType/Superstruct must satisfy schema
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'bypass.ts'),
      [
        "'use server';",
        "import { z } from 'zod';",
        'export async function badAction(raw: string) {',
        '  const c = cookies();',
        '  const parsed = JSON.parse(raw);',
        '  return { c, parsed };',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'arktype_ok.ts'),
      [
        "'use server';",
        "import { type } from 'arktype';",
        'const OrderSchema = type({ id: "string" });',
        'export async function createOrder(raw: unknown) {',
        '  const session = await verifySession();',
        '  const out = OrderSchema(raw);',
        '  if (out instanceof type.errors) throw new Error("bad");',
        '  return { session, out };',
        '}',
      ].join('\n'),
      'utf8'
    );

    // 6. SEC-07 Flask tautological ternary + SEC-10 fake_ placeholder
    fs.writeFileSync(
      path.join(dir, 'src', 'flask_app.py'),
      [
        'from flask import Flask',
        'app = Flask(__name__)',
        'API_KEY = "fake_test_key_123456"',
        'if __name__ == "__main__":',
        '    app.run(debug=True if True else False)',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    expect(
      res.findings.filter((f) => f.rule_id === 'SEC-17' && f.file === '.mcp.json')
    ).toHaveLength(2);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-DOCKER-LOCK-01' && f.file === 'Dockerfile')
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01' && f.file.endsWith('inline.vue'))
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01' && f.file.endsWith('partial.vue') && f.line === 2)
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-MOB-01' && f.file.endsWith('SecureStore.kt'))
    ).toBe(false);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-MOB-01' && f.file.endsWith('dart_store.dart'))
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-10' && f.file.endsWith('dart_store.dart'))
    ).toBe(false);
    expect(
      res.findings.filter((f) => f.rule_id === 'SEC-RSC-01' && f.file.endsWith('bypass.ts'))
    ).toHaveLength(2);
    expect(
      res.findings.filter((f) => f.rule_id === 'SEC-RSC-01' && f.file.endsWith('arktype_ok.ts'))
    ).toEqual([]);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-07' && f.file.endsWith('flask_app.py') && f.line === 5)
    ).toBe(true);
    expect(
      res.findings.some((f) => f.rule_id === 'SEC-10' && f.file.endsWith('flask_app.py'))
    ).toBe(false);

    // 7. Polyglot SEC-08: NestJS main.ts flagged; Vue SPA main.ts NOT flagged
    const nestDir = makeTempDir('qa11x-r011-nest-');
    fs.mkdirSync(path.join(nestDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(nestDir, 'src', 'main.ts'),
      "import { NestFactory } from '@nestjs/core';\nexport async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\n",
      'utf8'
    );
    const nestRes = await auditSecurityStigOwasp(nestDir);
    expect(nestRes.findings.some((f) => f.rule_id === 'SEC-08')).toBe(true);

    const vueSpaDir = makeTempDir('qa11x-r011-vuespa-');
    fs.mkdirSync(path.join(vueSpaDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(vueSpaDir, 'src', 'main.ts'),
      "import { createApp } from 'vue';\ncreateApp(App).mount('#app');\n",
      'utf8'
    );
    const vueSpaRes = await auditSecurityStigOwasp(vueSpaDir);
    expect(vueSpaRes.findings.some((f) => f.rule_id === 'SEC-08')).toBe(false);
  });

  it('RX-03/B-036: slices destructured/inline-typed Server Actions accurately and isolates inline use server in rscAndMobileRules', async () => {
    const dir = makeTempDir('qa11x-rx03-');
    fs.mkdirSync(path.join(dir, 'src', 'actions'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'destructured.ts'),
      [
        "'use server';",
        "import { z } from 'zod';",
        'const Schema = z.object({ id: z.string() });',
        'export async function updateItem({ id }: { id: string }): Promise<{ ok: boolean }> {',
        '  const session = await verifySession();',
        '  const parsed = Schema.safeParse({ id });',
        '  return { ok: Boolean(session && parsed.success) };',
        '}',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'inline_component.tsx'),
      [
        'export function SafePageComponent() {',
        '  async function submitInline(raw: unknown) {',
        "    'use server';",
        '    return raw;',
        '  }',
        '  return submitInline;',
        '}',
      ].join('\n'),
      'utf8'
    );

    const res = await auditSecurityStigOwasp(dir);
    expect(
      res.findings.filter((f) => f.rule_id === 'SEC-RSC-01' && f.file.endsWith('destructured.ts'))
    ).toEqual([]);
    const inlineHits = res.findings.filter(
      (f) => f.rule_id === 'SEC-RSC-01' && f.file.endsWith('inline_component.tsx')
    );
    expect(inlineHits.some((f) => f.message.includes('SafePageComponent'))).toBe(false);
    expect(inlineHits.some((f) => f.message.includes('submitInline'))).toBe(true);
  });

  it('covers rscAndMobileRules edge branches: block comments, anonymous default/generic/arrow actions, inline comments, and clean mobile manifests', async () => {
    const dir = makeTempDir('qa11x-rsc-mob-edges-');
    fs.mkdirSync(path.join(dir, 'src', 'actions'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'android', 'app', 'src', 'main'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'ios', 'App'), { recursive: true });

    // Multi-line block comment + single-line block comment + line comment before 'use server'
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'complex.ts'),
      [
        '/*',
        ' * license header',
        ' */',
        '/* inline banner */',
        '// leading comment',
        "'use server'; // trailing comment",
        "import { z } from 'zod';",
        'const S = z.object({ label: z.string() });',
        'export const NOT_AN_ACTION = 42;',
        'export default async function <T>(opts: { tag: "a\\"b" }): { ok: boolean } {',
        '  const s = await verifySession();',
        '  const p = S.safeParse(opts);',
        '  return { ok: Boolean(s && p.success) };',
        '}',
        'export const quickExpr = async (x: string) => runQuick(x);',
        'export const quickNoSemi = (x: string) => runQuick(x)',
        'export function badGeneric<T(x: string) { return x; }',
      ].join('\n'),
      'utf8'
    );
    // File with ONLY comments -> no top-level 'use server', 0 findings
    fs.writeFileSync(path.join(dir, 'src', 'actions', 'comments_only.ts'), '/* only */\n// comment\n', 'utf8');
    // Inline 'use server' with leading comment + empty function body {}
    fs.writeFileSync(
      path.join(dir, 'src', 'actions', 'inline_edges.tsx'),
      [
        'export function Panel() {',
        '  async function emptyFn() {}',
        '  async function commentedAction(x: string) {',
        '    // directive below comment',
        "    'use server';",
        '    return x;',
        '  }',
        '  return [emptyFn, commentedAction];',
        '}',
      ].join('\n'),
      'utf8'
    );
    // Clean AndroidManifest.xml, clean Info.plist, commented mobile code, .example & non-mobile .txt
    fs.writeFileSync(
      path.join(dir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
      '<manifest><application android:usesCleartextTraffic="false"></application></manifest>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'ios', 'App', 'Info.plist'),
      '<dict><key>NSAllowsArbitraryLoads</key>\n<false/></dict>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'notes.ts'),
      "// AsyncStorage.setItem('access_token', 'x');\n* SharedPreferences.putString('token', 'x');\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'ignored.ts.example'),
      "AsyncStorage.setItem('access_token', 'x');\n",
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'src', 'readme.txt'), 'plain text\n', 'utf8');

    const res = await auditSecurityStigOwasp(dir);
    expect(res.findings.filter((f) => f.rule_id === 'SEC-MOB-01')).toEqual([]);
    const rscHits = res.findings.filter((f) => f.rule_id === 'SEC-RSC-01');
    expect(rscHits.some((f) => f.message.includes("'default'"))).toBe(false);
    expect(rscHits.some((f) => f.message.includes("'quickExpr'"))).toBe(true);
    expect(rscHits.some((f) => f.message.includes("'quickNoSemi'"))).toBe(true);
    expect(rscHits.some((f) => f.message.includes("'commentedAction'"))).toBe(true);
    expect(rscHits.some((f) => f.message.includes("'emptyFn'"))).toBe(false);
  });
});
