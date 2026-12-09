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

    const res = await auditSecurityStigOwasp(dir);
    const rsc = res.findings.filter((f) => f.rule_id === 'SEC-RSC-01');
    expect(rsc.some((f) => f.file.endsWith('/unsafe.ts'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/preauth-no-zod.ts'))).toBe(true);
    expect(rsc.some((f) => f.file.endsWith('/safe.ts'))).toBe(false);
    expect(rsc.every((f) => f.severity === 'MEDIUM' && f.confidence === 'HEURISTIC')).toBe(true);

    const vibe = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    const vibeRsc = vibe.findings.filter(
      (f) => f.ruleId === VIBE_RULE_TYPE && /use server|Server Action/i.test(f.message)
    );
    expect(vibeRsc.some((f) => f.file.endsWith('/unsafe.ts'))).toBe(true);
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
