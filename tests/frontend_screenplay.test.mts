// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Extracted frontend Screenplay RBAC & Self-Healing semantic locator contract suite (Vue 3 + React).

import assert from 'node:assert/strict';
import * as VueSP from '../vue3/tests/screenplay/Actor.ts';
import * as ReactSP from '../react-frontend/tests/screenplay/Actor.ts';
import * as VueLoc from '../vue3/tests/utils/semanticLocator.ts';
import * as ReactLoc from '../react-frontend/tests/utils/semanticLocator.ts';

assert.throws(() => VueSP.Actor.named('Bad', { tenantId: '  ' }), /tenantId/);
assert.throws(() => ReactSP.Actor.named('', { tenantId: 't1' }), /name/);

const makeDriver = (initialUrl: string, textMap: Record<string, string>) => {
  let url = initialUrl;
  return {
    async goto(nextUrl: string) {
      url = nextUrl;
    },
    currentUrl() {
      return url;
    },
    locate(loc: VueSP.SemanticLocator) {
      const key =
        loc.strategy === 'role'
          ? `role:${loc.role}:${String(loc.name ?? '')}`
          : loc.strategy === 'label'
            ? `label:${String(loc.label)}`
            : loc.strategy === 'text'
              ? `text:${String(loc.text)}`
              : `testid:${loc.testId}`;
      return {
        async click() {
          textMap[`clicked:${key}`] = 'yes';
        },
        async fill(v: string) {
          textMap[key] = v;
        },
        async textContent() {
          return textMap[key] ?? null;
        },
        async isVisible() {
          return true;
        },
      };
    },
  };
};

const vueDom: Record<string, string> = { 'role:status:badge': 'OPERACION' };
const apiLog: Array<Record<string, unknown>> = [];
const apiPort: VueSP.ApiClientPort = {
  async send(spec) {
    apiLog.push({ method: spec.method, path: spec.path, headers: spec.headers });
    return { status: 200, data: { badge: 'OPERACION' } } as never;
  },
};

let intervals = 1;
const piniaPort: VueSP.PiniaStoreInspectorPort = {
  storeId: 'nocWallboard',
  readState() {
    return { tenantId: 'tenant-alpha', nodes: ['edge-1'], status: 'OPERACION' };
  },
  activeIntervalCount() {
    return intervals;
  },
  triggerUnmount() {
    intervals = 0;
  },
};

const operator = VueSP.Actor.named('OpA', {
  role: 'operator',
  tenantId: 'tenant-alpha',
  permissions: ['noc:mutate'],
});
assert.throws(() => operator.abilityTo(VueSP.CallAnApi), VueSP.MissingAbilityError);
assert.equal(operator.hasPermission('noc:mutate'), true);
operator.whoCan(
  VueSP.BrowseTheWeb.using(makeDriver('/noc', vueDom)),
  VueSP.CallAnApi.using(apiPort),
  VueSP.InspectPiniaStore.using(piniaPort),
);

await operator.attemptsTo(
  VueSP.FillField(VueSP.ByLabel('Host'), 'edge-01'),
  VueSP.ClickSemantic(VueSP.ByTestId('save-btn')),
  VueSP.defineTask('Publicar cambio', async (a) => {
    const res = await a
      .abilityTo(VueSP.CallAnApi)
      .request(a, { method: 'POST', path: '/api/v1/nodes', body: { id: 'edge-01' } });
    a.remember('lastStatus', res.status);
  }),
  VueSP.RefreshView({ path: '/noc' }),
);

assert.equal(operator.recall<number>('lastStatus'), 200);
assert.equal(vueDom['label:Host'], 'edge-01');
assert.equal(vueDom['clicked:testid:save-btn'], 'yes');
assert.equal(vueDom['clicked:role:button:/Refrescar/i'], 'yes');

const postHeaders = apiLog[0].headers as Record<string, string>;
assert.equal(postHeaders['X-Tenant-ID'], 'tenant-alpha');
assert.equal(postHeaders['X-Actor-Role'], 'operator');
assert.ok(postHeaders['Idempotency-Key'] && postHeaders['Idempotency-Key'].length > 8);

await operator.abilityTo(VueSP.CallAnApi).request(operator, {
  method: 'POST',
  path: '/api/v1/nodes',
  headers: { 'idempotency-key': 'fixed-caller-key-11x' },
  body: { id: 'edge-02' },
});
assert.equal(
  (apiLog[1].headers as Record<string, string>)['Idempotency-Key'],
  'fixed-caller-key-11x',
);

const parity = await operator.asks(
  VueSP.AntiSiloParityQuestion(VueSP.ByRole('status', 'badge'), '/api/v1/status', (d) =>
    String((d as { badge: string }).badge),
  ),
);
assert.equal(parity.inSync, true);
assert.equal(parity.tenantId, 'tenant-alpha');

const dual = await operator.asks(
  VueSP.VerifyDualRefreshContract({ viewPath: '/wallboard#noc-live', expectedStateKey: 'nodes' }),
);
assert.equal(dual.contractSatisfied, true);
assert.equal(dual.activeIntervalsAfterUnmount, 0);

const vueIso = await operator.asks(VueSP.VerifyVueTenantIsolation());
assert.equal(vueIso.tenantIsolated, true);
assert.equal(vueIso.renderedTenantId, 'tenant-alpha');
assert.equal((await operator.asks(VueSP.VerifyVueTenantIsolation('missingTenant'))).renderedTenantId, null);

const crossTenantVue = VueSP.Actor.named('CrossVue', {
  role: 'admin',
  tenantId: 'tenant-omega',
}).whoCan(VueSP.InspectPiniaStore.using(piniaPort));
assert.equal((await crossTenantVue.asks(VueSP.VerifyVueTenantIsolation())).tenantIsolated, false);

assert.equal(
  await operator.asks(VueSP.TemporalLifecycleQuestion({ startsAtMs: 100, endsAtMs: 200, nowMs: 50 })),
  'pending',
);
assert.equal(
  await operator.asks(VueSP.TemporalLifecycleQuestion({ startsAtMs: 100, endsAtMs: 200, nowMs: 150 })),
  'active',
);
assert.equal(
  await operator.asks(VueSP.TemporalLifecycleQuestion({ startsAtMs: 100, endsAtMs: 200, nowMs: 250 })),
  'expired',
);
assert.equal(
  await operator.asks(
    VueSP.TemporalLifecycleQuestion({ startsAtMs: 100, endsAtMs: 200, nowMs: 150, cancelled: true }),
  ),
  'expired',
);

const batchPartial = await operator.asks(
  VueSP.InspectBatchExecutionQuestion({
    status: 200,
    data: { results: [{ id: 'a', status: 'ok' }, { id: 'b', status: 'failed' }] },
  }),
);
assert.equal(batchPartial.allSucceeded, false);
assert.deepEqual(batchPartial.failedIds, ['b']);

const batchFull = await operator.asks(
  VueSP.InspectBatchExecutionQuestion({
    status: 200,
    data: { results: [{ id: 'a', status: 'success' }] },
  }),
);
assert.equal(batchFull.allSucceeded, true);
assert.equal(Object.isFrozen(operator.getRecordedSteps()), true);
assert.ok(operator.getRecordedSteps().length >= 8);

let pending = true;
let reactIntervals = 1;
const reactDom: Record<string, string> = {};
const reactActor = ReactSP.Actor.named('AuditorB', {
  role: 'auditor',
  tenantId: 'tenant-beta',
  permissions: ['audit:read'],
});
assert.throws(() => reactActor.abilityTo(ReactSP.InspectReactState), ReactSP.MissingAbilityError);
reactActor.whoCan(
  ReactSP.BrowseTheWeb.using(makeDriver('/audit', reactDom)),
  ReactSP.InspectReactState.using({
    isTransitionPending: () => pending,
    async flushTransitions() {
      pending = false;
    },
    renderedTenantId: () => 'tenant-beta',
    readHookSnapshot: <T,>(k: string) => ({ hook: k, count: 3 }) as T,
    activeIntervalCount: () => reactIntervals,
    triggerUnmount() {
      reactIntervals = 0;
    },
  }),
);

await reactActor.attemptsTo(ReactSP.WaitForReactTransition('panel auditoria'));
const reactReport = await reactActor.asks(ReactSP.VerifyReactTenantIsolation('useAuditTrail'));
assert.equal(reactReport.tenantIsolated, true);
assert.equal(reactReport.transitionSettled, true);
assert.equal((reactReport.hookSnapshot as { count: number }).count, 3);

const reactDual = await reactActor.asks(
  ReactSP.VerifyDualRefreshContract({
    viewPath: '/audit',
    hookName: 'useAuditTrail',
    expectedStateKey: 'count',
  }),
);
assert.equal(reactDual.contractSatisfied, true);
assert.equal(reactDual.activeIntervalsAfterUnmount, 0);
assert.equal(reactDom['clicked:role:button:/Refrescar/i'], 'yes');

const nonVacuousReact = ReactSP.Actor.named('NoTracker', {
  role: 'auditor',
  tenantId: 'tenant-beta',
}).whoCan(
  ReactSP.BrowseTheWeb.using(makeDriver('/audit', reactDom)),
  ReactSP.InspectReactState.using({
    isTransitionPending: () => false,
    async flushTransitions() {},
    renderedTenantId: () => 'tenant-beta',
    readHookSnapshot<T = unknown>() {
      return { count: 1 } as T;
    },
  }),
);
const nonVacuousDual = await nonVacuousReact.asks(
  ReactSP.VerifyDualRefreshContract({ viewPath: '/audit', expectedStateKey: 'count' }),
);
assert.equal(nonVacuousDual.contractSatisfied, false);
assert.equal(nonVacuousDual.activeIntervalsAfterUnmount, -1);

const crossTenantActor = ReactSP.Actor.named('AdminC', {
  role: 'admin',
  tenantId: 'tenant-gamma',
}).whoCan(
  ReactSP.InspectReactState.using({
    isTransitionPending: () => false,
    async flushTransitions() {},
    renderedTenantId: () => 'tenant-beta',
    readHookSnapshot: () => undefined,
  }),
);
assert.equal(
  (await crossTenantActor.asks(ReactSP.VerifyReactTenantIsolation('useAuditTrail'))).tenantIsolated,
  false,
);

const vueTel = new VueLoc.HealingTelemetryCollector();
const exactVue = VueLoc.resolveSemanticLocator(
  { intent: 'save', role: 'button', accessibleName: 'Guardar Cambios', landmark: 'dialog' },
  [
    {
      ref: 'btn-0',
      role: 'button',
      accessibleName: 'Guardar Cambios',
      attributes: { 'data-v-a1b2c3': '', 'data-teleport': 'modal' },
      visible: true,
      bounds: { width: 120, height: 36 },
    },
  ],
  { telemetry: vueTel },
);
assert.equal(exactVue.strategy, 'exact-aria');
assert.equal(exactVue.score, 1);
assert.equal(exactVue.healed, false);
assert.equal('data-v-a1b2c3' in exactVue.cleanAttributes, false);
assert.equal(vueTel.getRecords().length, 0);

const tidVue = VueLoc.resolveSemanticLocator(
  { intent: 'publish', role: 'button', accessibleName: 'Publicar', testId: 'pub-btn' },
  [
    {
      ref: 'zero',
      role: 'button',
      accessibleName: 'Publicar',
      attributes: {},
      visible: true,
      bounds: { width: 0, height: 20 },
    },
    {
      ref: 'btn-tid',
      role: 'link',
      accessibleName: 'Desplegar ahora',
      testId: 'pub-btn',
      attributes: {},
      visible: true,
      bounds: { width: 90, height: 32 },
    },
  ],
  { telemetry: vueTel },
);
assert.equal(tidVue.ref, 'btn-tid');
assert.equal(tidVue.strategy, 'testid-fallback');
assert.equal(tidVue.score, 0.94);
assert.equal(tidVue.healed, true);

const tidBeatsSyn = VueLoc.resolveSemanticLocator(
  {
    intent: 'publish',
    role: 'dialog',
    accessibleName: 'Publicar',
    testId: 'pub-btn',
    synonyms: ['Aprobar Operacion'],
    landmark: 'dialog',
  },
  [
    {
      ref: 'btn-tid',
      role: 'link',
      accessibleName: 'Otro',
      testId: 'pub-btn',
      landmark: 'dialog',
      attributes: {},
      visible: true,
    },
    {
      ref: 'dlg-syn',
      role: 'dialog',
      accessibleName: 'Aprobar Operacion',
      landmark: 'overlay',
      attributes: {},
      visible: true,
    },
  ],
);
assert.equal(tidBeatsSyn.ref, 'btn-tid');
assert.equal(tidBeatsSyn.strategy, 'testid-fallback');

// B-043: testId in wrong landmark must NOT bypass landmark enforcement (Vue + React)
assert.throws(
  () =>
    VueLoc.resolveSemanticLocator(
      { intent: 'delete', role: 'button', accessibleName: 'Eliminar', testId: 'del-btn', landmark: 'dialog' },
      [{ ref: 'wrong-lm', role: 'button', accessibleName: 'Otro', testId: 'del-btn', landmark: 'footer', attributes: {}, visible: true }],
    ),
  (e: unknown) => e instanceof VueLoc.SemanticLocatorError && e.reason === 'no_candidates',
);
assert.throws(
  () =>
    ReactLoc.resolveSemanticLocator(
      { intent: 'delete', role: 'button', accessibleName: 'Eliminar', testId: 'del-btn', landmark: 'dialog' },
      [{ ref: 'wrong-lm', role: 'button', accessibleName: 'Otro', testId: 'del-btn', landmark: 'footer', attributes: {}, visible: true }],
    ),
  (e: unknown) => e instanceof ReactLoc.SemanticLocatorError && e.reason === 'no_candidates',
);

// B-043: prototype pollution keys stripped + null prototype on sanitized attributes and headers
const pollutedVue = VueLoc.sanitizeVueScopedAttributes(
  JSON.parse('{"__proto__":"evil","constructor":"evil","prototype":"evil","aria-label":"Safe"}') as Record<string, string>,
);
assert.equal(Object.getPrototypeOf(pollutedVue), null);
assert.equal(Object.hasOwn(pollutedVue, '__proto__'), false);
assert.equal(pollutedVue['aria-label'], 'Safe');

const pollutedReact = ReactLoc.sanitizeReactAttributes(
  JSON.parse('{"__proto__":"evil","constructor":"evil","prototype":"evil","aria-label":":r1: Safe"}') as Record<string, string>,
);
assert.equal(Object.getPrototypeOf(pollutedReact), null);
assert.equal(Object.hasOwn(pollutedReact, 'constructor'), false);
assert.equal(pollutedReact['aria-label'], 'Safe');

// B-043: HashRouter refresh query preservation + malformed batch results guard
const hashDom: Record<string, string> = {};
const hashDriver = makeDriver('/#/dashboard', hashDom);
const hashActor = ReactSP.Actor.named('HashOp', { role: 'operator', tenantId: 't-hash' }).whoCan(
  ReactSP.BrowseTheWeb.using(hashDriver),
  ReactSP.CallAnApi.using(apiPort),
);
await hashActor.attemptsTo(ReactSP.RefreshView({ path: '/#/dashboard' }));
assert.equal(hashDriver.currentUrl(), '/#/dashboard?refresh=true');
await hashActor.attemptsTo(ReactSP.RefreshView({ path: '/#/dashboard?tab=metrics' }));
assert.equal(hashDriver.currentUrl(), '/#/dashboard?tab=metrics&refresh=true');

const malformedBatch = await hashActor.asks(
  ReactSP.InspectBatchExecutionQuestion({ status: 200, data: {} as unknown as ReactSP.BatchExecutionEnvelope }),
);
assert.equal(malformedBatch.allSucceeded, false);
assert.equal(malformedBatch.totalItems, 0);

const synVue = await operator.asks(
  VueLoc.LocateSemanticTargetQuestion(
    {
      intent: 'confirm',
      role: 'dialog',
      accessibleName: 'Confirmar Ventana',
      synonyms: ['Aprobar Operacion'],
      landmark: 'dialog',
    },
    () => [
      {
        ref: 'dlg',
        role: 'dialog',
        accessibleName: 'Aprobar Operacion',
        landmark: 'overlay',
        attributes: { 'data-v-teleport': 'true' },
        visible: true,
      },
    ],
    { telemetry: vueTel },
  ),
);
assert.equal(synVue.strategy, 'semantic-synonym');
assert.equal(synVue.score, 0.88);
assert.equal(vueTel.getRecords().length, 2);

const fuzzyReact = ReactLoc.resolveSemanticLocator(
  { intent: 'submit', role: 'button', accessibleName: 'Guardar Configuracion' },
  [
    {
      ref: 'busy',
      role: 'button',
      accessibleName: 'Guardar Configuracion',
      attributes: { 'aria-busy': 'true' },
      visible: true,
    },
    {
      ref: 'dis',
      role: 'button',
      accessibleName: 'Guardar Configuracion',
      attributes: {},
      visible: true,
      disabled: true,
    },
    {
      ref: 'ready',
      role: 'button',
      accessibleName: ':r0: Guardar Configuracion',
      attributes: { id: ':r0:', 'aria-labelledby': '«r1a» _r_0_ lbl' },
      visible: true,
      bounds: { width: 100, height: 40 },
    },
  ],
);
assert.equal(fuzzyReact.ref, 'ready');
assert.equal(fuzzyReact.strategy, 'exact-aria');
assert.equal(fuzzyReact.cleanAttributes['aria-labelledby'], 'lbl');

const portalReact = ReactLoc.resolveSemanticLocator(
  { intent: 'close', role: 'dialog', accessibleName: 'Cerrar Modal', landmark: 'portal' },
  [
    {
      ref: 'dlg-portal',
      role: 'dialog',
      accessibleName: 'Cerrar Modal',
      attributes: { 'data-radix-portal': 'true', id: '_r_0_' },
      visible: true,
    },
  ],
);
assert.equal(portalReact.ref, 'dlg-portal');
assert.equal(ReactLoc.isReactPortal(portalReact.candidate), true);

const jaccardReact = await reactActor.asks(
  ReactLoc.LocateSemanticTargetQuestion(
    { intent: 'filter', role: 'textbox', accessibleName: 'Buscar registros por tenant' },
    () => [
      {
        ref: 'inp',
        role: 'textbox',
        accessibleName: 'Buscar registros de tenant activos',
        attributes: {},
        visible: true,
      },
    ],
  ),
);
assert.equal(jaccardReact.strategy, 'fuzzy-aria');
assert.ok(jaccardReact.score >= 0.75 && jaccardReact.score <= 0.9);

assert.throws(
  () =>
    ReactLoc.resolveSemanticLocator({ intent: 'missing', role: 'button', accessibleName: 'Nada' }, [
      { ref: 'hid', role: 'button', accessibleName: 'Nada', attributes: {}, visible: false },
    ]),
  (e: unknown) => e instanceof ReactLoc.SemanticLocatorError && e.reason === 'no_candidates',
);
assert.throws(
  () =>
    VueLoc.resolveSemanticLocator(
      { intent: 'low', role: 'button', accessibleName: 'Aprobar Despliegue Global' },
      [
        {
          ref: 'weak',
          role: 'button',
          accessibleName: 'Aprobar Borrador Local Privado Temporal',
          attributes: {},
          visible: true,
        },
      ],
    ),
  (e: unknown) => e instanceof VueLoc.SemanticLocatorError && e.reason === 'below_min_confidence',
);
assert.throws(
  () =>
    VueLoc.resolveSemanticLocator(
      { intent: 'tie', role: 'button', accessibleName: 'Exportar Reporte Mensual' },
      [
        {
          ref: 'c1',
          role: 'button',
          accessibleName: 'Exportar Reporte Anual',
          attributes: {},
          visible: true,
        },
        {
          ref: 'c2',
          role: 'button',
          accessibleName: 'Exportar Reporte Diario',
          attributes: {},
          visible: true,
        },
      ],
    ),
  (e: unknown) => e instanceof VueLoc.SemanticLocatorError && e.reason === 'ambiguous_tie',
);

console.log('screenplay-and-self-healing-ok');
