#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
//
// Real Playwright + Axe WCAG 2.1 AA browser E2E verification for impactExplorerRenderer.ts.
// Runs inside mcr.microsoft.com/playwright:v1.65.2-noble against real rendered HTML at 1280x720.

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderImpactExplorerHtml } from '../../mcp-server/dist/tools/ecosystem-specs/impactExplorerRenderer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const frontendPkgJson = path.join(REPO_ROOT, 'mcp-server', 'example', 'frontend', 'package.json');
const req = createRequire(frontendPkgJson);
const { chromium } = req('@playwright/test');
const { default: AxeBuilder } = req('@axe-core/playwright');

const sampleGraph = {
  schema_version: '2.0',
  generated_at_utc: '2026-12-02T00:00:00Z',
  workspace_root_name: 'qa11x-ecosystem-demo',
  nodes: [
    { id: 'ui:web-app:OrdersView', label: 'OrdersView', project_slug: 'web-app', kind: 'screen', layer: 0, citation: 'web-app/src/views/OrdersView.vue:L1' },
    { id: 'ep:orders-api:GET:/api/v1/orders', label: 'GET /api/v1/orders', project_slug: 'orders-api', kind: 'endpoint', layer: 1, citation: 'orders-api/src/routes/orders.py:L14' },
    { id: 'svc:orders-api:list_orders', label: 'list_orders', project_slug: 'orders-api', kind: 'service', layer: 2, citation: 'orders-api/src/services/orders.py:L22' },
    { id: 'dto:orders-api:OrderOut', label: 'OrderOut', project_slug: 'orders-api', kind: 'model', layer: 3, citation: 'orders-api/src/schemas/order.py:L9' },
    { id: 'tbl:orders-api:orders', label: 'public.orders', project_slug: 'orders-api', kind: 'table', layer: 4, citation: 'orders-api/migrations/0001_orders.py:L18' },
  ],
  edges: [
    { source: 'ui:web-app:OrdersView', target: 'ep:orders-api:GET:/api/v1/orders', label: 'GET /api/v1/orders', cross_repo: true },
    { source: 'ep:orders-api:GET:/api/v1/orders', target: 'svc:orders-api:list_orders', label: 'calls', cross_repo: false },
    { source: 'svc:orders-api:list_orders', target: 'dto:orders-api:OrderOut', label: 'returns', cross_repo: false },
    { source: 'svc:orders-api:list_orders', target: 'tbl:orders-api:orders', label: 'queries', cross_repo: false },
  ],
  stats: {
    projects_count: 2,
    nodes_count: 5,
    edges_count: 4,
    cross_repo_edges_count: 1,
  },
};

function parseScale(transformAttr) {
  const m = /scale\(([0-9.]+)\)/.exec(transformAttr || '');
  return m ? Number(m[1]) : Number.NaN;
}

const html = renderImpactExplorerHtml(sampleGraph);
const browser = await chromium.launch({ headless: true });

try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  const page = await context.newPage();
  await page.setContent(html, { waitUntil: 'load' });

  // 1. WCAG 2.1 AA Axe audit on initial SVG view
  const initialAxe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  assert.deepEqual(
    initialAxe.violations,
    [],
    `WCAG 2.1 AA violations on SVG view: ${JSON.stringify(initialAxe.violations, null, 2)}`
  );

  // 2. Viewport 1280x720 fit check: SVG has viewBox and rightmost column is inside SVG viewport without clipping
  const svgMetrics = await page.evaluate(() => {
    const svg = document.getElementById('impact-svg');
    const lastCol = svg?.querySelectorAll('g#svg-viewport > rect')[4];
    const svgBox = svg?.getBoundingClientRect();
    const lastColBox = lastCol?.getBoundingClientRect();
    return {
      viewBox: svg?.getAttribute('viewBox') ?? '',
      hasHorizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
      svgRight: svgBox?.right ?? 0,
      lastColRight: lastColBox?.right ?? 0,
    };
  });
  assert.match(svgMetrics.viewBox, /^0 0 \d+ \d+$/, 'svg#impact-svg must define viewBox');
  assert.equal(svgMetrics.hasHorizontalOverflow, false, 'Page must not overflow horizontally at 1280x720');
  assert.ok(
    svgMetrics.lastColRight <= svgMetrics.svgRight + 2,
    `Rightmost layer column (${svgMetrics.lastColRight}) clipped beyond SVG bounds (${svgMetrics.svgRight})`
  );

  // 3. Keyboard activation (Enter / Space) on SVG node + impact list item + table row
  const epNode = page.locator('g[data-node-id="ep:orders-api:GET:/api/v1/orders"]');
  assert.equal(await epNode.getAttribute('tabindex'), '0');
  assert.equal(await epNode.getAttribute('role'), 'button');
  await epNode.focus();
  await page.keyboard.press('Enter');
  await page.locator('#detail-box').getByText('Nodo Seleccionado').waitFor({ state: 'visible' });
  await page.locator('#detail-box').getByText('OrdersView').first().waitFor({ state: 'visible' });

  // Axe check with detail panel & impact list populated
  const selectedAxe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  assert.deepEqual(
    selectedAxe.violations,
    [],
    `WCAG 2.1 AA violations with node selected: ${JSON.stringify(selectedAxe.violations, null, 2)}`
  );

  // Keyboard Space on impact list item navigates selection
  const firstImpactItem = page.locator('#detail-box button.impact-item').first();
  assert.equal(await firstImpactItem.getAttribute('tabindex'), '0');
  await firstImpactItem.focus();
  await page.keyboard.press('Space');
  const selectedAfterImpactKey = (await page.locator('#detail-box').textContent()) ?? '';
  assert.ok(selectedAfterImpactKey.includes('Nodo Seleccionado'), `Expected selected detail panel after Space on impact item, got: ${selectedAfterImpactKey}`);
  assert.ok(selectedAfterImpactKey.includes('OrdersView'), 'Space on upstream impact item must navigate selection to OrdersView');

  // 4. Real zoom controls + clamping [0.35, 2.5] + Fit button
  const readSvgScale = async () => parseScale(await page.locator('#svg-viewport').getAttribute('transform'));
  assert.equal(await readSvgScale(), 1);
  await page.click('#zoom-in');
  const zoomedIn = await readSvgScale();
  assert.ok(zoomedIn > 1.15 && zoomedIn < 1.22, `Expected scale ~1.18 after zoom-in, got ${zoomedIn}`);
  for (let i = 0; i < 12; i += 1) await page.click('#zoom-in');
  assert.equal(await readSvgScale(), 2.5, 'Zoom-in must clamp at 2.5');
  await page.click('#zoom-fit');
  const fitScale = await readSvgScale();
  assert.ok(
    fitScale >= 0.35 && fitScale <= 1.25 && fitScale < 2.5,
    `#zoom-fit must compute a real viewport-fitted scale in [0.35, 1.25], got ${fitScale}`
  );
  for (let i = 0; i < 15; i += 1) await page.click('#zoom-out');
  assert.equal(await readSvgScale(), 0.35, 'Zoom-out must clamp at 0.35');
  await page.click('#zoom-reset');
  assert.equal(await readSvgScale(), 1, '#zoom-reset must restore scale=1');

  // 5. Switch to Table view, audit WCAG 2.1 AA, and activate an unselected row with Enter
  await page.click('#tab-table');
  const unselectedRow = page.locator('#matrix-body tr.node-row:not(.selected)').first();
  assert.equal(await unselectedRow.getAttribute('tabindex'), '0');
  const targetNodeId = await unselectedRow.getAttribute('data-node-id');
  const targetRowLabel = ((await unselectedRow.locator('td').first().textContent()) ?? '').trim();
  await unselectedRow.focus();
  await page.keyboard.press('Enter');
  const selectedRows = page.locator('#matrix-body tr.node-row.selected');
  assert.equal(await selectedRows.count(), 1, 'Enter on table row must select exactly one row');
  if (targetNodeId) {
    assert.equal(
      await selectedRows.first().getAttribute('data-node-id'),
      targetNodeId,
      'Enter on table row must move .selected to the activated row'
    );
  }
  const detailAfterEnter = (await page.locator('#detail-box').textContent()) ?? '';
  assert.ok(
    detailAfterEnter.includes('Nodo Seleccionado') &&
      (targetRowLabel === '' || detailAfterEnter.includes(targetRowLabel)),
    `Enter on table row must update #detail-box for '${targetRowLabel}', got: ${detailAfterEnter}`
  );
  const tableAxe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  assert.deepEqual(
    tableAxe.violations,
    [],
    `WCAG 2.1 AA violations on Table view: ${JSON.stringify(tableAxe.violations, null, 2)}`
  );

  // 6. QA-05: 3-viewport sweep (375x667, 768x1024, 1440x900), dual colorScheme, CLS === 0 & in-flow footer check
  for (const colorScheme of ['dark', 'light']) {
    for (const viewport of [
      { width: 375, height: 667 },
      { width: 768, height: 1024 },
      { width: 1440, height: 900 },
    ]) {
      const vpContext = await browser.newContext({ viewport, colorScheme });
      const vpPage = await vpContext.newPage();
      await vpPage.addInitScript(() => {
        window.__qa11xCls = 0;
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (!entry.hadRecentInput) window.__qa11xCls += entry.value;
          }
        }).observe({ type: 'layout-shift', buffered: true });
      });
      await vpPage.setContent(html, { waitUntil: 'load' });
      const vpMetrics = await vpPage.evaluate(() => {
        const footer = document.querySelector('footer');
        const footerPos = footer ? getComputedStyle(footer).position : 'none';
        return {
          cls: window.__qa11xCls ?? 0,
          footerPos,
          hasHorizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
        };
      });
      assert.equal(vpMetrics.cls, 0, `CLS must be 0 at ${viewport.width}x${viewport.height} (${colorScheme}), got ${vpMetrics.cls}`);
      assert.notEqual(vpMetrics.footerPos, 'fixed', `Footer must not use position: fixed (${colorScheme})`);
      assert.equal(
        vpMetrics.hasHorizontalOverflow,
        false,
        `Horizontal overflow detected at ${viewport.width}x${viewport.height} (${colorScheme})`
      );
      await vpContext.close();
    }
  }

  process.stdout.write('✅ [Playwright + Axe WCAG 2.1 AA] impactExplorerRenderer.ts verified across 1280x720 + 3 viewports x 2 colorSchemes (0 violations, CLS=0, in-flow footer, viewBox fit, keyboard Enter/Space, zoom clamping [0.35, 2.5])\n');
} finally {
  await browser.close();
}
