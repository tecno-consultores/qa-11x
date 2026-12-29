// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// Rutas críticas de la aplicación para garantizar cobertura de accesibilidad y regresión visual
const CRITICAL_ROUTES = ['/', '/dashboard', '/login'] as const;
const VIEWPORTS = [
  { width: 320, height: 568 }, // WCAG 2.2 SC 1.4.10 Reflow (equivalente 200%-400%)
  { width: 375, height: 667 },
  { width: 768, height: 1024 },
  { width: 1440, height: 900 },
] as const;

// Tile PNG gris estático 1x1 para determinismo en mapas OSM (0 red externa)
const STATIC_OSM_TILE_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAA' +
  'DUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';

async function setupDeterministicRoutes(page: Page): Promise<void> {
  await page.route('**/api/**', async (apiRoute) => {
    const json = { status: 'mocked', items: [{ id: 1, name: 'Test Entity' }] };
    await apiRoute.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(json),
    });
  });

  await page.route('**/*tile.openstreetmap.org/**', async (tileRoute) => {
    await tileRoute.fulfill({
      status: 200,
      contentType: 'image/png',
      body: Buffer.from(STATIC_OSM_TILE_BASE64, 'base64'),
    });
  });

  await page.route('**/*analytics*', (r) => r.abort());
  await page.route('**/*googletagmanager*', (r) => r.abort());
}

const COLOR_SCHEMES = ['light', 'dark'] as const;
const AUDIT_VIEWPORTS = [
  { label: 'mobile', width: 375, height: 667 },
  { label: 'desktop', width: 1440, height: 900 },
] as const;

function toRouteSlug(route: string): string {
  const normalized = route.split('/').filter(Boolean).join('-');
  return normalized.length > 0 ? normalized : 'home';
}

async function assertFooterNonOverlap(page: Page): Promise<void> {
  const main = page.locator('main, [role="main"]').first();
  const footer = page.locator('footer, [role="contentinfo"]').first();
  if ((await footer.count()) === 0) {
    return;
  }
  const mainBox = await main.boundingBox();
  const footerBox = await footer.boundingBox();
  if (mainBox !== null && footerBox !== null) {
    expect(footerBox.y).toBeGreaterThanOrEqual(mainBox.y + mainBox.height - 1);
  }
}

async function assertResponsiveAndInFlowFooter(page: Page): Promise<void> {
  for (const viewport of VIEWPORTS) {
    await page.setViewportSize(viewport);
    const overflowPx = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflowPx).toBeLessThanOrEqual(0);
    const footerPositions = await page.evaluate(() =>
      Array.from(document.querySelectorAll('footer, [role="contentinfo"]')).map(
        (el) => globalThis.getComputedStyle(el).position,
      ),
    );
    for (const pos of footerPositions) {
      expect(pos).not.toBe('fixed');
    }
    await assertFooterNonOverlap(page);
  }
}

async function assertWcagAndSnapshot(
  page: Page,
  route: string,
  colorScheme: (typeof COLOR_SCHEMES)[number],
): Promise<void> {
  const slug = toRouteSlug(route);
  for (const vp of AUDIT_VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(results.violations).toEqual([]);
    const snapName = `snapshot-${slug}-${colorScheme}-${vp.label}.png`;
    await expect(page).toHaveScreenshot(snapName, {
      fullPage: true,
      animations: 'disabled',
      caret: 'hide',
    });
  }
}

async function assertConditionalRtlAndForcedColors(page: Page): Promise<void> {
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  const forcedResults = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag22aa'])
    .analyze();
  expect(forcedResults.violations).toEqual([]);
  await page.emulateMedia({ forcedColors: 'none', reducedMotion: 'reduce' });

  if (process.env.QA_TEST_RTL === '1') {
    await page.evaluate(() => {
      document.documentElement.setAttribute('dir', 'rtl');
    });
    const rtlOverflowPx = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(rtlOverflowPx).toBeLessThanOrEqual(0);
    await page.evaluate(() => {
      document.documentElement.setAttribute('dir', 'ltr');
    });
  }
}

test.describe('Auditoria WCAG 2.2 AA, Reflow y Regresion Visual del DOM', () => {
  for (const route of CRITICAL_ROUTES) {
    test(`Ruta "${route}" cumple WCAG 2.2 AA sin desbordamiento ni footer fijo`, async ({
      page,
    }) => {
      const hydrationErrors: string[] = [];
      page.on('console', (msg) => {
        if (/hydration/i.test(msg.text())) {
          hydrationErrors.push(msg.text());
        }
      });
      page.on('pageerror', (err) => {
        if (/hydration/i.test(err.message)) {
          hydrationErrors.push(err.message);
        }
      });

      await setupDeterministicRoutes(page);
      for (const scheme of COLOR_SCHEMES) {
        hydrationErrors.length = 0;
        await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
        await page.goto(route);
        await expect(page.locator('main, [role="main"]').first()).toBeVisible();
        await page.evaluate(() => document.fonts.ready);
        expect(hydrationErrors).toEqual([]);
        await assertResponsiveAndInFlowFooter(page);
        await assertWcagAndSnapshot(page, route, scheme);
      }
      await assertConditionalRtlAndForcedColors(page);
    });
  }
});
