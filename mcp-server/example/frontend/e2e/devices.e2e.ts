// SPDX-License-Identifier: MIT
import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('DevicesDashboard fulfills WCAG 2.1 AA, OSHP headers, buttons, alerts & 30s auto-refresh', async ({ page }) => {
  await page.clock.install();

  const storedDevices: Array<{ id: string; hostname: string; cpu_load_pct: string }> = [
    { id: 'dev-seed-01', hostname: 'core-router-01', cpu_load_pct: '12.5' },
  ];
  let getCalls = 0;
  let forceRefreshSeen = false;
  let lastIdempotencyKey = '';
  let failNextGet = false;

  const handleGet = async (route: Parameters<Parameters<typeof page.route>[1]>[0]): Promise<void> => {
    getCalls += 1;
    if (route.request().url().includes('refresh=true')) {
      forceRefreshSeen = true;
    }
    if (failNextGet) {
      failNextGet = false;
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'upstream down' }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(storedDevices),
    });
  };

  const handlePost = async (route: Parameters<Parameters<typeof page.route>[1]>[0]): Promise<void> => {
    const req = route.request();
    lastIdempotencyKey = req.headers()['idempotency-key'] ?? '';
    const payload = req.postDataJSON() as { id: string; hostname: string; cpu_load_pct: number };
    const created = {
      id: payload.id,
      hostname: payload.hostname,
      cpu_load_pct: String(payload.cpu_load_pct),
      audit_actor: 'operador.noc',
    };
    storedDevices.push({
      id: created.id,
      hostname: created.hostname,
      cpu_load_pct: created.cpu_load_pct,
    });
    await route.fulfill({
      status: 201,
      contentType: 'application/json',
      body: JSON.stringify(created),
    });
  };

  await page.route('**/api/v1/devices**', async (route) => {
    const method = route.request().method();
    if (method === 'GET') {
      await handleGet(route);
      return;
    }
    if (method === 'POST') {
      await handlePost(route);
      return;
    }
    await route.continue();
  });

  const resp = await page.goto('/devices');
  expect(resp).not.toBeNull();
  const headers = resp!.headers();
  expect(headers['strict-transport-security']).toContain('max-age=');
  expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
  expect(headers['x-content-type-options']).toBe('nosniff');
  expect(headers['x-frame-options']).toBe('DENY');
  expect(headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
  expect(headers['permissions-policy']).toContain('geolocation=()');
  expect(headers['cross-origin-resource-policy']).toBe('same-origin');

  await expect(page.getByRole('button', { name: /Refrescar/i })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'core-router-01' })).toBeVisible();

  const main = page.getByRole('main');
  const footer = page.getByRole('contentinfo');
  await expect(main).toBeVisible();
  await expect(footer).toBeVisible();

  const footerPosition = await footer.evaluate((el) => getComputedStyle(el).position);
  expect(footerPosition).not.toBe('fixed');

  const mainBox = await main.boundingBox();
  const footerBox = await footer.boundingBox();
  expect(mainBox).not.toBeNull();
  expect(footerBox).not.toBeNull();
  expect(footerBox!.y).toBeGreaterThanOrEqual(mainBox!.y + mainBox!.height - 1);

  const hasOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(hasOverflow).toBe(false);

  const a11y = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  expect(a11y.violations).toEqual([]);

  // Click '+ Registrar Nodo' and verify Idempotency-Key + table update
  await page.getByRole('button', { name: /\+ Registrar Nodo/i }).click();
  await expect(page.getByRole('cell', { name: 'branch-gw-01' })).toBeVisible();
  expect(lastIdempotencyKey.length).toBeGreaterThan(8);

  // Click '🔄 Refrescar' and verify refresh=true query independently of QuickRegister
  forceRefreshSeen = false;
  await page.getByRole('button', { name: /Refrescar/i }).click();
  await expect.poll(() => forceRefreshSeen).toBe(true);

  // Advance clock 30s and verify automatic background polling triggers another GET
  const callsBeforePoll = getCalls;
  await page.clock.fastForward(30000);
  await expect.poll(() => getCalls).toBeGreaterThan(callsBeforePoll);

  // Simulate backend failure: alert renders AND previous devices stay preserved (anti-destructive catch)
  failNextGet = true;
  await page.getByRole('button', { name: /Refrescar/i }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByTestId('event-status-badge')).toHaveText('CAÍDA');
  await expect(page.getByRole('cell', { name: 'core-router-01' })).toBeVisible();
});
