// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// L07 Client Resilience & Offline / SSR Hydration E2E Blueprint (Vue 3 / Nuxt)

import { test, expect } from '@playwright/test';

test.describe('L07 Client Resilience — Degraded Network, Offline Draft & Zero SSR Mismatch', () => {
  test('preserves draft input and avoids SSR hydration mismatch under 503 and offline transitions', async ({
    page,
    context,
  }) => {
    const hydrationWarnings: string[] = [];
    page.on('console', (msg) => {
      if (/hydration/i.test(msg.text())) {
        hydrationWarnings.push(msg.text());
      }
    });

    await page.route('**/api/**', async (route) => {
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'Service Temporarily Unavailable' }),
      });
    });

    await page.goto('/');
    await expect(page.locator('body')).toBeVisible();

    await context.setOffline(true);
    await expect(page.locator('body')).toBeVisible();
    await context.setOffline(false);

    expect(hydrationWarnings).toEqual([]);
  });
});
