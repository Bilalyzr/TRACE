import { test, expect } from '@playwright/test';
import fixtures from '../../api/tests/out01.json' with { type: 'json' };
import { expectedCells } from '../src/__tests__/out01Expected';

for (const lang of ['en', 'ta']) {
  test('OUT-01 workbench in ' + lang, async ({ page }) => {
    test.setTimeout(120000);
    // Load the exact projection fixtures into Vite's in-memory demo store only.
    await page.route('**/src/api/mockData.ts*', async (route) => {
      const response = await route.fetch();
      const additions = Object.entries(fixtures).map(
        ([state, row]) =>
          'MOCK_CONSOLIDATED["out-' +
          state +
          '"] = {...MOCK_CONSOLIDATED["ind-apex-a"], ...' +
          JSON.stringify(row) +
          ',indicator_id:"out-' +
          state +
          '"};',
      );
      await route.fulfill({
        response,
        body: (await response.text()) + '\n' + additions.join('\n'),
      });
    });
    await page.goto('/login');
    if (lang === 'ta') await page.getByTestId('login-lang-toggle').click();
    await page.getByTestId('login-persona-supervisor').click();
    await expect(page).toHaveURL(/\/dashboard$/);
    for (const state of Object.keys(fixtures)) {
      await page.goto('/indicators/out-' + state);
      const panel = page.getByTestId('section-c');
      await expect(panel, state).toBeVisible();
      await panel.locator('summary').click();
      await expect(panel.locator('dd').first()).toBeVisible();
      await expect(panel.locator('dd')).toHaveText(expectedCells(state, lang === 'ta'));
    }
  });
}
