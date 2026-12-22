import { test, expect, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';

function required(key: string) {
  const value = process.env[key];
  if (!value) throw Error('Missing isolated acceptance input ' + key);
  return value;
}

const usedPeriod = new Map<string, number>();

async function login(page: Page, role: string) {
  const issuer = new URL(required('VITE_OIDC_ISSUER'));
  await page.waitForURL(
    (url) => url.origin === issuer.origin && url.pathname.startsWith(issuer.pathname + '/'),
  );
  await page.locator('#username').fill('b7-' + role);
  await page.locator('#password').fill(required('B7_' + role + '_PASSWORD'));
  await page.locator('#kc-login').click();
  await page.locator('#otp').waitFor();
  // Step-up must use a new TOTP even when sign-in and review are within 30 seconds.
  const now = Date.now();
  if (usedPeriod.get(role) === Math.floor(now / 30000) || now % 30000 > 26000) {
    await new Promise((resolve) => setTimeout(resolve, 31000 - (now % 30000)));
  }
  usedPeriod.set(role, Math.floor(Date.now() / 30000));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac('sha1', required('B7_' + role + '_OTP'))
    .update(counter)
    .digest();
  const code = (h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000;
  await page.locator('#otp').fill(String(code).padStart(6, '0'));
  await page.locator('#kc-login').click();
}

test.beforeAll(async ({ request }) => {
  const health = await (await request.get('/v1/health')).json();
  expect(health).toMatchObject({ status: 'ok', db: 'ok', opa: 'ok' });
  for (const key of ['TEMPORAL', 'NATS', 'EVIDENCE', 'SCAM_RANGE']) {
    const response = await request.get(required('B7_' + key + '_HEALTH'), { maxRedirects: 0 });
    expect(response.ok(), key + ' health').toBeTruthy();
  }
});

test('independent officers review the same saved version with MFA', async ({ browser }) => {
  let id = '';
  for (const role of ['supervisor', 'legal_reviewer']) {
    const page = await browser.newPage();
    await page.goto('/');
    await expect(page.getByTestId('oidc-login')).toBeVisible();
    await expect(page.locator('[data-testid^="login-persona-"]')).toHaveCount(0);
    await page.getByTestId('oidc-login').click();
    await login(page, role);
    await page.waitForURL('http://127.0.0.1:4187/');
    await expect(page.locator('a[href="/notices"]').first()).toBeVisible();
    if (role === 'supervisor') {
      await page.goto('/lookup');
      const reference = 'B7-north';
      const input = page.getByLabel('Complaint ID', { exact: true });
      const search = page.getByRole('button', { name: 'Find complaint' });
      const matches = page.getByTestId('complaint-result');
      const leaked: string[] = [];
      page.on('request', (r) => {
        if (r.url().includes(reference)) leaked.push('url');
      });
      page.on('console', (m) => {
        if (m.text().includes(reference)) leaked.push('console');
      });
      for (const value of ['absent-complaint', 'B7-south']) {
        await input.fill(value);
        await search.click();
        await expect(page.getByText('No matching complaint in your scope')).toBeVisible();
      }
      await input.fill(reference);
      await search.click();
      await expect(matches).toHaveCount(1);
      await expect(matches).toContainText('••••');
      await expect(matches.getByRole('link')).toHaveAttribute(
        'href',
        '/indicators/' + required('B7_INDICATOR'),
      );
      await page.keyboard.press('Control+k');
      const palette = page.getByRole('dialog');
      await palette.locator('input').fill(reference);
      await palette.getByRole('button', { name: 'Find complaint' }).click();
      await palette.getByTestId('complaint-result').getByRole('link').click();
      await expect(page).toHaveURL(new RegExp('/indicators/' + required('B7_INDICATOR') + '$'));
      expect(
        await page.evaluate(
          (ref) => JSON.stringify([localStorage, sessionStorage, history.state]).includes(ref),
          reference,
        ),
      ).toBe(false);
      expect(leaked).toEqual([]);
      await page.getByTestId('flag-citation-P13').click();
      const preview = page.getByTestId('capture-preview');
      await expect(preview).toHaveAttribute('alt', 'screenshot_desktop_full');
      await page.getByRole('button', { name: /mobile/i }).click();
      await expect(preview).toHaveAttribute('alt', 'screenshot_in_mobile_full');
      await page.getByRole('button', { name: /verify evidence/i }).click();
      await expect(page.getByTestId('capture-verified')).toContainText(/verified/i);
      await page.goto('/lookup');
      await page.getByPlaceholder('URL or domain').fill('https://scam-range.test/cluster-a');
      await page.getByRole('button', { name: 'Run Live Workflow' }).click();
      const progress = page.getByTestId('workflow-progress');
      await expect(progress.getByRole('status')).toContainText('Queued');
      await page.reload();
      await expect(progress.getByRole('status')).toContainText('Queued');
      await expect(progress).not.toContainText('Completed');
      await page.goto('/graph?indicator=' + required('B7_INDICATOR'));
      const graphApprove = page.getByTestId('approve-hyp-' + required('B7_GRAPH_EDGE'));
      await expect(graphApprove).toBeDisabled();
      await page.getByLabel('Review rationale').fill('Synthetic favicon comparison reviewed');
      await expect(graphApprove).toBeEnabled();
      const reviewed = page.waitForResponse(
        (r) => r.url().endsWith('/decision') && r.request().method() === 'POST',
      );
      await graphApprove.click();
      expect((await reviewed).status()).toBe(200);
      await page.reload();
      await expect(graphApprove).toBeDisabled();
      await expect(
        page.getByText('Synthetic favicon comparison reviewed', { exact: false }),
      ).toBeVisible();
      await page.goto('/notices?indicator=' + required('B7_INDICATOR'));
      await page.locator('textarea').first().fill('Synthetic evidence confirms the reported incident.');
      const created = page.waitForResponse((r) => r.url().endsWith('/notice'));
      await page.getByTestId('generate-notice-btn').click();
      const response = await created;
      expect(response.status()).toBe(201);
      id = (await response.json()).action_id;
    }
    await page.goto('/notices');
    await page.getByRole('button', { name: 'Review ' + id }).click();
    await page.getByLabel('Decision reason').fill('Reviewed signed synthetic documents');
    const approve = page.getByTestId('approve-notice-btn');
    if (role === 'supervisor') await expect(approve).toBeDisabled();
    else {
      await expect(approve).toBeEnabled();
      const version = await page.getByText(/^Saved version/).innerText();
      await approve.click();
      const popup = page.waitForEvent('popup');
      await page.getByRole('dialog').getByRole('button').last().click();
      const result = page.waitForResponse((r) => r.url().endsWith('/' + id + '/approve'));
      const step = await popup;
      await login(step, role);
      await expect.poll(() => step.isClosed(), { timeout: 20000 }).toBe(true);
      expect((await result).status()).toBe(200);
      await page.reload();
      await expect(page.getByText(version)).toBeVisible();
      await expect(page.getByTestId('notice-status-badge')).toContainText(/final/i);
      await expect(page.getByText('Artifact hashes · SHA-256')).toBeVisible();
      const download = page.waitForEvent('download');
      await page.getByRole('button', { name: 'Evidence Annex (SHA-256)', exact: true }).click();
      expect((await download).suggestedFilename()).toMatch(/\.json$/);
      await expect(approve).toBeDisabled();
    }
    await page.close();
  }
});
