import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { api, required, signIn } from './helpers';

for (const scenario of ['trusted', 'missing', 'quarantined', 'damaged', 'outside']) {
  test('CA-03 ' + scenario, async ({ page }) => {
    const [indicator, capture, sha] = JSON.parse(required('CA03_' + scenario)) as string[];
    await signIn(page, 'supervisor', 'en');
    const base = '/v1/evidence/' + capture;
    const file = base + '/artefacts/' + sha;
    const outside = scenario === 'outside';
    const broken = scenario === 'missing' || scenario === 'damaged';
    const manifest = await api(page, base + '/manifest');
    const verify = await api(page, base + '/verify');
    expect(manifest.status, JSON.stringify(manifest.body)).toBe(outside ? 403 : broken ? 409 : 200);
    expect(verify.status).toBe(outside ? 403 : 200);
    if (!outside) expect(verify.body.valid).toBe(!broken);
    if (!outside && !broken) {
      expect(manifest.body.artifacts).toContainEqual(
        expect.objectContaining({ sha256: sha, downloadable: scenario === 'trusted' }),
      );
    }
    if (scenario !== 'trusted') {
      const denied = await api(page, file);
      expect(denied.status).toBe(outside ? 403 : broken ? 409 : 404);
      expect(Object.keys(denied.body)).toEqual(['detail']);
    }
    const loaded = page.waitForResponse((r) =>
      r.url().endsWith(outside ? '/v1/indicators/' + indicator : base + '/manifest'),
    );
    await page.goto('/indicators/' + indicator);
    expect((await loaded).status()).toBe(outside ? 403 : broken ? 409 : 200);
    const preview = page.getByTestId('capture-preview');
    if (scenario !== 'trusted') {
      if (!outside) await expect(page.getByTestId('evidence-viewer-status-banner')).toBeVisible();
      await expect(preview).toHaveCount(0);
      await expect(page.locator('[data-testid^="artifact-download-"]')).toHaveCount(0);
      return;
    }
    await expect(preview).toBeVisible();
    await expect(preview).toHaveJSProperty('naturalWidth', 60);
    await page.getByRole('button', { name: /verify evidence/i }).click();
    await expect(page.getByTestId('capture-verified')).toContainText(/verified/i);
    const received = page.waitForEvent('download');
    const response = page.waitForResponse((r) => r.url().endsWith(file));
    await page.getByTestId('artifact-download-' + sha).click();
    const download = await received;
    expect((await response).headers()).toMatchObject({
      'cache-control': 'no-store',
      'content-type': 'image/png',
      'x-content-type-options': 'nosniff',
    });
    expect(download.suggestedFilename()).toBe(sha + '.png');
    expect(
      createHash('sha256')
        .update(await readFile(await download.path()))
        .digest('hex'),
    ).toBe(sha);
    // A failed subsequent read must clear the previously verified preview.
    await page.route('**' + file, route => route.abort('connectionreset'), { times: 1 });
    const failed = page.waitForEvent('requestfailed', (r) => r.url().endsWith(file));
    await page.getByTestId('artifact-download-' + sha).click();
    await failed;
    await expect(preview).toHaveCount(0);
    await expect(page.getByTestId('capture-verified')).toHaveCount(0);
    await expect(page.getByTestId('artifact-download-' + sha)).toBeDisabled();
  });
}
