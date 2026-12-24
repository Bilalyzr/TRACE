import { test, expect, type Page } from '@playwright/test';
import { login, required } from './helpers';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const en = require('../src/i18n/en.json');
const ta = require('../src/i18n/ta.json');

async function signIn(page: Page, role: string, locale: 'en' | 'ta') {
  await page.goto('/');
  await page.getByTestId('oidc-login').click();
  await login(page, role);
  await page.waitForURL('http://127.0.0.1:4187/');
  await page.locator('button[lang="' + locale + '"]').click();
  await expect(page.locator('html')).toHaveAttribute('lang', locale);
}

async function api(page: Page, path: string) {
  return page.evaluate(async (url) => {
    const key = Object.keys(sessionStorage).find((k) => k.startsWith('oidc.user:'));
    const token = JSON.parse(sessionStorage.getItem(key!)!).access_token;
    const response = await fetch(url, {
      headers: { Authorization: 'Bearer ' + token },
    });
    return { status: response.status, body: await response.json() };
  }, path);
}

for (const locale of ['en', 'ta'] as const) {
  test('joined synthetic collection and human verification ' + locale, async ({ browser }) => {
    const messages = locale === 'ta' ? ta : en;
    const analyst = await browser.newPage();
    await signIn(analyst, 'analyst_north', locale);
    await analyst.goto('/ingest');
    await expect(analyst.getByRole('heading', { name: messages.ingest.title })).toBeVisible();
    const ref = 'B76-' + locale + '-QR';
    const csv = [
      locale === 'en'
        ? 'Complaint ID,Crime Additional Information,Suspect Details,Complainant Mobile'
        : 'NCRP ID,Incident Details,Suspect Info,Victim Mobile',
      ref + ',Synthetic payment fraud,http://scam-range.test:8099/sites/06-upi-qr,+919999900001',
      'B76-' +
        locale +
        '-A,Synthetic network fraud,http://scam-range.test:8099/sites/14-cluster-a,+919999900002',
      'B76-' +
        locale +
        '-B,Synthetic network fraud,http://scam-range.test:8099/sites/14-cluster-b,+919999900004',
      'B76-' +
        locale +
        '-C,Synthetic network fraud,http://scam-range.test:8099/sites/14-cluster-c,+919999900005',
      ',Missing reference,,+919999900003',
    ].join('\n');
    await analyst.getByTestId('ingest-file-input').setInputFiles({
      name: 'synthetic-' + locale + '.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(csv),
    });
    await analyst.getByTestId('ingest-upload-btn').click();
    const confirm = analyst.getByTestId('confirm-mapping-btn');
    await expect(confirm).toBeVisible();
    const submitted = analyst.waitForResponse(
      (r) => r.url().endsWith('/v1/ingest/batches') && r.request().method() === 'POST',
    );
    await confirm.click();
    const upload = await submitted;
    expect(upload.ok()).toBeTruthy();
    const batch = await upload.json();
    expect(batch.accepted_count).toBe(4);
    expect(batch.rejected_count).toBe(1);
    await expect(analyst.getByRole('heading', { name: messages.ingest.batchReady })).toBeVisible();
    const download = analyst.waitForEvent('download');
    await analyst.getByRole('button', { name: messages.ingest.downloadRejections }).click();
    expect((await download).suggestedFilename()).toBe('rejections.csv');
    const record = await api(analyst, '/v1/ingest/batches/' + batch.batch_id);
    expect(record.status).toBe(200);
    const operations: { id: string; indicator_id: string }[] = record.body.operations;
    expect(operations).toHaveLength(4);
    const ids = new Map<string, string>();
    for (const op of operations) {
      await expect
        .poll(async () => (await api(analyst, '/v1/operations/' + op.id)).body.state, {
          timeout: 120000,
          intervals: [1000, 2000],
        })
        .toBe('review');
      const item = await api(analyst, '/v1/indicators/' + op.indicator_id);
      expect(item.status).toBe(200);
      ids.set(new URL(item.body.url).pathname, op.indicator_id);
    }
    const qr = ids.get('/sites/06-upi-qr')!;
    const clusterA = ids.get('/sites/14-cluster-a')!;
    expect(qr).toBeTruthy();
    expect(clusterA).toBeTruthy();
    await analyst.goto('/lookup');
    await analyst.getByLabel(messages.lookup.complaint, { exact: true }).fill(ref);
    await analyst.getByRole('button', { name: messages.lookup.search }).click();
    const match = analyst.getByTestId('complaint-result');
    await expect(match).toContainText('••••');
    await expect(match.getByRole('link')).toHaveAttribute('href', '/indicators/' + qr);
    await analyst.close();

    const supervisor = await browser.newPage();
    await signIn(supervisor, 'supervisor', locale);
    for (const op of operations) {
      await supervisor.goto('/indicators/' + op.indicator_id);
      await expect(supervisor.getByTestId('capture-preview')).toBeVisible({
        timeout: 20000,
      });
      await supervisor.getByRole('button', { name: messages.workbench.mobileView }).click();
      await expect(supervisor.getByTestId('capture-preview')).toHaveAttribute(
        'alt',
        'screenshot_in_mobile_full',
      );
      await supervisor.getByRole('button', { name: messages.auditor.verifyEvidence }).click();
      await expect(supervisor.getByTestId('capture-verified')).toContainText(
        messages.common.verified,
      );
      if (op.indicator_id === qr) await expect(supervisor.getByText(/^QR ·/i)).toBeVisible();
      await supervisor
        .getByTestId('verify-remarks-input')
        .fill(locale === 'ta' ? 'செயற்கை ஆதாரம் சரிபார்க்கப்பட்டது' : 'Synthetic evidence verified');
      const saved = supervisor.waitForResponse(
        (r) => r.url().endsWith('/v1/verifications') && r.request().method() === 'POST',
      );
      await supervisor.getByTestId('submit-verification-btn').click();
      expect((await saved).ok()).toBeTruthy();
      await expect(supervisor.getByTestId('verification-saved-banner')).toBeVisible();
      await expect
        .poll(async () => (await api(supervisor, '/v1/operations/' + op.id)).body.state, {
          timeout: 60000,
          intervals: [1000, 2000],
        })
        .toBe('completed');
    }
    await supervisor.goto('/');
    await expect(supervisor.getByTestId('sla-count')).toBeVisible();
    const kpis = await api(supervisor, '/v1/metrics/kpi');
    expect(kpis.body.g3_sla_met).toBe(locale === 'en' ? 4 : 8);
    expect(kpis.body.g3_sla_ratio).toBe(1);
    expect(kpis.body.g1_baseline_minutes).toBe(30);
    for (const width of [375, 768, 1280, 1440]) {
      await supervisor.setViewportSize({ width, height: 900 });
      await expect
        .poll(() => supervisor.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
        .toBeTruthy();
      const drawer = supervisor.getByTestId('open-drawer');
      if (await drawer.isVisible()) {
        await drawer.click();
        await expect(supervisor.getByRole('dialog')).toBeVisible();
        await supervisor.keyboard.press('Escape');
        await expect(supervisor.getByRole('dialog')).toHaveCount(0);
      }
    }
    await supervisor.goto('/graph?indicator=' + clusterA);
    await expect(supervisor.getByTestId('cytoscape-canvas')).toBeVisible();
    const graph = await api(supervisor, '/v1/indicators/' + clusterA + '/graph');
    expect(graph.status).toBe(200);
    const members = graph.body.elements.nodes.map((node: { data: { id: string } }) => node.data.id);
    expect(members).toContain(ids.get('/sites/14-cluster-b'));
    expect(members).toContain(ids.get('/sites/14-cluster-c'));
    const hypothesis = graph.body.hypotheses.find(
      (item: { status: string }) => item.status === 'pending',
    );
    if (hypothesis) {
      await supervisor
        .getByTestId('approve-hyp-' + hypothesis.id)
        .locator('xpath=../../..')
        .getByLabel(messages.graph.rationale)
        .fill('Synthetic capture comparison');
      const review = supervisor.waitForResponse(
        (r) => r.url().endsWith('/decision') && r.request().method() === 'POST',
      );
      await supervisor.getByTestId('approve-hyp-' + hypothesis.id).click();
      expect((await review).ok()).toBeTruthy();
    }

    await supervisor.goto('/notices?indicator=' + qr);
    await supervisor
      .locator('textarea')
      .first()
      .fill(
        locale === 'ta'
          ? 'செயற்கை ஆதாரம் சரிபார்க்கப்பட்டது'
          : 'Synthetic evidence corroborates the payment fraud.',
      );
    const created = supervisor.waitForResponse(
      (r) => r.url().endsWith('/notice') && r.request().method() === 'POST',
    );
    await supervisor.getByTestId('generate-notice-btn').click({ timeout: 45000 });
    const draft = await created;
    expect(draft.status()).toBe(201);
    const action = (await draft.json()).action_id;
    await supervisor.goto('/notices?action=' + action);
    await supervisor.getByLabel(messages.notice.decisionReason).fill('Reviewed synthetic evidence');
    await expect(supervisor.getByTestId('approve-notice-btn')).toBeDisabled();

    const changed = await supervisor.request.post(required('B76_CONTROL'), {
      headers: { Authorization: 'Bearer ' + required('B76_CONTROL_TOKEN') },
      data: { indicator_id: clusterA },
    });
    expect(changed.ok()).toBeTruthy();
    await expect
      .poll(
        async () => {
          const alerts = await api(supervisor, '/v1/alerts?unacked_only=true');
          return alerts.body.some(
            (a: { indicator_id: string; details: { diff?: { payment?: unknown } } }) =>
              a.indicator_id === clusterA && a.details.diff?.payment,
          );
        },
        { timeout: 90000, intervals: [1000, 2000] },
      )
      .toBeTruthy();
    await supervisor.goto('/monitoring');
    await expect(
      supervisor.getByText(messages.monitoring.before + ':', { exact: false }).first(),
    ).toBeVisible();
    const ack = supervisor.waitForResponse(
      (r) => r.url().endsWith('/ack') && r.request().method() === 'POST',
    );
    await supervisor
      .getByRole('button', { name: messages.monitoring.ack, exact: true })
      .first()
      .click();
    expect((await ack).ok()).toBeTruthy();
    await supervisor.close();

    const legal = await browser.newPage();
    await signIn(legal, 'legal_reviewer', locale);
    await legal.goto('/notices?action=' + action);
    await legal
      .getByLabel(messages.notice.decisionReason)
      .fill('Independent synthetic evidence reviewed');
    await legal.getByTestId('approve-notice-btn').click();
    const popup = legal.waitForEvent('popup');
    await legal.getByRole('dialog').getByRole('button').last().click();
    const approval = legal.waitForResponse((r) => r.url().endsWith('/' + action + '/approve'));
    const step = await popup;
    await login(step, 'legal_reviewer');
    await expect.poll(() => step.isClosed(), { timeout: 40000 }).toBe(true);
    expect((await approval).status()).toBe(200);
    await expect(legal.getByTestId('notice-status-badge')).toContainText(
      messages.notice.statusFinal,
    );
    const annex = legal.waitForEvent('download');
    await legal
      .getByRole('button', {
        name: messages.notice.evidenceAnnex,
        exact: true,
      })
      .click();
    expect((await annex).suggestedFilename()).toMatch(/\.json$/);
    await legal.close();
  });
}

test('live scope, navigation, idle expiry and ruleset replay', async ({ browser, request }) => {
  expect((await request.get('/v1/metrics/kpi')).status()).toBe(401);
  const roles = [
    ['analyst', '/ingest', '/config'],
    ['supervisor', '/queue', '/config'],
    ['legal_reviewer', '/notices', '/ingest'],
    ['auditor', '/auditor', '/config'],
    ['config_admin', '/config', '/registry'],
    ['system_admin', '/', '/registry'],
  ] as const;
  for (const [role, allowed, denied] of roles) {
    const page = await browser.newPage();
    await signIn(page, role, 'en');
    await expect(page.locator('a[href="' + allowed + '"]').first()).toBeVisible();
    await expect(page.locator('a[href="' + denied + '"]')).toHaveCount(0);
    const configAccess = ['config_admin', 'system_admin', 'auditor'].includes(role);
    const caseAccess = !['config_admin', 'system_admin'].includes(role);
    expect((await api(page, '/v1/config/rulesets')).status).toBe(configAccess ? 200 : 403);
    expect((await api(page, '/v1/indicators')).status).toBe(caseAccess ? 200 : 403);
    await page.goto(denied);
    await expect(page.getByRole('heading', { name: en.desk.denied })).toBeVisible();
    if (role === 'analyst') {
      const result = await api(page, '/v1/indicators/' + process.env.B7_INDICATOR);
      expect([403, 404]).toContain(result.status);
      await page.evaluate(() =>
        sessionStorage.setItem('trace_activity', String(Date.now() - 31 * 60 * 1000)),
      );
      await page.reload();
      await expect(page.getByTestId('oidc-login')).toBeVisible();
    } else if (role === 'config_admin') {
      await page.goto('/config');
      const button = page.getByRole('button', { name: en.config.dryRun });
      await expect(button).toBeEnabled();
      const request = page.waitForResponse((r) => r.url().endsWith('/rulesets/dry-run'));
      await button.click();
      const response = await request;
      expect(response.ok()).toBeTruthy();
      const result = await response.json();
      await expect(page.getByRole('row').filter({ hasText: en.config.replayed })).toContainText(
        String(result.total_replayed),
      );
      for (const delta of result.deltas) {
        const row = page.getByRole('row').filter({
          has: page.locator('code[title="' + delta.assessment_id + '"]'),
        });
        await expect(row).toContainText(delta.old_percentage + '%');
        await expect(row).toContainText(delta.new_percentage + '%');
      }
    } else if (role === 'auditor') {
      await page.goto('/auditor');
      await page.getByTestId('verify-chain-btn').click();
      await expect(page.getByTestId('chain-status-banner')).toContainText(en.auditor.chainValid);
    } else if (role === 'supervisor') {
      // The real unauthenticated request above validates server denial. Inject a 401 here
      // to verify the browser's response after a session is invalidated mid-use.
      await page.route('**/v1/metrics/kpi', (route) => route.fulfill({ status: 401, body: '{}' }));
      await page.goto('/');
      await expect(page.getByTestId('oidc-login')).toBeVisible();
    } else if (role === 'system_admin') {
      await page.getByRole('button', { name: 'Test system_admin' }).click();
      await page.getByRole('button', { name: en.app.signOut }).click();
      await expect(page.getByTestId('oidc-login')).toBeVisible();
    }
    await page.close();
  }
  const missing = await browser.newPage();
  await missing.goto('/');
  await missing.getByTestId('oidc-login').click();
  await login(missing, 'missing_scope');
  await expect(missing.getByTestId('oidc-login')).toBeVisible();
  await missing.close();
});
