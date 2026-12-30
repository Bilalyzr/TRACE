import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { api, required, signIn } from './helpers';

function sql(statement: string) {
  const db = required('TRACE_LAB_DB');
  if (!/^[a-f0-9]{64}$/.test(db)) throw Error('Expected disposable database container');
  return execFileSync(
    'docker',
    [
      'exec',
      '-i',
      db,
      'psql',
      '-XAtq',
      '-v',
      'ON_ERROR_STOP=1',
      '-U',
      'postgres',
      '-d',
      'registered_test',
    ],
    { input: statement, encoding: 'utf8' },
  ).trim();
}

async function draft(page: Page, id: string) {
  return page.evaluate(async (indicator) => {
    const key = Object.keys(sessionStorage).find((k) => k.startsWith('oidc.user:'))!;
    const token = JSON.parse(sessionStorage.getItem(key)!).access_token;
    const response = await fetch('/v1/actions/' + indicator + '/notice', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        language: 'en',
        justification_facts: 'Synthetic evidence reviewed in the isolated fixture range.',
      }),
    });
    return { status: response.status, body: await response.json() };
  }, id);
}

test('E2E-01/02 registered capture, review, draft and scheduled change', async ({ browser }) => {
  test.setTimeout(600000);
  console.log('Signing in and uploading two synthetic cases');
  const analyst = await browser.newPage();
  await signIn(analyst, 'analyst_north', 'en');
  await analyst.goto('/ingest');
  await analyst.getByTestId('ingest-file-input').setInputFiles({
    name: 'registered.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from(
      [
        'Complaint ID,Crime Additional Information,Suspect Details,Complainant Mobile',
        'SYN-001,Synthetic investment fraud,http://scam-range.test:8099/sites/14-cluster-a,+919999900001',
        'SYN-002,Synthetic unavailable page,http://scam-range.test:8099/sites/unavailable,+919999900002',
      ].join('\n'),
    ),
  });
  await analyst.getByTestId('ingest-upload-btn').click();
  await expect(analyst.getByTestId('confirm-mapping-btn')).toBeVisible();
  const uploaded = analyst.waitForResponse(
    (r) => r.url().endsWith('/v1/ingest/batches') && r.request().method() === 'POST',
  );
  await analyst.getByTestId('confirm-mapping-btn').click();
  const batch = await (await uploaded).json();
  expect(batch.accepted_count).toBe(2);
  console.log('Waiting for registered collection and enrichment');
  const record = await api(analyst, '/v1/ingest/batches/' + batch.batch_id);
  expect(record.body.operations).toHaveLength(2);
  let active: { id: string; indicator_id: string } | undefined;
  let capture: string | undefined;
  let unavailable = false;
  for (const op of record.body.operations) {
    const path = '/v1/operations/' + op.id;
    await expect
      .poll(
        async () => {
          const state = (await api(analyst, path)).body.state;
          if (state === 'failed' || state === 'blocked') throw Error('Worker operation ' + state);
          return state;
        },
        { timeout: 200000, intervals: [2000] },
      )
      .toBe('review');
    const id = op.indicator_id;
    const rec = (await api(analyst, '/v1/indicators/' + id)).body;
    expect(rec.human_verification_status).toBe('pending');
    expect((await draft(analyst, id)).status).toBe(409);
    if (rec.complaint_ids.includes('SYN-002')) {
      expect(rec.failure_code).toBe('F01_UNAVAILABLE');
      unavailable = true;
      expect(rec.evidence_available).toBe(false);
      expect(rec.red_flag_percentage).toBeNull();
    } else {
      expect(rec.complaint_ids).toEqual(['SYN-001']);
      expect(rec.evidence_available).toBe(true);
      expect(rec.failure_code).toBeNull();
      active = op;
      capture = rec.bound_capture_id;
    }
  }
  expect(sql('SELECT count(*) FROM action')).toBe('0');
  expect(sql('SELECT count(*) FROM document')).toBe('0');
  if (!active || !capture || !unavailable) throw Error('Missing fixture outcome');
  const { id: operationId, indicator_id: id } = active;
  expect(id).toMatch(/^[0-9a-f-]{36}$/);
  console.log('Checking supervisor review and drafting');
  const officer = await browser.newPage();
  await signIn(officer, 'supervisor', 'ta');
  await officer.goto('/indicators/' + id);
  await expect(officer.getByTestId('capture-preview')).toBeVisible();
  await officer
    .locator('select')
    .filter({ has: officer.locator('option[value="investment_trading_scam"]') })
    .selectOption('investment_trading_scam');
  await officer.getByTestId('verify-remarks-input').fill('Synthetic evidence reviewed');
  const saved = officer.waitForResponse(
    (r) => r.url().endsWith('/v1/verifications') && r.request().method() === 'POST',
  );
  await officer.getByTestId('submit-verification-btn').click();
  expect((await saved).ok()).toBeTruthy();
  await expect
    .poll(async () => (await api(officer, '/v1/operations/' + operationId)).body.state, {
      timeout: 60000,
    })
    .toBe('completed');
  const result = await draft(analyst, id);
  expect(result.status, JSON.stringify(result.body.detail)).toBe(201);
  expect(result.body.documents.map((d: { format: string }) => d.format)).toEqual(
    expect.arrayContaining(['docx_en', 'pdf_en']),
  );
  console.log('Advancing the approved monitor job');
  writeFileSync(required('TRACE_LAB_ROTATION'), 'rotated');
  expect(
    sql(
      "UPDATE monitor_job SET next_run_at=now() WHERE enabled AND indicator_id='" +
        id +
        "' RETURNING indicator_id",
    ),
  ).toBe(id);
  await expect
    .poll(
      async () => {
        const alerts = await api(officer, '/v1/alerts?unacked_only=true');
        return alerts.body.filter(
          (a: {
            indicator_id: string;
            details: { previous_capture: string; capture: string; changed_dimensions: string[] };
          }) =>
            a.indicator_id === id &&
            a.details.previous_capture === capture &&
            a.details.capture !== capture &&
            a.details.changed_dimensions.includes('payment_identifiers'),
        ).length;
      },
      { timeout: 180000, intervals: [2500] },
    )
    .toBe(1);
  await officer.goto('/monitoring');
  await expect(officer.getByText(/apexcollect99@ybl/).first()).toBeVisible();
  await expect(officer.getByText(/changed@okaxis/).first()).toBeVisible();
  await officer.reload();
  await expect(officer.getByText(/changed@okaxis/).first()).toBeVisible();
  await expect
    .poll(async () => {
      const current = (await api(officer, '/v1/indicators/' + id)).body;
      return (
        current.pending_reassessment ||
        (current.bound_capture_id !== capture && current.human_verification_status === 'pending')
      );
    })
    .toBe(true);
});
