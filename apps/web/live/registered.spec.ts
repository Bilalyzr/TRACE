import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { parse } from 'yaml';
import { api, required, signIn } from './helpers';
import { join } from 'node:path';

async function demoScreen(page: Page, name: string) {
  const folder = process.env.TRACE_REGISTERED_SHOTS;
  if (!folder || process.env.TRACE_REGISTERED_DEMO !== '1') return;
  await page.evaluate(() => document.fonts.ready.then(() => true));
  await page.screenshot({ path: join(folder, name + '.png'), fullPage: true, animations: 'disabled' });
}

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

async function verifyCapture(page: Page, capture: string) {
  const base = '/v1/evidence/' + capture;
  const verified = await api(page, base + '/verify');
  expect(verified.status).toBe(200);
  expect(verified.body).toMatchObject({ capture_id: capture, valid: true, signature_valid: true });
  expect(verified.body.checked_artefacts).toBeGreaterThan(0);
  const manifest = await api(page, base + '/manifest');
  expect(manifest.status).toBe(200);
  expect(manifest.body.manifest_sha256).toMatch(/^[a-f0-9]{64}$/);
  return manifest.body.manifest_sha256 as string;
}

if (process.env.TRACE_LAB_CA === '1') {
  test('CA-01/02 registered redirect and failure evidence', async ({ browser }) => {
    test.setTimeout(900000);
    const cases = parse(
      readFileSync('../../eval/fixtures/syn001_manifest.yaml', 'utf8'),
    ).ca02_failure_fixtures;
    expect(cases).toHaveLength(10);
    let page = await browser.newPage();
    await signIn(page, 'analyst_north', 'en');
    let signedIn = Date.now();
    const ensureSession = async () => {
      if (Date.now() - signedIn < 180000) return;
      await page.close();
      page = await browser.newPage();
      await signIn(page, 'analyst_north', 'en');
      signedIn = Date.now();
    };
    const root = 'http://scam-range.test:8099/sites/';
    const ids = ['SYN001-JOB', ...cases.map((c: { id: string }) => c.id)];
    const submitCases = async (refs: string[]) => {
      const csv = [
        'Complaint ID,Crime Additional Information,Suspect Details',
        ...refs.map((id) => id + ',Synthetic fixture,' + root + id.toLowerCase()),
      ].join('\n');
      await page.goto('/ingest');
      await page.getByTestId('ingest-file-input').setInputFiles({
        name: 'capture.csv',
        mimeType: 'text/csv',
        buffer: Buffer.from(csv),
      });
      const submit = async (button: string) => {
        const sent = page.waitForResponse(
          (r) => r.url().endsWith('/v1/ingest/batches') && r.request().method() === 'POST',
        );
        await page.getByTestId(button).click();
        const result = await sent;
        expect(result.status()).toBe(200);
        return result.json();
      };
      const preview = await submit('ingest-upload-btn');
      const batch = preview.requires_schema_confirmation
        ? await submit('confirm-mapping-btn')
        : preview;
      expect(batch.accepted_count).toBe(refs.length);
      const record = await api(page, '/v1/ingest/batches/' + batch.batch_id);
      expect(record.body.operations).toHaveLength(refs.length);
      return record.body.operations;
    };
    const seen = new Set<string>();
    const batchOps = await submitCases(ids);
    for (const op of batchOps) {
      await expect
        .poll(
          async () => {
            await ensureSession();
            const state = (await api(page, '/v1/operations/' + op.id)).body.state;
            if (['failed', 'blocked'].includes(state)) throw Error('Operation ' + state);
            return state;
          },
          { timeout: 600000, intervals: [3000] },
        )
        .toBe('review');
      const rec = (await api(page, '/v1/indicators/' + op.indicator_id)).body;
      const id = rec.complaint_ids[0];
      expect(ids).toContain(id);
      seen.add(id);
      expect(op.indicator_id).toMatch(/^[0-9a-f-]{36}$/);
      const capture = JSON.parse(
        sql(`SELECT row_to_json(c) FROM capture c WHERE indicator_id='${op.indicator_id}'`),
      );
      console.log('CA fixture', id, capture.failure_code, capture.failure_detail);
      expect(capture.target_url).toBe(root + id.toLowerCase());
      await verifyCapture(page, capture.id);
      if (id === 'SYN001-JOB') {
        expect(capture.failure_code).toBeNull();
        expect(capture.final_url).toBe(root + 'syn001-job-info');
        expect(capture.redirect_chain).toMatchObject([
          { url: root + 'syn001-job', status: 302 },
          { url: root + 'syn001-job-info', status: 200 },
        ]);
        const index = await api(page, '/v1/evidence/' + capture.id + '/manifest');
        const kinds = index.body.artifacts.map((a: { kind: string }) => a.kind);
        expect(kinds).toEqual(
          expect.arrayContaining([
            'har',
            'dom_html',
            'screenshot_desktop_full',
            'screenshot_in-mobile_full',
          ]),
        );
      } else {
        const expected = cases.find((c: { id: string }) => c.id === id);
        expect.soft(capture.failure_code, id).toBe(expected.expected_failure_code);
        expect.soft(capture.failure_detail, id).toBe(expected.expected_detail);
        expect.soft(rec.failure_code, id).toBe(expected.expected_failure_code);
        expect.soft(rec.red_flag_percentage, id).toBeNull();
        expect.soft(rec.evidence_available, id).toBe(false);
        expect.soft((await draft(page, op.indicator_id)).status, id).toBe(409);
      }
    }
    expect(seen.size).toBe(11);
  });
} else test('E2E-01/02 registered capture, graph, review, draft and scheduled change', async ({
  browser,
}) => {
  test.setTimeout(600000);
  console.log('Signing in and uploading three synthetic cases');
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
        'SYN-003,Synthetic related case,http://scam-range.test:8099/sites/14-cluster-b,+919999900003',
      ].join('\n'),
    ),
  });
  await analyst.getByTestId('ingest-upload-btn').click();
  await expect(analyst.getByTestId('confirm-mapping-btn')).toBeVisible();
  await demoScreen(analyst, 'intake');
  const uploaded = analyst.waitForResponse(
    (r) => r.url().endsWith('/v1/ingest/batches') && r.request().method() === 'POST',
  );
  await analyst.getByTestId('confirm-mapping-btn').click();
  const batch = await (await uploaded).json();
  expect(batch.accepted_count).toBe(3);
  console.log('Waiting for registered collection and enrichment');
  const record = await api(analyst, '/v1/ingest/batches/' + batch.batch_id);
  expect(record.body.operations).toHaveLength(3);
  const captures = new Map<string, string>();
  let peer = '';
  let unavailableId = '';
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
      unavailableId = id;
      expect(rec.evidence_available).toBe(false);
      expect(rec.red_flag_percentage).toBeNull();
    } else {
      expect(rec.indicator_id).toBe(id);
      expect(rec.assessment_id).toBeTruthy();
      expect(rec.bound_capture_id).toMatch(/^[a-f0-9-]{36}$/);
      captures.set(id, rec.bound_capture_id);
      expect(rec.evidence_available).toBe(true);
      expect(rec.failure_code).toBeNull();
      if (rec.complaint_ids.includes('SYN-003')) {
        expect(rec.complaint_ids).toEqual(['SYN-003']);
        peer = id;
        continue;
      }
      expect(rec.complaint_ids).toEqual(['SYN-001']);
      active = op;
      capture = rec.bound_capture_id;
    }
  }
  expect(sql('SELECT count(*) FROM action')).toBe('0');
  expect(sql('SELECT count(*) FROM document')).toBe('0');
  if (!active || !capture || !unavailable) throw Error('Missing fixture outcome');
  const { id: operationId, indicator_id: id } = active;
  expect(id).toMatch(/^[0-9a-f-]{36}$/);
  expect(peer).toMatch(/^[0-9a-f-]{36}$/);
  expect(new Set(captures.values()).size).toBe(2);
  const path = '/v1/indicators/' + id + '/graph?depth=2';
  const graph = await api(analyst, path);
  expect(graph.status).toBe(200);
  type Edge = {
    data: {
      id: string;
      source: string;
      target: string;
      edge_type: string;
      evidence_ref: Record<string, unknown>;
    };
  };
  const shared = (graph.body.elements.edges as Edge[]).filter(
    (e) => e.data.edge_type === 'shared_vpa',
  );
  expect(shared).toHaveLength(1);
  const edge = shared[0].data;
  expect(edge.id).toMatch(/^[0-9a-f-]{36}$/);
  expect([edge.source, edge.target].sort()).toEqual([id, peer].sort());
  expect(edge.evidence_ref).toMatchObject({
    source: 'payment_intel:vpa',
    vpas: expect.arrayContaining(['apexcollect99@ybl']),
    src_evidence_ids: [captures.get(edge.source)],
    dst_evidence_ids: [captures.get(edge.target)],
  });
  expect(JSON.stringify(shared)).not.toContain(unavailableId);
  const persisted = JSON.parse(
    sql(`SELECT evidence_ref FROM edge WHERE id='${edge.id}'
  AND src_indicator_id='${edge.source}' AND dst_indicator_id='${edge.target}' AND edge_type='shared_vpa'`),
  );
  expect(persisted).toEqual(edge.evidence_ref);
  const originalHash = await verifyCapture(analyst, capture);
  const peerHash = await verifyCapture(analyst, captures.get(peer)!);
  expect(peerHash).not.toBe(originalHash);
  console.log('Verified stored shared payment edge and both signed manifests');
  console.log('Checking supervisor review and drafting');
  const officer = await browser.newPage();
  await signIn(officer, 'supervisor', 'ta');
  await officer.goto('/graph?indicator=' + id);
  await officer.getByTestId('graph-provenance').locator('summary').first().click();
  const relation = officer.getByTestId('relation-' + edge.id);
  await expect(relation.locator('summary')).toContainText('payment_intel:vpa');
  await relation.locator('summary').click();
  for (const ref of captures.values()) await expect(relation.locator('pre')).toContainText(ref);
  await demoScreen(officer, 'graph');
  await officer.goto('/indicators/' + id);
  await expect(officer.getByTestId('section-c')).toContainText('SYN-001');
  await expect(officer.getByTestId('section-c').locator('dt')).toHaveCount(24);
  const beforeReview = (await api(officer, '/v1/indicators/' + id)).body;
  expect(beforeReview.bound_capture_id).toBe(capture);
  expect(beforeReview.assessment_id).toMatch(/^[0-9a-f-]{36}$/);
  await expect(officer.getByTestId('capture-preview')).toBeVisible();
  await officer
    .locator('select')
    .filter({ has: officer.locator('option[value="investment_trading_scam"]') })
    .selectOption('investment_trading_scam');
  await officer.getByTestId('verify-remarks-input').fill('Synthetic evidence reviewed');
  await demoScreen(officer, 'review');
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
  const reviewed = (await api(officer, '/v1/indicators/' + id)).body;
  expect(reviewed.assessment_id).toBe(beforeReview.assessment_id);
  expect(reviewed.bound_capture_id).toBe(capture);
  expect(reviewed.complaint_ids).toEqual(['SYN-001']);
  expect(result.body.documents.map((d: { format: string }) => d.format)).toEqual(
    expect.arrayContaining(['docx_en', 'pdf_en']),
  );
  for (const document of result.body.documents) {
    const downloaded = await analyst.evaluate(async (documentId: string) => {
      const key = Object.keys(sessionStorage).find((k) => k.startsWith('oidc.user:'))!;
      const token = JSON.parse(sessionStorage.getItem(key)!).access_token;
      const response = await fetch('/v1/documents/' + documentId, {
        headers: { Authorization: 'Bearer ' + token },
      });
      const bytes = await response.arrayBuffer();
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
      return {
        status: response.status,
        sha256: Array.from(digest, (v) => v.toString(16).padStart(2, '0')).join(''),
        prefix: new TextDecoder().decode(bytes.slice(0, 5)),
      };
    }, document.document_id);
    expect(downloaded.status).toBe(200);
    expect(downloaded.sha256).toBe(document.sha256);
    if (document.format.startsWith('pdf_')) expect(downloaded.prefix).toBe('%PDF-');
    if (document.format.startsWith('docx_'))
      expect(downloaded.prefix.startsWith('PK')).toBe(true);
  }
  console.log('Advancing the approved monitor job');
  let replacement = '';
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
        const matching = alerts.body.filter(
          (a: {
            indicator_id: string;
            details: { previous_capture: string; capture: string; changed_dimensions: string[] };
          }) =>
            a.indicator_id === id &&
            a.details.previous_capture === capture &&
            a.details.capture !== capture &&
            a.details.changed_dimensions.includes('payment_identifiers'),
        );
        if (matching.length === 1) replacement = matching[0].details.capture;
        return matching.length;
      },
      { timeout: 180000, intervals: [2500] },
    )
    .toBe(1);
  await officer.goto('/monitoring');
  await expect(officer.getByText(/apexcollect99@ybl/).first()).toBeVisible();
  await expect(officer.getByText(/changed@okaxis/).first()).toBeVisible();
  await officer.reload();
  await expect(officer.getByText(/changed@okaxis/).first()).toBeVisible();
  await demoScreen(officer, 'monitor');
  await expect
    .poll(async () => {
      const current = (await api(officer, '/v1/indicators/' + id)).body;
      return (
        current.pending_reassessment ||
        (current.bound_capture_id !== capture && current.human_verification_status === 'pending')
      );
    })
    .toBe(true);
  const changedHash = await verifyCapture(officer, replacement);
  expect(new Set([originalHash, peerHash, changedHash]).size).toBe(3);
  const refreshed = await api(officer, path);
  expect(refreshed.status).toBe(200);
  expect(refreshed.body.elements.edges.some((e: Edge) => e.data.id === edge.id)).toBe(false);
  expect(sql(`SELECT count(*) FROM edge WHERE id='${edge.id}'`)).toBe('0');
  expect((await api(officer, '/v1/indicators/' + id)).body.complaint_ids).toEqual(['SYN-001']);
  const digest = (value: string) => createHash('sha256').update(value).digest('hex');
  const documents = result.body.documents as { format: string; sha256: string }[];
  if (process.env.TRACE_LAB_REPORT) {
    writeFileSync(
      required('TRACE_LAB_REPORT'),
      JSON.stringify({
        original_manifest: originalHash,
        peer_manifest: peerHash,
        replacement_manifest: changedHash,
        docx: documents.find((d) => d.format === 'docx_en')!.sha256,
        pdf: documents.find((d) => d.format === 'pdf_en')!.sha256,
        provenance: digest(
          JSON.stringify([
            id,
            operationId,
            edge.id,
            peer,
            capture,
            captures.get(peer),
            replacement,
          ]),
        ),
      }),
      { flag: 'wx' },
    );
  }
});

if (process.env.TRACE_LAB_FEED_READER) {
  test('packaged API publishes and restores a read-only enclave connector setting', async ({
    page,
  }) => {
    const reader = required('TRACE_LAB_FEED_READER');
    if (!/^[a-f0-9]{64}$/.test(reader)) throw Error('Expected disposable enclave');
    await signIn(page, 'config_admin', 'en');
    for (const [version, enabled] of [
      ['baseline', true],
      ['disabled', false],
      ['rollback', true],
    ] as const) {
      const status = await page.evaluate(
        async ({ version, enabled }) => {
          const key = Object.keys(sessionStorage).find((k) => k.startsWith('oidc.user:'))!;
          const token = JSON.parse(sessionStorage.getItem(key)!).access_token;
          const restore = version === 'rollback';
          const response = await fetch('/v1/config/connectors' + (restore ? '/rollback' : ''), {
            method: restore ? 'POST' : 'PUT',
            headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
            body: JSON.stringify(
              restore
                ? { target_version_tag: 'baseline' }
                : { version_tag: version, payload: { enabled: { internal_ccw: enabled } } },
            ),
          });
          return response.status;
        },
        { version, enabled },
      );
      expect(status).toBe(200);
      const probe = [
        'import os',
        'from trace_connectors import load_connectors_overrides, discover_connectors',
        'assert os.statvfs(os.environ["TRACE_CONNECTORS_CONFIG_PATH"]).f_flag & os.ST_RDONLY',
        'config = load_connectors_overrides()',
        'assert "internal_ccw" in config',
        'print(discover_connectors()["internal_ccw"].is_enabled(config))',
      ].join('\n');
      expect(
        execFileSync('docker', ['exec', reader, 'python', '-c', probe], {
          encoding: 'utf8',
        }).trim(),
      ).toBe(enabled ? 'True' : 'False');
    }
  });
}
