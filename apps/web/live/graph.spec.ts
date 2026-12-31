import { test, expect } from '@playwright/test';
import { api, required, signIn } from './helpers';

test('GR-02 persisted relationships, district scope and independent decisions', async ({
  page,
}) => {
  await signIn(page, 'supervisor', 'en');
  const id = required('B7_INDICATOR');
  const path = '/v1/indicators/' + id + '/graph?depth=2';
  const result = await api(page, path);
  expect(result.status).toBe(200);
  const graph = result.body;
  expect(graph.suppression.suppressed_cdn_ip_edges).toBe(1);
  expect(graph.historical_intel_available).toBe(true);
  expect(JSON.stringify(graph)).not.toContain(required('B7_OTHER'));
  expect((await api(page, '/v1/indicators/' + required('B7_OTHER') + '/graph')).status).toBe(403);
  const host = await api(page, '/v1/indicators/' + required('B7_HOST') + '/graph');
  expect(host.body.elements.edges).toHaveLength(0);
  expect(host.body.historical_intel_status).toBe('unavailable');
  await page.goto('/graph?indicator=' + id);
  const panel = page.getByTestId('graph-provenance');
  await panel.locator('summary').first().click();
  const types = [];
  for (const { data: edge } of graph.elements.edges) {
    types.push(edge.edge_type);
    const ref = edge.evidence_ref;
    expect(ref.source).toBeTruthy();
    const row = page.getByTestId('relation-' + edge.id);
    await expect(row.locator('summary')).toContainText(ref.source);
    await row.locator('summary').click();
    for (const refs of [ref.src_evidence_ids, ref.dst_evidence_ids]) {
      expect(refs).toHaveLength(1);
      await expect(row.locator('pre')).toContainText(refs[0]);
    }
  }
  expect(new Set(types).size).toBe(13);
  for (const [index, action] of ['approve', 'reject'].entries()) {
    const h = graph.hypotheses[index];
    const card = page.getByTestId('hypothesis-' + h.id);
    const button = page.getByTestId(action + '-hyp-' + h.id);
    await expect(button).toBeDisabled();
    const reason = 'Synthetic comparison ' + action;
    await card.locator('textarea').fill(reason);
    const response = page.waitForResponse((r) => r.url().endsWith('/decision'));
    await button.click();
    expect((await response).status()).toBe(200);
    await page.reload();
    await expect(card).toContainText(reason);
    await expect(button).toBeDisabled();
    const refreshed = (await api(page, path)).body;
    expect(refreshed.elements.edges.some((e: { data: { id: string } }) => e.data.id === h.id)).toBe(
      action === 'approve',
    );
  }
});
