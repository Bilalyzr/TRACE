import { afterEach, expect, test, vi } from 'vitest';
import { traceApi } from '@/api/client';

vi.mock('@/lib/mode', () => ({ demo: false }));
afterEach(() => {
  vi.unstubAllGlobals();
});

test('MO-02 filters live alerts and keeps outage values and provenance', async () => {
  const availability = {
    old_value: { available: true, http_status: 200 },
    new_value: { available: false, http_status: null },
    transition: 'outage',
    timestamp: '2027-01-01T16:00:00Z',
    source: 'enclave_capture',
  };
  const fetchAlerts = vi.fn().mockResolvedValue(
    Response.json([{ details: { diff: { availability } } }]),
  );
  vi.stubGlobal('fetch', fetchAlerts);
  const [alert] = await traceApi.listAlerts('fixture', 'medium', true);
  expect(fetchAlerts.mock.calls[0][0]).toBe('/v1/alerts?severity=medium&unacked_only=true');
  expect(alert.diff_summary.availability).toEqual({
    before: JSON.stringify(availability.old_value),
    after: JSON.stringify(availability.new_value),
    transition: 'outage',
    timestamp: availability.timestamp,
    source: availability.source,
  });
});
