import { test, expect } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import ExcelJS from 'exceljs';
import { api, signIn } from './helpers';

const require = createRequire(import.meta.url);
for (const locale of ['en', 'ta'] as const) {
  test('UP-01/02 browser intake and cross-format replay ' + locale, async ({ page }) => {
    const messages = require('../src/i18n/' + locale + '.json').ingest;
    await signIn(page, 'analyst', locale);
    const rows = [
      ['Complaint ID', 'Crime Additional Information', 'Suspect Details', 'Complainant Email'],
      [
        'P1-' + locale + '-1',
        'Job offer fee',
        'http://trace-fixture.test/job-' + locale,
        'victim@demo',
      ],
      [
        'P1-' + locale + '-2',
        'வேலை வாய்ப்பு கட்டணம்',
        'http://trace-unavailable.test/pay-' + locale,
        'victim@demo',
      ],
      ['P1-' + locale + '-BAD', '', '', 'victim@demo'],
    ];
    rows.push([...rows[1]]);
    const workbook = new ExcelJS.Workbook();
    workbook.addWorksheet('NCRP').addRows(rows);
    const csv = {
      name: 'p1.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(rows.map((row) => row.join(',')).join('\n')),
    };
    const xlsx = {
      name: 'p1.xlsx',
      mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      buffer: Buffer.from(await workbook.xlsx.writeBuffer()),
    };
    const files = locale === 'en' ? [csv, xlsx] : [xlsx, csv];
    for (const [i, file] of files.entries()) {
      await page.goto('/ingest');
      await page.getByTestId('ingest-file-input').setInputFiles(file);
      const submit = async (button: string) => {
        const submitted = page.waitForResponse(
          (r) => r.url().endsWith('/v1/ingest/batches') && r.request().method() === 'POST',
        );
        await page.getByTestId(button).click();
        const result = await submitted;
        expect(result.status()).toBe(200);
        return result.json();
      };
      const initial = await submit('ingest-upload-btn');
      const batch = initial.requires_schema_confirmation
        ? await submit('confirm-mapping-btn')
        : initial;
      expect(batch).toMatchObject({
        accepted_count: i ? 0 : 2,
        duplicate_count: i ? 3 : 1,
        rejected_count: 1,
      });
      await expect(page.getByRole('heading', { name: messages.batchReady })).toBeVisible();
      const saved = page.waitForEvent('download');
      await page.getByRole('button', { name: messages.downloadRejections }).click();
      const report = await readFile(await (await saved).path(), 'utf8');
      expect(report).toContain(rows[3][0]);
      expect(report).toContain(',4,');
      expect(report).toMatch(/narrative/i);
      expect(report).not.toContain('victim@demo');
      const detail = await api(page, '/v1/ingest/batches/' + batch.batch_id);
      expect(detail.status).toBe(200);
      const operations: { id: string; indicator_id: string }[] = detail.body.operations;
      expect(operations).toHaveLength(i ? 0 : 4);
      if (!i) {
        const registry = await api(page, '/v1/indicators');
        expect(registry.status).toBe(200);
        const values = new Map<string, string>(
          registry.body.map((r: { id: string; canonical_value: string }) => [
            r.id,
            r.canonical_value,
          ]),
        );
        expect(new Set(operations.map((op) => op.id)).size).toBe(4);
        expect(operations.map((op) => values.get(op.indicator_id)).sort()).toEqual(
          [rows[1][2], rows[2][2], 'trace-fixture.test', 'trace-unavailable.test'].sort(),
        );
        expect([...values.values()]).not.toContain('victim@demo');
      }
    }
  });
}
