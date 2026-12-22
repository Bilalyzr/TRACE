import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { FileUp, LockKeyhole, Download } from 'lucide-react';
import { traceApi, request } from '@/api/client';
import type { BatchSummary } from '@/api/types';
import { Button, Input, Card } from '@/components/ui';
import { useAuth } from '@/auth/auth';
import { demo } from '@/lib/mode';
import { fileSchema } from '@/lib/validation';
import { csvFile, save } from '@/lib/download';

export function IngestPage() {
  const { user } = useAuth();
  const { t } = useTranslation();
  const cache = useQueryClient();
  const [file, setFile] = useState<File>();
  const [batch, setBatch] = useState<BatchSummary>();
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  function choose(f?: File) {
    if (busy) return;
    setBatch(undefined);
    setDone(false);
    setProgress(0);
    setQ('');
    setFile(f);
    setError(f && !fileSchema.safeParse(f).success ? 'invalid' : '');
  }
  async function upload(confirm = false) {
    const selected =
      file ?? (demo ? new File(['ncrp_id,narrative\nNCRP-1,Test scam'], 'sample.csv') : undefined);
    if (!fileSchema.safeParse(selected).success) {
      setError('invalid');
      return;
    }
    setBusy(true);
    setProgress(0);
    setError('');
    try {
      const b = await traceApi.uploadBatch(
        selected!,
        user!.id,
        user!.accessToken,
        confirm ? batch?.profile_name : undefined,
        setProgress,
      );
      if (confirm && b.file_sha256 !== batch?.file_sha256) throw Error();
      setBatch(b);
      setProgress(100);
      const complete = demo
        ? confirm
        : !(b as BatchSummary & { requires_schema_confirmation: boolean }).requires_schema_confirmation;
      setDone(complete);
      if (complete && !demo && b.rejected_rows) {
        const report = await (
          await request('/v1/ingest/batches/' + b.batch_id, user!.accessToken)
        ).json();
        const rows: BatchSummary['rejections'] = (report.rejection_report ?? []).map(
          (r: { row_number: number; sheet: string; reason: string }) => ({
            row_number: r.row_number,
            field: r.sheet,
            reason: r.reason,
          }),
        );
        b.rejections = rows;
        setBatch({ ...b });
      }
      if (complete) {
        cache.setQueryData(['lastBatch'], b);
        void cache.invalidateQueries({ queryKey: ['indicators'] });
        void cache.invalidateQueries({ queryKey: ['kpi'] });
      }
    } catch {
      setError('requestError');
    } finally {
      setBusy(false);
    }
  }
  async function download() {
    if (!batch) return;
    if (demo)
      csvFile(
        [
          ['row_number', 'field', 'reason'],
          ...batch.rejections.map((r) => [r.row_number, r.field, r.reason]),
        ],
        'rejections',
      );
    else
      try {
        save(
          await (
            await request('/v1/ingest/batches/' + batch.batch_id + '/rejections', user!.accessToken)
          ).blob(),
          'rejections.csv',
        );
      } catch {
        setError('requestError');
      }
  }
  const step = done ? 2 : batch ? 1 : 0;
  return (
    <div className="stack">
      <div>
        <h1>{t('ingest.title')}</h1>
        <p>{t('ingest.subtitle')}</p>
      </div>
      <Card className="actions pad">
        {['desk.upload', 'ingest.mappingTitle', 'desk.summary'].map((l, i) => (
          <span
            key={l}
            aria-current={i === step ? 'step' : undefined}
            className={'pill ' + (step === i ? 'info' : step > i ? 'safe' : '')}
          >
            {step > i ? '✓' : i + 1} {t(l)}
          </span>
        ))}
      </Card>
      <Card className="pad stack">
        <label
          className="drop"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            choose(e.dataTransfer.files[0]);
          }}
        >
          <FileUp size={26} />
          <h2>{file?.name ?? t('ingest.dropHint')}</h2>
          <span className="meta">XLSX / CSV · 200 MB</span>
          <input
            className="sr-only"
            type="file"
            accept=".xlsx,.csv"
            data-testid="ingest-file-input"
            disabled={busy}
            onChange={(e) => choose(e.target.files?.[0])}
          />
        </label>
        {error && (
          <div role="alert" className="message danger">
            {t('desk.' + error)}
          </div>
        )}
        {busy && <progress aria-label={t('ingest.uploading')} value={progress} max={100} />}
        {!batch && (
          <Button
            data-testid="ingest-upload-btn"
            disabled={busy || (!demo && !file) || (!!error && error === 'invalid')}
            onClick={() => void upload()}
          >
            {busy ? t('ingest.uploading') : !file && demo ? t('desk.demoFile') : t('ingest.uploadBtn')}
          </Button>
        )}
        {batch && (
          <div className="message safe">
            <LockKeyhole size={16} />
            <code>SHA-256 · {batch.file_sha256}</code>
          </div>
        )}
      </Card>
      {batch && !done && (
        <Card className="stack pad">
          <h2>
            {t('desk.profile')} · {batch.profile_name}
          </h2>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('desk.field')}</th>
                  <th>{t('ingest.mappingTitle')}</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(batch.detected_columns).map(([k, v]) => (
                  <tr key={k}>
                    <td>{k}</td>
                    <td>{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Button
            data-testid="confirm-mapping-btn"
            disabled={busy || !batch.profile_name}
            onClick={() => void upload(true)}
          >
            {t('ingest.confirmMapping')}
          </Button>
        </Card>
      )}
      {done && batch && (
        <Card className="pad stack">
          <h2>{t('ingest.batchReady')}</h2>
          <div className="metrics">
            {[batch.total_rows, batch.valid_rows, batch.duplicate_rows, batch.rejected_rows].map(
              (v, i) => (
                <div key={i}>
                  <p>{t('ingest.' + ['totalRows', 'validRows', 'duplicates', 'rejectedRows'][i])}</p>
                  <strong className="num">{v}</strong>
                </div>
              ),
            )}
          </div>
          {!!batch.rejections.length && (
            <>
              <Input
                maxLength={256}
                placeholder={t('common.search')}
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
              <div className="scroll">
                <table>
                  <tbody>
                    {batch.rejections
                      .filter((r) => JSON.stringify(r).toLowerCase().includes(q.toLowerCase()))
                      .map((r, i) => (
                        <tr key={i}>
                          <td>{r.row_number}</td>
                          <td>{r.field}</td>
                          <td>{r.reason}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {!!batch.rejected_rows && (
            <Button variant="outline" onClick={() => void download()}>
              <Download size={15} />
              {t('ingest.downloadRejections')}
            </Button>
          )}
        </Card>
      )}
    </div>
  );
}
