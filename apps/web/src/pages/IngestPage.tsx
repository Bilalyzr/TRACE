import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Check, Download, FileCheck2, FileUp, LockKeyhole } from 'lucide-react';
import { traceApi, request } from '@/api/client';
import type { BatchSummary } from '@/api/types';
import { Button, Card, Input } from '@/components/ui';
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
          (r: { row_number: number; sheet: string; complaint_id?: string; reason: string }) => ({
            row_number: r.row_number,
            field: r.complaint_id ? `${r.sheet} (${r.complaint_id})` : r.sheet,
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
  const steps = ['desk.upload', 'ingest.mappingTitle', 'desk.summary'] as const;

  return (
    <div className="space-y-4">
      <div className="border-b border-[var(--line)] pb-3">
        <h1>{t('ingest.title')}</h1>
        <p className="meta mt-0.5">{t('ingest.subtitle')}</p>
      </div>

      {/* 3-Step Horizontal Stepper */}
      <Card className="pad">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {steps.map((l, i) => {
            const active = step === i;
            const complete = step > i;
            return (
              <div
                key={l}
                aria-current={active ? 'step' : undefined}
                className={`flex items-center gap-2.5 rounded-md border px-3 py-2 text-xs font-medium ${
                  active
                    ? 'border-[var(--navy)] bg-[var(--tint)] text-[var(--navy)]'
                    : complete
                      ? 'border-[var(--low-edge)] bg-[var(--low-bg)] text-[var(--low)]'
                      : 'border-[var(--line)] bg-[var(--canvas)] text-[var(--muted)]'
                }`}
              >
                <span className="font-forensic grid size-5 shrink-0 place-content-center rounded border border-current text-[11px] font-semibold">
                  {complete ? <Check size={12} /> : i + 1}
                </span>
                <span className="truncate">{t(l)}</span>
              </div>
            );
          })}
        </div>
      </Card>

      {/* Dropzone & SHA-256 Lock */}
      <Card className="pad space-y-4">
        <label
          className="drop"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            choose(e.dataTransfer.files[0]);
          }}
        >
          <div className="grid size-10 place-content-center rounded-md border border-[var(--line)] bg-[var(--surface)] text-[var(--navy)]">
            <FileUp size={18} />
          </div>
          <h2>{file?.name ?? t('ingest.dropHint')}</h2>
          <span className="font-forensic meta">
            {file ? t('ingest.replaceHint') : 'XLSX / XLS / CSV · max 200 MB · UTF-8 / UTF-16'}
          </span>
          <input
            className="sr-only"
            type="file"
            accept=".xlsx,.xls,.csv"
            data-testid="ingest-file-input"
            disabled={busy}
            onChange={(e) => choose(e.target.files?.[0])}
          />
        </label>

        {/* Selected-file summary: name + size + readiness */}
        {file && !batch && (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="file-tag">
              <FileCheck2 size={14} className="shrink-0 text-[var(--navy)]" />
              <span className="ft-name">{file.name}</span>
              <span className="ft-size">{(file.size / 1048576).toFixed(2)} MB</span>
            </span>
            {!busy && (
              <span className={`step-note ${error === 'invalid' ? 'text-[var(--critical)]' : ''}`}>
                {error === 'invalid' ? (
                  <AlertTriangle size={13} />
                ) : (
                  <Check size={13} className="text-[var(--low)]" />
                )}
                {error === 'invalid' ? t('ingest.invalidFile') : t('ingest.fileReady')}
              </span>
            )}
          </div>
        )}

        {error === 'requestError' && (
          <div role="alert" className="message danger">
            {t('desk.requestError')}
          </div>
        )}

        {/* Progress with explicit percentage */}
        {busy && (
          <div className="space-y-1.5">
            <span className="step-note">{t('ingest.progressLabel', { pct: Math.round(progress) })}</span>
            <progress aria-label={t('ingest.uploading')} value={progress} max={100} />
          </div>
        )}

        {!batch && (
          <div className="flex flex-wrap items-center justify-end gap-x-4 gap-y-2">
            {/* Why the action is unavailable */}
            {!busy && !demo && !file && (
              <span className="step-note">{t('ingest.disabledNoFile')}</span>
            )}
            {!busy && error === 'invalid' && (
              <span className="step-note text-[var(--critical)]">
                <AlertTriangle size={13} />
                {t('ingest.disabledInvalid')}
              </span>
            )}
            <Button
              data-testid="ingest-upload-btn"
              disabled={busy || (!demo && !file) || (!!error && error === 'invalid')}
              onClick={() => void upload()}
            >
              {busy ? t('ingest.uploading') : !file && demo ? t('desk.demoFile') : t('ingest.uploadBtn')}
            </Button>
          </div>
        )}

        {batch && (
          <div className="message safe">
            <LockKeyhole size={15} />
            <code className="font-forensic">SHA-256 · {batch.file_sha256}</code>
          </div>
        )}
      </Card>

      {/* Step 2: Column Mapping Diff Confirmation */}
      {batch && !done && (
        <Card className="overflow-hidden">
          <div className="head spread">
            <div>
              <h2>{t('desk.profile')}</h2>
              <p className="font-forensic meta mt-0.5">{batch.profile_name}</p>
            </div>
            <Button
              data-testid="confirm-mapping-btn"
              disabled={busy || !batch.profile_name}
              onClick={() => void upload(true)}
            >
              {t('ingest.confirmMapping')}
            </Button>
          </div>
          <p className="meta border-b border-[var(--line)] px-4 py-2.5">{t('ingest.mappingHint')}</p>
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
                    <td className="font-forensic font-medium text-[var(--ink)]">{k}</td>
                    <td className="font-forensic text-[var(--navy)]">{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Step 3: Batch Summary & Rejection Report */}
      {done && batch && (
        <Card className="pad space-y-4">
          <div className="spread">
            <h2>{t('ingest.batchReady')}</h2>
            {!!batch.rejected_rows && (
              <Button variant="outline" size="sm" onClick={() => void download()}>
                <Download size={14} />
                {t('ingest.downloadRejections')}
              </Button>
            )}
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[batch.total_rows, batch.valid_rows, batch.duplicate_rows, batch.rejected_rows].map(
              (v, i) => (
                <div
                  key={i}
                  className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-3"
                >
                  <span className="micro-label">
                    {t('ingest.' + ['totalRows', 'validRows', 'duplicates', 'rejectedRows'][i])}
                  </span>
                  <div className="font-forensic mt-1 text-2xl font-semibold text-[var(--ink)]">
                    {v}
                  </div>
                </div>
              ),
            )}
          </div>
          {!!batch.rejections.length && (
            <div className="space-y-2.5">
              <div className="status-block high">
                <AlertTriangle size={18} className="sb-icon" />
                <div className="sb-body">
                  <span className="sb-title">
                    {t('ingest.rejectionsHeading', { count: batch.rejected_rows })}
                  </span>
                  <span className="sb-text">{t('ingest.rejectionsHint')}</span>
                </div>
              </div>
              <Input
                maxLength={256}
                placeholder={t('common.search')}
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
              <div className="scroll rounded-md border border-[var(--line)]">
                <table>
                  <thead>
                    <tr>
                      <th>{t('desk.row')}</th>
                      <th>{t('desk.field')}</th>
                      <th>{t('desk.reason')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {batch.rejections
                      .filter((r) => JSON.stringify(r).toLowerCase().includes(q.toLowerCase()))
                      .map((r, i) => (
                        <tr key={i}>
                          <td className="font-forensic">{r.row_number}</td>
                          <td className="font-forensic">{r.field}</td>
                          <td>{r.reason}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
