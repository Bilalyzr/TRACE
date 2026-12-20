import { useState, type ChangeEvent } from 'react';
import { CheckCircle2, Download, FileSpreadsheet, Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import type { BatchSummary } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card } from '@/components/ui';

export function IngestPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [batch, setBatch] = useState<BatchSummary | null>(null);
  const [confirmed, setConfirmed] = useState(false);

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedFile(file);
    setBatch(null);
    setConfirmed(false);
    setProgress(0);
  };

  const handleUpload = async () => {
    const file =
      selectedFile ??
      new File(['ncrp_id,narrative\nNCRP-1,Test scam'], 'ncrp_sample_upload.xlsx', {
        type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      });
    setUploading(true);
    setProgress(45);
    const result = await traceApi.uploadBatch(file, user?.id ?? 'usr-analyst-01');
    setProgress(100);
    setBatch(result);
    setUploading(false);
  };

  const downloadRejectionsCsv = () => {
    if (!batch) return;
    const rows = [
      'row_number,field,reason',
      ...batch.rejections.map((r) => `${r.row_number},${r.field},"${r.reason}"`),
    ];
    const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${batch.batch_id}-rejections.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('ingest.title')}</h1>
        <p className="text-sm text-slate-400">{t('ingest.subtitle')}</p>
      </div>

      <Card className="p-6">
        <label className="flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed border-trace-border bg-trace-bg p-8 transition hover:border-sky-500/60">
          <FileSpreadsheet className="mb-3 h-10 w-10 text-sky-400" />
          <span className="text-sm font-medium text-slate-200">{t('ingest.dropHint')}</span>
          <span className="mt-1 text-xs text-slate-400">
            {selectedFile ? `${selectedFile.name} (${selectedFile.size} bytes)` : '.xlsx / .xls / .csv (<= 200 MB)'}
          </span>
          <input
            type="file"
            accept=".xlsx,.xls,.csv"
            className="hidden"
            data-testid="ingest-file-input"
            onChange={handleFileChange}
          />
        </label>

        {progress > 0 && (
          <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-sky-500 transition-all"
              style={{ width: `${progress}%` }}
            />
          </div>
        )}

        <div className="mt-4 flex justify-end">
          <Button
            data-testid="ingest-upload-btn"
            onClick={() => void handleUpload()}
            disabled={uploading}
          >
            <Upload className="h-4 w-4" />
            {uploading ? t('ingest.uploading') : t('ingest.uploadBtn')}
          </Button>
        </div>
      </Card>

      {batch && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <Card className="p-4">
              <div className="text-xs text-slate-400">{t('ingest.totalRows')}</div>
              <div className="mt-1 text-2xl font-bold text-slate-100">{batch.total_rows}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-400">{t('ingest.validRows')}</div>
              <div className="mt-1 text-2xl font-bold text-emerald-300">{batch.valid_rows}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-400">{t('ingest.duplicates')}</div>
              <div className="mt-1 text-2xl font-bold text-amber-300">{batch.duplicate_rows}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-400">{t('ingest.rejectedRows')}</div>
              <div className="mt-1 text-2xl font-bold text-red-300">{batch.rejected_rows}</div>
            </Card>
          </div>

          <Card className="p-5">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">{t('ingest.mappingTitle')}</h2>
                <p className="trace-mono text-xs text-slate-400">
                  {batch.profile_name} • SHA-256: {batch.file_sha256.slice(0, 20)}…
                </p>
              </div>
              {confirmed ? (
                <Badge className="border-emerald-500/40 bg-emerald-500/20 text-emerald-300">
                  <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                  {t('ingest.batchReady')}
                </Badge>
              ) : (
                <Button
                  variant="success"
                  data-testid="confirm-mapping-btn"
                  onClick={() => setConfirmed(true)}
                >
                  {t('ingest.confirmMapping')}
                </Button>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(batch.detected_columns).map(([src, dst]) => (
                <div
                  key={src}
                  className="flex items-center justify-between rounded border border-trace-border bg-trace-bg px-3 py-2 text-xs"
                >
                  <span className="text-slate-300">{src}</span>
                  <span className="trace-mono text-sky-300">→ {dst}</span>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">{t('ingest.rejectedRows')}</h2>
              <Button variant="outline" size="sm" onClick={downloadRejectionsCsv}>
                <Download className="h-3.5 w-3.5" />
                {t('ingest.downloadRejections')}
              </Button>
            </div>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-trace-border text-slate-400">
                <tr>
                  <th className="py-2">Row #</th>
                  <th className="py-2">Field</th>
                  <th className="py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-trace-border/60 text-slate-200">
                {batch.rejections.map((rej) => (
                  <tr key={rej.row_number}>
                    <td className="py-2 trace-mono">{rej.row_number}</td>
                    <td className="py-2 trace-mono text-amber-300">{rej.field}</td>
                    <td className="py-2">{rej.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </div>
      )}
    </div>
  );
}
