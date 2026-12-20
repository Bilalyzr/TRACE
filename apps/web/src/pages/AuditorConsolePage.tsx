import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card, Input } from '@/components/ui';
import { shortHash } from '@/lib/utils';

export function AuditorConsolePage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [search, setSearch] = useState('');
  const [chainStatus, setChainStatus] = useState<{ valid: boolean; checked: number } | null>(null);
  const [captureId, setCaptureId] = useState('');
  const [evidenceResult, setEvidenceResult] = useState<{
    capture_id: string;
    valid: boolean;
    artefacts_checked: number;
  } | null>(null);

  const { data: logs = [] } = useQuery({
    queryKey: ['audit'],
    queryFn: () => traceApi.listAudit(user?.accessToken),
  });

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter(
      (l) =>
        l.actor.toLowerCase().includes(q) ||
        l.action.toLowerCase().includes(q) ||
        l.object_ref.toLowerCase().includes(q),
    );
  }, [logs, search]);

  const handleVerifyChain = async () => {
    const res = await traceApi.verifyAuditChain(user?.accessToken);
    setChainStatus(res);
  };

  const handleVerifyEvidence = async () => {
    if (!captureId.trim()) return;
    const res = await traceApi.verifyEvidenceCapture(captureId.trim(), user?.accessToken);
    setEvidenceResult(res);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{t('auditor.title')}</h1>
          <p className="text-sm text-slate-400">{t('auditor.subtitle')}</p>
        </div>
        <Button data-testid="verify-chain-btn" onClick={() => void handleVerifyChain()}>
          <ShieldCheck className="h-4 w-4" />
          {t('auditor.verifyChain')}
        </Button>
      </div>

      {chainStatus && (
        <div
          data-testid="chain-status-banner"
          className={
            chainStatus.valid
              ? 'flex items-center gap-2 rounded border border-emerald-500/40 bg-emerald-500/15 px-4 py-2.5 text-sm text-emerald-200'
              : 'flex items-center gap-2 rounded border border-red-500/40 bg-red-500/15 px-4 py-2.5 text-sm text-red-200'
          }
        >
          {chainStatus.valid ? (
            <CheckCircle2 className="h-4 w-4" />
          ) : (
            <ShieldAlert className="h-4 w-4" />
          )}
          <span>
            {chainStatus.valid ? t('auditor.chainValid') : t('auditor.chainBroken')} (
            {chainStatus.checked})
          </span>
        </div>
      )}

      <Card className="p-4">
        <h2 className="mb-2 text-sm font-semibold text-slate-100">
          {t('auditor.evidenceVerifyTitle')}
        </h2>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            value={captureId}
            onChange={(e) => setCaptureId(e.target.value)}
            placeholder={t('auditor.captureIdPlaceholder')}
          />
          <Button variant="secondary" onClick={() => void handleVerifyEvidence()}>
            {t('auditor.verifyEvidence')}
          </Button>
        </div>
        {evidenceResult && (
          <div className="mt-2 text-xs text-emerald-300">
            Capture {evidenceResult.capture_id}: {evidenceResult.valid ? 'VALID' : 'TAMPERED'} (
            {evidenceResult.artefacts_checked} artefacts)
          </div>
        )}
      </Card>

      <Card className="space-y-4 p-4">
        <Input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t('auditor.searchPlaceholder')}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-trace-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Object</th>
                <th className="py-2">Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-trace-border/60 text-slate-200">
              {filtered.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2 pr-3 trace-mono">{ev.id}</td>
                  <td className="py-2 pr-3 trace-mono text-slate-400">{ev.ts}</td>
                  <td className="py-2 pr-3">{ev.actor}</td>
                  <td className="py-2 pr-3">
                    <Badge>{ev.action}</Badge>
                  </td>
                  <td className="py-2 pr-3 trace-mono text-sky-300">{ev.object_ref}</td>
                  <td className="py-2 trace-mono text-emerald-300">{shortHash(ev.hash, 16)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
