import { request } from '@/api/client';
import { idSchema } from '@/lib/validation';
import { demo } from '@/lib/mode';
import { useMutation } from '@tanstack/react-query';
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
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    checked: number;
    first_broken_seq?: number | null;
  } | null>(null);
  const [captureId, setCaptureId] = useState('');
  const [evidenceResult, setEvidenceResult] = useState<{
    capture_id: string;
    valid: boolean;
    artefacts_checked: number;
    first_broken_seq?: number | null;
  } | null>(null);

  const {
    data: logs = [],
    isError,
    isLoading,
  } = useQuery({
    queryKey: ['audit'],
    queryFn: () => traceApi.listAudit(user?.accessToken),
  });

  const [date, setDate] = useState(''),
    [action, setAction] = useState('');
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();

    return logs.filter(
      (l) =>
        (!date || l.ts.startsWith(date)) &&
        (!action || action === l.action) &&
        (l.actor.toLowerCase().includes(q) ||
          l.action.toLowerCase().includes(q) ||
          l.object_ref.toLowerCase().includes(q)),
    );
  }, [logs, search, date, action]);

  const anchor = useMutation({
    mutationFn: async (): Promise<{ root_hash: string; anchor_date: string }> =>
      (await request('/v1/audit/daily-anchor', user!.accessToken)).json(),
  });
  const handleVerifyChain = async () => {
    const res = await traceApi.verifyAuditChain(user?.accessToken);
    setChainStatus(res);
    if (res.valid && !demo) anchor.mutate();
  };

  const handleVerifyEvidence = async () => {
    if (!captureId.trim()) return;
    const res = await traceApi.verifyEvidenceCapture(captureId.trim(), user?.accessToken);
    setEvidenceResult(res);
  };

  const check = useMutation({
    mutationFn: (chain: boolean) => (chain ? handleVerifyChain() : handleVerifyEvidence()),
  });
  return (
    <div className="stack">
      {(isError || check.isError) && <p role="alert">{t('desk.requestError')}</p>}
      {isLoading && <p>{t('desk.loading')}</p>}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className=" text-inherit">{t('auditor.title')}</h1>
          <p className="text-sm text-[var(--slate)]">{t('auditor.subtitle')}</p>
        </div>
        <Button
          data-testid="verify-chain-btn"
          disabled={check.isPending}
          onClick={() => {
            anchor.reset();
            setChainStatus(null);
            check.mutate(true);
          }}
        >
          <ShieldCheck className="h-4 w-4" />
          {t('auditor.verifyChain')}
        </Button>
      </div>

      {anchor.data && (
        <div className="panel pad">
          <time>{anchor.data.anchor_date}</time> · <code>{anchor.data.root_hash}</code>
        </div>
      )}
      {anchor.isError && <p role="alert">{t('desk.requestError')}</p>}
      {chainStatus && (
        <div
          data-testid="chain-status-banner"
          className={
            chainStatus.valid
              ? 'flex items-center gap-2 rounded border   px-4 py-2.5 text-sm text-[var(--fg)] low'
              : 'flex items-center gap-2 rounded border   px-4 py-2.5 text-sm text-[var(--fg)] critical'
          }
        >
          {chainStatus.valid ? (
            <CheckCircle2 className="h-4 w-4" />
          ) : (
            <ShieldAlert className="h-4 w-4" />
          )}
          <span>
            {chainStatus.valid ? t('auditor.chainValid') : t('auditor.chainBroken')} (
            {chainStatus.checked}){' '}
            {chainStatus.first_broken_seq != null && <code>#{chainStatus.first_broken_seq}</code>}
          </span>
        </div>
      )}

      <Card className="p-4">
        <h2 className="mb-2 text-sm font-semibold text-inherit">{t('auditor.evidenceVerifyTitle')}</h2>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            value={captureId}
            onChange={(e) => {
              setEvidenceResult(null);
              setCaptureId(e.target.value);
            }}
            placeholder={t('auditor.captureIdPlaceholder')}
          />
          <Button
            variant="secondary"
            disabled={
              check.isPending ||
              (!demo && !idSchema.safeParse(captureId.trim()).success) ||
              !captureId.trim()
            }
            onClick={() => {
              setEvidenceResult(null);
              check.mutate(false);
            }}
          >
            {t('auditor.verifyEvidence')}
          </Button>
        </div>
        {evidenceResult && (
          <div className={evidenceResult.valid ? 'message low' : 'message critical'}>
            Capture {evidenceResult.capture_id}: {evidenceResult.valid ? 'VALID' : 'TAMPERED'} (
            {evidenceResult.artefacts_checked} artefacts)
          </div>
        )}
      </Card>

      <Card className="space-y-4 p-4">
        <div className="actions">
          <input
            aria-label={t('desk.from')}
            type="date"
            value={date}
            onChange={(e) => setDate(e.target.value)}
          />
          <select value={action} aria-label={t('desk.type')} onChange={(e) => setAction(e.target.value)}>
            <option value="">{t('desk.all')}</option>
            {Array.from(new Set(logs.map((l) => l.action))).map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
          <Button
            variant="outline"
            onClick={() => {
              setAction('');
              setDate('');
              setSearch('');
            }}
          >
            {t('desk.reset')}
          </Button>
        </div>
        <Input
          maxLength={256}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t('auditor.searchPlaceholder')}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-trace-border text-[var(--slate)]">
              <tr>
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Object</th>
                <th className="py-2">Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-trace-border/60 text-inherit">
              {filtered.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2 pr-3 trace-mono">{ev.id}</td>
                  <td className="py-2 pr-3 trace-mono text-[var(--slate)]">{ev.ts}</td>
                  <td className="py-2 pr-3">{ev.actor}</td>
                  <td className="py-2 pr-3">
                    <Badge>{ev.action}</Badge>
                  </td>
                  <td className="py-2 pr-3 trace-mono text-[var(--fg)] info">{ev.object_ref}</td>
                  <td className="py-2 trace-mono text-[var(--fg)] low">{shortHash(ev.hash, 16)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
