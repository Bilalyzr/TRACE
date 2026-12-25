import { request, traceApi } from '@/api/client';
import { idSchema } from '@/lib/validation';
import { demo } from '@/lib/mode';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { CheckCircle2, Lock, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card, Input } from '@/components/ui';
import { CopyButton, Truncate } from '@/components/Shared';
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

  const [date, setDate] = useState('');
  const [action, setAction] = useState('');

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

  const resetFilters = () => {
    setAction('');
    setDate('');
    setSearch('');
  };
  const auditChips = [
    date && { key: 'date', name: t('desk.from'), value: date, clear: () => setDate('') },
    action && { key: 'action', name: t('desk.type'), value: action, clear: () => setAction('') },
    search && { key: 'q', name: t('common.search'), value: search, clear: () => setSearch('') },
  ].filter(Boolean) as { key: string; name: string; value: string; clear: () => void }[];

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <div className="row">
            <span className="pill">
              <Lock size={11} />
              {t('desk.read')}
            </span>
          </div>
          <h1 className="mt-1">{t('auditor.title')}</h1>
          <p className="meta mt-0.5">{t('auditor.subtitle')}</p>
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
          <ShieldCheck size={15} />
          {t('auditor.verifyChain')}
        </Button>
      </div>

      {(isError || check.isError || anchor.isError) && (
        <p role="alert" className="message danger">
          {t('desk.requestError')}
        </p>
      )}
      {isLoading && <p className="empty">{t('desk.loading')}</p>}

      {chainStatus && (
        <div
          data-testid="chain-status-banner"
          className={`status-block ${chainStatus.valid ? 'low' : 'critical'}`}
        >
          {chainStatus.valid ? (
            <CheckCircle2 size={18} className="sb-icon" />
          ) : (
            <ShieldAlert size={18} className="sb-icon" />
          )}
          <div className="sb-body">
            <span className="sb-title">
              {chainStatus.valid ? t('auditor.chainValid') : t('auditor.chainBroken')}
            </span>
            <span className="sb-text">{t('auditor.events', { count: chainStatus.checked })}</span>
            {!chainStatus.valid && chainStatus.first_broken_seq != null && (
              <span className="sb-ref">
                {t('auditor.firstBroken')}:{' '}
                <code className="font-forensic">#{chainStatus.first_broken_seq}</code>
                <CopyButton value={String(chainStatus.first_broken_seq)} />
              </span>
            )}
            <span className="sb-next">
              <strong>{t('auditor.nextStep')}:</strong>{' '}
              {chainStatus.valid ? t('auditor.chainNextValid') : t('auditor.chainNextBroken')}
            </span>
          </div>
        </div>
      )}

      {anchor.data && (
        <Card className="pad spread text-xs">
          <time className="font-forensic">{anchor.data.anchor_date}</time>
          <code className="font-forensic">{anchor.data.root_hash}</code>
        </Card>
      )}

      {/* Evidence Integrity Verification Card */}
      <Card className="pad space-y-3">
        <h2>{t('auditor.evidenceVerifyTitle')}</h2>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            className="font-forensic"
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
          <div className={`status-block ${evidenceResult.valid ? 'low' : 'critical'}`}>
            {evidenceResult.valid ? (
              <ShieldCheck size={18} className="sb-icon" />
            ) : (
              <ShieldAlert size={18} className="sb-icon" />
            )}
            <div className="sb-body">
              <span className="sb-title font-forensic">
                {evidenceResult.valid ? t('auditor.evidenceValid') : t('auditor.evidenceTampered')} ·{' '}
                {t('auditor.artefactsChecked', { count: evidenceResult.artefacts_checked })}
              </span>
              <span className="sb-ref">
                {t('auditor.capture')}:{' '}
                <code className="font-forensic">{evidenceResult.capture_id}</code>
                <CopyButton value={evidenceResult.capture_id} />
              </span>
              <span className="sb-next">
                <strong>{t('auditor.nextStep')}:</strong>{' '}
                {evidenceResult.valid
                  ? t('auditor.evidenceNextValid')
                  : t('auditor.evidenceNextTampered')}
              </span>
            </div>
          </div>
        )}
      </Card>

      {/* Immutable Audit Ledger */}
      <Card className="table-pin overflow-hidden">
        <div className="head space-y-3">
          <div className="filter-summary">
            <div className="actions">
              <label className="field">
                <span>{t('desk.from')}</span>
                <input type="date" value={date} onChange={(e) => setDate(e.target.value)} />
              </label>
              <label className="field">
                <span>{t('desk.type')}</span>
                <select value={action} onChange={(e) => setAction(e.target.value)}>
                  <option value="">{t('desk.all')}</option>
                  {Array.from(new Set(logs.map((l) => l.action))).map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </label>
              <Button
                size="sm"
                variant="outline"
                disabled={!auditChips.length}
                onClick={resetFilters}
              >
                {t('desk.reset')}
              </Button>
            </div>
            <span className="result-count" aria-live="polite">
              <b>{filtered.length}</b> / {logs.length}
            </span>
          </div>
          <Input
            maxLength={256}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('auditor.searchPlaceholder')}
          />
          {auditChips.length > 0 && (
            <div className="active-filters">
              <span className="micro-label">{t('queue.activeFilters')}</span>
              {auditChips.map((c) => (
                <span key={c.key} className="filter-chip">
                  {c.name}: <span className="fc-val">{c.value}</span>
                  <button
                    type="button"
                    aria-label={t('queue.clearFilter', { name: c.name })}
                    onClick={c.clear}
                  >
                    <X size={11} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
        {filtered.length ? (
          <div className="scroll max-h-[620px]">
            <table className="min-w-[760px]">
              <thead className="sticky top-0 z-10">
                <tr>
                  <th className="col-pin-left">{t('auditor.colSeq')}</th>
                  <th>{t('auditor.colTimestamp')}</th>
                  <th>{t('auditor.colActor')}</th>
                  <th>{t('auditor.colAction')}</th>
                  <th>{t('auditor.colObject')}</th>
                  <th>{t('auditor.colHash')}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev) => (
                  <tr key={ev.id}>
                    <td className="col-pin-left font-forensic">
                      <span
                        className="cell-ellipsis"
                        style={{ maxWidth: 96 }}
                        title={String(ev.seq_no ?? ev.id)}
                      >
                        #{ev.seq_no ?? ev.id}
                      </span>
                    </td>
                    <td className="cell-nowrap font-forensic text-[var(--slate)]">{ev.ts}</td>
                    <td className="cell-nowrap font-forensic">{ev.actor}</td>
                    <td>
                      <Badge className="font-forensic">{ev.action}</Badge>
                    </td>
                    <td>
                      <Truncate
                        copy
                        value={ev.object_ref}
                        className="font-forensic text-[var(--navy)]"
                      />
                    </td>
                    <td>
                      <span className="cell-copy">
                        <span className="pill low font-forensic">{shortHash(ev.hash, 16)}</span>
                        <CopyButton value={ev.hash} />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty">{t('common.empty')}</div>
        )}
      </Card>
    </div>
  );
}
