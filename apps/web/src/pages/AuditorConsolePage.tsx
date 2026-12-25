import { request, traceApi } from '@/api/client';
import { idSchema } from '@/lib/validation';
import { demo } from '@/lib/mode';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { CheckCircle2, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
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
          className={chainStatus.valid ? 'message low' : 'message critical'}
        >
          {chainStatus.valid ? <CheckCircle2 size={15} /> : <ShieldAlert size={15} />}
          <span>
            {chainStatus.valid ? t('auditor.chainValid') : t('auditor.chainBroken')} (
            <span className="font-forensic">{chainStatus.checked}</span>){' '}
            {chainStatus.first_broken_seq != null && (
              <code className="font-forensic">#{chainStatus.first_broken_seq}</code>
            )}
          </span>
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
          <div className={`message ${evidenceResult.valid ? 'low' : 'critical'}`}>
            <span className="font-forensic">
              Capture {evidenceResult.capture_id}: {evidenceResult.valid ? 'VALID' : 'TAMPERED'} (
              {evidenceResult.artefacts_checked} artefacts)
            </span>
          </div>
        )}
      </Card>

      {/* Immutable Audit Ledger */}
      <Card className="overflow-hidden">
        <div className="head space-y-3">
          <div className="actions justify-between">
            <div className="actions">
              <input
                aria-label={t('desk.from')}
                type="date"
                value={date}
                onChange={(e) => setDate(e.target.value)}
              />
              <select
                value={action}
                aria-label={t('desk.type')}
                onChange={(e) => setAction(e.target.value)}
              >
                <option value="">{t('desk.all')}</option>
                {Array.from(new Set(logs.map((l) => l.action))).map((a) => (
                  <option key={a}>{a}</option>
                ))}
              </select>
              <Button
                size="sm"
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
            <span className="font-forensic pill">{filtered.length}</span>
          </div>
          <Input
            maxLength={256}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('auditor.searchPlaceholder')}
          />
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Object</th>
                <th>Hash</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((ev) => (
                <tr key={ev.id}>
                  <td className="font-forensic">{ev.id}</td>
                  <td className="font-forensic text-[var(--slate)]">{ev.ts}</td>
                  <td className="font-forensic">{ev.actor}</td>
                  <td>
                    <Badge className="font-forensic">{ev.action}</Badge>
                  </td>
                  <td className="font-forensic text-[var(--navy)]">{ev.object_ref}</td>
                  <td>
                    <span className="pill low font-forensic">{shortHash(ev.hash, 16)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
