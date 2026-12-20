import { useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Eye, FileCheck2, GitBranch, Hash, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { traceApi } from '@/api/client';
import {
  FRD_FRAUD_CATEGORIES,
  getRiskBadgeClass,
  type VerificationStatus,
} from '@/api/types';
import { useAuth } from '@/auth/auth';
import { hasPermission } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';
import { shortHash } from '@/lib/utils';

export function IndicatorWorkbenchPage() {
  const { indicatorId = 'ind-apex-a' } = useParams();
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const [showOverlays, setShowOverlays] = useState(true);
  const [decision, setDecision] = useState<VerificationStatus>('confirmed');
  const [category, setCategory] = useState<string>('investment_trading_scam');
  const [remarks, setRemarks] = useState('');
  const [confirmedFlags, setConfirmedFlags] = useState<string[]>(['P01', 'P04', 'P11', 'D01', 'C01', 'C02']);
  const [rejectedFlags, setRejectedFlags] = useState<string[]>([]);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [selectedEvidenceHash, setSelectedEvidenceHash] = useState<string | null>(null);

  const { data: rec } = useQuery({
    queryKey: ['indicator', indicatorId],
    queryFn: () => traceApi.getIndicator(indicatorId, user?.accessToken),
  });

  const { data: explain } = useQuery({
    queryKey: ['explain', rec?.assessment_id ?? indicatorId],
    queryFn: () => traceApi.getExplainFlags(rec?.assessment_id ?? indicatorId, user?.accessToken),
    enabled: Boolean(rec),
  });

  const { data: timeline = [] } = useQuery({
    queryKey: ['timeline', indicatorId],
    queryFn: () => traceApi.getTimeline(indicatorId, user?.accessToken),
  });

  useEffect(() => {
    if (rec?.website_type_verified || rec?.website_type_ai) {
      setCategory(rec.website_type_verified || rec.website_type_ai || 'other_cyber_fraud');
    }
  }, [rec]);

  const canVerify = hasPermission(user, 'assessment:verify');

  const verifyMutation = useMutation({
    mutationFn: () =>
      traceApi.submitVerification(
        {
          indicator_id: indicatorId,
          assessment_id: rec?.assessment_id ?? `ass-${indicatorId}`,
          decision,
          final_category: category,
          confirmed_flags: confirmedFlags,
          rejected_flags: rejectedFlags,
          remarks,
          actor: user?.id ?? 'usr-supervisor-01',
        },
        user?.accessToken,
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['indicator', indicatorId] });
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      setSavedBanner(t('workbench.verifiedSaved'));
    },
  });

  const toggleFlag = (flagId: string, state: 'confirm' | 'reject') => {
    if (state === 'confirm') {
      setConfirmedFlags((prev) => Array.from(new Set([...prev, flagId])));
      setRejectedFlags((prev) => prev.filter((id) => id !== flagId));
    } else {
      setRejectedFlags((prev) => Array.from(new Set([...prev, flagId])));
      setConfirmedFlags((prev) => prev.filter((id) => id !== flagId));
    }
  };

  if (!rec) {
    return <div className="text-sm text-slate-400">{t('common.loading')}</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold text-slate-100">{t('workbench.title')}</h1>
            <Badge className={getRiskBadgeClass(rec.risk_level)}>
              {rec.red_flag_percentage}% • {rec.risk_level}
            </Badge>
            <Badge>{rec.human_verification_status}</Badge>
          </div>
          <p className="mt-1 trace-mono text-xs text-sky-300">{rec.url}</p>
        </div>
        <div className="flex items-center gap-2">
          <Link to={`/graph?indicator=${rec.indicator_id}`}>
            <Button variant="outline" size="sm">
              <GitBranch className="h-3.5 w-3.5" />
              {t('workbench.openGraph')}
            </Button>
          </Link>
          <Link to={`/notices?indicator=${rec.indicator_id}`}>
            <Button variant="default" size="sm" data-testid="workbench-draft-notice-link">
              <FileCheck2 className="h-3.5 w-3.5" />
              {t('workbench.draftNotice')}
            </Button>
          </Link>
        </div>
      </div>

      {savedBanner && (
        <div
          data-testid="verification-saved-banner"
          className="flex items-center gap-2 rounded border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs text-emerald-200"
        >
          <ShieldCheck className="h-4 w-4" />
          {savedBanner}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Tabs.Root defaultValue="evidence">
            <Tabs.List className="mb-4 flex gap-1 rounded-lg border border-trace-border bg-trace-surface p-1">
              <Tabs.Trigger
                value="evidence"
                className="flex-1 rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
              >
                {t('workbench.tabEvidence')}
              </Tabs.Trigger>
              <Tabs.Trigger
                value="explain"
                className="flex-1 rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
              >
                {t('workbench.tabExplain')}
              </Tabs.Trigger>
              <Tabs.Trigger
                value="timeline"
                className="flex-1 rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
              >
                {t('workbench.tabTimeline')}
              </Tabs.Trigger>
            </Tabs.List>

            <Tabs.Content value="evidence" className="space-y-4">
              <Card className="p-4">
                <div className="mb-3 flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-100">
                    {t('workbench.desktopView')} &amp; {t('workbench.mobileView')}
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setShowOverlays((v) => !v)}
                  >
                    <Eye className="h-3.5 w-3.5" />
                    {t('workbench.showOverlays')}
                  </Button>
                </div>
                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <div className="relative rounded border border-trace-border bg-trace-bg p-3 md:col-span-2">
                    <div className="mb-2 text-[11px] uppercase text-slate-400">
                      {t('workbench.desktopView')} (1440×900)
                    </div>
                    <div className="relative flex h-56 flex-col justify-between rounded border border-slate-700 bg-slate-900 p-4">
                      <div>
                        <div className="text-sm font-bold text-slate-100">{rec.domain}</div>
                        <div className="mt-1 text-xs text-slate-400">
                          Guaranteed 400% return in 7 days — Deposit via UPI / TRC20
                        </div>
                      </div>
                      {showOverlays && (
                        <>
                          <div className="rounded border-2 border-amber-400/80 bg-amber-500/15 px-2 py-1 text-[11px] text-amber-200">
                            QR Overlay: upi://pay?pa={rec.suspicious_payment_indicators[0] || 'apexpay@okaxis'}
                          </div>
                          <div className="rounded border-2 border-sky-400/80 bg-sky-500/15 px-2 py-1 text-[11px] text-sky-200">
                            OCR (EN+TA): Account / IFSC &amp; Gateway detected
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg p-3">
                    <div className="mb-2 text-[11px] uppercase text-slate-400">
                      {t('workbench.mobileView')} (390×844)
                    </div>
                    <div className="flex h-56 flex-col justify-between rounded border border-slate-700 bg-slate-900 p-3 text-xs">
                      <div className="font-semibold text-slate-100">IN Mobile UA</div>
                      <div className="rounded border border-red-500/50 bg-red-500/10 p-2 text-[11px] text-red-200">
                        Cloak check: Payment CTA visible
                      </div>
                      <div className="text-[10px] text-slate-400">
                        Artefacts: {rec.evidence_artefact_count} hashed PNG/WARC/HAR
                      </div>
                    </div>
                  </div>
                </div>
              </Card>

              <Card className="p-4">
                <h3 className="mb-2 text-sm font-semibold text-slate-100">
                  {t('workbench.redirectChain')}
                </h3>
                <div className="space-y-1.5 trace-mono text-xs text-slate-300">
                  <div className="rounded border border-trace-border bg-trace-bg px-3 py-1.5">
                    1. GET {rec.url} → <span className="text-amber-300">302 Found</span>
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg px-3 py-1.5">
                    2. GET {rec.final_url} → <span className="text-emerald-300">200 OK</span> (IP:{' '}
                    {rec.hosting_ips.join(', ')})
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg px-3 py-1.5">
                    Guardrail: <span className="text-emerald-300">0 outbound POST/PUT allowed</span>
                  </div>
                </div>
              </Card>
            </Tabs.Content>

            <Tabs.Content value="explain" className="space-y-4">
              <Card className="p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">
                    {t('workbench.paymentRiskTable')}
                  </h3>
                  <Badge>
                    {t('workbench.ruleVersion')}: {explain?.ruleset_version ?? 'tn-ccw-default-v1'}
                  </Badge>
                </div>
                <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                  <div className="rounded border border-trace-border bg-trace-bg p-3">
                    <div className="text-slate-400">{t('workbench.paymentModes')}</div>
                    <div className="mt-1 font-medium text-slate-100">
                      {rec.payment_modes.join(', ') || '—'}
                    </div>
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg p-3">
                    <div className="text-slate-400">{t('workbench.gateways')}</div>
                    <div className="mt-1 font-medium text-slate-100">
                      {rec.payment_gateway.join(', ') || 'None'}
                    </div>
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg p-3">
                    <div className="text-slate-400">{t('workbench.paymentRiskPct')}</div>
                    <div className="mt-1 text-base font-bold text-orange-300">
                      {rec.payment_risk_percentage}%
                    </div>
                  </div>
                  <div className="rounded border border-trace-border bg-trace-bg p-3">
                    <div className="text-slate-400">{t('workbench.overallRiskPct')}</div>
                    <div className="mt-1 text-base font-bold text-red-300">
                      {rec.red_flag_percentage}%
                    </div>
                  </div>
                </div>
              </Card>

              <Card className="p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-100">
                  {t('workbench.redFlags')}
                </h3>
                <div className="space-y-2">
                  {(explain?.flags ?? []).map((fl) => {
                    const isRejected = rejectedFlags.includes(fl.id);
                    const isConfirmed = confirmedFlags.includes(fl.id);
                    return (
                      <div
                        key={fl.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-trace-border bg-trace-bg p-3 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <Badge className="bg-red-500/20 text-red-300 border-red-500/40">
                              {fl.id}
                            </Badge>
                            <span className="font-medium text-slate-100">{fl.description}</span>
                            <span className="text-slate-400">(w={fl.weight})</span>
                          </div>
                          {fl.evidence_id && (
                            <button
                              type="button"
                              onClick={() => setSelectedEvidenceHash(fl.evidence_id ?? null)}
                              className="mt-1 inline-flex items-center gap-1 trace-mono text-[11px] text-sky-400 hover:underline"
                            >
                              <Hash className="h-3 w-3" />
                              SHA-256: {shortHash(fl.evidence_id, 18)}
                            </button>
                          )}
                        </div>
                        <div className="flex items-center gap-1">
                          <Button
                            size="sm"
                            variant={isConfirmed ? 'success' : 'outline'}
                            disabled={!canVerify}
                            onClick={() => toggleFlag(fl.id, 'confirm')}
                          >
                            <Check className="h-3 w-3" />
                          </Button>
                          <Button
                            size="sm"
                            variant={isRejected ? 'danger' : 'outline'}
                            disabled={!canVerify}
                            onClick={() => toggleFlag(fl.id, 'reject')}
                          >
                            <X className="h-3 w-3" />
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
                {selectedEvidenceHash && (
                  <div className="mt-3 rounded border border-sky-500/30 bg-sky-500/10 p-2 trace-mono text-[11px] text-sky-200">
                    Evidence Citation Verified: {selectedEvidenceHash}
                  </div>
                )}
              </Card>
            </Tabs.Content>

            <Tabs.Content value="timeline">
              <Card className="p-4">
                <div className="space-y-2.5">
                  {timeline.map((ev, idx) => (
                    <div
                      key={idx}
                      className="rounded border border-trace-border bg-trace-bg p-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <Badge>{String(ev.kind)}</Badge>
                        <span className="trace-mono text-slate-400">{String(ev.ts)}</span>
                      </div>
                      <pre className="mt-2 overflow-x-auto trace-mono text-[11px] text-slate-300">
                        {JSON.stringify(ev, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              </Card>
            </Tabs.Content>
          </Tabs.Root>
        </div>

        <div className="space-y-4">
          <Card className="p-5">
            <h2 className="mb-4 text-sm font-semibold text-slate-100">
              {t('workbench.verifyPanel')}
            </h2>

            <div className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-400">{t('workbench.decision')}</label>
                <select
                  value={decision}
                  disabled={!canVerify}
                  data-testid="verify-decision-select"
                  onChange={(e) => setDecision(e.target.value as VerificationStatus)}
                  className="h-9 w-full rounded-md border border-trace-border bg-trace-bg px-3 text-xs text-slate-100"
                >
                  <option value="pending">pending</option>
                  <option value="confirmed">confirmed</option>
                  <option value="rejected">rejected</option>
                  <option value="requires_further_examination">requires_further_examination</option>
                  <option value="benign_false_positive">benign_false_positive</option>
                </select>
              </div>

              <div>
                <label className="mb-1 block text-slate-400">{t('workbench.category')}</label>
                <select
                  value={category}
                  disabled={!canVerify}
                  onChange={(e) => setCategory(e.target.value)}
                  className="h-9 w-full rounded-md border border-trace-border bg-trace-bg px-3 text-xs text-slate-100"
                >
                  {FRD_FRAUD_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1 block text-slate-400">{t('workbench.remarks')}</label>
                <Textarea
                  value={remarks}
                  disabled={!canVerify}
                  data-testid="verify-remarks-input"
                  onChange={(e) => setRemarks(e.target.value)}
                  placeholder="Evidence-backed verification notes..."
                />
              </div>

              <Button
                className="w-full"
                variant="success"
                data-testid="submit-verification-btn"
                disabled={!canVerify || verifyMutation.isPending}
                onClick={() => verifyMutation.mutate()}
              >
                <ShieldCheck className="h-4 w-4" />
                {t('workbench.submitVerify')}
              </Button>
            </div>
          </Card>

          <Card className="p-5">
            <h3 className="mb-2 text-sm font-semibold text-slate-100">
              {t('workbench.linkedComplaints')}
            </h3>
            <ul className="space-y-1.5 trace-mono text-xs text-slate-300">
              {rec.complaint_ids.map((cid) => (
                <li key={cid} className="rounded border border-trace-border bg-trace-bg px-2.5 py-1.5">
                  {cid} • Victim PII: ********
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </div>
  );
}
