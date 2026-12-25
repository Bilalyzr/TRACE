import { EvidenceViewer } from '@/components/EvidenceViewer';
import { Meter, State } from '@/components/Shared';
import { jsonFile } from '@/lib/download';
import { demo } from '@/lib/mode';
import { noteSchema } from '@/lib/validation';
import { useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Lock, ShieldAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { request, traceApi } from '@/api/client';
import { FRD_FRAUD_CATEGORIES, getRiskBadgeClass, type VerificationStatus } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { hasPermission } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';
import { defang, shortHash } from '@/lib/utils';

export function IndicatorWorkbenchPage() {
  const { indicatorId = 'ind-apex-a' } = useParams();
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState('evidence');
  const [citation, setCitation] = useState<string>();
  const collect = useMutation({
    mutationFn: () =>
      request('/v1/indicators/' + indicatorId + '/recollect', user!.accessToken, 'POST'),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['timeline', indicatorId] }),
  });
  const [decision, setDecision] = useState<VerificationStatus>('confirmed');
  const [category, setCategory] = useState<string>('investment_trading_scam');
  const [remarks, setRemarks] = useState('');
  const [confirmedFlags, setConfirmedFlags] = useState<string[]>([]);
  const [rejectedFlags, setRejectedFlags] = useState<string[]>([]);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);

  const { data: rec, error } = useQuery({
    queryKey: ['indicator', indicatorId],
    queryFn: () => traceApi.getIndicator(indicatorId, user?.accessToken),
  });

  const { data: explain } = useQuery({
    queryKey: ['explain', rec?.assessment_id ?? indicatorId],
    queryFn: () => traceApi.getExplainFlags(rec?.assessment_id ?? indicatorId, user?.accessToken),
    enabled: Boolean(rec?.assessment_id),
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
          assessment_id: rec!.assessment_id!,
          decision,
          final_category: category,
          confirmed_flags: confirmedFlags,
          rejected_flags: rejectedFlags,
          remarks: noteSchema.parse(remarks),
          actor: user?.id ?? 'usr-supervisor-01',
        },
        user?.accessToken,
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['indicator', indicatorId] });
      for (const k of ['pending-notices', 'indicator', 'preflight', 'indicators'])
        void queryClient.invalidateQueries({ queryKey: [k] });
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

  if (!rec) return <State error={error} loading={!error} />;
  const flags = explain?.flags ?? [];
  const triggeredFlags = flags.filter((f) => f.triggered);
  const baselineFlags = flags.filter((f) => f.applicable && !f.triggered);

  const info = [
    ['workbench.paymentModes', rec.payment_modes],
    ['workbench.gateways', rec.payment_gateway_names ?? rec.payment_gateway],
    ['UPI / VPA', rec.suspicious_payment_indicators],
    ['workbench.redFlags', rec.payment_red_flags],
  ] as const;

  return (
    <div className="space-y-4">
      {/* Forensic Specimen Header */}
      <div className="spread border-b border-[var(--line)] pb-3">
        <div className="space-y-1">
          <div className="micro-label">{t('workbench.title')}</div>
          <h1 className="font-forensic break-all text-lg font-semibold text-[var(--ink)]">
            {defang(rec.url)}
          </h1>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <Badge className={`font-forensic ${getRiskBadgeClass(rec.risk_level)}`}>
              {rec.red_flag_percentage}% · {t('desk.' + rec.risk_level)}
            </Badge>
            <Badge className={rec.human_verification_status}>
              {t('desk.' + rec.human_verification_status)}
            </Badge>
            {rec.cluster_id && (
              <span className="pill font-forensic">
                {t('graph.clusterLabel')}: {rec.cluster_id}
              </span>
            )}
          </div>
        </div>
        <div className="actions">
          {!demo && hasPermission(user, 'ingest:write') && (
            <Button variant="outline" size="sm" disabled={collect.isPending} onClick={() => collect.mutate()}>
              {collect.isSuccess ? t('desk.submitted') : t('desk.recollect')}
            </Button>
          )}
          {hasPermission(user, 'export:read') && (
            <Button variant="outline" size="sm" onClick={() => jsonFile(rec, 'FRD-C')}>
              {t('desk.export')} FRD-C
            </Button>
          )}
          <Link className="btn outline" to="/graph" state={{ indicator: indicatorId }}>
            {t('workbench.openGraph')}
          </Link>
          {hasPermission(user, 'action:draft') && (
            <Link
              className="btn"
              data-testid="workbench-draft-notice-link"
              to="/notices"
              state={{ indicator: indicatorId }}
            >
              {t('workbench.draftNotice')}
            </Link>
          )}
        </div>
      </div>

      {savedBanner && (
        <div data-testid="verification-saved-banner" role="status" className="message safe">
          {savedBanner}
        </div>
      )}
      {rec.is_whitelisted && (
        <div className="message hold">
          <ShieldAlert size={15} />
          {t('queue.whitelistBanner')}
        </div>
      )}

      {/* Flagship 65 / 35 Split */}
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        {/* Left 65% Primary Dossier */}
        <Tabs.Root value={tab} onValueChange={setTab} className="space-y-4 xl:col-span-8">
          <Tabs.List>
            {['tabEvidence', 'paymentRiskTable', 'linkedComplaints', 'tabTimeline'].map((k, i) => (
              <Tabs.Trigger
                key={k}
                value={['evidence', 'payment', 'complaints', 'timeline'][i]}
              >
                {t('workbench.' + k)}
              </Tabs.Trigger>
            ))}
          </Tabs.List>

          <Tabs.Content value="evidence" className="space-y-4">
            <Card className="pad space-y-3">
              <div className="spread">
                <h2>{t('workbench.tabEvidence')}</h2>
                <Badge className="font-forensic">
                  {rec.evidence_artefact_count} · {rec.captured_at?.slice(0, 16) ?? '—'}
                </Badge>
              </div>
              {!demo ? (
                <EvidenceViewer
                  key={indicatorId + ':' + (citation ?? '')}
                  timeline={timeline}
                  citation={citation}
                />
              ) : (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-4">
                    <div className="micro-label mb-2">{t('workbench.desktopView')}</div>
                    <div className="dots flex min-h-[160px] flex-col items-center justify-center p-4 text-center">
                      <code className="font-forensic text-xs">{defang(rec.url)}</code>
                      <span className="meta mt-2">{t('desk.unavailable')}</span>
                    </div>
                  </div>
                  <div className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-4">
                    <div className="micro-label mb-2">{t('workbench.mobileView')}</div>
                    <div className="dots flex min-h-[160px] flex-col items-center justify-center p-4 text-center">
                      <code className="font-forensic text-xs">{defang(rec.final_url)}</code>
                      <span className="meta mt-2">{t('desk.unavailable')}</span>
                    </div>
                  </div>
                </div>
              )}
            </Card>

            <Card className="pad space-y-3">
              <h2>{t('workbench.redirectChain')}</h2>
              <div className="grid grid-cols-1 gap-2 rounded-md border border-[var(--line)] bg-[var(--stone)] p-3 text-xs sm:grid-cols-2">
                <div>
                  <span className="micro-label">Redirect Hop</span>
                  <div className="font-forensic mt-1 text-[var(--ink)]">
                    {defang(rec.url)} → {defang(rec.final_url)}
                  </div>
                </div>
                <div>
                  <span className="micro-label">Hosting IPs / WHOIS / Threat Intel</span>
                  <div className="font-forensic mt-1 text-[var(--ink)]">
                    {rec.hosting_ips.join(', ') || '—'}
                  </div>
                  <div className="font-forensic mt-0.5 text-[11px] text-[var(--slate)]">
                    WHOIS: {rec.domain_created_at?.slice(0, 10) ?? '—'} ·{' '}
                    {rec.blacklist_source ?? '—'} ({rec.blacklist_status})
                  </div>
                </div>
              </div>
            </Card>
          </Tabs.Content>

          <Tabs.Content value="payment">
            <Card className="overflow-hidden">
              <div className="head spread">
                <h2>{t('workbench.paymentRiskTable')}</h2>
                <span className="font-forensic pill">
                  {t('workbench.paymentRiskPct')}: {rec.payment_risk_percentage}%
                </span>
              </div>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t('desk.field')}</th>
                      <th>{t('workbench.rawExtracted')}</th>
                      <th>{t('desk.status')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {info.map(([k, raw]) => {
                      // Defensive: the live API may return a scalar where demo sent an
                      // array — normalise so a shape mismatch can never blank the page.
                      const values = Array.isArray(raw) ? raw : raw == null ? [] : [String(raw)];
                      return (
                        <tr key={k}>
                          <td className="font-medium">{k.startsWith('workbench') ? t(k) : k}</td>
                          <td className="font-forensic">{values.map(defang).join(', ') || '—'}</td>
                          <td>
                            <span className="font-forensic pill">
                              {values.length ? values.length : '0'}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                    {Array.from({ length: 16 }, (_, i) => 'P' + String(i + 1).padStart(2, '0')).map(
                      (id) => {
                        const hit = rec.payment_red_flags.includes(id);
                        return (
                          <tr key={id}>
                            <td className="font-forensic font-semibold">{id}</td>
                            <td>{flags.find((f) => f.id === id)?.description ?? '—'}</td>
                            <td>
                              {hit ? (
                                <span className="pill critical">✓</span>
                              ) : (
                                <span className="meta">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      },
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
          </Tabs.Content>

          <Tabs.Content value="complaints">
            <Card className="pad space-y-3">
              <div className="spread">
                <h2>{t('workbench.linkedComplaints')}</h2>
                <span className="pill hold">
                  <Lock size={11} />
                  {t('desk.masked')}
                </span>
              </div>
              <div className="divide-y divide-[var(--line)] rounded-md border border-[var(--line)]">
                {rec.complaint_ids.map((id) => (
                  <div key={id} className="spread px-3.5 py-2.5 text-xs">
                    <code className="font-forensic font-medium text-[var(--ink)]">{id}</code>
                    <span className="font-forensic text-[var(--muted)]">
                      VICTIM PII: ••••••••••
                    </span>
                  </div>
                ))}
              </div>
            </Card>
          </Tabs.Content>

          <Tabs.Content value="timeline">
            <Card className="pad space-y-3">
              <h2>{t('workbench.tabTimeline')}</h2>
              <div className="space-y-1">
                {timeline.map((e, i) => (
                  <article className="event" key={i}>
                    <time className="font-forensic text-[11px] text-[var(--muted)]">
                      {String(e.ts)}
                    </time>
                    <h3 className="mt-0.5 text-xs font-semibold text-[var(--ink)]">
                      {String(e.kind)} · {defang(String(e.title ?? e.type ?? e.final_url ?? ''))}
                    </h3>
                    <small className="font-forensic">{String(e.source ?? e.http_status ?? '')}</small>
                    {!demo && typeof e.capture_id === 'string' && (
                      <div className="mt-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setCitation(String(e.capture_id));
                            setTab('evidence');
                          }}
                        >
                          {t('workbench.tabEvidence')}
                        </Button>
                      </div>
                    )}
                  </article>
                ))}
              </div>
              <State empty={!timeline.length} />
            </Card>
          </Tabs.Content>
        </Tabs.Root>

        {/* Right 35% Sticky Explainability & Decision Rail */}
        <aside className="stickyRail space-y-4 xl:col-span-4">
          <Card className="pad space-y-4">
            <div className="spread">
              <span className="micro-label">{t('workbench.tabExplain')}</span>
              <span className="font-forensic text-[11px] text-[var(--slate)]">
                {t('workbench.ruleVersion')}: {explain?.ruleset_version ?? '—'}
              </span>
            </div>

            <Meter label={t('workbench.paymentRiskPct')} value={rec.payment_risk_percentage} />
            <Meter
              label={t('workbench.overallRiskPct')}
              value={rec.red_flag_percentage}
              tone={rec.risk_level}
            />

            {!!explain?.overrides_applied?.length && (
              <div className="message high">
                {t('desk.override')} · {explain.overrides_applied.length}
              </div>
            )}
            {explain?.notice_blocked && (
              <div className="message hold">{t('queue.whitelistBanner')}</div>
            )}
          </Card>

          <Card className="pad space-y-3">
            <div className="spread">
              <h2>{t('workbench.redFlags')}</h2>
              <span className="font-forensic pill">
                {triggeredFlags.length} / {flags.length}
              </span>
            </div>

            <div className="divide-y divide-[var(--line)]">
              {triggeredFlags.map((f) => (
                <div key={f.id} className="space-y-1.5 py-2.5 first:pt-0 last:pb-0">
                  <div className="spread">
                    <code className="font-forensic font-semibold text-[var(--navy)]">
                      {f.id} · +{f.weight}
                    </code>
                    <div className="segment">
                      {(['confirm', 'reject'] as const).map((choice) => (
                        <button
                          type="button"
                          key={choice}
                          aria-label={
                            t(choice === 'confirm' ? 'graph.approve' : 'graph.reject') + ' ' + f.id
                          }
                          disabled={!canVerify}
                          aria-pressed={(choice === 'confirm' ? confirmedFlags : rejectedFlags).includes(
                            f.id,
                          )}
                          onClick={() => toggleFlag(f.id, choice)}
                        >
                          {choice === 'confirm' ? <Check size={13} /> : <X size={13} />}
                        </button>
                      ))}
                    </div>
                  </div>
                  <p className="text-xs text-[var(--slate)]">{f.description}</p>
                  {f.evidence_id && (
                    <button
                      type="button"
                      className="textlink font-forensic text-[11px]"
                      data-testid={'flag-citation-' + f.id}
                      onClick={() => {
                        setCitation(f.evidence_id!);
                        setTab('evidence');
                      }}
                    >
                      SHA: {shortHash(f.evidence_id, 18)}
                    </button>
                  )}
                </div>
              ))}
            </div>

            {!!baselineFlags.length && (
              <details className="border-t border-[var(--line)] pt-2">
                <summary className="cursor-pointer text-xs font-medium text-[var(--slate)]">
                  {t('workbench.applicableFlags')} ({baselineFlags.length})
                </summary>
                <div className="mt-2 space-y-1.5">
                  {baselineFlags.map((f) => (
                    <div key={f.id} className="flex items-baseline justify-between gap-2 text-xs">
                      <span className="text-[var(--slate)]">{f.description}</span>
                      <code className="font-forensic shrink-0 text-[var(--muted)]">
                        {f.id} · {f.weight}
                      </code>
                    </div>
                  ))}
                </div>
              </details>
            )}
          </Card>

          <Card className="pad space-y-3">
            <div className="spread">
              <h2>{t('workbench.verifyPanel')}</h2>
              <span className="font-forensic pill info">
                AI · {Math.round(rec.ai_confidence * 100)}%
              </span>
            </div>
            <div className="rounded border border-[var(--line)] bg-[var(--stone)] px-2.5 py-1.5 text-xs">
              <span className="text-[var(--slate)]">AI:</span>{' '}
              <span className="font-forensic font-medium">{rec.website_type_ai ?? '—'}</span>
            </div>

            {!canVerify && (
              <div className="message info text-xs">{t('workbench.readOnlyNotice')}</div>
            )}

            <label>
              {t('workbench.category')}
              <select
                className="w-full"
                disabled={!canVerify}
                value={category}
                onChange={(e) => setCategory(e.target.value)}
              >
                {FRD_FRAUD_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c.replaceAll('_', ' ')}
                  </option>
                ))}
              </select>
            </label>

            <label>
              {t('workbench.decision')}
              <select
                className="w-full"
                data-testid="verify-decision-select"
                disabled={!canVerify}
                value={decision}
                onChange={(e) => setDecision(e.target.value as VerificationStatus)}
              >
                {['confirmed', 'rejected', 'requires_further_examination', 'benign_false_positive'].map(
                  (k) => (
                    <option key={k} value={k}>
                      {t('desk.' + k)}
                    </option>
                  ),
                )}
              </select>
            </label>

            <label>
              {t('workbench.remarks')}
              <Textarea
                maxLength={2000}
                disabled={!canVerify}
                data-testid="verify-remarks-input"
                value={remarks}
                onChange={(e) => setRemarks(e.target.value)}
              />
            </label>

            <Button
              className="w-full"
              data-testid="submit-verification-btn"
              disabled={
                !canVerify ||
                !rec.assessment_id ||
                verifyMutation.isPending ||
                !FRD_FRAUD_CATEGORIES.includes(category)
              }
              onClick={() => verifyMutation.mutate()}
            >
              {t('workbench.submitVerify')}
            </Button>
            <State error={verifyMutation.error} />
          </Card>
        </aside>
      </div>
    </div>
  );
}
