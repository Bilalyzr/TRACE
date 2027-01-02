import { SectionC } from '@/components/SectionC';
import { EvidenceViewer } from '@/components/EvidenceViewer';
import { WorkflowProgress } from '@/components/WorkflowProgress';
import { Meter, State } from '@/components/Shared';
import { jsonFile } from '@/lib/download';
import { demo } from '@/lib/mode';
import { noteSchema } from '@/lib/validation';
import { useEffect, useMemo, useState } from 'react';
import { ReviewHistory, needsSource } from '@/components/ReviewHistory';
import * as Tabs from '@radix-ui/react-tabs';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Lock, ShieldAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { request, traceApi } from '@/api/client';
import {
  ALL_CLASSIFICATION_CATEGORIES,
  getRiskBadgeClass,
  type VerificationStatus,
} from '@/api/types';
import { useAuth } from '@/auth/auth';
import { hasPermission } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';
import { defang, shortHash } from '@/lib/utils';

export function IndicatorWorkbenchPage() {
  const { indicatorId = 'ind-apex-a' } = useParams();
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState('evidence');
  const [citation, setCitation] = useState<string>();
  const [recollectJob, setRecollectJob] = useState<string | null>(null);
  const collect = useMutation({
    mutationFn: async () => {
      const resp = await request('/v1/indicators/' + indicatorId + '/recollect', user!.accessToken, 'POST');
      return (await resp.json()) as { job_id?: string };
    },
    onSuccess: (data) => {
      if (data?.job_id) setRecollectJob(data.job_id);
      void queryClient.invalidateQueries({ queryKey: ['timeline', indicatorId] });
      void queryClient.invalidateQueries({ queryKey: ['indicator', indicatorId] });
    },
  });
  const [decision, setDecision] = useState<VerificationStatus>('confirmed');
  const [category, setCategory] = useState<string>('investment_trading_scam');
  const [remarks, setRemarks] = useState('');
  const [confirmedFlags, setConfirmedFlags] = useState<string[]>([]);
  const [rejectedFlags, setRejectedFlags] = useState<string[]>([]);
  const [supportingEvidenceIds, setSupportingEvidenceIds] = useState<string[]>([]);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);

  const { data: rec, error } = useQuery({
    queryKey: ['indicator', indicatorId],
    queryFn: () => traceApi.getIndicator(indicatorId, user?.accessToken),
  });

  const categories = useMemo(
    () => [...new Set([...ALL_CLASSIFICATION_CATEGORIES, ...(rec?.review_categories ?? [])])],
    [rec?.review_categories],
  );

  const { data: explain } = useQuery({
    queryKey: ['explain', rec?.assessment_id ?? indicatorId, user?.id],
    queryFn: () => traceApi.getExplainFlags(rec?.assessment_id ?? indicatorId, user?.accessToken),
    enabled: Boolean(rec?.assessment_id),
  });

  const { data: timeline = [] } = useQuery({
    queryKey: ['timeline', indicatorId],
    queryFn: () => traceApi.getTimeline(indicatorId, user?.accessToken),
  });

  useEffect(() => {
    const rawCat =
      rec?.fraud_type_verified || rec?.fraud_type_ai || '';
    if (rawCat) {
      setCategory(
        categories.includes(rawCat) ? rawCat : 'other_cyber_fraud',
      );
    }
    setRemarks(rec?.reviewer_remarks ?? '');
  }, [rec, categories]);

  const canVerify = hasPermission(user, 'assessment:verify');
  const isTamil = i18n.language.startsWith('ta');
  useEffect(() => {
    setConfirmedFlags([]);
    setRejectedFlags([]);
    setSupportingEvidenceIds([]);
  }, [rec?.assessment_id]);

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
          supporting_evidence_ids: supportingEvidenceIds,
          remarks: noteSchema.parse(remarks),
          actor: user?.id ?? 'usr-supervisor-01',
        },
        user?.accessToken,
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['indicator', indicatorId] });
      setConfirmedFlags([]);
      setRejectedFlags([]);
      setSupportingEvidenceIds([]);
      for (const k of ['explain', 'pending-notices', 'indicator', 'preflight', 'indicators'])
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
  // Dedupe by flag id: the explain endpoint can return the same flag more than
  // once, which collides React keys and double-renders the Red Flags breakdown.
  const flags = (explain?.flags ?? []).filter(
    (f, i, arr) => arr.findIndex((g) => g.id === f.id) === i,
  );
  const triggeredFlags = flags.filter((f) => f.triggered);
  const baselineFlags = flags.filter((f) => f.applicable && !f.triggered);

  const weightedScore = explain?.weighted_score ?? rec.weighted_risk_score;
  const applicableWeight = explain?.applicable_weight_sum ?? rec.applicable_weight_sum;
  const gatewayDisplay = rec.payment_gateway_names?.length
    ? rec.payment_gateway_names
    : rec.payment_gateway;

  const paymentExplanations = rec.payment_red_flag_explanations?.length
    ? rec.payment_red_flag_explanations.map((e) => `${e.id}: ${e.description}`)
    : triggeredFlags
        .filter((f) => f.group === 'payment')
        .map((f) => `${f.id}: ${f.description}`);

  const info: Array<[string, unknown]> = [
    ['workbench.paymentModes', rec.payment_modes],
    ['workbench.paymentGatewayStatus', rec.payment_gateway],
    ['workbench.gateways', gatewayDisplay],
    ['workbench.gatewayDomain', rec.gateway_domain ?? '—'],
    ['workbench.beneficiaryInfo', rec.beneficiary_information ?? '—'],
    [
      'workbench.anonymousTransfer',
      rec.anonymous_transfer == null
        ? t('desk.insufficientEvidence')
        : rec.anonymous_transfer
          ? t('common.yes')
          : t('common.no'),
    ],
    ['workbench.suspiciousPaymentFlag', rec.suspicious_payment_indicator ?? t('desk.insufficientEvidence')],
    ['workbench.illegalGateway', rec.illegal_unauthorised_gateway ?? t('desk.insufficientEvidence')],
    ['workbench.redFlags', `${rec.payment_red_flag_count ?? rec.payment_red_flags.length}`],
    [
      'workbench.paymentRiskPct',
      rec.payment_risk_percentage != null ? `${rec.payment_risk_percentage}%` : t('desk.insufficientEvidence'),
    ],
    ['workbench.paymentExplanations', paymentExplanations.length ? paymentExplanations : '—'],
    ['workbench.paymentVerification', t('desk.' + rec.human_verification_status)],
    ['UPI / VPA / Crypto', rec.suspicious_payment_indicators],
  ];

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
              {rec.red_flag_percentage != null ? `${rec.red_flag_percentage}%` : '—'} ·{' '}
              {t('desk.' + rec.risk_level, { defaultValue: rec.risk_level })}
            </Badge>
            <Badge className={rec.human_verification_status}>
              {t('desk.' + rec.human_verification_status)}
            </Badge>
            {rec.failure_code && (
              <span className="pill high font-forensic">
                {rec.failure_code}
                {rec.failure_detail ? ` · ${rec.failure_detail}` : ''}
              </span>
            )}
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

      <SectionC record={rec} tamil={i18n.language.startsWith("ta")} />

      {savedBanner && (
        <div data-testid="verification-saved-banner" role="status" className="message safe">
          {savedBanner}
        </div>
      )}
      {!demo && recollectJob && <WorkflowProgress job={recollectJob} />}
      {rec.is_whitelisted && (
        <div className="message hold">
          <ShieldAlert size={15} />
          {t('queue.whitelistBanner')}
        </div>
      )}
      {rec.pending_reassessment && rec.review_freshness && rec.review_freshness !== 'current' && (
        <div data-testid="stale-review-banner" role="alert" className="message high">
          <ShieldAlert size={15} />
          <span>
            Review stale ({rec.review_freshness}):{' '}
            {rec.stale_reason ?? 'Newer capture recorded; reassessment required before new notices.'}
          </span>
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
                <Badge
                  data-testid="evidence-status-badge"
                  className={`font-forensic ${rec.evidence_available ? 'low' : 'high'}`}
                >
                  {rec.evidence_status_label ?? (rec.evidence_available ? t('common.yes') : t('common.no'))} ·{' '}
                  {rec.evidence_artefact_count} · {rec.captured_at ?? '—'}
                </Badge>
              </div>
              {rec.evidence_integrity_error && (
                <div data-testid="evidence-integrity-alert" role="alert" className="message critical">
                  {rec.evidence_integrity_error}
                </div>
              )}
              {!demo ? (
                <EvidenceViewer
                  key={indicatorId + ':' + (citation ?? '')}
                  timeline={timeline}
                  citation={citation}
                  evidenceStatus={rec.evidence_status}
                  evidenceStatusLabel={rec.evidence_status_label}
                  onSelectEvidenceId={(sha) =>
                    setSupportingEvidenceIds((prev) =>
                      prev.includes(sha) ? prev : [...prev, sha],
                    )
                  }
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
                      <code className="font-forensic text-xs">{rec.final_url ? defang(rec.final_url) : t('desk.insufficientEvidence')}</code>
                      <span className="meta mt-2">{t('desk.unavailable')}</span>
                    </div>
                  </div>
                </div>
              )}
            </Card>

            <Card className="pad space-y-3">
              <h2>{t('workbench.redirectChain')}</h2>
              <div className="grid grid-cols-1 gap-3 rounded-md border border-[var(--line)] bg-[var(--stone)] p-3 text-xs sm:grid-cols-2">
                <div>
                  <span className="micro-label">Redirect Hop & HTTP Status</span>
                  <div className="font-forensic mt-1 text-[var(--ink)]">
                    {defang(rec.url)} → {rec.final_url ? defang(rec.final_url) : t('desk.insufficientEvidence')}
                    {rec.http_status != null ? ` (HTTP ${rec.http_status})` : ''}
                  </div>
                  {rec.title && (
                    <div className="mt-0.5 text-[11px] text-[var(--slate)]">
                      {rec.title}
                    </div>
                  )}
                </div>
                <div>
                  <span className="micro-label">Hosting / Registration / Threat Intel</span>
                  <div className="font-forensic mt-1 text-[var(--ink)]">
                    {rec.hosting_ips.join(', ') || '—'} · {rec.hosting_provider ?? '—'}{' '}
                    {rec.hosting_asn ? `(${rec.hosting_asn})` : ''}
                  </div>
                  <div className="font-forensic mt-0.5 text-[11px] text-[var(--slate)]">
                    Age: {rec.domain_age_days != null ? `${rec.domain_age_days}d` : '—'} · Created:{' '}
                    {rec.domain_created_at?.slice(0, 10) ?? '—'} · Expiry:{' '}
                    {rec.domain_expiry_date?.slice(0, 10) ?? '—'}
                  </div>
                  <div className="font-forensic mt-0.5 text-[11px] text-[var(--slate)]">
                    Registrar: {rec.registrar ?? '—'} · NS:{' '}
                    {rec.nameservers?.join(', ') || '—'} · MX: {rec.mx_records?.join(', ') || '—'}
                  </div>
                  <div className="font-forensic mt-0.5 text-[11px] text-[var(--slate)]">
                    TLS: {rec.tls_issuer ?? '—'} · CDN: {rec.cdn_provider ?? '—'} · Blacklist:{' '}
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
                  {t('workbench.paymentRiskPct')}:{' '}
                  {rec.payment_risk_percentage != null ? `${rec.payment_risk_percentage}%` : '—'}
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
                <div className="actions">
                  <span className="font-forensic pill">{rec.complaint_ids.length}</span>
                  {rec.complaint_ids.length > 0 && (
                    <span className="pill hold">
                      <Lock size={11} />
                      {t('desk.masked')}
                    </span>
                  )}
                </div>
              </div>
              {rec.complaint_ids.length ? (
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
              ) : (
                // Reconciliation: the registry complaint counter is a per-ingest tally,
                // while this list is the scoped + PII-filtered linkage, so they can differ.
                <div className="status-block info">
                  <Lock size={18} className="sb-icon" />
                  <div className="sb-body">
                    <span className="sb-title">{t('workbench.noLinkedTitle')}</span>
                    <span className="sb-text">{t('workbench.noLinkedBody')}</span>
                  </div>
                </div>
              )}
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

            <Meter
              label={t('workbench.paymentRiskPct')}
              value={rec.payment_risk_percentage}
              emptyLabel={t('desk.insufficientEvidence')}
            />
            <Meter
              label={t('workbench.overallRiskPct')}
              value={rec.red_flag_percentage}
              tone={rec.risk_level}
              emptyLabel={t('desk.insufficientEvidence')}
            />

            <div className="grid grid-cols-2 gap-2 rounded border border-[var(--line)] bg-[var(--stone)] p-2.5 text-xs">
              <div>
                <span className="micro-label block">{t('workbench.applicableCount')}</span>
                <span className="font-forensic font-semibold text-[var(--ink)]">
                  {explain?.applicable_count ?? rec.applicable_criteria_count ?? flags.filter((f) => f.applicable).length}
                </span>
              </div>
              <div>
                <span className="micro-label block">{t('workbench.weightedScore')}</span>
                <span className="font-forensic font-semibold text-[var(--ink)]">
                  {rec.red_flag_percentage == null || weightedScore == null || !applicableWeight
                    ? t('desk.insufficientEvidence')
                    : `${weightedScore} / ${applicableWeight}`}
                </span>
              </div>
              <div>
                <span className="micro-label block">Raw %</span>
                <span
                  data-testid="workbench-raw-pct"
                  className="font-forensic font-semibold text-[var(--ink)]"
                >
                  {(explain?.raw_red_flag_percentage ?? rec.raw_red_flag_percentage) != null
                    ? `${explain?.raw_red_flag_percentage ?? rec.raw_red_flag_percentage}%`
                    : t('desk.insufficientEvidence')}
                </span>
              </div>
              <div>
                <span className="micro-label block">{t('workbench.actionRecommended')}</span>
                <span className="font-forensic font-medium text-[var(--navy)]">
                  {rec.action_recommended}
                </span>
              </div>
            </div>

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
                {triggeredFlags.length} / {flags.filter((f) => f.applicable !== false).length || flags.length}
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
                          disabled={!canVerify || (choice === 'confirm' && needsSource(f.id, rec.gateway_unauthorised_source))}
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
                  {needsSource(f.id, rec.gateway_unauthorised_source) && (
                    <p className="text-xs">{isTamil ? 'உறுதிப்படுத்த ஆதாரம் தேவை' : 'A source is required to confirm P08.'}</p>
                  )}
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
                AI · {rec.ai_confidence != null ? `${Math.round(rec.ai_confidence * 100)}%` : '—'}
              </span>
            </div>
            <div className="space-y-1 rounded border border-[var(--line)] bg-[var(--stone)] px-2.5 py-1.5 text-xs">
              <div>
                <span className="text-[var(--slate)]">{t('workbench.websiteTypeAi')}:</span>{' '}
                <span className="font-forensic font-medium">{rec.website_type_ai ?? '—'}</span>
              </div>
              <div>
                <span className="text-[var(--slate)]">{t('workbench.fraudTypeAi')}:</span>{' '}
                <span className="font-forensic font-medium">{rec.fraud_type_ai ?? '—'}</span>
              </div>
              <div>
                <span className="text-[var(--slate)]">Domain / Registry:</span>{' '}
                <span className="font-forensic font-medium">
                  {defang(rec.domain)} · {rec.registry_status ?? '—'}
                </span>
              </div>
              {rec.fraud_type_verified && (
                <div>
                  <span className="text-[var(--slate)]">Verified Category:</span>{' '}
                  <span className="font-forensic font-medium">{rec.fraud_type_verified}</span>
                </div>
              )}
              {rec.website_red_flags?.length > 0 && (
                <div>
                  <span className="text-[var(--slate)]">Website Red Flags ({rec.website_red_flags.length}):</span>{' '}
                  <span className="font-forensic font-medium">{rec.website_red_flags.join(', ')}</span>
                </div>
              )}
              {canVerify && <ReviewHistory entries={explain?.review_history} tamil={isTamil} />}
              {rec.reviewer_remarks && (
                <div>
                  <span className="text-[var(--slate)]">{t('workbench.savedRemarks')}:</span>{' '}
                  <span className="font-medium text-[var(--ink)]">{rec.reviewer_remarks}</span>
                </div>
              )}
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
                {categories.map((c) => (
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

            {supportingEvidenceIds.length > 0 && (
              <div className="space-y-1 rounded border border-[var(--line)] bg-[var(--canvas)] p-2 text-xs">
                <div className="micro-label">{t('workbench.citedEvidence')}</div>
                <div className="flex flex-wrap gap-1">
                  {supportingEvidenceIds.map((id) => (
                    <button
                      type="button"
                      key={id}
                      className="pill info font-forensic"
                      onClick={() =>
                        setSupportingEvidenceIds((prev) => prev.filter((item) => item !== id))
                      }
                    >
                      {shortHash(id, 12)} ×
                    </button>
                  ))}
                </div>
              </div>
            )}

            <Button
              className="w-full"
              data-testid="submit-verification-btn"
              disabled={
                !canVerify ||
                !rec.assessment_id ||
                verifyMutation.isPending ||
                !categories.includes(category)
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
