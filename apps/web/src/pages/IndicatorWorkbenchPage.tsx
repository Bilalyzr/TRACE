import { EvidenceViewer } from '@/components/EvidenceViewer';
import { Meter, State } from '@/components/Shared';
import { jsonFile } from '@/lib/download';
import { demo } from '@/lib/mode';
import { noteSchema } from '@/lib/validation';
import { useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, X } from 'lucide-react';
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
    mutationFn: () => request('/v1/indicators/' + indicatorId + '/recollect', user!.accessToken, 'POST'),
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

  const info = [
    ['workbench.paymentModes', rec.payment_modes],
    ['workbench.gateways', rec.payment_gateway],
    ['UPI / VPA', rec.suspicious_payment_indicators],
    ['workbench.redFlags', rec.payment_red_flags],
  ] as const;
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>{t('workbench.title')}</h1>
          <code>{defang(rec.url)}</code>
        </div>
        <div className="actions">
          <Badge className={getRiskBadgeClass(rec.risk_level)}>
            {rec.red_flag_percentage}% · {rec.risk_level}
          </Badge>
          <Badge>{t('desk.' + rec.human_verification_status)}</Badge>
          {!demo && hasPermission(user, 'ingest:write') && (
            <Button variant="outline" disabled={collect.isPending} onClick={() => collect.mutate()}>
              {collect.isSuccess ? t('desk.submitted') : t('desk.recollect')}
            </Button>
          )}
          {hasPermission(user, 'export:read') && (
            <Button variant="outline" onClick={() => jsonFile(rec, 'FRD-C')}>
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
      {rec.is_whitelisted && <div className="message hold">{t('queue.whitelistBanner')}</div>}
      <div className="split">
        <Tabs.Root value={tab} onValueChange={setTab} className="stack">
          <Tabs.List>
            {['tabEvidence', 'paymentRiskTable', 'linkedComplaints', 'tabTimeline', 'tabExplain'].map(
              (k, i) => (
                <Tabs.Trigger
                  key={k}
                  value={['evidence', 'payment', 'complaints', 'timeline', 'flags'][i]}
                >
                  {t('workbench.' + k)}
                </Tabs.Trigger>
              ),
            )}
          </Tabs.List>
          <Tabs.Content value="evidence" className="stack">
            <Card className="pad stack">
              <div className="spread">
                <h2>{t('workbench.tabEvidence')}</h2>
                <Badge>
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
                <div className="empty dots">{t('desk.unavailable')}</div>
              )}
            </Card>
            <Card className="pad stack">
              <h2>{t('workbench.redirectChain')}</h2>
              <code>
                {defang(rec.url)} → {defang(rec.final_url)}
              </code>
              <code>{rec.hosting_ips.join(', ')}</code>
              <p>
                WHOIS · {rec.domain_created_at ?? '—'} · {rec.blacklist_source ?? '—'}
              </p>
            </Card>
          </Tabs.Content>
          <Tabs.Content value="payment">
            <Card className="scroll">
              <table>
                <tbody>
                  {info.map(([k, values]) => (
                    <tr key={k}>
                      <td>{k.startsWith('workbench') ? t(k) : k}</td>
                      <td>
                        <code>{values.map(defang).join(', ') || '—'}</code>
                      </td>
                    </tr>
                  ))}
                  {Array.from({ length: 16 }, (_, i) => 'P' + String(i + 1).padStart(2, '0')).map(
                    (id) => (
                      <tr key={id}>
                        <td>
                          <code>{id}</code>
                        </td>
                        <td>{flags.find((f) => f.id === id)?.description ?? '—'}</td>
                        <td>{rec.payment_red_flags.includes(id) ? '✓' : '—'}</td>
                      </tr>
                    ),
                  )}
                </tbody>
              </table>
            </Card>
          </Tabs.Content>
          <Tabs.Content value="complaints">
            <Card className="pad stack">
              <h2>{t('workbench.linkedComplaints')}</h2>
              <p>{t('desk.masked')}</p>
              {rec.complaint_ids.map((id) => (
                <div key={id} className="spread">
                  <code>{id}</code>
                  <span>••••••</span>
                </div>
              ))}
            </Card>
          </Tabs.Content>
          <Tabs.Content value="timeline">
            <Card className="pad stack">
              {timeline.map((e, i) => (
                <article className="event" key={i}>
                  <time className="meta">{String(e.ts)}</time>
                  <h3>
                    {String(e.kind)} · {defang(String(e.title ?? e.type ?? e.final_url ?? ''))}
                  </h3>
                  <small>{String(e.source ?? e.http_status ?? '')}</small>
                  {!demo && typeof e.capture_id === 'string' && (
                    <Button
                      onClick={() => {
                        setCitation(String(e.capture_id));
                        setTab('evidence');
                      }}
                    >
                      {t('workbench.tabEvidence')}
                    </Button>
                  )}
                </article>
              ))}
              <State empty={!timeline.length} />
            </Card>
          </Tabs.Content>
          <Tabs.Content value="flags">
            <Card className="pad stack">
              {flags.map((f) => (
                <div key={f.id}>
                  <code>
                    {f.id} · {f.weight}
                  </code>
                  <p>{f.description}</p>
                </div>
              ))}
              <State empty={!flags.length} />
            </Card>
          </Tabs.Content>
        </Tabs.Root>
        <aside className="stack stickyRail">
          <Card className="pad stack">
            <Meter label={t('workbench.paymentRiskPct')} value={rec.payment_risk_percentage} />
            <Meter
              label={t('workbench.overallRiskPct')}
              value={rec.red_flag_percentage}
              tone={rec.risk_level}
            />
            <small>
              {t('workbench.ruleVersion')} · {explain?.ruleset_version ?? '—'}
            </small>
            {!!explain?.overrides_applied?.length && (
              <span className="pill high">
                {t('desk.override')} · {explain.overrides_applied.length}
              </span>
            )}
            {explain?.notice_blocked && <div className="message hold">{t('queue.whitelistBanner')}</div>}
          </Card>
          <Card className="pad stack">
            <h2>{t('workbench.redFlags')}</h2>
            {flags
              .filter((f) => f.triggered)
              .map((f) => (
                <div key={f.id}>
                  <div className="spread">
                    <code>
                      {f.id} · {f.weight}
                    </code>
                    <div className="segment">
                      {(['confirm', 'reject'] as const).map((choice) => (
                        <button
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
                          {choice === 'confirm' ? <Check size={15} /> : <X size={15} />}
                        </button>
                      ))}
                    </div>
                  </div>
                  <p>{f.description}</p>
                  {f.evidence_id && (
                    <button
                      className="textlink trace-mono"
                      data-testid={'flag-citation-' + f.id}
                      onClick={() => {
                        setCitation(f.evidence_id!);
                        setTab('evidence');
                      }}
                    >
                      {shortHash(f.evidence_id, 18)}
                    </button>
                  )}
                </div>
              ))}
          </Card>
          <Card className="pad stack">
            <h2>{t('workbench.verifyPanel')}</h2>
            <p>
              AI · {rec.website_type_ai} · {Math.round(rec.ai_confidence * 100)}%
            </p>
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
