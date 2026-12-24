import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  ArrowUpRight,
  Layers,
  Repeat2,
  ShieldCheck,
  Network,
  Files,
  Bell,
  FileUp,
  ClipboardList,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { traceApi } from '@/api/client';
import type { BatchSummary } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { usePermissions } from '@/auth/access';
import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { State } from '@/components/Shared';
import { Card } from '@/components/ui';

export function DashboardPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const { can, visible } = usePermissions();
  const token = user?.accessToken;
  const kpi = useQuery({
    queryKey: ['kpi'],
    queryFn: () => traceApi.getKpis(token),
    enabled: can('kpi:read'),
  });
  const registry = useQuery({
    queryKey: ['indicators', 'risk'],
    queryFn: () => traceApi.listIndicators({ sort_by: 'risk' }, token),
    enabled: can('indicator:read'),
  });
  const alerts = useQuery({
    queryKey: ['alerts'],
    queryFn: () => traceApi.listAlerts(token),
    enabled: can('alert:read'),
  });
  const { data: localBatch } = useQuery<BatchSummary>({
    queryKey: ['lastBatch'],
    enabled: false,
  });
  const k = kpi.data;
  const batch = demo ? localBatch : k?.recent_batches?.[0];
  const ratio = (v: number | null | undefined) =>
    v == null ? t('desk.unavailable') : Math.round(v * 100) + '%';
  const rows = (registry.data ?? []).filter((i) => i.verification_status === 'pending').slice(0, 8);
  const inbox = (alerts.data ?? []).filter((a) => !a.acknowledged);
  const metrics = k
    ? [
        { label: 'totalIndicators', number: k.total_indicators, Icon: Layers },
        {
          label: 'g2Repeat',
          number: ratio(k.g2_repeat_recognition_ratio),
          Icon: Repeat2,
        },
        {
          label: 'g4Evidence',
          number: ratio(k.g4_evidence_hashed_rate),
          Icon: ShieldCheck,
        },
        {
          label: 'g5Whitelist',
          number: k.g5_whitelist_conflicts_guarded,
          Icon: ShieldCheck,
        },
        {
          label: 'g6Cluster',
          number: k.g6_avg_indicators_per_cluster?.toFixed(1) ?? t('desk.unavailable'),
          Icon: Network,
        },
      ]
    : [];
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>{t('desk.overview')}</h1>
          <p>
            {user?.unit} / {user?.district} ·{' '}
            <time>
              {new Date().toLocaleDateString(i18n.language === 'ta' ? 'ta-IN' : 'en-IN', {
                weekday: 'long',
                day: 'numeric',
                month: 'long',
                year: 'numeric',
              })}
            </time>
          </p>
        </div>
        <div className="actions">
          {visible('queue') && (
            <Link className="btn outline" to="/queue">
              <ClipboardList size={15} />
              {t('desk.review')}
            </Link>
          )}
          {visible('ingest') && (
            <Link className="btn" to="/ingest">
              <FileUp size={15} />
              {t('desk.upload')}
            </Link>
          )}
        </div>
      </div>
      {!can('kpi:read') ? (
        <Card className="pad stack">
          <h2>{t('desk.admin')}</h2>
          <p>{user?.roles.join(', ')}</p>
          {visible('config') ? (
            <Link className="textlink" to="/config">
              {t('nav.config')} <ArrowRight size={14} />
            </Link>
          ) : (
            <p>{t('desk.denied')}</p>
          )}
        </Card>
      ) : (
        <>
          <State error={kpi.error} loading={kpi.isLoading} />
          <div className="metrics">
            {metrics.map(({ label, number, Icon }) => (
              <Card key={label} className="metric">
                <div className="spread">
                  <p>{t('dashboard.' + label)}</p>
                  <Icon size={17} />
                </div>
                <strong>{number}</strong>
              </Card>
            ))}
          </div>
          {!demo && k && (
            <Card className="pad stack">
              <h2>{t('dashboard.investigationMetrics')}</h2>
              <p>
                {k.window_start?.slice(0, 10)} – {k.window_end?.slice(0, 10)} (
                {t('dashboard.windowDays')})
              </p>
              <dl className="grid gap-2 sm:grid-cols-2">
                <div>
                  <dt>{t('dashboard.timeSaved')}</dt>
                  <dd data-testid="time-saved">
                    {k.g1_estimated_minutes_saved ?? t('desk.unavailable')} ·{' '}
                    {t('dashboard.baseline')} {k.g1_baseline_minutes} min (
                    {k.g1_completed_investigations})
                  </dd>
                </div>
                <div>
                  <dt>{t('dashboard.sla')}</dt>
                  <dd data-testid="sla-count">
                    {ratio(k.g3_sla_ratio)} · {k.g3_sla_met}/{k.g3_sla_eligible} ·{' '}
                    {t('desk.pending')} {k.g3_sla_pending}
                  </dd>
                </div>
              </dl>
            </Card>
          )}
          <div className="split">
            <div className="stack">
              <Card>
                <div className="head spread">
                  <h2>{t('desk.priority')}</h2>
                  <Link className="textlink" to="/queue">
                    {t('desk.all')} <ArrowRight size={14} />
                  </Link>
                </div>
                <State loading={registry.isLoading} error={registry.error} empty={!rows.length} />
                {!!rows.length && (
                  <div className="scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t('queue.colIndicator')}</th>
                          <th>{t('queue.colRisk')}</th>
                          <th>{t('queue.colComplaints')}</th>
                          <th aria-label={t('queue.open')} />
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map((r) => (
                          <tr key={r.id}>
                            <td>
                              <Link className="textlink trace-mono" to={'/indicators/' + r.id}>
                                {defang(r.canonical_value)}
                              </Link>
                              <div className="meta mt-1">
                                {r.indicator_type.toUpperCase()} ·{' '}
                                {r.is_whitelisted ? t('queue.filterWhitelist') : r.district}
                              </div>
                            </td>
                            <td>
                              <span className={'pill num ' + r.risk_level}>
                                {r.risk_score}% {t('desk.' + r.risk_level)}
                              </span>
                            </td>
                            <td className="num">{r.complaint_count}</td>
                            <td>
                              <Link
                                aria-label={t('queue.open')}
                                className="icon"
                                to={'/indicators/' + r.id}
                              >
                                <ArrowUpRight size={15} />
                              </Link>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
              {k && (
                <Card className="pad stack">
                  <div className="spread">
                    <h2>{t('workbench.verifyPanel')}</h2>
                    <span className="num">
                      {k.confirmed_assessments} / {k.total_indicators}
                    </span>
                  </div>
                  <progress
                    aria-label={t('common.verified')}
                    max={Math.max(1, k.total_indicators, k.confirmed_assessments)}
                    value={k.confirmed_assessments}
                  />
                </Card>
              )}
            </div>
            <div className="stack">
              <Card>
                <div className="head spread">
                  <h2 className="row">
                    <Bell size={16} />
                    {t('desk.inbox')}
                  </h2>
                  <Link className="textlink" to="/monitoring">
                    {t('desk.all')} <ArrowRight size={14} />
                  </Link>
                </div>
                <State loading={alerts.isLoading} error={alerts.error} empty={!inbox.length} />
                {inbox.slice(0, 4).map((a) => (
                  <Link className="lineitem block" key={a.id} to="/monitoring" state={{ id: a.id }}>
                    <div className="spread mb-2">
                      <span className={'pill ' + a.severity}>{t('desk.' + a.severity)}</span>
                      <time className="meta">{a.created_at.slice(0, 16).replace('T', ' ')}</time>
                    </div>
                    <b className="text-[13px] font-medium">{defang(a.title)}</b>
                  </Link>
                ))}
              </Card>
              {visible('ingest') && (
                <Card className="pad stack">
                  <h2 className="row">
                    <Files size={16} />
                    {t('desk.batch')}
                  </h2>
                  {batch ? (
                    <>
                      <span className="trace-mono">{batch.file_sha256}</span>
                      {(
                        ['total_rows', 'valid_rows', 'rejected_rows', 'duplicate_rows'] as const
                      ).map((k, i) => (
                        <div key={k}>
                          <div className="spread">
                            <small>
                              {t(
                                'ingest.' +
                                  ['totalRows', 'validRows', 'rejectedRows', 'duplicates'][i],
                              )}
                            </small>
                            <code>{batch[k]}</code>
                          </div>
                          <progress aria-label={k} value={batch[k]} max={batch.total_rows || 1} />
                        </div>
                      ))}
                    </>
                  ) : (
                    <p>{t('desk.noBatch')}</p>
                  )}
                  {!demo &&
                    k?.recent_batches?.slice(1).map((b) => (
                      <div className="lineitem" key={b.batch_id}>
                        <time>{b.created_at.slice(0, 16)}</time>
                        <code className="block break-all">{b.file_sha256}</code>
                        <small>
                          {b.valid_rows}/{b.total_rows} · {t('ingest.rejectedRows')}{' '}
                          {b.rejected_rows}
                        </small>
                      </div>
                    ))}
                  <Link className="textlink" to="/ingest">
                    {t('desk.upload')} <ArrowRight size={14} />
                  </Link>
                </Card>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
