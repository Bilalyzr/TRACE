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
  const { data: batch } = useQuery<BatchSummary>({ queryKey: ['lastBatch'], enabled: false });
  const k = kpi.data;
  const rows = (registry.data ?? []).filter((i) => i.verification_status === 'pending').slice(0, 8);
  const inbox = (alerts.data ?? []).filter((a) => !a.acknowledged);
  const metrics = k
    ? [
        { label: 'totalIndicators', number: k.total_indicators, Icon: Layers },
        {
          label: 'g2Repeat',
          number: Math.round(k.g2_repeat_recognition_ratio * 100) + '%',
          Icon: Repeat2,
        },
        {
          label: 'g4Evidence',
          number: Math.round(k.g4_evidence_hashed_rate * 100) + '%',
          Icon: ShieldCheck,
        },
        { label: 'g5Whitelist', number: k.g5_whitelist_conflicts_guarded, Icon: ShieldCheck },
        { label: 'g6Cluster', number: k.g6_avg_indicators_per_cluster.toFixed(1), Icon: Network },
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
                      {(['total_rows', 'valid_rows', 'rejected_rows', 'duplicate_rows'] as const).map(
                        (k, i) => (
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
                        ),
                      )}
                    </>
                  ) : (
                    <p>{t('desk.noBatch')}</p>
                  )}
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
