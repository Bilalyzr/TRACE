import { useTranslation } from 'react-i18next';
import { useQueries, useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  ArrowUpRight,
  Bell,
  CheckCircle2,
  ClipboardList,
  FileCheck2,
  FileUp,
  LockKeyhole,
  Network,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { traceApi } from '@/api/client';
import type { BatchSummary, IndicatorConsolidated } from '@/api/types';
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

  const allIndicators = registry.data ?? [];
  const topPriority = allIndicators
    .filter(
      (i) =>
        i.verification_status === 'pending' ||
        i.risk_level === 'critical' ||
        i.risk_level === 'high',
    )
    .slice(0, 6);

  const details = useQueries({
    queries: allIndicators.slice(0, 12).map((ind) => ({
      queryKey: ['indicator', ind.id],
      queryFn: () => traceApi.getIndicator(ind.id, token),
      enabled: can('indicator:read'),
    })),
  });

  const detailById = new Map<string, IndicatorConsolidated>();
  details.forEach((q, idx) => {
    const item = allIndicators[idx];
    if (item && q.data) detailById.set(item.id, q.data);
  });

  const k = kpi.data;
  const batch = demo ? localBatch : k?.recent_batches?.[0];
  const asPct = (v: number | null | undefined) => (v == null ? '' : String(Math.round(v * 100)));

  // "Open" == unacknowledged, matching the Monitoring page's Open filter so the
  // dashboard count and Monitoring reconcile against the same source. High/critical
  // acknowledged alerts remain visible on the Monitoring page (not "open").
  const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const inbox = (alerts.data ?? [])
    .filter((a) => !a.acknowledged)
    .sort((a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9));

  // Pilot Goal Metrics (G1-G6)
  const slaRatio = k?.g3_sla_ratio ?? (demo ? 0.92 : null);
  const evRate = k?.g4_evidence_hashed_rate ?? null;
  const g5Count = k?.g5_whitelist_conflicts_guarded ?? 0;
  const g1Minutes = k?.g1_estimated_minutes_saved ?? (demo ? 410 : null);
  const g2Ratio = k?.g2_repeat_recognition_ratio ?? null;
  const g6Avg = k?.g6_avg_indicators_per_cluster ?? null;

  const clusterGroups = new Map<string, { count: number; seedId: string }>();
  allIndicators.forEach((ind) => {
    if (!ind.cluster_id) return;
    const prev = clusterGroups.get(ind.cluster_id);
    if (prev) prev.count += 1;
    else clusterGroups.set(ind.cluster_id, { count: 1, seedId: ind.id });
  });
  const activeClusters = clusterGroups.size;

  const ledgerCards = k
    ? [
        {
          id: 'g1',
          label: t('dashboard.g1Saved'),
          target: '30d',
          available: g1Minutes != null,
          value: g1Minutes != null ? String(g1Minutes) : '',
          unit: t('dashboard.kpiUnitMin'),
          sub: `${k.total_indicators} ${t('dashboard.totalIndicators').toLowerCase()}`,
          progress: g1Minutes != null ? Math.max(0, Math.min(100, Math.round((g1Minutes / 500) * 100))) : 0,
          fill: 'var(--brand-primary)',
          attention: '',
          testId: !demo ? 'time-saved' : undefined,
        },
        {
          id: 'g2',
          label: t('dashboard.g2Repeat'),
          target: '≥35%',
          available: g2Ratio != null,
          value: asPct(g2Ratio),
          unit: '%',
          sub: `${k.g2_repeat_indicator_count} repeats`,
          progress: g2Ratio != null ? Math.round(g2Ratio * 100) : 0,
          fill: 'var(--brand-primary)',
          attention: '',
        },
        {
          id: 'g3',
          label: t('dashboard.g3Sla'),
          target: '≤4h SLA',
          available: slaRatio != null,
          value: asPct(slaRatio),
          unit: '%',
          sub:
            k.g3_sla_eligible != null
              ? `${k.g3_sla_met ?? 0}/${k.g3_sla_eligible}`
              : 'within target',
          progress: slaRatio != null ? Math.round(slaRatio * 100) : 0,
          fill: slaRatio != null && slaRatio < 0.85 ? 'var(--risk-high-ink)' : 'var(--brand-primary)',
          attention: slaRatio != null && slaRatio < 0.85 ? 'attention-high' : '',
          testId: !demo ? 'sla-count' : undefined,
        },
        {
          id: 'g4',
          label: t('dashboard.g4Evidence'),
          target: '100%',
          available: evRate != null,
          value: asPct(evRate),
          unit: '%',
          sub: 'SHA-256 WORM',
          progress: evRate != null ? Math.round(evRate * 100) : 0,
          fill:
            evRate != null && evRate < 1
              ? 'var(--risk-critical-ink)'
              : 'var(--status-verified-ink)',
          attention: evRate != null && evRate < 1 ? 'attention-critical' : '',
        },
        {
          id: 'g5',
          label: t('dashboard.g5Whitelist'),
          target: '0 leaks',
          available: true,
          value: String(g5Count),
          unit: '',
          sub: 'override locked',
          progress: g5Count > 0 ? 100 : 0,
          fill: g5Count > 0 ? 'var(--guardrail-whitelist-ink)' : 'var(--brand-primary)',
          attention: g5Count > 0 ? 'attention-hold' : '',
        },
        {
          id: 'g6',
          label: t('dashboard.g6Cluster'),
          target: '≥2.0',
          available: g6Avg != null,
          value: g6Avg != null ? g6Avg.toFixed(1) : '',
          unit: '',
          sub: `${activeClusters} ${t('dashboard.activeClusters')}`,
          progress: g6Avg != null ? Math.min(100, Math.round((g6Avg / 5) * 100)) : 0,
          fill: 'var(--brand-primary)',
          attention: '',
        },
      ]
    : [];

  // Monotonically consistent batch/case pipeline funnel
  const ingestedCount = batch?.total_rows ?? allIndicators.length;
  const extractedCount = Math.min(ingestedCount, batch?.valid_rows ?? allIndicators.length);
  const capturedCount = Math.min(
    extractedCount,
    allIndicators.filter((ind) => {
      const det = detailById.get(ind.id);
      return det ? det.evidence_available : false;
    }).length,
  );
  const scoredCount = Math.min(
    allIndicators.length,
    allIndicators.filter((ind) => ind.risk_score != null).length,
  );
  const verifiedCount = Math.min(
    allIndicators.length,
    allIndicators.filter((i) => i.verification_status === 'confirmed').length,
  );
  const noticedCount = Math.min(verifiedCount, k?.final_notices_issued ?? 0);

  const funnelStages = [
    { key: 'stageIngested', count: ingestedCount, color: 'var(--viz-1)' },
    { key: 'stageExtracted', count: extractedCount, color: 'var(--viz-2)' },
    { key: 'stageCaptured', count: capturedCount, color: 'var(--viz-3)' },
    { key: 'stageScored', count: scoredCount, color: 'var(--viz-4)' },
    { key: 'stageVerified', count: verifiedCount, color: 'var(--viz-5)' },
    { key: 'stageNoticed', count: noticedCount, color: 'var(--viz-6)' },
  ];
  const funnelMax = Math.max(1, ingestedCount);
  const funnelSum = Math.max(
    1,
    funnelStages.reduce((acc, s) => acc + s.count, 0),
  );

  // Top Fraud Categories
  const categoryCounts = new Map<string, number>();
  allIndicators.forEach((ind) => {
    const det = detailById.get(ind.id);
    const cat =
      det?.fraud_type_verified || det?.fraud_type_ai || det?.website_type_ai || ind.indicator_type;
    categoryCounts.set(cat, (categoryCounts.get(cat) ?? 0) + Math.max(1, ind.complaint_count));
  });
  const topCategories = Array.from(categoryCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);
  const catMax = Math.max(1, ...topCategories.map(([, c]) => c));

  const pendingTotal =
    k?.pending_assessments ??
    allIndicators.filter((i) => i.verification_status === 'pending').length;
  const verifiedTotal =
    k?.confirmed_assessments ??
    allIndicators.filter((i) => i.verification_status === 'confirmed').length;
  const indicatorDenom = Math.max(1, k?.total_indicators ?? allIndicators.length);

  return (
    <div className="space-y-4">
      {/* Compact Institutional Header Strip */}
      <div className="spread border-b border-[var(--line)] pb-3">
        <div className="space-y-0.5">
          <div className="micro-label font-forensic">
            {user?.unit} / {user?.district} ·{' '}
            <time>
              {new Date().toLocaleDateString(i18n.language === 'ta' ? 'ta-IN' : 'en-IN', {
                day: '2-digit',
                month: 'short',
                year: 'numeric',
              })}
            </time>
          </div>
          <h1>{t('desk.overview')}</h1>
        </div>
        <div className="actions">
          {visible('queue') && (
            <Link className="btn outline" to="/queue">
              <ClipboardList size={14} />
              {t('desk.review')}
            </Link>
          )}
          {visible('ingest') && (
            <Link className="btn" to="/ingest">
              <FileUp size={14} />
              {t('desk.upload')}
            </Link>
          )}
        </div>
      </div>

      {!can('kpi:read') ? (
        <Card className="pad space-y-3">
          <h2>{t('desk.admin')}</h2>
          <p className="font-forensic text-xs">{user?.roles.join(', ')}</p>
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

          {/* Row 1 — Precision KPI Ledger Strip (container-responsive 2–6 cols) */}
          <section aria-label={t('dashboard.investigationMetrics')} className="space-y-2.5">
            <div className="metrics-head">
              <span className="micro-label text-[var(--ink)]">{t('dashboard.kpiStripTitle')}</span>
              {!!kpi.dataUpdatedAt && (
                <span className="kpi-updated">
                  <span className="size-1.5 rounded-full bg-[var(--low)]" aria-hidden />
                  {t('dashboard.asOf', {
                    time: new Date(kpi.dataUpdatedAt).toLocaleTimeString(
                      i18n.language === 'ta' ? 'ta-IN' : 'en-IN',
                      { hour: '2-digit', minute: '2-digit' },
                    ),
                  })}
                </span>
              )}
            </div>
            <div className="metrics">
              {ledgerCards.map((card) => (
                <div key={card.id} className={`kpi-card ${card.attention}`}>
                  <div className="flex min-h-[28px] items-start justify-between gap-2">
                    <span className="micro-label line-clamp-2 leading-[1.3]">{card.label}</span>
                    <span className="font-forensic shrink-0 rounded bg-[var(--stone)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--muted)]">
                      {card.target}
                    </span>
                  </div>
                  {card.available ? (
                    <div className="kpi-value-row">
                      <strong data-testid={card.testId} className="kpi-card-value">
                        {card.value}
                      </strong>
                      {card.unit && <span className="kpi-unit">{card.unit}</span>}
                    </div>
                  ) : (
                    <div>
                      <div data-testid={card.testId} className="kpi-na">
                        {t('common.na')}
                      </div>
                      <div className="kpi-reason">{t('dashboard.naReason')}</div>
                    </div>
                  )}
                  <div className="space-y-1.5">
                    <div className="kpi-hairline-track" aria-hidden>
                      <div
                        className="kpi-hairline-fill"
                        style={{
                          width: card.available
                            ? `${Math.min(100, Math.max(4, card.progress))}%`
                            : '0%',
                          background: card.fill,
                        }}
                      />
                    </div>
                    <div className="font-forensic truncate text-[10.5px] text-[var(--muted)]">
                      {card.sub}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Row 2 — Operational Split (8 cols Priority Review / 4 cols Open Alerts + Verification Summary) */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="overflow-hidden xl:col-span-8">
              <div className="head spread">
                <div className="row">
                  <h2>{t('desk.priority')}</h2>
                  <span className="font-forensic pill">{topPriority.length}</span>
                </div>
                <Link className="textlink" to="/queue">
                  {t('desk.all')} <ArrowRight size={13} />
                </Link>
              </div>
              <State loading={registry.isLoading} error={registry.error} empty={!topPriority.length} />
              {!!topPriority.length && (
                <div className="scroll">
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th>{t('queue.colIndicator')}</th>
                        <th>{t('dashboard.colCategory')}</th>
                        <th>{t('workbench.paymentRiskPct')}</th>
                        <th>{t('queue.colRisk')}</th>
                        <th className="text-right">{t('queue.colComplaints')}</th>
                        <th className="w-10 text-right" aria-label={t('dashboard.inspect')} />
                      </tr>
                    </thead>
                    <tbody>
                      {topPriority.map((r) => {
                        const detail = detailById.get(r.id);
                        const payPct = detail ? detail.payment_risk_percentage : null;
                        const cat =
                          detail?.fraud_type_verified ||
                          detail?.fraud_type_ai ||
                          detail?.website_type_ai ||
                          r.indicator_type;
                        const defanged = defang(r.canonical_value);
                        return (
                          <tr key={r.id} data-testid={`priority-${r.id}`}>
                            <td className="max-w-[195px]">
                              <Link
                                title={defanged}
                                className="font-forensic block truncate text-xs font-medium text-[var(--ink)] hover:text-[var(--navy)] hover:underline"
                                to={'/indicators/' + r.id}
                              >
                                {defanged}
                              </Link>
                              <div className="mt-1 flex flex-wrap items-center gap-1.5">
                                <span className="font-forensic text-[11px] text-[var(--muted)]">
                                  {r.indicator_type.toUpperCase()} · {r.district}
                                </span>
                                {r.is_whitelisted && (
                                  <span className="pill hold">
                                    <ShieldAlert size={11} />
                                    {t('queue.filterWhitelist')}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td>
                              <span className="pill">{cat.replaceAll('_', ' ')}</span>
                            </td>
                            <td>
                              <div className="flex items-center gap-2 whitespace-nowrap">
                                <span className="font-forensic text-xs font-medium">
                                  {payPct != null ? `${payPct}%` : '—'}
                                </span>
                                <span className="risk-meter" aria-hidden>
                                  <span style={{ width: `${Math.min(100, payPct ?? 0)}%` }} />
                                </span>
                              </div>
                            </td>
                            <td>
                              <span className={'pill font-forensic ' + r.risk_level}>
                                {r.risk_score != null ? `${r.risk_score}%` : '—'} ·{' '}
                                {t('desk.' + r.risk_level)}
                              </span>
                            </td>
                            <td className="font-forensic text-right font-medium">
                              {r.complaint_count}
                            </td>
                            <td className="text-right">
                              <Link
                                className="icon"
                                title={t('dashboard.inspect')}
                                aria-label={t('dashboard.inspect')}
                                to={'/indicators/' + r.id}
                              >
                                <ArrowUpRight size={14} />
                              </Link>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>

            <div className="flex flex-col gap-4 xl:col-span-4">
              <Card className="flex-1 overflow-hidden">
                <div className="head spread">
                  <div className="row">
                    <Bell size={14} className="text-[var(--navy)]" />
                    <h2>{t('desk.inbox')}</h2>
                    <span className="font-forensic pill">{alerts.error || alerts.isLoading ? '—' : inbox.length}</span>
                  </div>
                  <Link className="textlink" to="/monitoring">
                    {t('desk.all')} <ArrowRight size={13} />
                  </Link>
                </div>
                <State loading={alerts.isLoading} error={alerts.error} empty={!inbox.length} />
                <div>
                  {inbox.slice(0, 4).map((a) => {
                    const diffDims = Object.keys(a.diff_summary);
                    return (
                      <Link className="lineitem" key={a.id} to="/monitoring" state={{ id: a.id }}>
                        <div className="spread mb-1">
                          <span className={'pill ' + a.severity}>{t('desk.' + a.severity)}</span>
                          <time className="font-forensic text-[11px] text-[var(--muted)]">
                            {a.created_at.slice(0, 16).replace('T', ' ')}
                          </time>
                        </div>
                        <div className="text-[12.5px] font-medium text-[var(--ink)]">
                          {defang(a.title)}
                        </div>
                        {!!diffDims.length && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {diffDims.map((dim) => (
                              <span
                                key={dim}
                                className="font-forensic rounded border border-[var(--line)] bg-[var(--stone)] px-1.5 py-0.5 text-[10.5px] text-[var(--slate)]"
                              >
                                {dim}
                              </span>
                            ))}
                          </div>
                        )}
                      </Link>
                    );
                  })}
                </div>
              </Card>

              {k && (
                <Card className="pad space-y-2.5">
                  <div className="spread">
                    <span className="micro-label flex items-center gap-1.5 text-[var(--ink)]">
                      <CheckCircle2 size={13} className="text-[var(--low)]" />
                      {t('dashboard.verificationProgress')}
                    </span>
                    <span className="font-forensic text-xs font-semibold text-[var(--ink)]">
                      {verifiedTotal} / {k.total_indicators}
                    </span>
                  </div>
                  <div className="kpi-hairline-track">
                    <div
                      className="kpi-hairline-fill"
                      style={{
                        width: `${Math.min(100, Math.round((verifiedTotal / indicatorDenom) * 100))}%`,
                        background: 'var(--status-verified-ink)',
                      }}
                    />
                  </div>
                  <div className="flex items-center justify-between border-t border-[var(--line)] pt-2 text-xs text-[var(--slate)]">
                    <span className="flex items-center gap-1.5">
                      <ClipboardList size={13} className="text-[var(--high)]" />
                      {t('dashboard.pendingCount')}
                    </span>
                    <span
                      data-testid="dashboard-pending-count"
                      className="font-forensic font-semibold text-[var(--ink)]"
                    >
                      {pendingTotal}
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-t border-[var(--line)] pt-2 text-xs text-[var(--slate)]">
                    <span className="flex items-center gap-1.5">
                      <CheckCircle2 size={13} className="text-[var(--low)]" />
                      {t('dashboard.confirmedCount')}
                    </span>
                    <span
                      data-testid="dashboard-confirmed-count"
                      className="font-forensic font-semibold text-[var(--ink)]"
                    >
                      {verifiedTotal}
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-t border-[var(--line)] pt-2 text-xs text-[var(--slate)]">
                    <span className="flex items-center gap-1.5">
                      <FileCheck2 size={13} className="text-[var(--navy)]" />
                      {t('dashboard.noticesIssued')}
                    </span>
                    <span className="font-forensic font-semibold text-[var(--ink)]">
                      {k.final_notices_issued}
                    </span>
                  </div>
                </Card>
              )}
            </div>
          </div>

          {/* Row 3 — Intelligence Visualizations (7 cols Pipeline Funnel / 5 cols Category Bars & Clusters) */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="pad flex flex-col justify-between space-y-4 xl:col-span-7">
              <div className="spread">
                <div>
                  <h2>{t('dashboard.pipelineFunnel')}</h2>
                  <p className="meta mt-0.5">{t('dashboard.dailyStats')}</p>
                </div>
                {visible('ingest') && (
                  <Link className="textlink" to="/ingest">
                    {t('desk.upload')} <ArrowRight size={13} />
                  </Link>
                )}
              </div>

              <div className="space-y-3">
                <div
                  className="flex h-3 w-full gap-0.5 overflow-hidden rounded border border-[var(--line)] bg-[var(--viz-track)] p-0.5"
                  aria-hidden
                >
                  {funnelStages.map((s) => (
                    <div
                      key={s.key}
                      className="h-full rounded-[2px]"
                      style={{
                        width: `${Math.max(4, Math.round((s.count / funnelSum) * 100))}%`,
                        backgroundColor: s.color,
                      }}
                      title={`${t('dashboard.' + s.key)}: ${s.count}`}
                    />
                  ))}
                </div>

                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:grid-cols-6">
                  {funnelStages.map((s) => {
                    const share = Math.round((s.count / funnelMax) * 100);
                    return (
                      <div
                        key={s.key}
                        className="rounded border border-[var(--line)] bg-[var(--canvas)] px-2.5 py-2"
                      >
                        <div className="flex items-center gap-1.5">
                          <span
                            className="inline-block size-2 shrink-0 rounded-sm"
                            style={{ backgroundColor: s.color }}
                            aria-hidden
                          />
                          <span className="truncate text-[11px] font-medium text-[var(--slate)]">
                            {t('dashboard.' + s.key)}
                          </span>
                        </div>
                        <div className="mt-1 flex items-baseline justify-between">
                          <span className="font-forensic text-sm font-semibold text-[var(--ink)]">
                            {s.count}
                          </span>
                          <span className="font-forensic text-[10px] text-[var(--muted)]">
                            {share}%
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--line)] bg-[var(--stone)] px-3 py-2 text-xs">
                <div className="flex min-w-0 items-center gap-2">
                  <LockKeyhole size={13} className="shrink-0 text-[var(--navy)]" />
                  <span className="font-medium text-[var(--ink)]">{t('desk.batch')}:</span>
                  {batch ? (
                    <code className="font-forensic truncate text-[11.5px] text-[var(--slate)]">
                      {batch.file_sha256}
                    </code>
                  ) : (
                    <span className="text-[var(--slate)]">{t('desk.noBatch')}</span>
                  )}
                </div>
                {batch && (
                  <span className="font-forensic text-[11px] text-[var(--ink)]">
                    {batch.valid_rows}/{batch.total_rows} {t('ingest.validRows')}
                  </span>
                )}
              </div>
            </Card>

            <Card className="pad flex flex-col justify-between space-y-4 xl:col-span-5">
              <div className="spread">
                <div>
                  <h2>{t('dashboard.topCategories')}</h2>
                  <p className="meta mt-0.5">
                    <span className="font-forensic font-semibold text-[var(--ink)]">
                      {activeClusters}
                    </span>{' '}
                    {t('dashboard.activeClusters')}
                  </p>
                </div>
                <Link className="textlink" to="/graph">
                  <Network size={13} />
                  {t('desk.graph')}
                </Link>
              </div>

              {topCategories.length ? (
                <div className="space-y-2.5" role="list" aria-label={t('dashboard.topCategories')}>
                  {topCategories.map(([cat, count], idx) => {
                    const widthPct = Math.max(8, Math.round((count / catMax) * 100));
                    return (
                      <div key={cat} className="space-y-1" role="listitem">
                        <div className="flex items-baseline justify-between gap-2 text-xs">
                          <span className="truncate font-medium text-[var(--ink)]">
                            {cat.replaceAll('_', ' ')}
                          </span>
                          <span className="font-forensic shrink-0 font-semibold text-[var(--navy)]">
                            {count}
                          </span>
                        </div>
                        <svg
                          className="block h-2 w-full overflow-hidden rounded-sm bg-[var(--viz-track)]"
                          viewBox="0 0 100 4"
                          preserveAspectRatio="none"
                          aria-hidden
                        >
                          <rect
                            x="0"
                            y="0"
                            width={widthPct}
                            height="4"
                            fill={`var(--viz-${Math.min(6, idx + 1)})`}
                          />
                        </svg>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <State empty />
              )}

              {!!clusterGroups.size && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] pt-2.5 text-xs">
                  <span className="micro-label">{t('dashboard.clusterBreakdown')}</span>
                  <div className="flex flex-wrap gap-1.5">
                    {Array.from(clusterGroups.entries()).map(([cid, info]) => (
                      <Link
                        key={cid}
                        to="/graph"
                        state={{ indicator: info.seedId }}
                        className="pill font-forensic hover:border-[var(--navy)] hover:bg-[var(--tint)]"
                      >
                        {cid} · {info.count}
                      </Link>
                    ))}
                  </div>
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
