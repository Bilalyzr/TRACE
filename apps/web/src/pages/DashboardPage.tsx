import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, FileCheck2, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { getRiskBadgeClass } from '@/api/types';
import { Badge, Card } from '@/components/ui';

export function DashboardPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const { data: kpi } = useQuery({
    queryKey: ['kpi'],
    queryFn: () => traceApi.getKpis(user?.accessToken),
  });
  const { data: indicators = [] } = useQuery({
    queryKey: ['indicators', 'risk'],
    queryFn: () => traceApi.listIndicators({ sort_by: 'risk' }, user?.accessToken),
  });
  const { data: alerts = [] } = useQuery({
    queryKey: ['alerts'],
    queryFn: () => traceApi.listAlerts(user?.accessToken),
  });

  const pendingCount = indicators.filter((i) => i.verification_status === 'pending').length;
  const criticalAlertCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('dashboard.title')}</h1>
        <p className="text-sm text-slate-400">{t('dashboard.subtitle')}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('dashboard.totalIndicators')}</span>
            <ShieldCheck className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">
            {kpi?.total_indicators ?? 0}
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('dashboard.pendingReview')}</span>
            <CheckCircle2 className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-amber-300">{pendingCount}</div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('dashboard.criticalAlerts')}</span>
            <AlertTriangle className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-red-300">{criticalAlertCount}</div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('dashboard.finalNotices')}</span>
            <FileCheck2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-300">
            {kpi?.final_notices_issued ?? 0}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="text-xs text-slate-400">{t('dashboard.g2Repeat')}</div>
          <div className="mt-1 text-xl font-semibold text-sky-300">
            {((kpi?.g2_repeat_recognition_ratio ?? 0) * 100).toFixed(1)}%
          </div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">{t('dashboard.g4Evidence')}</div>
          <div className="mt-1 text-xl font-semibold text-emerald-300">
            {((kpi?.g4_evidence_hashed_rate ?? 1) * 100).toFixed(0)}%
          </div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">{t('dashboard.g5Whitelist')}</div>
          <div className="mt-1 text-xl font-semibold text-amber-300">
            {kpi?.g5_whitelist_conflicts_guarded ?? 0}
          </div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">{t('dashboard.g6Cluster')}</div>
          <div className="mt-1 text-xl font-semibold text-indigo-300">
            {(kpi?.g6_avg_indicators_per_cluster ?? 0).toFixed(1)}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">{t('dashboard.recentAlerts')}</h2>
            <Link to="/monitoring" className="text-xs text-sky-400 hover:underline">
              {t('nav.monitoring')} →
            </Link>
          </div>
          <div className="space-y-2.5">
            {alerts.map((al) => (
              <div
                key={al.id}
                className="flex items-start justify-between rounded border border-trace-border bg-trace-bg p-3"
              >
                <div>
                  <div className="text-sm font-medium text-slate-100">{al.title}</div>
                  <div className="mt-0.5 text-xs text-slate-400">{al.triage_summary}</div>
                </div>
                <Badge className={getRiskBadgeClass(al.severity)}>{al.severity}</Badge>
              </div>
            ))}
          </div>
        </Card>

        <Card className="p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">{t('dashboard.dailyStats')}</h2>
            <Link to="/queue" className="text-xs text-sky-400 hover:underline">
              {t('nav.queue')} →
            </Link>
          </div>
          <div className="space-y-2 text-sm text-slate-300">
            {indicators.slice(0, 4).map((ind) => (
              <Link
                key={ind.id}
                to={`/indicators/${ind.id}`}
                className="flex items-center justify-between rounded border border-trace-border bg-trace-bg px-3 py-2 hover:border-sky-500/40"
              >
                <span className="truncate trace-mono text-xs">{ind.canonical_value}</span>
                <Badge className={getRiskBadgeClass(ind.risk_level)}>
                  {ind.risk_score}% ({ind.risk_level})
                </Badge>
              </Link>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
