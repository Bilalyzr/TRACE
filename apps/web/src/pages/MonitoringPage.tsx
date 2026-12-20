import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Download, RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import { getRiskBadgeClass } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card } from '@/components/ui';

export function MonitoringPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const { data: alerts = [] } = useQuery({
    queryKey: ['alerts'],
    queryFn: () => traceApi.listAlerts(user?.accessToken),
  });

  const ackMutation = useMutation({
    mutationFn: (id: string) => traceApi.ackAlert(id, user?.accessToken),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['alerts'] }),
  });

  const exportCsv = () => {
    const lines = [
      'id,indicator_id,severity,title,acknowledged',
      ...alerts.map((a) => `${a.id},${a.indicator_id},${a.severity},"${a.title}",${a.acknowledged}`),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'trace-monitoring-alerts.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{t('monitoring.title')}</h1>
          <p className="text-sm text-slate-400">{t('monitoring.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={exportCsv}>
            <Download className="h-3.5 w-3.5" />
            {t('monitoring.exportCsv')}
          </Button>
          <Button variant="outline" size="sm" onClick={exportCsv}>
            <Download className="h-3.5 w-3.5" />
            {t('monitoring.exportXlsx')}
          </Button>
        </div>
      </div>

      <div className="space-y-4">
        {alerts.map((al) => (
          <Card key={al.id} className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Badge className={getRiskBadgeClass(al.severity)}>{al.severity}</Badge>
                  <h2 className="text-sm font-semibold text-slate-100">{al.title}</h2>
                </div>
                <p className="mt-1 text-xs text-slate-400">{al.triage_summary}</p>
              </div>
              <div className="flex gap-2">
                <Button variant="outline" size="sm">
                  <RefreshCw className="h-3.5 w-3.5" />
                  {t('monitoring.reassess')}
                </Button>
                <Button
                  size="sm"
                  variant={al.acknowledged ? 'secondary' : 'success'}
                  disabled={al.acknowledged}
                  onClick={() => ackMutation.mutate(al.id)}
                >
                  <Check className="h-3.5 w-3.5" />
                  {al.acknowledged ? t('monitoring.acknowledged') : t('monitoring.ack')}
                </Button>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {Object.entries(al.diff_summary).map(([dim, val]) => (
                <div
                  key={dim}
                  className="rounded border border-trace-border bg-trace-bg p-3 text-xs"
                >
                  <div className="font-semibold text-slate-300">{dim}</div>
                  <div className="mt-1 grid grid-cols-2 gap-2">
                    <div className="rounded bg-red-500/10 p-1.5 trace-mono text-[11px] text-red-200">
                      {t('monitoring.before')}: {val.before}
                    </div>
                    <div className="rounded bg-emerald-500/10 p-1.5 trace-mono text-[11px] text-emerald-200">
                      {t('monitoring.after')}: {val.after}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
