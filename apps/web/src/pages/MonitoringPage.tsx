import { WorkflowProgress } from '@/components/WorkflowProgress';
import { useSearchParams } from 'react-router-dom';
import { useState } from 'react';
import { usePermissions } from '@/auth/access';
import { request } from '@/api/client';
import { demo } from '@/lib/mode';
import { csvFile, save } from '@/lib/download';
import { defang } from '@/lib/utils';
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

  const {
    data: alerts = [],
    isError,
    isLoading,
  } = useQuery({
    queryKey: ['alerts'],
    queryFn: () => traceApi.listAlerts(user?.accessToken),
  });

  const ackMutation = useMutation({
    mutationFn: (id: string) => traceApi.ackAlert(id, user?.accessToken),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['alerts'] }),
  });

  const { can } = usePermissions();
  const [severity, setSeverity] = useState(''),
    [open, setOpen] = useState(false);
  const filtered = alerts.filter(
    (a) => (!severity || a.severity === severity) && (!open || !a.acknowledged),
  );
  const [params, setParams] = useSearchParams();
  const job = params.get('job');
  const reassess = useMutation({
    onSuccess: async (response) => {
      const data = await response.json();
      setParams({ job: data.job_id }, { replace: true });
    },
    mutationFn: (id: string) =>
      request('/v1/indicators/' + id + '/recollect', user!.accessToken, 'POST'),
  });
  const download = useMutation({
    mutationFn: async (xlsx: boolean) => {
      const rows = [
        ['Timestamp', 'Severity', 'Alert', 'Acknowledged', 'Changes'],
        ...filtered.map((a) => [
          a.created_at,
          a.severity,
          defang(a.title),
          String(a.acknowledged),
          JSON.stringify(a.diff_summary),
        ]),
      ];
      if (!xlsx) return csvFile(rows, 'alerts');
      const { Workbook } = await import('exceljs');
      const wb = new Workbook();
      wb.addWorksheet('TRACE').addRows(rows);
      save(new Blob([await wb.xlsx.writeBuffer()]), 'alerts.xlsx');
    },
  });
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className=" text-inherit">{t('monitoring.title')}</h1>
          <p className="text-sm text-[var(--slate)]">{t('monitoring.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={download.isPending || !filtered.length}
            onClick={() => download.mutate(false)}
          >
            <Download className="h-3.5 w-3.5" />
            {t('monitoring.exportCsv')}
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={download.isPending || !filtered.length}
            onClick={() => download.mutate(true)}
          >
            <Download className="h-3.5 w-3.5" />
            {t('monitoring.exportXlsx')}
          </Button>
        </div>
      </div>

      {!demo && job && <WorkflowProgress job={job} />}
      <div className="space-y-4">
        <div className="actions panel pad">
          <select aria-label={t('desk.type')} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">{t('desk.all')}</option>
            {Array.from(new Set(alerts.map((a) => a.severity))).map((v) => (
              <option key={v} value={v}>
                {t('desk.' + v)}
              </option>
            ))}
          </select>
          <label>
            <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} />{' '}
            {t('desk.inbox')}
          </label>
          <code>{filtered.length}</code>
        </div>
        {(isError || ackMutation.isError || download.isError || reassess.isError) && (
          <p role="alert">{t('desk.requestError')}</p>
        )}
        {isLoading && <p>{t('desk.loading')}</p>}
        {filtered.map((al) => (
          <Card key={al.id} className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Badge className={getRiskBadgeClass(al.severity)}>{al.severity}</Badge>
                  <h2 className="text-sm font-semibold text-inherit">{defang(al.title)}</h2>
                </div>
                <p className="mt-1 text-xs text-[var(--slate)]">
                  {t('desk.advisory')} · {defang(al.triage_summary ?? '')}
                </p>
              </div>
              <div className="flex gap-2">
                {!demo && can('ingest:write') && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={reassess.isPending}
                    onClick={() => reassess.mutate(al.indicator_id)}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    {reassess.isSuccess && reassess.variables === al.indicator_id
                      ? t('desk.submitted')
                      : t('monitoring.reassess')}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant={al.acknowledged ? 'secondary' : 'success'}
                  disabled={al.acknowledged || ackMutation.isPending || !can('alert:ack')}
                  onClick={() => ackMutation.mutate(al.id)}
                >
                  <Check className="h-3.5 w-3.5" />
                  {al.acknowledged ? t('monitoring.acknowledged') : t('monitoring.ack')}
                </Button>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {Object.entries(al.diff_summary).map(([dim, val]) => (
                <div key={dim} className="rounded border border-trace-border bg-trace-bg p-3 text-xs">
                  <div className="font-semibold text-inherit">{dim}</div>
                  <div className="mt-1 grid grid-cols-2 gap-2">
                    <div className="rounded  p-1.5 trace-mono text-[11px] text-[var(--fg)] critical">
                      {t('monitoring.before')}: {defang(String(val.before ?? '—'))}
                    </div>
                    <div className="rounded  p-1.5 trace-mono text-[11px] text-[var(--fg)] low">
                      {t('monitoring.after')}: {defang(String(val.after ?? '—'))}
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
