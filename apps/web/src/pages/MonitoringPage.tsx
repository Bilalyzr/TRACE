import { WorkflowProgress } from '@/components/WorkflowProgress';
import { useLocation, useSearchParams } from 'react-router-dom';
import { useState } from 'react';
import { usePermissions } from '@/auth/access';
import { request, traceApi } from '@/api/client';
import { demo } from '@/lib/mode';
import { csvFile, save } from '@/lib/download';
import { defang } from '@/lib/utils';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Check, Download, RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getRiskBadgeClass } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card } from '@/components/ui';

export function MonitoringPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const location = useLocation();
  const focusId = (location.state as { id?: string } | null)?.id;

  const [severity, setSeverity] = useState('');
  const [openOnly, setOpenOnly] = useState(false);
  const {
    data: alerts = [],
    isError,
    isLoading,
  } = useQuery({
    queryKey: ['alerts', user?.id, severity, openOnly],
    queryFn: () => traceApi.listAlerts(user?.accessToken, severity, openOnly),
    refetchInterval: demo ? false : 30000,
  });

  const ackMutation = useMutation({
    mutationFn: (id: string) => traceApi.ackAlert(id, user?.accessToken),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['alerts'] }),
  });

  const { can } = usePermissions();
  const filtered = alerts.filter(
    (a) => (!severity || a.severity === severity) && (!openOnly || !a.acknowledged),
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
      if (!demo && user?.accessToken) {
        const format = xlsx ? 'xlsx' : 'csv';
        const qs = new URLSearchParams({ format });
        if (severity) qs.set('severity', severity);
        if (openOnly) qs.set('unacked_only', 'true');
        const resp = await request(`/v1/alerts/export?${qs.toString()}`, user.accessToken);
        save(await resp.blob(), `monitoring_alerts.${format}`);
        return;
      }
      const esc = (v: unknown) => {
        const s = String(v ?? '');
        return /^[=+@-]/.test(s) ? "'" + s : s;
      };
      const rows = [
        ['Timestamp', 'Severity', 'Alert', 'Acknowledged', 'Changes'],
        ...filtered.map((a) => [
          esc(a.created_at),
          esc(a.severity),
          esc(defang(a.title)),
          String(a.acknowledged),
          esc(JSON.stringify(a.diff_summary)),
        ]),
      ];
      if (!xlsx) return csvFile(rows, 'alerts');
      const { Workbook } = await import('exceljs');
      const wb = new Workbook();
      const ws = wb.addWorksheet('TRACE');
      ws.addRows(rows);
      // Fit each column to its widest cell (capped) so text no longer clips.
      const cols = rows[0].length;
      for (let c = 0; c < cols; c++) {
        const width = Math.max(...rows.map((r) => String(r[c] ?? '').length));
        ws.getColumn(c + 1).width = Math.min(60, Math.max(12, width + 2));
      }
      // Wrap the long JSON "Changes" column instead of overflowing.
      ws.getColumn(cols).alignment = { wrapText: true, vertical: 'top' };
      ws.getRow(1).font = { bold: true };
      ws.views = [{ state: 'frozen', ySplit: 1 }];
      save(new Blob([await wb.xlsx.writeBuffer()]), 'alerts.xlsx');
    },
  });

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <h1>{t('monitoring.title')}</h1>
          <p className="meta mt-0.5">{t('monitoring.subtitle')}</p>
        </div>
        <div className="actions">
          <Button
            variant="outline"
            size="sm"
            disabled={download.isPending || !filtered.length}
            onClick={() => download.mutate(false)}
          >
            <Download size={13} />
            {t('monitoring.exportCsv')}
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={download.isPending || !filtered.length}
            onClick={() => download.mutate(true)}
          >
            <Download size={13} />
            {t('monitoring.exportXlsx')}
          </Button>
        </div>
      </div>

      {!demo && job && <WorkflowProgress job={job} />}

      <Card className="pad actions justify-between">
        <div className="actions">
          <select value={severity} aria-label={t('desk.type')} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">{t('desk.all')}</option>
            {['critical', 'high', 'medium', 'low'].map((v) => (
              <option key={v} value={v}>
                {t('desk.' + v)}
              </option>
            ))}
          </select>
          <label>
            <input type="checkbox" checked={openOnly} onChange={(e) => setOpenOnly(e.target.checked)} />
            <span>{t('desk.inbox')}</span>
          </label>
        </div>
        <span className="font-forensic pill">{filtered.length}</span>
      </Card>

      {(isError || ackMutation.isError || download.isError || reassess.isError) && (
        <p role="alert" className="message danger">
          {t('desk.requestError')}
        </p>
      )}
      {isLoading && <p className="empty">{t('desk.loading')}</p>}

      <div className="space-y-3">
        {filtered.map((al) => (
          <Card
            key={al.id}
            className={`pad space-y-3 ${focusId === al.id ? 'ring-2 ring-[var(--navy)]' : ''}`}
          >
            <div className="spread">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge className={getRiskBadgeClass(al.severity)}>{t('desk.' + al.severity)}</Badge>
                  <h2>{defang(al.title)}</h2>
                  <time className="font-forensic text-xs text-[var(--muted)]">
                    {al.created_at.slice(0, 16).replace('T', ' ')}
                  </time>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--slate)]">
                  <span className="pill info">{t('desk.advisory')}</span>
                  <span>{defang(al.triage_summary ?? '')}</span>
                </div>
              </div>
              <div className="actions">
                {!demo && can('ingest:write') && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={reassess.isPending}
                    onClick={() => reassess.mutate(al.indicator_id)}
                  >
                    <RefreshCw size={13} />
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
                  <Check size={13} />
                  {al.acknowledged ? t('monitoring.acknowledged') : t('monitoring.ack')}
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              {Object.entries(al.diff_summary).map(([dim, val]) => (
                <div
                  key={dim}
                  className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-3 text-xs"
                >
                  <div className="micro-label mb-2 text-[var(--ink)]">
                    {[dim, val.transition, val.source, val.timestamp].filter(Boolean).join(' · ')}
                  </div>
                  <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[1fr_auto_1fr]">
                    <div className="tone-chip critical font-forensic p-2 text-[11px]">
                      <span className="block text-[10px] opacity-75">{t('monitoring.before')}</span>
                      {defang(String(val.before ?? '—'))}
                    </div>
                    <ArrowRight size={13} className="hidden text-[var(--muted)] sm:block" />
                    <div className="tone-chip low font-forensic p-2 text-[11px]">
                      <span className="block text-[10px] opacity-75">{t('monitoring.after')}</span>
                      {defang(String(val.after ?? '—'))}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        ))}
        {!isLoading && !isError && filtered.length === 0 && (
          <Card className="pad text-sm text-[var(--muted)]">{t('desk.empty')}</Card>
        )}
      </div>
    </div>
  );
}
