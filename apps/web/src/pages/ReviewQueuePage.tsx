import { useEffect, useMemo, useState } from 'react';
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from '@tanstack/react-table';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ExternalLink } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { traceApi } from '@/api/client';
import { getRiskBadgeClass, type IndicatorSummary } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { canBulkVerifyBenign } from '@/auth/rbac';
import { Badge, Button, Card } from '@/components/ui';
import { cn } from '@/lib/utils';

type FilterKey = 'all' | 'pending' | 'confirmed' | 'critical' | 'whitelist';

export function ReviewQueuePage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [sortBy, setSortBy] = useState<'risk' | 'confidence' | 'age'>('risk');
  const [filter, setFilter] = useState<FilterKey>('all');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [toast, setToast] = useState<string | null>(null);

  const { data: rawItems = [] } = useQuery({
    queryKey: ['indicators', sortBy],
    queryFn: () => traceApi.listIndicators({ sort_by: sortBy }, user?.accessToken),
  });

  const items = useMemo(() => {
    if (filter === 'pending') return rawItems.filter((i) => i.verification_status === 'pending');
    if (filter === 'confirmed') return rawItems.filter((i) => i.verification_status === 'confirmed');
    if (filter === 'critical') {
      return rawItems.filter((i) => i.risk_level === 'critical' || i.risk_level === 'high');
    }
    if (filter === 'whitelist') return rawItems.filter((i) => i.is_whitelisted);
    return rawItems;
  }, [rawItems, filter]);

  const verifyMutation = useMutation({
    mutationFn: (payload: {
      item: IndicatorSummary;
      decision: 'confirmed' | 'benign_false_positive';
    }) =>
      traceApi.submitVerification(
        {
          indicator_id: payload.item.id,
          assessment_id: `ass-${payload.item.id}`,
          decision: payload.decision,
          final_category: 'other_cyber_fraud',
          confirmed_flags: [],
          rejected_flags: [],
          remarks: `Quick action (${payload.decision}) from Review Queue`,
          actor: user?.id ?? 'usr-supervisor-01',
        },
        user?.accessToken,
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      setToast(t('workbench.verifiedSaved'));
    },
  });

  const lowRiskIds = useMemo(
    () =>
      items
        .filter((i) => i.verification_status === 'pending' && canBulkVerifyBenign(i.risk_score))
        .map((i) => i.id),
    [items],
  );

  const bulkBenignMutation = useMutation({
    mutationFn: () =>
      traceApi.bulkVerifyBenign(lowRiskIds, user?.id ?? 'usr-supervisor-01', user?.accessToken),
    onSuccess: (count) => {
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      setToast(`${t('queue.bulkBenign')}: ${count}`);
    },
  });

  // Keyboard shortcuts: j/k navigate, Enter open, a accept, m modify, b benign
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return;
      if (items.length === 0) return;
      if (e.key === 'j') {
        setSelectedIndex((prev) => Math.min(items.length - 1, prev + 1));
      } else if (e.key === 'k') {
        setSelectedIndex((prev) => Math.max(0, prev - 1));
      } else if (e.key === 'Enter') {
        navigate(`/indicators/${items[selectedIndex].id}`);
      } else if (e.key === 'a') {
        verifyMutation.mutate({ item: items[selectedIndex], decision: 'confirmed' });
      } else if (e.key === 'm') {
        navigate(`/indicators/${items[selectedIndex].id}`);
      } else if (e.key === 'b' && canBulkVerifyBenign(items[selectedIndex].risk_score)) {
        verifyMutation.mutate({ item: items[selectedIndex], decision: 'benign_false_positive' });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [items, selectedIndex, navigate, verifyMutation]);

  const columns = useMemo<ColumnDef<IndicatorSummary>[]>(
    () => [
      {
        header: t('queue.colIndicator'),
        accessorKey: 'canonical_value',
        cell: ({ row }) => (
          <div>
            <div className="trace-mono text-xs font-medium text-slate-100">
              {row.original.canonical_value}
            </div>
            {row.original.is_whitelisted && (
              <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-300">
                <AlertTriangle className="h-3 w-3" />
                {t('queue.whitelistBanner')}
              </div>
            )}
          </div>
        ),
      },
      {
        header: t('queue.colType'),
        accessorKey: 'indicator_type',
        cell: ({ getValue }) => <Badge>{String(getValue())}</Badge>,
      },
      {
        header: t('queue.colRisk'),
        accessorKey: 'risk_score',
        cell: ({ row }) => (
          <Badge className={getRiskBadgeClass(row.original.risk_level)}>
            {row.original.risk_score}% • {row.original.risk_level}
          </Badge>
        ),
      },
      {
        header: t('queue.colConfidence'),
        accessorKey: 'ai_confidence',
        cell: ({ getValue }) => `${(Number(getValue()) * 100).toFixed(0)}%`,
      },
      {
        header: t('queue.colStatus'),
        accessorKey: 'verification_status',
        cell: ({ getValue }) => <Badge>{String(getValue())}</Badge>,
      },
      {
        header: t('queue.colComplaints'),
        accessorKey: 'complaint_count',
      },
      {
        header: t('queue.colActions'),
        id: 'actions',
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              data-testid={`open-indicator-${row.original.id}`}
              onClick={() => navigate(`/indicators/${row.original.id}`)}
            >
              <ExternalLink className="h-3 w-3" />
              {t('queue.open')}
            </Button>
          </div>
        ),
      },
    ],
    [t, navigate],
  );

  const table = useReactTable({
    data: items,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const filters: Array<{ key: FilterKey; labelKey: string }> = [
    { key: 'all', labelKey: 'queue.filterAll' },
    { key: 'pending', labelKey: 'queue.filterPending' },
    { key: 'confirmed', labelKey: 'queue.filterConfirmed' },
    { key: 'critical', labelKey: 'queue.filterCritical' },
    { key: 'whitelist', labelKey: 'queue.filterWhitelist' },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{t('queue.title')}</h1>
          <p className="text-sm text-slate-400">{t('queue.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'risk' | 'confidence' | 'age')}
            className="h-9 rounded-md border border-trace-border bg-trace-surface px-3 text-xs text-slate-100"
          >
            <option value="risk">{t('queue.sortRisk')}</option>
            <option value="confidence">{t('queue.sortConfidence')}</option>
            <option value="age">{t('queue.sortAge')}</option>
          </select>
          <Button
            variant="secondary"
            size="sm"
            disabled={lowRiskIds.length === 0 || bulkBenignMutation.isPending}
            onClick={() => bulkBenignMutation.mutate()}
            title={t('queue.bulkBlocked')}
          >
            {t('queue.bulkBenign')} ({lowRiskIds.length})
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        {filters.map((f) => (
          <Button
            key={f.key}
            size="sm"
            variant={filter === f.key ? 'default' : 'outline'}
            onClick={() => {
              setFilter(f.key);
              setSelectedIndex(0);
            }}
          >
            {t(f.labelKey)}
          </Button>
        ))}
      </div>

      {toast && (
        <div className="rounded border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs text-emerald-200">
          {toast}
        </div>
      )}

      <Card className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-trace-border bg-trace-panel/70 text-xs uppercase text-slate-400">
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((header) => (
                  <th key={header.id} className="px-4 py-3 font-medium">
                    {flexRender(header.column.columnDef.header, header.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-trace-border/60">
            {table.getRowModel().rows.map((row, idx) => (
              <tr
                key={row.id}
                onClick={() => setSelectedIndex(idx)}
                className={cn(
                  'cursor-pointer transition-colors hover:bg-slate-800/40',
                  idx === selectedIndex && 'bg-sky-600/10 outline outline-1 outline-sky-500/40',
                )}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id} className="px-4 py-3 align-middle text-xs text-slate-200">
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
