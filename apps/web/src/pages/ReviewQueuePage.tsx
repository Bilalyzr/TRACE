import { request } from '@/api/client';
import { save } from '@/lib/download';
import { useLocation } from 'react-router-dom';
import { useQueries } from '@tanstack/react-query';
import { usePermissions } from '@/auth/access';
import { filters as schema } from '@/lib/validation';
import { Modal, State } from '@/components/Shared';
import { defang } from '@/lib/utils';
import { demo } from '@/lib/mode';
import { FRD_FRAUD_CATEGORIES } from '@/api/types';
import { useEffect, useMemo, useState } from 'react';
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table';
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

  const registry = useLocation().pathname === '/registry';
  const { can } = usePermissions();
  const download = useMutation({
    mutationFn: async (format: 'csv' | 'xlsx' | 'stix' | 'misp') => {
      const response = await request('/v1/exports?format=' + format, user!.accessToken);
      save(
        await response.blob(),
        'TRACE-registry.' + format + (['misp', 'stix'].includes(format) ? '.json' : ''),
      );
    },
  });
  const verify = can('assessment:verify');
  const [bulk, setBulk] = useState(false);
  const empty = { q: '', risk: '', type: '', from: '', to: '', category: '' };
  const [facets, set] = useState(empty);
  const {
    data: rawItems = [],
    isLoading,
    error,
  } = useQuery({
    queryKey: ['indicators', sortBy],
    queryFn: () => traceApi.listIndicators({ sort_by: sortBy }, user?.accessToken),
  });

  const records = useQueries({
    queries: (facets.category ? rawItems : []).map((i) => ({
      queryKey: ['indicator', i.id],
      queryFn: () => traceApi.getIndicator(i.id, user?.accessToken),
    })),
  });
  const items = (() => {
    if (!schema.safeParse(facets).success) return [];
    const subset = rawItems.filter((r, i) => {
      const category = records[i]?.data;
      return (
        (!facets.category ||
          (category?.website_type_verified ?? category?.website_type_ai) === facets.category) &&
        (!facets.risk || facets.risk === r.risk_level.toLowerCase()) &&
        (!facets.type || facets.type === r.indicator_type) &&
        (!facets.from || r.first_seen_at.slice(0, 10) >= facets.from) &&
        (!facets.to || r.first_seen_at.slice(0, 10) <= facets.to) &&
        (r.id + ' ' + r.canonical_value).toLowerCase().includes(facets.q.trim().toLowerCase())
      );
    });
    if (filter === 'pending') return subset.filter((i) => i.verification_status === 'pending');
    if (filter === 'confirmed') return subset.filter((i) => i.verification_status === 'confirmed');
    if (filter === 'critical') {
      return subset.filter((i) => i.risk_level === 'critical' || i.risk_level === 'high');
    }
    if (filter === 'whitelist') return subset.filter((i) => i.is_whitelisted);
    return subset;
  })();

  async function assessment(id: string) {
    const row = await traceApi.getIndicator(id, user?.accessToken);
    if (!row.assessment_id) throw Error('No assessment');
    return row.assessment_id;
  }
  const verifyMutation = useMutation({
    mutationFn: async (payload: {
      item: IndicatorSummary;
      decision: 'confirmed' | 'benign_false_positive';
    }) =>
      traceApi.submitVerification(
        {
          indicator_id: payload.item.id,
          assessment_id: await assessment(payload.item.id),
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
      for (const k of ['pending-notices','indicator','preflight','indicators']) void queryClient.invalidateQueries({queryKey:[k]});
      setToast(t('workbench.verifiedSaved'));
    },
  });

  const lowRiskIds = useMemo(
    () =>
      items
        .filter(
          (i) =>
            !i.is_whitelisted &&
            i.verification_status === 'pending' &&
            canBulkVerifyBenign(i.risk_score),
        )
        .map((i) => i.id),
    [items],
  );

  const bulkBenignMutation = useMutation({
    mutationFn: async () =>
      traceApi.bulkVerifyBenign(
        demo ? lowRiskIds : await Promise.all(lowRiskIds.map(assessment)),
        user?.id ?? 'usr-supervisor-01',
        user?.accessToken,
      ),
    onSuccess: (count) => {
      for (const k of ['pending-notices','indicator','preflight','indicators']) void queryClient.invalidateQueries({queryKey:[k]});
      setToast(`${t('queue.bulkBenign')}: ${count}`);
    },
  });

  // Keyboard shortcuts: j/k navigate, Enter open, a accept, m modify, b benign
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return;
      if (
        !items[selectedIndex] ||
        document.querySelector('[role=dialog]') ||
        e.ctrlKey ||
        e.metaKey ||
        e.altKey ||
        e.repeat
      )
        return;
      if (e.key === 'Enter' && target?.closest('button,a')) return;
      if (
        (!verify || verifyMutation.isPending || bulkBenignMutation.isPending) &&
        ['a', 'b'].includes(e.key)
      )
        return;
      if (e.key === 'j' || e.key === 'k') {
        const index = Math.max(0, Math.min(items.length - 1, selectedIndex + (e.key === 'j' ? 1 : -1)));
        document.querySelectorAll<HTMLElement>('tbody tr[aria-selected]')[index]?.focus();
      }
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
      } else if (
        e.key === 'b' &&
        !items[selectedIndex].is_whitelisted &&
        canBulkVerifyBenign(items[selectedIndex].risk_score)
      ) {
        verifyMutation.mutate({ item: items[selectedIndex], decision: 'benign_false_positive' });
      }
    };
    document.querySelector('tr[aria-selected=true]')?.scrollIntoView?.({ block: 'nearest' });
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [items, selectedIndex, navigate, verifyMutation, verify, bulkBenignMutation.isPending]);

  const columns = useMemo<ColumnDef<IndicatorSummary>[]>(
    () => [
      {
        header: t('queue.colIndicator'),
        accessorKey: 'canonical_value',
        cell: ({ row }) => (
          <div>
            <div className="trace-mono text-xs font-medium text-inherit">
              {defang(row.original.canonical_value)}
            </div>
            {row.original.is_whitelisted && (
              <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-[var(--fg)] high">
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
    autoResetPageIndex: false,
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
          <h1 className=" text-inherit">{t(registry ? 'nav.registry' : 'queue.title')}</h1>
          <p className="text-sm text-[var(--slate)]">{t('queue.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'risk' | 'confidence' | 'age')}
            className="h-9 rounded-md border border-trace-border bg-trace-surface px-3 text-xs text-inherit"
          >
            <option value="risk">{t('queue.sortRisk')}</option>
            <option value="confidence">{t('queue.sortConfidence')}</option>
            <option value="age">{t('queue.sortAge')}</option>
          </select>
          <Button
            variant="secondary"
            size="sm"
            disabled={!verify || lowRiskIds.length === 0 || bulkBenignMutation.isPending}
            onClick={() => setBulk(true)}
            title={t('queue.bulkBlocked')}
          >
            {t('queue.bulkBenign')} ({lowRiskIds.length})
          </Button>
        </div>
      </div>

      {!demo && can('export:read') && registry && (
        <div className="actions">
          <span className="meta">
            {t('desk.scope')} · {t('desk.export')} (≤ 1000)
          </span>
          {(['csv', 'xlsx', 'stix', 'misp'] as const).map((format) => (
            <Button
              variant="outline"
              key={format}
              disabled={download.isPending}
              onClick={() => download.mutate(format)}
            >
              {format.toUpperCase()}
            </Button>
          ))}
          <State error={download.error} />
        </div>
      )}
      {bulk && (
        <Modal title={t('queue.bulkBenign')} close={() => setBulk(false)}>
          <p>{t('queue.bulkBlocked')}</p>
          <code>{lowRiskIds.length}</code>
          <Button
            disabled={!verify || !lowRiskIds.length}
            onClick={() => {
              setBulk(false);
              bulkBenignMutation.mutate();
            }}
          >
            {t('desk.confirm')}
          </Button>
        </Modal>
      )}
      <Card className="pad actions">
        {Object.keys(empty).map((k) => {
          const key = k as keyof typeof empty;
          const label = t(
            {
              q: 'common.search',
              risk: 'queue.colRisk',
              type: 'desk.type',
              category: 'workbench.category',
              from: 'desk.from',
              to: 'desk.to',
            }[key],
          );
          const options =
            key === 'risk'
              ? ['critical', 'high', 'medium', 'low']
              : key === 'type'
                ? [...new Set(rawItems.map((r) => r.indicator_type))]
                : key === 'category'
                  ? FRD_FRAUD_CATEGORIES
                  : null;
          const update = (value: string) => {
            set({ ...facets, [key]: value });
            setSelectedIndex(0);
          };
          return (
            <label key={key} className="meta grid gap-1">
              {label}
              {options ? (
                <select
                  style={{ maxWidth: 180 }}
                  value={facets[key]}
                  onChange={(e) => update(e.target.value)}
                >
                  <option value="">{t('queue.filterAll')}</option>
                  {options.map((v) => (
                    <option key={v} value={v}>
                      {key === 'risk' ? t('desk.' + v) : v.replaceAll('_', ' ')}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  type={key === 'q' ? 'search' : 'date'}
                  maxLength={256}
                  value={facets[key]}
                  onChange={(e) => update(e.target.value)}
                />
              )}
            </label>
          );
        })}
        <Button
          variant="ghost"
          onClick={() => {
            set(empty);
            setFilter('all');
            setSelectedIndex(0);
          }}
        >
          {t('desk.reset')}
        </Button>
      </Card>
      <div className="actions">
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

      {toast && <div className="rounded border   px-4 py-2 text-xs text-[var(--fg)] low">{toast}</div>}

      {items.some((i) => i.is_whitelisted) && (
        <div className="message hold">{t('queue.whitelistBanner')}</div>
      )}
      <div className="actions meta">
        <kbd>J / K</kbd>
        {t('desk.move')}
        <kbd>Enter</kbd>
        {t('queue.open')}
        {verify && (
          <>
            <kbd>A</kbd>
            {t('queue.quickAccept')}
            <kbd>M</kbd>
            {t('queue.quickModify')}
            <kbd>B</kbd>
            {t('queue.quickBenign')}
          </>
        )}
        <kbd>?</kbd>
        {t('desk.help')}
      </div>
      <State
        loading={isLoading || records.some((r) => r.isLoading)}
        error={error || verifyMutation.error || bulkBenignMutation.error}
        empty={!items.length}
      />
      <Card className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-trace-border bg-trace-panel/70 text-xs uppercase text-[var(--slate)]">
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
                tabIndex={-1}
                key={row.id}
                aria-selected={idx === selectedIndex}
                onClick={() => setSelectedIndex(idx)}
                className={cn(
                  'cursor-pointer transition-colors hover:bg-white/40',
                  idx === selectedIndex && ' outline outline-1 ',
                )}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id} className="px-4 py-3 align-middle text-xs text-inherit">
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
