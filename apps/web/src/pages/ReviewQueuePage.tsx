import { request, traceApi } from '@/api/client';
import { save } from '@/lib/download';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQueries, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { usePermissions } from '@/auth/access';
import { filters as schema } from '@/lib/validation';
import { Modal, State } from '@/components/Shared';
import { cn, defang } from '@/lib/utils';
import { demo } from '@/lib/mode';
import { FRD_FRAUD_CATEGORIES, getRiskBadgeClass, type IndicatorSummary } from '@/api/types';
import { useEffect, useMemo, useRef, useState } from 'react';
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table';
import { AlertTriangle, ExternalLink } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { canBulkVerifyBenign } from '@/auth/rbac';
import { Badge, Button, Card } from '@/components/ui';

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
        (r.id + ' ' + r.canonical_value + ' ' + r.district)
          .toLowerCase()
          .includes(facets.q.trim().toLowerCase())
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
      for (const k of ['pending-notices', 'indicator', 'preflight', 'indicators'])
        void queryClient.invalidateQueries({ queryKey: [k] });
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
      for (const k of ['pending-notices', 'indicator', 'preflight', 'indicators'])
        void queryClient.invalidateQueries({ queryKey: [k] });
      setToast(`${t('queue.bulkBenign')}: ${count}`);
    },
  });

  const shortcutStateRef = useRef({
    items,
    selectedIndex,
    navigate,
    verifyMutation,
    verify,
    bulkPending: bulkBenignMutation.isPending,
  });
  shortcutStateRef.current = {
    items,
    selectedIndex,
    navigate,
    verifyMutation,
    verify,
    bulkPending: bulkBenignMutation.isPending,
  };

  useEffect(() => {
    document.querySelector('tr[aria-selected=true]')?.scrollIntoView?.({ block: 'nearest' });
  }, [selectedIndex, items.length]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const {
        items: curItems,
        selectedIndex: curIdx,
        navigate: go,
        verifyMutation: vMut,
        verify: canVer,
        bulkPending,
      } = shortcutStateRef.current;
      const target = e.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return;
      if (
        !curItems[curIdx] ||
        document.querySelector('[role=dialog]') ||
        e.ctrlKey ||
        e.metaKey ||
        e.altKey ||
        e.repeat
      )
        return;
      if (e.key === 'Enter' && target?.closest('button,a')) return;
      if ((!canVer || vMut.isPending || bulkPending) && ['a', 'b'].includes(e.key)) return;
      if (e.key === 'j' || e.key === 'k') {
        const index = Math.max(0, Math.min(curItems.length - 1, curIdx + (e.key === 'j' ? 1 : -1)));
        document.querySelectorAll<HTMLElement>('tbody tr[aria-selected]')[index]?.focus();
      }
      if (e.key === 'j') {
        setSelectedIndex((prev) => Math.min(curItems.length - 1, prev + 1));
      } else if (e.key === 'k') {
        setSelectedIndex((prev) => Math.max(0, prev - 1));
      } else if (e.key === 'Enter') {
        go(`/indicators/${curItems[curIdx].id}`);
      } else if (e.key === 'a') {
        vMut.mutate({ item: curItems[curIdx], decision: 'confirmed' });
      } else if (e.key === 'm') {
        go(`/indicators/${curItems[curIdx].id}`);
      } else if (
        e.key === 'b' &&
        !curItems[curIdx].is_whitelisted &&
        canBulkVerifyBenign(curItems[curIdx].risk_score)
      ) {
        vMut.mutate({ item: curItems[curIdx], decision: 'benign_false_positive' });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const columns = useMemo<ColumnDef<IndicatorSummary>[]>(
    () => [
      {
        header: t('queue.colIndicator'),
        accessorKey: 'canonical_value',
        cell: ({ row }) => (
          <div>
            <div className="font-forensic text-xs font-medium text-[var(--ink)]">
              {defang(row.original.canonical_value)}
            </div>
            <div className="font-forensic mt-0.5 text-[11px] text-[var(--muted)]">
              {row.original.unit} · {row.original.district} · {row.original.registry_status}
            </div>
            {row.original.is_whitelisted && (
              <div className="mt-1 inline-flex items-center gap-1 rounded border border-[var(--hold-edge)] bg-[var(--hold-bg)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--hold)]">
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
        cell: ({ getValue }) => <Badge className="font-forensic">{String(getValue())}</Badge>,
      },
      {
        header: t('queue.colRisk'),
        accessorKey: 'risk_score',
        cell: ({ row }) => (
          <Badge className={cn('font-forensic', getRiskBadgeClass(row.original.risk_level))}>
            {row.original.risk_score}% • {row.original.risk_level}
          </Badge>
        ),
      },
      {
        header: t('queue.colConfidence'),
        accessorKey: 'ai_confidence',
        cell: ({ getValue }) => (
          <span className="font-forensic text-xs">{(Number(getValue()) * 100).toFixed(0)}%</span>
        ),
      },
      {
        header: t('queue.colStatus'),
        accessorKey: 'verification_status',
        cell: ({ getValue }) => {
          const val = String(getValue());
          return <Badge className={val}>{t('desk.' + val, { defaultValue: val })}</Badge>;
        },
      },
      {
        header: t('queue.colComplaints'),
        accessorKey: 'complaint_count',
        cell: ({ getValue }) => <span className="font-forensic font-medium">{String(getValue())}</span>,
      },
      {
        header: t('queue.colActions'),
        id: 'actions',
        cell: ({ row }) => (
          <Button
            size="sm"
            variant="outline"
            data-testid={`open-indicator-${row.original.id}`}
            onClick={() => navigate(`/indicators/${row.original.id}`)}
          >
            <ExternalLink className="h-3 w-3" />
            {t('queue.open')}
          </Button>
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

  const filterChips: Array<{ key: FilterKey; labelKey: string }> = [
    { key: 'all', labelKey: 'queue.filterAll' },
    { key: 'pending', labelKey: 'queue.filterPending' },
    { key: 'confirmed', labelKey: 'queue.filterConfirmed' },
    { key: 'critical', labelKey: 'queue.filterCritical' },
    { key: 'whitelist', labelKey: 'queue.filterWhitelist' },
  ];

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <h1>{t(registry ? 'nav.registry' : 'queue.title')}</h1>
          <p className="meta mt-0.5">{t('queue.subtitle')}</p>
        </div>
        <div className="actions">
          <select
            aria-label={t('queue.sortBy')}
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'risk' | 'confidence' | 'age')}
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
        <div className="actions rounded-md border border-[var(--line)] bg-[var(--stone)] px-3 py-2">
          <span className="meta font-medium">
            {t('desk.scope')} · {t('desk.export')} (≤ 1000)
          </span>
          {(['csv', 'xlsx', 'stix', 'misp'] as const).map((format) => (
            <Button
              variant="outline"
              size="sm"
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
          <code className="font-forensic">{lowRiskIds.length}</code>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setBulk(false)}>
              {t('auth.cancel')}
            </Button>
            <Button
              disabled={!verify || !lowRiskIds.length}
              onClick={() => {
                setBulk(false);
                bulkBenignMutation.mutate();
              }}
            >
              {t('desk.confirm')}
            </Button>
          </div>
        </Modal>
      )}

      <Card className="pad filter-grid">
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
            <label key={key}>
              {label}
              {options ? (
                <select value={facets[key]} onChange={(e) => update(e.target.value)}>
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
          variant="outline"
          onClick={() => {
            set(empty);
            setFilter('all');
            setSelectedIndex(0);
          }}
        >
          {t('desk.reset')}
        </Button>
      </Card>

      <div className="spread">
        <div className="actions filter-chips">
          {filterChips.map((f) => (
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
      </div>

      {toast && (
        <div role="status" className="message low">
          {toast}
        </div>
      )}

      {items.some((i) => i.is_whitelisted) && (
        <div className="message hold">
          <AlertTriangle size={15} />
          {t('queue.whitelistBanner')}
        </div>
      )}

      <State
        loading={isLoading || records.some((r) => r.isLoading)}
        error={error || verifyMutation.error || bulkBenignMutation.error}
        empty={!items.length}
      />

      <Card className="overflow-hidden">
        <div className="scroll max-h-[620px]">
          <table>
            <thead className="sticky top-0 z-10">
              {table.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  {hg.headers.map((header) => (
                    <th key={header.id}>
                      {flexRender(header.column.columnDef.header, header.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row, idx) => (
                <tr
                  tabIndex={-1}
                  key={row.id}
                  aria-selected={idx === selectedIndex}
                  onClick={() => setSelectedIndex(idx)}
                  className="cursor-pointer"
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id}>
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
