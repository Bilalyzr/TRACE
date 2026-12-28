import { request, traceApi } from '@/api/client';
import { save } from '@/lib/download';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQueries, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { usePermissions } from '@/auth/access';
import { filters as schema } from '@/lib/validation';
import { Modal, State, Truncate } from '@/components/Shared';
import { cn, defang } from '@/lib/utils';
import { demo } from '@/lib/mode';
import { ALL_CLASSIFICATION_CATEGORIES, getRiskBadgeClass, type IndicatorSummary } from '@/api/types';
import { useEffect, useMemo, useRef, useState } from 'react';
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table';
import { AlertTriangle, ExternalLink, ListChecks, ShieldAlert, X } from 'lucide-react';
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
    }) => {
      const row = await traceApi.getIndicator(payload.item.id, user?.accessToken);
      if (!row.assessment_id) throw Error('No assessment');
      const fallbackCat =
        row.website_type_verified ||
        row.fraud_type_ai ||
        row.website_type_ai ||
        'other_cyber_fraud';
      const resolvedCat =
        payload.decision === 'benign_false_positive'
          ? 'benign_legitimate'
          : ALL_CLASSIFICATION_CATEGORIES.includes(fallbackCat)
            ? fallbackCat
            : 'other_cyber_fraud';
      return traceApi.submitVerification(
        {
          indicator_id: payload.item.id,
          assessment_id: row.assessment_id,
          decision: payload.decision,
          final_category: resolvedCat,
          confirmed_flags: [],
          rejected_flags: [],
          supporting_evidence_ids: [],
          remarks: `Quick action (${payload.decision}) from Review Queue`,
          actor: user?.id ?? 'usr-supervisor-01',
        },
        user?.accessToken,
      );
    },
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
          <div className="min-w-[180px] max-w-[260px]">
            <Truncate
              copy
              value={defang(row.original.canonical_value)}
              className="font-forensic text-xs font-medium text-[var(--ink)]"
            />
            <div className="font-forensic mt-0.5 truncate text-[11px] text-[var(--muted)]">
              {row.original.unit} · {row.original.district} · {row.original.registry_status}
            </div>
            {row.original.is_whitelisted && (
              <div className="mt-1 inline-flex items-center gap-1 rounded border border-[var(--hold-edge)] bg-[var(--hold-bg)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--hold)]">
                <AlertTriangle className="h-3 w-3 shrink-0" />
                {t('queue.filterWhitelist')}
              </div>
            )}
            {row.original.pending_reassessment && (
              <div className="mt-1 inline-flex items-center gap-1 rounded border border-[var(--high-edge)] bg-[var(--high-bg)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--high)]">
                <AlertTriangle className="h-3 w-3 shrink-0" />
                Stale / Reassess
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
            {row.original.risk_score != null ? `${row.original.risk_score}%` : '—'} •{' '}
            {t('desk.' + row.original.risk_level, { defaultValue: row.original.risk_level })}
          </Badge>
        ),
      },
      {
        header: t('queue.colConfidence'),
        accessorKey: 'ai_confidence',
        cell: ({ getValue }) => {
          const val = getValue() as number | null;
          return (
            <span className="font-forensic text-xs">
              {val != null ? `${(Number(val) * 100).toFixed(0)}%` : '—'}
            </span>
          );
        },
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

  const facetLabels: Record<keyof typeof empty, string> = {
    q: t('common.search'),
    risk: t('queue.colRisk'),
    type: t('desk.type'),
    category: t('workbench.category'),
    from: t('desk.from'),
    to: t('desk.to'),
  };
  const facetChips = (Object.keys(empty) as (keyof typeof empty)[])
    .filter((kk) => facets[kk])
    .map((kk) => ({
      key: kk as string,
      name: facetLabels[kk],
      value: kk === 'risk' ? t('desk.' + facets[kk]) : facets[kk].replaceAll('_', ' '),
    }));
  const statusChip =
    filter !== 'all'
      ? {
          key: '__status',
          name: t('queue.colStatus'),
          value: t(filterChips.find((f) => f.key === filter)!.labelKey),
        }
      : null;
  const activeChips = [...(statusChip ? [statusChip] : []), ...facetChips];
  const clearChip = (key: string) => {
    setSelectedIndex(0);
    if (key === '__status') setFilter('all');
    else set({ ...facets, [key]: '' });
  };
  const resetAll = () => {
    set(empty);
    setFilter('all');
    setSelectedIndex(0);
  };

  // Which column (by id) pins to the left / right edge during horizontal scroll.
  const pinClass = (id: string) =>
    id === 'canonical_value' ? 'col-pin-left' : id === 'actions' ? 'col-pin-right' : '';

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <h1>{t(registry ? 'nav.registry' : 'queue.title')}</h1>
          <p className="meta mt-0.5">{t('queue.subtitle')}</p>
        </div>
        <div className="actions">
          <span className="text-xs font-medium text-[var(--slate)]">{t('queue.sortBy')}</span>
          <select
            aria-label={t('queue.sortBy')}
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'risk' | 'confidence' | 'age')}
          >
            <option value="risk">{t('queue.sortRisk')}</option>
            <option value="confidence">{t('queue.sortConfidence')}</option>
            <option value="age">{t('queue.sortAge')}</option>
          </select>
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
        <Modal title={t('queue.bulkReviewTitle')} close={() => setBulk(false)}>
          <div className="status-block info">
            <ShieldAlert size={18} className="sb-icon" />
            <div className="sb-body">
              <span className="sb-title">{t('queue.bulkScope')}</span>
              <span className="sb-text">{t('queue.bulkScopeDesc')}</span>
            </div>
          </div>
          <p className="text-sm">
            <strong className="font-forensic text-[var(--ink)]">
              {t('queue.bulkCount', { count: lowRiskIds.length })}
            </strong>
          </p>
          <p className="meta">{t('queue.bulkAudited')}</p>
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
              <ListChecks size={14} />
              {t('queue.bulkApply', { count: lowRiskIds.length })}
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
                  ? ALL_CLASSIFICATION_CATEGORIES
                  : null;
          const update = (value: string) => {
            set({ ...facets, [key]: value });
            setSelectedIndex(0);
          };
          return (
            <label key={key} className="field">
              <span>{label}</span>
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
        <Button variant="outline" disabled={!activeChips.length} onClick={resetAll}>
          {t('desk.reset')}
        </Button>
      </Card>

      <div className="actions filter-chips">
        {filterChips.map((f) => (
          <Button
            key={f.key}
            size="sm"
            variant={filter === f.key ? 'default' : 'outline'}
            aria-pressed={filter === f.key}
            onClick={() => {
              setFilter(f.key);
              setSelectedIndex(0);
            }}
          >
            {t(f.labelKey)}
          </Button>
        ))}
      </div>

      {/* Active filters + result count on the left; bulk actions on the right
          (kept separate from the sort control in the header) */}
      <div className="filter-summary">
        <div className="active-filters">
          {activeChips.length > 0 ? (
            <>
              <span className="micro-label">{t('queue.activeFilters')}</span>
              {activeChips.map((c) => (
                <span key={c.key} className="filter-chip">
                  {c.name}: <span className="fc-val">{c.value}</span>
                  <button
                    type="button"
                    aria-label={t('queue.clearFilter', { name: c.name })}
                    onClick={() => clearChip(c.key)}
                  >
                    <X size={11} />
                  </button>
                </span>
              ))}
              <button type="button" className="textlink" onClick={resetAll}>
                {t('queue.clearAll')}
              </button>
            </>
          ) : (
            <span className="result-count" aria-live="polite">
              {t('queue.resultCount', { shown: items.length, total: rawItems.length })}
            </span>
          )}
        </div>
        <div className="actions">
          {activeChips.length > 0 && (
            <span className="result-count" aria-live="polite">
              {t('queue.resultCount', { shown: items.length, total: rawItems.length })}
            </span>
          )}
          <Button
            variant="secondary"
            size="sm"
            disabled={!verify || lowRiskIds.length === 0 || bulkBenignMutation.isPending}
            onClick={() => setBulk(true)}
            title={lowRiskIds.length === 0 ? t('queue.bulkNone') : t('queue.bulkScopeDesc')}
          >
            <ListChecks size={14} />
            {t('queue.bulkBenign')} ({lowRiskIds.length})
          </Button>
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
        error={error || records.find((r) => r.error)?.error || verifyMutation.error || bulkBenignMutation.error}
      />

      {!isLoading && !records.some((r) => r.isLoading) && !error && !records.some((r) => r.error) ? (
        items.length ? (
          <Card className="table-pin overflow-hidden">
            <div className="scroll max-h-[620px]">
              <table className="min-w-[780px]">
                <thead className="sticky top-0 z-10">
                  {table.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((header) => (
                        <th key={header.id} className={pinClass(header.column.id)}>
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
                        <td key={cell.id} className={pinClass(cell.column.id)}>
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        ) : (
          <Card className="pad">
            <div className="empty">
              <p className="font-semibold text-[var(--ink)]">{t('queue.noneMatchTitle')}</p>
              <p className="meta mx-auto mt-1 max-w-sm">{t('queue.noneMatchBody')}</p>
              {activeChips.length > 0 && (
                <Button variant="outline" size="sm" className="mt-3" onClick={resetAll}>
                  {t('queue.clearAll')}
                </Button>
              )}
            </div>
          </Card>
        )
      ) : null}
    </div>
  );
}
