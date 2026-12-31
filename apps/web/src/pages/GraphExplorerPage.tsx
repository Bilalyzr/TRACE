import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { save, jsonFile } from '@/lib/download';
import { useLocation, useSearchParams } from 'react-router-dom';
import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AtSign,
  Bitcoin,
  Check,
  CreditCard,
  Globe,
  Landmark,
  type LucideIcon,
  Mail,
  Network,
  Phone,
  Server,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import type { WeakEdgeHypothesis } from '@/api/types';
import { usePermissions } from '@/auth/access';
import { useAuth } from '@/auth/auth';
import { Combobox } from '@/components/Shared';
import { Badge, Button, Card, Textarea } from '@/components/ui';

// ---- Node type → logo + colour ---------------------------------------------
// Inline (offline-safe) stroke-SVG glyphs baked into each Cytoscape node so a
// node visually reads as the kind of value it holds.
const ICON_PATHS: Record<string, string> = {
  url: '<circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3c2.6 2.5 2.6 15.5 0 18M12 3c-2.6 2.5-2.6 15.5 0 18"/>',
  domain:
    '<circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3c2.6 2.5 2.6 15.5 0 18M12 3c-2.6 2.5-2.6 15.5 0 18"/>',
  ip: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><line x1="7" y1="7.5" x2="7.02" y2="7.5"/><line x1="7" y1="16.5" x2="7.02" y2="16.5"/>',
  email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  phone:
    '<path d="M5 3h4l2 5-2.5 1.5a12 12 0 0 0 5 5L16 11l5 2v4a2 2 0 0 1-2 2A17 17 0 0 1 3 5a2 2 0 0 1 2-2z"/>',
  upi_vpa: '<circle cx="12" cy="12" r="4"/><path d="M16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-3.4 7.05"/>',
  payment_link: '<rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/>',
  bank_account:
    '<line x1="3" y1="21" x2="21" y2="21"/><line x1="4" y1="10" x2="20" y2="10"/><polyline points="12,3 20,7 4,7 12,3"/><line x1="6" y1="10" x2="6" y2="18"/><line x1="10" y1="10" x2="10" y2="18"/><line x1="14" y1="10" x2="14" y2="18"/><line x1="18" y1="10" x2="18" y2="18"/>',
  crypto:
    '<circle cx="12" cy="12" r="9"/><path d="M9.5 7.5h4a2.25 2.25 0 0 1 0 4.5h-4zM9.5 12h4.25a2.25 2.25 0 0 1 0 4.5H9.5zM9.5 7.5v9M11 6v1.5M11 16.5v1.5M13 6v1.5M13 16.5v1.5"/>',
  social: '<circle cx="12" cy="8" r="4"/><path d="M4 20a8 8 0 0 1 16 0"/>',
  default: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/>',
};

const TYPE_COLOR: Record<string, string> = {
  url: '#0F223D',
  domain: '#0891B2',
  ip: '#2563EB',
  email: '#0D9488',
  phone: '#0D9488',
  upi_vpa: '#B45309',
  payment_link: '#6B21A8',
  bank_account: '#475569',
  crypto: '#D97706',
  social: '#DB2777',
  default: '#0F223D',
};

const TYPE_ICON: Record<string, LucideIcon> = {
  url: Globe,
  domain: Globe,
  ip: Server,
  email: Mail,
  phone: Phone,
  upi_vpa: AtSign,
  payment_link: CreditCard,
  bank_account: Landmark,
  crypto: Bitcoin,
  social: User,
  default: Network,
};

function iconKey(type = ''): string {
  const s = type.toLowerCase();
  if (s.includes('upi') || s.includes('vpa')) return 'upi_vpa';
  if (s.includes('payment') || s.includes('card')) return 'payment_link';
  if (s.includes('domain')) return 'domain';
  if (s.includes('url') || s.includes('link')) return 'url';
  if (s.includes('ip')) return 'ip';
  if (s.includes('mail')) return 'email';
  if (s.includes('phone') || s.includes('msisdn') || s.includes('mobile')) return 'phone';
  if (s.includes('crypto') || s.includes('wallet') || s.includes('btc') || s.includes('eth'))
    return 'crypto';
  if (s.includes('bank') || s.includes('account') || s.includes('ifsc')) return 'bank_account';
  if (
    s.includes('social') ||
    s.includes('handle') ||
    s.includes('telegram') ||
    s.includes('insta') ||
    s.includes('whatsapp')
  )
    return 'social';
  return 'default';
}

function nodeColor(type: string, risk: string): string {
  if (risk === 'critical') return '#BE123C';
  return TYPE_COLOR[iconKey(type)] ?? TYPE_COLOR.default;
}

function nodeIcon(type: string, color: string): string {
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${color}" ` +
    `stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICON_PATHS[iconKey(type)] ?? ICON_PATHS.default}</svg>`;
  return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
}

function NodeGlyph({ type, risk, size = 13 }: { type: string; risk: string; size?: number }) {
  const Ic = TYPE_ICON[iconKey(type)] ?? Network;
  return <Ic size={size} className="shrink-0" style={{ color: nodeColor(type, risk) }} aria-hidden />;
}

export function GraphExplorerPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const [chosen, setChosen] = useState('');
  const registry = useQuery({
    queryKey: ['indicators', 'risk'],
    queryFn: () => traceApi.listIndicators({ sort_by: 'risk' }, user?.accessToken),
  });
  const seedId =
    chosen || location.state?.indicator || searchParams.get('indicator') || (demo ? 'ind-apex-a' : '');

  const graph = useRef<cytoscape.Core | null>(null);
  const [depth, setDepth] = useState(2);
  const [layout, setLayout] = useState('cose');
  const [strength, setStrength] = useState('');
  const [showLabels, setShowLabels] = useState(true);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [selectedNode, setSelectedNode] = useState<Record<string, string> | null>(null);
  const cache = useQueryClient();
  const { can } = usePermissions();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  const { data, isError } = useQuery({
    queryKey: ['graph', user?.id, seedId, depth],
    enabled: !!seedId,
    queryFn: () => traceApi.getGraph(seedId, user?.accessToken, depth),
  });

  const hypotheses = data?.hypotheses ?? [];
  const visibleEdges = useMemo(
    () => (data?.edges ?? []).filter(
      ({ data: edge }) =>
        !strength || edge.strength === strength ||
        (strength === 'weak' && edge.strength === 'similarity'),
    ),
    [data, strength],
  );
  const labels = new Map(data?.nodes.map(({ data: node }) => [node.id, defang(node.label)]));

  useEffect(() => {
    if (!containerRef.current || !data) return;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [
        ...Array.from(
          new Set(data.nodes.flatMap((n) => (n.data.cluster_id ? [n.data.cluster_id] : []))),
        ).map((id) => ({ data: { id: 'cluster-' + id, label: '' } })),
        ...data.nodes.map(({ data: n }) => {
          const labelFull = defang(n.label);
          // Live indicators are long URLs/hashes — truncate the on-graph label
          // (middle ellipsis keeps the distinguishing tail); full value stays in
          // `label` for the Selected Node Details panel.
          const dispLabel =
            labelFull.length > 20
              ? labelFull.slice(0, 11) + '…' + labelFull.slice(-6)
              : labelFull;
          const color = nodeColor(n.indicator_type ?? '', n.risk_level ?? '');
          return {
            data: {
              ...n,
              label: labelFull,
              dispLabel,
              icon: nodeIcon(n.indicator_type ?? '', color),
              borderColor: color,
              ...(n.cluster_id ? { parent: 'cluster-' + n.cluster_id } : {}),
            },
          };
        }),
        ...visibleEdges,
      ],
      layout: {
        name: layout,
        animate: false,
        padding: 40,
        nodeDimensionsIncludeLabels: true,
        ...(layout === 'cose'
          ? { nodeRepulsion: 14000, idealEdgeLength: 130, componentSpacing: 140, gravity: 0.25 }
          : {}),
      } as cytoscape.LayoutOptions,
      style: [
        {
          selector: 'node',
          style: {
            label: showLabels ? 'data(dispLabel)' : '',
            color: '#0F172A',
            'font-size': 10,
            'font-weight': 500,
            'font-family': 'IBM Plex Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 7,
            'text-wrap': 'ellipsis',
            'text-max-width': '120px',
            'text-background-color': '#FFFFFF',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
            // White chip carrying the type logo, ringed in the type colour.
            'background-color': '#FFFFFF',
            'background-image': 'data(icon)',
            'background-fit': 'none',
            'background-width': '56%',
            'background-height': '56%',
            'background-clip': 'node',
            shape: 'round-rectangle',
            width: 46,
            height: 46,
            'border-width': 2.5,
            'border-color': 'data(borderColor)',
          },
        },
        {
          // Seed indicator — cyan ring, slightly larger so the focus is obvious.
          selector: 'node[?is_seed]',
          style: {
            width: 58,
            height: 58,
            'border-width': 4,
            'border-color': '#0EA5E9',
            'background-width': '52%',
            'background-height': '52%',
          },
        },
        {
          selector: 'node[risk_level = "critical"]',
          style: { 'border-width': 3.5 },
        },
        {
          selector: ':parent',
          style: {
            'background-color': '#EEF2F7',
            'background-opacity': 0.55,
            'background-image': 'none',
            'border-color': '#CBD5E1',
            'border-width': 1,
            padding: '20px',
          },
        },
        {
          selector: 'edge[strength = "exact"]',
          style: {
            width: 2.2,
            'line-color': '#0F223D',
            'line-style': 'solid',
            'target-arrow-shape': 'triangle',
            'target-arrow-color': '#0F223D',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8.5,
            color: '#475569',
          },
        },
        {
          selector: 'edge[strength = "weak"], edge[strength = "similarity"]',
          style: {
            width: 1.7,
            'line-color': '#64748B',
            'line-style': 'dashed',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8.5,
            color: '#475569',
          },
        },
      ],
    });

    graph.current = cy;
    setSelectedNode(null);
    cy.on('tap', 'node', (ev) => {
      setSelectedNode(ev.target.data() as Record<string, string>);
    });

    return () => {
      graph.current = null;
      cy.destroy();
    };
  }, [data, layout, visibleEdges, showLabels]);

  // Accessible, keyboard-navigable index of the graph nodes (the canvas itself
  // is not screen-reader accessible).
  const nodeList = (data?.nodes ?? []).map((n) => ({
    id: n.data.id,
    label: defang(n.data.label),
    type: n.data.indicator_type ?? '',
    risk: n.data.risk_level ?? '',
  }));
  const focusNode = (id: string) => {
    const cy = graph.current;
    const el = cy?.getElementById(id);
    if (cy && el && el.length) {
      cy.animate({ center: { eles: el }, zoom: Math.max(cy.zoom(), 1) }, { duration: 300 });
      setSelectedNode(el.data() as Record<string, string>);
    }
  };

  const handleDecision = async (h: WeakEdgeHypothesis, status: 'approved' | 'rejected') => {
    setBusy(true);
    setFailed(false);
    try {
      await traceApi.decideHypothesis(
        h.id,
        status,
        h.version,
        reasons[h.version ?? h.id]?.trim(),
        user?.accessToken,
      );
    } catch {
      setFailed(true);
    } finally {
      await cache.invalidateQueries({ queryKey: ['graph'] });
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <h1>{t('graph.title')}</h1>
          <p className="meta mt-0.5">{t('graph.subtitle')}</p>
        </div>
        <Combobox
          id="graph-indicator"
          className="w-full min-w-[260px] sm:w-[360px]"
          value={seedId}
          onChange={setChosen}
          placeholder={t('desk.choose')}
          searchPlaceholder={t('graph.searchIndicator')}
          options={(registry.data ?? []).map((i) => ({
            id: i.id,
            label: defang(i.canonical_value),
          }))}
        />
      </div>

      {(registry.isError || isError) && (
        <p role="alert" className="message danger">
          {t('desk.requestError')}
        </p>
      )}

      <div className="message info text-xs" data-testid="graph-disclaimer">
        {data?.disclaimer || t('graph.disclaimer')}
      </div>

      {/* Light Floating Controls, Legends & Suppression Bar */}
      <Card className="pad space-y-3">
        <div className="actions justify-between">
          <div className="actions">
            <div className="row gap-1.5">
              <span className="whitespace-nowrap text-xs font-medium text-[var(--slate)]">
                {t('desk.layout')}
              </span>
              <select
                aria-label={t('desk.layout')}
                value={layout}
                onChange={(e) => setLayout(e.target.value)}
              >
                {['cose', 'grid', 'circle', 'breadthfirst'].map((l) => (
                  <option key={l}>{l}</option>
                ))}
              </select>
            </div>
            <div className="row gap-1.5">
              <span className="whitespace-nowrap text-xs font-medium text-[var(--slate)]">
                {t('desk.depth')}
              </span>
              <select
                aria-label={t('desk.depth')}
                value={depth}
                onChange={(e) => setDepth(+e.target.value)}
              >
                {[1, 2, 3].map((d) => (
                  <option key={d}>{d}</option>
                ))}
              </select>
            </div>
            <div className="row gap-1.5">
              <span className="whitespace-nowrap text-xs font-medium text-[var(--slate)]">
                {t('graph.strengthFilter')}
              </span>
              <select
                aria-label={t('graph.strengthFilter')}
                value={strength}
                onChange={(e) => setStrength(e.target.value)}
              >
                <option value="">{t('desk.all')}</option>
                <option value="exact">{t('graph.legendExact')}</option>
                <option value="weak">{t('graph.legendWeak')}</option>
              </select>
            </div>
            <label className="row gap-1.5 text-xs font-medium text-[var(--slate)]">
              <input
                type="checkbox"
                checked={showLabels}
                onChange={(e) => setShowLabels(e.target.checked)}
              />
              {t('graph.showLabels')}
            </label>
          </div>
          {data && (
            <div className="actions">
              {[0.8, 1.25].map((f) => (
                <Button
                  key={f}
                  size="sm"
                  variant="outline"
                  aria-label={f < 1 ? 'Zoom out' : 'Zoom in'}
                  onClick={() => {
                    const cy = graph.current;
                    if (cy)
                      cy.zoom({
                        level: cy.zoom() * f,
                        renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
                      });
                  }}
                >
                  {f < 1 ? '−' : '+'}
                </Button>
              ))}
              <Button size="sm" variant="outline" onClick={() => graph.current?.fit(undefined, 30)}>
                {t('desk.fit')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  if (graph.current)
                    save(
                      graph.current.png({ full: true, output: 'blob', bg: '#F8FAFC' }),
                      'trace.png',
                    );
                }}
              >
                PNG
              </Button>
              <Button size="sm" variant="outline" onClick={() => jsonFile(data, 'graph')}>
                JSON
              </Button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-[var(--line)] pt-2.5">
          <span className="micro-label">{t('graph.nodeTypes')}</span>
          <div className="node-legend">
            <span className="node-legend-item">
              <Globe size={14} style={{ color: TYPE_COLOR.domain }} aria-hidden />
              {t('graph.legendUrl')}
            </span>
            <span className="node-legend-item">
              <AtSign size={14} style={{ color: TYPE_COLOR.upi_vpa }} aria-hidden />
              {t('graph.legendUpi')}
            </span>
            <span className="node-legend-item">
              <CreditCard size={14} style={{ color: TYPE_COLOR.payment_link }} aria-hidden />
              {t('graph.legendPayment')}
            </span>
            <span className="node-legend-item">
              <ShieldAlert size={14} style={{ color: '#BE123C' }} aria-hidden />
              {t('graph.legendCritical')}
            </span>
          </div>
          <span className="ml-auto flex flex-wrap items-center gap-2">
            <Badge className="info">——— {t('graph.legendExact')}</Badge>
            <Badge>- - - {t('graph.legendWeak')}</Badge>
            {!demo && data?.suppression && (
              <Badge className="low font-forensic">
                <ShieldCheck size={11} />
                {t('graph.suppressed')}: {data.suppression.suppressed_cdn_ip_edges}
              </Badge>
            )}
            {!demo && data?.historical_intel_status && (
              <Badge
                data-testid="historical-intel-badge"
                className={`font-forensic ${data.historical_intel_available ? 'low' : 'muted'}`}
                title={data.historical_intel_note ?? undefined}
              >
                {data.historical_intel_available
                  ? t('graph.historicalAvailable')
                  : t('graph.historicalUnavailable')}
              </Badge>
            )}
          </span>
        </div>
      </Card>

      {!demo && data && (
        <details className="card pad" data-testid="graph-provenance">
          <summary className="cursor-pointer">{t('graph.evidence')} ({visibleEdges.length})</summary>
          {visibleEdges.map(({ data: edge }) => (
            <details key={edge.id} data-testid={'relation-' + edge.id} className="border-t py-2">
              <summary className="cursor-pointer break-all text-sm">
                {edge.edge_type} · {edge.strength} · {String(edge.evidence_ref?.source || t('desk.unavailable'))}
                <span className="block font-forensic text-xs">
                  {labels.get(edge.source)} ↔ {labels.get(edge.target)}
                </span>
              </summary>
              <pre className="whitespace-pre-wrap break-all text-xs">
                {defang(JSON.stringify(edge.evidence_ref ?? {}, null, 2))}
              </pre>
            </details>
          ))}
        </details>
      )}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="relative overflow-hidden p-2 xl:col-span-2">
          <div ref={containerRef} data-testid="cytoscape-canvas" className="dots" />
          {!data && (
            <div className="graph-empty absolute inset-0 bg-[var(--canvas)]">
              <span className="graph-empty-icon">
                <Network size={22} />
              </span>
              <div>
                <p className="font-semibold text-[var(--ink)]">{t('graph.blankTitle')}</p>
                <p className="meta mx-auto mt-1 max-w-xs">{t('graph.blankBody')}</p>
              </div>
            </div>
          )}
        </Card>

        <div className="space-y-4">
          <Card className="pad space-y-2">
            <h2>{t('graph.nodeDetails')}</h2>
            {selectedNode ? (
              <div className="space-y-1.5 rounded border border-[var(--line)] bg-[var(--canvas)] p-3 text-xs">
                <div>
                  <span className="micro-label block">{t('graph.nodeLabel')}</span>
                  <span className="font-forensic font-medium text-[var(--ink)]">
                    {selectedNode.label || selectedNode.id}
                  </span>
                </div>
                <div className="spread pt-1">
                  <span>
                    <span className="meta">{t('desk.type')}:</span>{' '}
                    <span className="font-forensic">
                      {selectedNode.indicator_type || t('graph.clusterLabel')}
                    </span>
                  </span>
                  <span>
                    <span className="meta">{t('graph.clusterLabel')}:</span>{' '}
                    <span className="font-forensic">{selectedNode.cluster_id || '—'}</span>
                  </span>
                </div>
              </div>
            ) : (
              <p className="meta">{t('graph.noNodeSelected')}</p>
            )}
          </Card>

          {!!nodeList.length && (
            <Card className="pad space-y-2">
              <div className="spread">
                <h2>{t('graph.nodeIndex')}</h2>
                <span className="font-forensic pill">
                  {t('graph.nodeCount', { count: nodeList.length })}
                </span>
              </div>
              <p className="meta">{t('graph.nodeIndexHint')}</p>
              <div className="node-index" role="list" aria-label={t('graph.nodeIndex')}>
                {nodeList.map((n) => (
                  <button key={n.id} type="button" onClick={() => focusNode(n.id)}>
                    <NodeGlyph type={n.type} risk={n.risk} />
                    <span className="cell-ellipsis font-forensic flex-1">{n.label}</span>
                    <span className="meta shrink-0">{n.type}</span>
                  </button>
                ))}
              </div>
            </Card>
          )}

          <Card className="pad space-y-3">
            <h2>{t('graph.hypothesesTitle')}</h2>
            {failed && (
              <p role="alert" className="message danger">
                {t('desk.requestError')}
              </p>
            )}
            {!demo && data?.suppression && (
              <p className="font-forensic text-[11px] text-[var(--slate)]">
                {t('graph.suppressed')}: {data.suppression.suppressed_cdn_ip_edges} ·{' '}
                {new Date(data.suppression.evaluated_at).toLocaleString()}
              </p>
            )}
            {!demo && data && !data.suppression && (
              <p className="meta">
                {t('graph.suppressed')}: {t('desk.unavailable')}
              </p>
            )}
            <div className="space-y-3">
              {hypotheses.map((h) => (
                <div
                  key={h.id}
                  data-testid={'hypothesis-' + h.id}
                  className="space-y-2 rounded-md border border-[var(--line)] bg-[var(--canvas)] p-3 text-xs"
                >
                  <div className="font-forensic font-medium text-[var(--ink)]">
                    {defang(h.src)} ↔ {defang(h.dst)}
                  </div>
                  <p className="text-[var(--slate)]">{h.reason}</p>
                  {!demo && h.evidence_ref && (
                    <details>
                      <summary className="cursor-pointer font-medium text-[var(--navy)]">
                        {t('graph.evidence')}
                      </summary>
                      <pre className="font-forensic mt-1 whitespace-pre-wrap break-all rounded border border-[var(--line)] bg-[var(--surface)] p-2 text-[11px]">
                        {defang(JSON.stringify(h.evidence_ref, null, 2))}
                      </pre>
                    </details>
                  )}
                  {h.reviewer && (
                    <p className="font-forensic text-[11px] text-[var(--slate)]">
                      {h.reviewer} · {h.decided_at && new Date(h.decided_at).toLocaleString()} ·{' '}
                      {h.rationale}
                    </p>
                  )}
                  {!demo && can('graph:review') && h.status === 'pending' && (
                    <Textarea
                      aria-label={t('graph.rationale')}
                      maxLength={1000}
                      value={reasons[h.version ?? h.id] ?? ''}
                      onChange={(e) =>
                        setReasons((old) => ({ ...old, [h.version ?? h.id]: e.target.value }))
                      }
                    />
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <Badge className={h.status}>{h.status}</Badge>
                    <div className="flex flex-wrap gap-1.5">
                      <Button
                        size="sm"
                        variant="success"
                        data-testid={`approve-hyp-${h.id}`}
                        disabled={
                          busy ||
                          h.status !== 'pending' ||
                          (!demo &&
                            (!can('graph:review') ||
                              !h.version ||
                              (reasons[h.version ?? h.id]?.trim().length ?? 0) < 5))
                        }
                        onClick={() => void handleDecision(h, 'approved')}
                      >
                        <Check size={12} />
                        {t('graph.approve')}
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid={`reject-hyp-${h.id}`}
                        disabled={
                          busy ||
                          h.status !== 'pending' ||
                          (!demo &&
                            (!can('graph:review') ||
                              !h.version ||
                              (reasons[h.version ?? h.id]?.trim().length ?? 0) < 5))
                        }
                        onClick={() => void handleDecision(h, 'rejected')}
                      >
                        <X size={12} />
                        {t('graph.reject')}
                      </Button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
