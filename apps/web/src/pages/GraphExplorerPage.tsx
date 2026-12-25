import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { save, jsonFile } from '@/lib/download';
import { useLocation, useSearchParams } from 'react-router-dom';
import { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import type { WeakEdgeHypothesis } from '@/api/types';
import { usePermissions } from '@/auth/access';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card, Textarea } from '@/components/ui';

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
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [selectedNode, setSelectedNode] = useState<Record<string, string> | null>(null);
  const cache = useQueryClient();
  const { can } = usePermissions();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  const { data, isError } = useQuery({
    queryKey: ['graph', seedId, depth],
    enabled: !!seedId,
    queryFn: () => traceApi.getGraph(seedId, user?.accessToken, depth),
  });

  const hypotheses = data?.hypotheses ?? [];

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
          return {
            data: {
              ...n,
              label: labelFull,
              dispLabel,
              ...(n.cluster_id ? { parent: 'cluster-' + n.cluster_id } : {}),
            },
          };
        }),
        ...data.edges.filter(
          (e) =>
            !strength ||
            e.data.strength === strength ||
            (strength === 'weak' && e.data.strength === 'similarity'),
        ),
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
            label: 'data(dispLabel)',
            color: '#0F172A',
            'font-size': 10,
            'font-family': 'IBM Plex Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-wrap': 'ellipsis',
            'text-max-width': '130px',
            'text-background-color': '#FFFFFF',
            'text-background-opacity': 0.72,
            'text-background-padding': '2px',
            'background-color': '#FFFFFF',
            shape: 'round-rectangle',
            width: 30,
            height: 30,
            'border-width': 2,
            'border-color': '#0F223D',
          },
        },
        {
          selector: 'node[indicator_type = "upi_vpa"]',
          style: { 'border-color': '#B45309' },
        },
        {
          selector: 'node[indicator_type = "payment_link"]',
          style: { 'border-color': '#6B21A8', shape: 'round-rectangle' },
        },
        {
          selector: 'node[risk_level = "critical"]',
          style: { 'border-color': '#BE123C', 'border-width': 3 },
        },
        {
          selector: ':parent',
          style: {
            'background-color': '#EEF2F7',
            'background-opacity': 0.55,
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
  }, [data, layout, strength]);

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
        <select
          aria-label={t('desk.choose')}
          value={seedId}
          onChange={(e) => setChosen(e.target.value)}
          className="min-w-[260px]"
        >
          <option value="">{t('desk.choose')}</option>
          {registry.data?.map((i) => (
            <option value={i.id} key={i.id}>
              {defang(i.canonical_value)}
            </option>
          ))}
        </select>
      </div>

      {(registry.isError || isError) && (
        <p role="alert" className="message danger">
          {t('desk.requestError')}
        </p>
      )}

      {/* Light Floating Controls & Suppression Bar */}
      <Card className="pad actions justify-between">
        <div className="actions">
          <label className="flex items-center gap-1.5">
            <span>{t('desk.layout')}</span>
            <select value={layout} onChange={(e) => setLayout(e.target.value)}>
              {['cose', 'grid', 'circle', 'breadthfirst'].map((l) => (
                <option key={l}>{l}</option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-1.5">
            <span>{t('desk.depth')}</span>
            <select value={depth} onChange={(e) => setDepth(+e.target.value)}>
              {[1, 2, 3].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
          </label>
          <select aria-label={t('desk.type')} onChange={(e) => setStrength(e.target.value)}>
            <option value="">{t('desk.all')}</option>
            <option value="exact">{t('graph.legendExact')}</option>
            <option value="weak">{t('graph.legendWeak')}</option>
          </select>
          {data && (
            <>
              {[0.8, 1.25].map((f) => (
                <Button
                  key={f}
                  size="sm"
                  variant="outline"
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
            </>
          )}
        </div>

        <div className="actions">
          <Badge className="info">——— {t('graph.legendExact')}</Badge>
          <Badge>- - - {t('graph.legendWeak')}</Badge>
          {!demo && data?.suppression && (
            <Badge className="low font-forensic">
              <ShieldCheck size={11} />
              {t('graph.suppressed')}: {data.suppression.suppressed_cdn_ip_edges}
            </Badge>
          )}
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="overflow-hidden p-2 xl:col-span-2">
          <div ref={containerRef} data-testid="cytoscape-canvas" className="dots" />
        </Card>

        <div className="space-y-4">
          <Card className="pad space-y-2">
            <h2>{t('graph.nodeDetails')}</h2>
            {selectedNode ? (
              <div className="space-y-1.5 rounded border border-[var(--line)] bg-[var(--canvas)] p-3 text-xs">
                <div>
                  <span className="micro-label block">Label</span>
                  <span className="font-forensic font-medium text-[var(--ink)]">
                    {selectedNode.label}
                  </span>
                </div>
                <div className="spread pt-1">
                  <span>
                    <span className="meta">Type:</span>{' '}
                    <span className="font-forensic">{selectedNode.indicator_type}</span>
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
