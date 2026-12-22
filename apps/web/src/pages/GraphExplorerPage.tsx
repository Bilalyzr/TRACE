import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { save, jsonFile } from '@/lib/download';
import { useLocation } from 'react-router-dom';
import { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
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
  const [depth, setDepth] = useState(2),
    [layout, setLayout] = useState('cose'),
    [strength, setStrength] = useState('');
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
        ...data.nodes.map(({ data: n }) => ({
          data: {
            ...n,
            label: defang(n.label),
            ...(n.cluster_id ? { parent: 'cluster-' + n.cluster_id } : {}),
          },
        })),
        ...data.edges.filter(
          (e) =>
            !strength ||
            e.data.strength === strength ||
            (strength === 'weak' && e.data.strength === 'similarity'),
        ),
      ],
      layout: { name: layout, animate: false, padding: 32 } as cytoscape.LayoutOptions,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#14181f',
            'font-size': 10,
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'background-color': '#fff',
            shape: 'round-rectangle',
            width: 30,
            height: 30,
            'border-width': 2,
            'border-color': '#1b365d',
          },
        },
        {
          selector: 'node[indicator_type = "upi_vpa"]',
          style: { 'border-color': '#b45309' },
        },
        {
          selector: 'node[indicator_type = "payment_link"]',
          style: { 'border-color': '#6b21a8', shape: 'round-rectangle' },
        },
        {
          selector: 'node[risk_level = "critical"]',
          style: { 'border-color': '#9f1239', 'border-width': 3 },
        },
        {
          selector: ':parent',
          style: {
            'background-color': '#eef2f7',
            'background-opacity': 0.55,
            'border-color': '#dddAd2',
            padding: '20px',
          },
        },
        {
          selector: 'edge[strength = "exact"]',
          style: {
            width: 2.5,
            'line-color': '#1b365d',
            'line-style': 'solid',
            'target-arrow-shape': 'triangle',
            'target-arrow-color': '#1b365d',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8,
            color: '#525b68',
          },
        },
        {
          selector: 'edge[strength = "weak"], edge[strength = "similarity"]',
          style: {
            width: 1.8,
            'line-color': '#525b68',
            'line-style': 'dashed',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8,
            color: '#64748b',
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
    <div className="stack">
      <div>
        <h1 className=" text-inherit">{t('graph.title')}</h1>
        <p className="text-sm text-[var(--slate)]">{t('graph.subtitle')}</p>
      </div>
      <div className="actions">
        <select aria-label={t('desk.choose')} value={seedId} onChange={(e) => setChosen(e.target.value)}>
          <option value="">{t('desk.choose')}</option>
          {registry.data?.map((i) => (
            <option value={i.id} key={i.id}>
              {defang(i.canonical_value)}
            </option>
          ))}
        </select>
        {(registry.isError || isError) && <p role="alert">{t('desk.requestError')}</p>}
      </div>

      <div className="panel pad actions">
        <label>
          {t('desk.layout')}{' '}
          <select value={layout} onChange={(e) => setLayout(e.target.value)}>
            {['cose', 'grid', 'circle', 'breadthfirst'].map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
        </label>
        <label>
          {t('desk.depth')}{' '}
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
            <Button variant="outline" onClick={() => graph.current?.fit(undefined, 30)}>
              {t('desk.fit')}
            </Button>
            <Button
              onClick={() => {
                if (graph.current)
                  save(graph.current.png({ full: true, output: 'blob', bg: '#F7F6F2' }), 'trace.png');
              }}
            >
              PNG
            </Button>
            <Button onClick={() => jsonFile(data, 'graph')}>JSON</Button>
          </>
        )}

        <Badge className="  text-[var(--fg)] info">——— {t('graph.legendExact')}</Badge>
        <Badge className="border-slate-500/40 bg-slate-500/15 text-inherit">
          - - - {t('graph.legendWeak')}
        </Badge>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="overflow-hidden p-2 xl:col-span-2">
          <div ref={containerRef} data-testid="cytoscape-canvas" className="dots" />
        </Card>

        <div className="space-y-4">
          <Card className="p-4">
            <h2 className="mb-2 text-sm font-semibold text-inherit">{t('graph.nodeDetails')}</h2>
            {selectedNode ? (
              <div className="space-y-1.5 text-xs text-inherit">
                <div>
                  <span className="text-[var(--slate)]">Label:</span>{' '}
                  <span className="trace-mono text-inherit">{selectedNode.label}</span>
                </div>
                <div>
                  <span className="text-[var(--slate)]">Type:</span> {selectedNode.indicator_type}
                </div>
                <div>
                  <span className="text-[var(--slate)]">{t('graph.clusterLabel')}:</span>{' '}
                  {selectedNode.cluster_id || '—'}
                </div>
              </div>
            ) : (
              <p className="text-xs text-[var(--slate)]">{t('graph.noNodeSelected')}</p>
            )}
          </Card>

          <Card className="p-4">
            <h2 className="mb-3 text-sm font-semibold text-inherit">{t('graph.hypothesesTitle')}</h2>
            <div className="space-y-3">
              {failed && <p role="alert">{t('desk.requestError')}</p>}
              {!demo && data?.suppression && (
                <p>
                  {t('graph.suppressed')}: {data.suppression.suppressed_cdn_ip_edges} (
                  {new Date(data.suppression.evaluated_at).toLocaleString()})
                </p>
              )}
              {!demo && data && !data.suppression && (
                <p>
                  {t('graph.suppressed')}: {t('desk.unavailable')}
                </p>
              )}
              {hypotheses.map((h) => (
                <div key={h.id} className="rounded border border-trace-border bg-trace-bg p-3 text-xs">
                  <div className="font-medium text-inherit">
                    {defang(h.src)} ↔ {defang(h.dst)}
                  </div>
                  <p className="mt-1 text-[var(--slate)]">{h.reason}</p>
                  {!demo && h.evidence_ref && (
                    <details>
                      <summary>{t('graph.evidence')}</summary>
                      <pre className="whitespace-pre-wrap break-all">
                        {defang(JSON.stringify(h.evidence_ref, null, 2))}
                      </pre>
                    </details>
                  )}
                  {h.reviewer && (
                    <p>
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
                  <div className="mt-2 flex items-center justify-between">
                    <Badge>{h.status}</Badge>
                    <div className="flex gap-1.5">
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
                        <Check className="h-3 w-3" />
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
                        <X className="h-3 w-3" />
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
