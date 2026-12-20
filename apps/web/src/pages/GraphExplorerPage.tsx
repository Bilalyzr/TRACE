import { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { useQuery } from '@tanstack/react-query';
import { Check, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { traceApi } from '@/api/client';
import type { WeakEdgeHypothesis } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { Badge, Button, Card } from '@/components/ui';

export function GraphExplorerPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [searchParams] = useSearchParams();
  const seedId = searchParams.get('indicator') ?? 'ind-apex-a';

  const containerRef = useRef<HTMLDivElement | null>(null);
  const [selectedNode, setSelectedNode] = useState<Record<string, string> | null>(null);
  const [hypotheses, setHypotheses] = useState<WeakEdgeHypothesis[]>([]);

  const { data } = useQuery({
    queryKey: ['graph', seedId],
    queryFn: () => traceApi.getGraph(seedId, user?.accessToken),
  });

  useEffect(() => {
    if (data?.hypotheses) setHypotheses(data.hypotheses);
  }, [data]);

  useEffect(() => {
    if (!containerRef.current || !data) return;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [...data.nodes, ...data.edges],
      layout: { name: 'cose', animate: false, padding: 32 },
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#e2e8f0',
            'font-size': 10,
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'background-color': '#38bdf8',
            width: 30,
            height: 30,
            'border-width': 2,
            'border-color': '#0f172a',
          },
        },
        {
          selector: 'node[indicator_type = "upi_vpa"]',
          style: { 'background-color': '#f59e0b', shape: 'diamond' },
        },
        {
          selector: 'node[indicator_type = "payment_link"]',
          style: { 'background-color': '#a855f7', shape: 'round-rectangle' },
        },
        {
          selector: 'node[risk_level = "critical"]',
          style: { 'border-color': '#ef4444', 'border-width': 3 },
        },
        {
          selector: 'edge[strength = "exact"]',
          style: {
            width: 2.5,
            'line-color': '#38bdf8',
            'line-style': 'solid',
            'target-arrow-shape': 'triangle',
            'target-arrow-color': '#38bdf8',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8,
            color: '#94a3b8',
          },
        },
        {
          selector: 'edge[strength = "weak"]',
          style: {
            width: 1.8,
            'line-color': '#94a3b8',
            'line-style': 'dashed',
            'curve-style': 'bezier',
            label: 'data(edge_type)',
            'font-size': 8,
            color: '#64748b',
          },
        },
      ],
    });

    cy.on('tap', 'node', (ev) => {
      setSelectedNode(ev.target.data() as Record<string, string>);
    });

    return () => {
      cy.destroy();
    };
  }, [data]);

  const handleDecision = async (id: string, status: 'approved' | 'rejected') => {
    const next = await traceApi.decideHypothesis(id, status);
    setHypotheses(next);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('graph.title')}</h1>
        <p className="text-sm text-slate-400">{t('graph.subtitle')}</p>
      </div>

      <div className="flex flex-wrap gap-3 text-xs">
        <Badge className="border-sky-500/40 bg-sky-500/15 text-sky-300">
          ——— {t('graph.legendExact')}
        </Badge>
        <Badge className="border-slate-500/40 bg-slate-500/15 text-slate-300">
          - - - {t('graph.legendWeak')}
        </Badge>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="overflow-hidden p-2 xl:col-span-2">
          <div
            ref={containerRef}
            data-testid="cytoscape-canvas"
            className="h-[460px] w-full rounded bg-trace-bg"
          />
        </Card>

        <div className="space-y-4">
          <Card className="p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-100">{t('graph.nodeDetails')}</h2>
            {selectedNode ? (
              <div className="space-y-1.5 text-xs text-slate-300">
                <div>
                  <span className="text-slate-400">Label:</span>{' '}
                  <span className="trace-mono text-slate-100">{selectedNode.label}</span>
                </div>
                <div>
                  <span className="text-slate-400">Type:</span> {selectedNode.indicator_type}
                </div>
                <div>
                  <span className="text-slate-400">{t('graph.clusterLabel')}:</span>{' '}
                  {selectedNode.cluster_id || '—'}
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-400">{t('graph.noNodeSelected')}</p>
            )}
          </Card>

          <Card className="p-4">
            <h2 className="mb-3 text-sm font-semibold text-slate-100">
              {t('graph.hypothesesTitle')}
            </h2>
            <div className="space-y-3">
              {hypotheses.map((h) => (
                <div
                  key={h.id}
                  className="rounded border border-trace-border bg-trace-bg p-3 text-xs"
                >
                  <div className="font-medium text-slate-100">
                    {h.src} ↔ {h.dst}
                  </div>
                  <p className="mt-1 text-slate-400">{h.reason}</p>
                  <div className="mt-2 flex items-center justify-between">
                    <Badge>{h.status}</Badge>
                    <div className="flex gap-1.5">
                      <Button
                        size="sm"
                        variant="success"
                        data-testid={`approve-hyp-${h.id}`}
                        disabled={h.status !== 'pending'}
                        onClick={() => void handleDecision(h.id, 'approved')}
                      >
                        <Check className="h-3 w-3" />
                        {t('graph.approve')}
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={h.status !== 'pending'}
                        onClick={() => void handleDecision(h.id, 'rejected')}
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
