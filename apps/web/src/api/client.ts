import { demo as USE_MOCK } from '@/lib/mode';
import {
  INITIAL_INDICATORS,
  MOCK_ALERTS,
  MOCK_AUDIT_LOG,
  MOCK_BATCH,
  MOCK_CONSOLIDATED,
  MOCK_EXPLAIN_FLAGS,
  MOCK_GRAPH_ELEMENTS,
  MOCK_HYPOTHESES,
  MOCK_KPI,
  MOCK_NOTICE_DOCS,
} from './mockData';
import type {
  AlertItem,
  AuditLogItem,
  BatchSummary,
  ExplainFlag,
  GraphEdge,
  GraphNode,
  IndicatorConsolidated,
  IndicatorSummary,
  KPIMetrics,
  NoticeDocumentItem,
  VerificationStatus,
  WeakEdgeHypothesis,
} from './types';

// Mutable in-memory store for interactive local demo & Playwright E2E flows
let indicatorsStore: IndicatorSummary[] = INITIAL_INDICATORS.map((x) => ({ ...x }));
const consolidatedStore: Record<string, IndicatorConsolidated> = structuredClone(MOCK_CONSOLIDATED);
let alertsStore: AlertItem[] = MOCK_ALERTS.map((x) => ({ ...x }));
let hypothesesStore: WeakEdgeHypothesis[] = MOCK_HYPOTHESES.map((x) => ({ ...x }));
let auditStore: AuditLogItem[] = MOCK_AUDIT_LOG.map((x) => ({ ...x }));
let noticeStatusStore: Record<
  string,
  { action_id: string; status: 'draft' | 'final'; approved_by?: string; documents: NoticeDocumentItem[] }
> = {};

function makeHeaders(token?: string): HeadersInit {
  const h: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
}

function failure(status = 0, detail?: string): never {
  window.dispatchEvent(new Event(status === 401 ? 'trace-expired' : 'trace-error'));
  throw new Error(detail || (status === 403 ? 'Forbidden' : 'Request failed'));
}
async function readErrorDetail(response: Response): Promise<string | undefined> {
  try {
    const text = await response.text();
    if (!text) return undefined;
    const parsed = JSON.parse(text) as { detail?: unknown };
    return typeof parsed.detail === 'string' && parsed.detail.trim()
      ? parsed.detail.trim()
      : undefined;
  } catch {
    return undefined;
  }
}
export async function request(url: string, token: string, method = 'GET', body?: unknown) {
  if (USE_MOCK || !token) return failure();
  const response = await fetch(url, {
    method,
    headers: makeHeaders(token),
    body: body === undefined ? undefined : JSON.stringify(body),
  }).catch(() => failure());
  if (!response.ok) failure(response.status, await readErrorDetail(response));
  return response;
}
async function tryFetch<T>(url: string, init?: RequestInit): Promise<T | null> {
  if (USE_MOCK) return null;
  const response = await fetch(url, init).catch(() => failure());
  if (!response.ok) failure(response.status, await readErrorDetail(response));
  const data = await response.json().catch(() => failure());
  if (!data) failure();
  return data as T;
}

export const traceApi = {
  async pending(
    token: string,
    offset = 0,
  ): Promise<{ count: number; items: { action_id: string; indicator_id: string; version: string }[] }> {
    return (await request('/v1/notices/pending?offset=' + offset, token)).json();
  },
  async getKpis(token?: string): Promise<KPIMetrics> {
    const live = await tryFetch<KPIMetrics>('/v1/metrics/kpi', { headers: makeHeaders(token) });
    if (live) return live;
    const confirmed = indicatorsStore.filter((i) => i.verification_status === 'confirmed').length;
    const finalNotices = Object.values(noticeStatusStore).filter((n) => n.status === 'final').length;
    return {
      ...MOCK_KPI,
      total_indicators: indicatorsStore.length,
      confirmed_assessments: confirmed,
      final_notices_issued: MOCK_KPI.final_notices_issued + finalNotices,
    };
  },

  async listIndicators(
    params: { sort_by?: string; risk_level?: string; verification_status?: string } = {},
    token?: string,
  ): Promise<IndicatorSummary[]> {
    const qs = new URLSearchParams();
    if (params.sort_by) qs.set('sort_by', params.sort_by);
    if (params.risk_level) qs.set('risk_level', params.risk_level);
    if (params.verification_status) qs.set('verification_status', params.verification_status);
    const live = await tryFetch<IndicatorSummary[]>(`/v1/indicators?${qs.toString()}`, {
      headers: makeHeaders(token),
    });
    if (live) return live;
    let items = [...indicatorsStore];
    if (params.risk_level) items = items.filter((i) => i.risk_level === params.risk_level);
    if (params.verification_status) {
      items = items.filter((i) => i.verification_status === params.verification_status);
    }
    if (params.sort_by === 'confidence') {
      items.sort((a, b) => (b.ai_confidence ?? -1) - (a.ai_confidence ?? -1));
    } else if (params.sort_by === 'age') {
      items.sort((a, b) => a.first_seen_at.localeCompare(b.first_seen_at));
    } else {
      items.sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1));
    }
    return items;
  },

  async getIndicator(id: string, token?: string): Promise<IndicatorConsolidated> {
    const live = await tryFetch<IndicatorConsolidated>(`/v1/indicators/${id}`, {
      headers: makeHeaders(token),
    });
    if (live) return live;
    const found = consolidatedStore[id];
    if (found) return { ...found };
    const summary = indicatorsStore.find((i) => i.id === id) ?? indicatorsStore[0];
    return {
      indicator_id: summary.id,
      complaint_ids: ['NCRP-2026-99001'],
      url: summary.canonical_value,
      final_url: summary.canonical_value,
      domain: summary.canonical_value.replace(/^https?:\/\//, '').split('/')[0],
      website_type_ai: 'other_cyber_fraud',
      fraud_type_ai: 'other_cyber_fraud',
      fraud_type_verified: summary.verification_status === 'confirmed' ? 'other_cyber_fraud' : null,
      registry_status: summary.registry_status,
      blacklist_status: summary.registry_status,
      blacklist_source: 'internal_ccw',
      domain_age_days: 12,
      domain_created_at: summary.first_seen_at,
      hosting_ips: ['198.51.100.10'],
      payment_modes: ['upi'],
      payment_gateway: 'Not Identified',
      payment_gateway_names: [],
      beneficiary_information: 'Not Visible',
      anonymous_transfer: false,
      illegal_unauthorised_gateway: 'No',
      suspicious_payment_indicator: 'No',
      suspicious_payment_indicators: [],
      payment_red_flags: [],
      website_red_flags: [],
      payment_risk_percentage: summary.risk_score,
      red_flag_percentage: summary.risk_score,
      applicable_criteria_count: 1,
      weighted_risk_score: 0,
      applicable_weight_sum: 10,
      risk_level: summary.risk_level,
      ai_confidence: summary.ai_confidence,
      evidence_available: true,
      evidence_artefact_count: 2,
      human_verification_status: summary.verification_status,
      verified_by: summary.verification_status === 'confirmed' ? 'usr-supervisor-01' : null,
      reviewer_remarks: '',
      action_recommended: 'monitor',
      captured_at: summary.last_seen_at,
      cluster_id: summary.cluster_id,
      is_whitelisted: summary.is_whitelisted,
      review_suggested: false,
      assessment_id: `ass-${summary.id}`,
    };
  },

  async getExplainFlags(
    _assessmentId: string,
    token?: string,
  ): Promise<{
    review_history?: import('./types').ReviewEntry[];
    ruleset_version: string;
    flags: ExplainFlag[];
    raw_red_flag_percentage?: number | null;
    overrides_applied?: unknown[];
    notice_blocked?: boolean;
    applicable_count?: number;
    triggered_count?: number;
    weighted_score?: number;
    applicable_weight_sum?: number;
    insufficient_evidence?: boolean;
  }> {
    const live = await tryFetch<{ ruleset_version: string; flags: ExplainFlag[] }>(
      `/v1/assessments/${_assessmentId}/explain`,
      { headers: makeHeaders(token) },
    );
    if (live) {
      const raw = live as typeof live & {
        overall?: {
          flags?: ExplainFlag[];
          applicable_count?: number;
          triggered_count?: number;
          weighted_score?: number;
          applicable_weight_sum?: number;
          insufficient_evidence?: boolean;
        };
        payment?: { flags?: ExplainFlag[] };
        overrides_applied?: unknown[];
      };
      const flags = raw.flags ?? [...(raw.payment?.flags ?? []), ...(raw.overall?.flags ?? [])];
      return {
        ...raw,
        raw_red_flag_percentage:
          (raw as { raw_red_flag_percentage?: number | null }).raw_red_flag_percentage ?? null,
        applicable_count: raw.overall?.applicable_count,
        triggered_count: raw.overall?.triggered_count,
        weighted_score: raw.overall?.weighted_score,
        applicable_weight_sum: raw.overall?.applicable_weight_sum,
        insufficient_evidence: raw.overall?.insufficient_evidence,
        flags: flags.map((f: ExplainFlag & { explanation?: string; title?: string }) => ({
          ...f,
          description: f.description ?? f.explanation ?? f.title ?? f.id,
        })),
      };
    }
    return {
      ruleset_version: 'tn-ccw-default-v1',
      flags: MOCK_EXPLAIN_FLAGS,
      applicable_count: MOCK_EXPLAIN_FLAGS.filter((f) => f.applicable).length,
      triggered_count: MOCK_EXPLAIN_FLAGS.filter((f) => f.triggered).length,
      weighted_score: MOCK_EXPLAIN_FLAGS.filter((f) => f.triggered).reduce(
        (acc, f) => acc + f.weight,
        0,
      ),
      applicable_weight_sum: MOCK_EXPLAIN_FLAGS.filter((f) => f.applicable).reduce(
        (acc, f) => acc + f.weight,
        0,
      ),
    };
  },

  async getTimeline(indicatorId: string, token?: string): Promise<Array<Record<string, unknown>>> {
    const live = await tryFetch<{ events: Array<Record<string, unknown>> }>(
      `/v1/indicators/${indicatorId}/timeline`,
      { headers: makeHeaders(token) },
    );
    if (live) return live.events;
    return [
      {
        kind: 'capture',
        ts: '2026-12-20T10:30:00Z',
        http_status: 200,
        final_url: 'https://apex-trading-pro.in/deposit/upi',
      },
      {
        kind: 'observation',
        ts: '2026-12-20T10:35:00Z',
        source: 'payment_intel',
        type: 'upi_vpa_detected',
        payload: { vpa: 'apexpay@okaxis' },
      },
      {
        kind: 'alert',
        ts: '2026-12-20T11:45:00Z',
        severity: 'critical',
        title: 'UPI VPA rotated on active investment scam cluster',
      },
    ];
  },

  async submitVerification(
    payload: {
      indicator_id: string;
      assessment_id: string;
      decision: VerificationStatus;
      final_category: string;
      confirmed_flags: string[];
      rejected_flags: string[];
      supporting_evidence_ids?: string[];
      remarks: string;
      actor: string;
    },
    token?: string,
  ): Promise<{ verification_status: VerificationStatus; verified_by: string }> {
    const live = await tryFetch<{ verification_status: VerificationStatus; verified_by: string }>(
      '/v1/verifications',
      {
        method: 'POST',
        headers: makeHeaders(token),
        body: JSON.stringify({
          assessment_id: payload.assessment_id,
          decision: payload.decision,
          final_category: payload.final_category,
          confirmed_flags: payload.confirmed_flags,
          rejected_flags: payload.rejected_flags,
          supporting_evidence_ids: payload.supporting_evidence_ids ?? [],
          remarks: payload.remarks,
        }),
      },
    );
    if (live) return live;
    indicatorsStore = indicatorsStore.map((item) =>
      item.id === payload.indicator_id ? { ...item, verification_status: payload.decision } : item,
    );
    const existing = consolidatedStore[payload.indicator_id];
    if (existing) {
      consolidatedStore[payload.indicator_id] = {
        ...existing,
        human_verification_status: payload.decision,
        verified_by: payload.actor,
        fraud_type_verified:
          payload.decision === 'confirmed' ? payload.final_category : existing.fraud_type_verified,
        reviewer_remarks: payload.remarks,
      };
    }
    auditStore = [
      {
        id: auditStore.length + 1,
        ts: new Date().toISOString(),
        actor: payload.actor,
        action: 'verification:submit',
        object_ref: `assessment:${payload.assessment_id}`,
        prev_hash: auditStore[auditStore.length - 1]?.hash || '0'.repeat(64),
        hash: `${payload.indicator_id.replace(/[^a-f0-9]/g, 'a').slice(0, 8)}${Date.now().toString(16)}`.padEnd(
          64,
          'f',
        ),
        details: { decision: payload.decision, category: payload.final_category },
      },
      ...auditStore,
    ];
    return { verification_status: payload.decision, verified_by: payload.actor };
  },

  async bulkVerifyBenign(ids: string[], actor: string, token?: string): Promise<number> {
    const live = await tryFetch<{ cleared_count: number }>('/v1/verifications/bulk-benign', {
      method: 'POST',
      headers: makeHeaders(token),
      body: JSON.stringify({ assessment_ids: ids }),
    });
    if (live) return live.cleared_count;
    indicatorsStore = indicatorsStore.map((item) =>
      ids.includes(item.id) && item.risk_score != null && item.risk_score < 25
        ? { ...item, verification_status: 'benign_false_positive' }
        : item,
    );
    auditStore = [
      {
        id: auditStore.length + 1,
        ts: new Date().toISOString(),
        actor,
        action: 'verification:bulk_benign',
        object_ref: `count:${ids.length}`,
        prev_hash: auditStore[0]?.hash || '0'.repeat(64),
        hash: `bb${Date.now().toString(16)}`.padEnd(64, 'e'),
        details: { cleared_ids: ids },
      },
      ...auditStore,
    ];
    return ids.length;
  },

  async getGraph(
    indicatorId: string,
    token?: string,
    depth = 2,
  ): Promise<{
    nodes: GraphNode[];
    edges: GraphEdge[];
    hypotheses: WeakEdgeHypothesis[];
    suppression?: { suppressed_cdn_ip_edges: number; evaluated_at: string } | null;
    historical_intel_available?: boolean;
    historical_intel_status?: 'available' | 'unavailable';
    historical_intel_note?: string | null;
    disclaimer?: string | null;
  }> {
    const live = await tryFetch<{
      elements: { nodes: GraphNode[]; edges: GraphEdge[] };
      hypotheses: WeakEdgeHypothesis[];
      suppression?: { suppressed_cdn_ip_edges: number; evaluated_at: string } | null;
      historical_intel_available?: boolean;
      historical_intel_status?: 'available' | 'unavailable';
      historical_intel_note?: string | null;
      disclaimer?: string | null;
    }>(`/v1/indicators/${indicatorId}/graph?depth=${depth}`, { headers: makeHeaders(token) });
    if (live?.elements) {
      return {
        ...live.elements,
        hypotheses: live.hypotheses,
        suppression: live.suppression,
        historical_intel_available: live.historical_intel_available,
        historical_intel_status: live.historical_intel_status,
        historical_intel_note: live.historical_intel_note,
        disclaimer: live.disclaimer,
      };
    }
    if (live) return { ...(live as unknown as typeof MOCK_GRAPH_ELEMENTS), hypotheses: [] };
    return {
      ...MOCK_GRAPH_ELEMENTS,
      hypotheses: hypothesesStore,
      disclaimer: 'Correlation reflects shared infrastructure or similarity signals only — never assumed legal ownership.',
    };
  },

  async decideHypothesis(
    id: string,
    status: 'approved' | 'rejected',
    version?: string,
    rationale?: string,
    token?: string,
  ): Promise<WeakEdgeHypothesis[]> {
    if (!USE_MOCK) {
      await request('/v1/graph/hypotheses/' + id + '/decision', token!, 'POST', {
        version,
        decision: status,
        rationale,
      });
      return [];
    }
    hypothesesStore = hypothesesStore.map((h) => (h.id === id ? { ...h, status } : h));
    return [...hypothesesStore];
  },

  async uploadBatch(
    file: File,
    actor: string,
    token?: string,
    profile?: string,
    onProgress?: (n: number) => void,
  ): Promise<BatchSummary> {
    if (!USE_MOCK) {
      const body = new FormData();
      body.set('file', file);
      if (profile) {
        body.set('confirm_schema', 'true');
        body.set('profile_id', profile);
      }
      return new Promise<BatchSummary>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/v1/ingest/batches');
        xhr.responseType = 'json';
        xhr.setRequestHeader('Authorization', 'Bearer ' + token);
        xhr.upload.onprogress = (e) => {
          if (e.lengthComputable) onProgress?.(Math.round((e.loaded / e.total) * 100));
        };
        xhr.onload = () => {
          const b = xhr.response;
          if (xhr.status < 200 || xhr.status >= 300 || !b?.batch_id) {
            window.dispatchEvent(new Event(xhr.status === 401 ? 'trace-expired' : 'trace-error'));
            reject(new Error('Upload failed'));
            return;
          }
          resolve({
            ...b,
            filename: file.name,
            profile_name: b.mapping_profile,
            detected_columns: b.column_map ?? {},
            rejections: [],
            valid_rows: b.accepted_count,
            rejected_rows: b.rejected_count,
            duplicate_rows: b.duplicate_count,
          });
        };
        xhr.onerror = () => reject(new Error('Upload failed'));
        xhr.send(body);
      });
    }
    const batch: BatchSummary = {
      ...MOCK_BATCH,
      batch_id: `batch-${Date.now()}`,
      filename: file.name,
      status: 'awaiting_confirmation',
    };
    auditStore = [
      {
        id: auditStore.length + 1,
        ts: new Date().toISOString(),
        actor,
        action: 'ingest:batch',
        object_ref: `batch:${batch.batch_id}`,
        prev_hash: auditStore[0]?.hash || '0'.repeat(64),
        hash: `ab${Date.now().toString(16)}`.padEnd(64, 'c'),
        details: { filename: file.name, size: file.size },
      },
      ...auditStore,
    ];
    return batch;
  },

  demoDraft(indicatorId: string, viewer: string) {
    if (!USE_MOCK) return null;
    const key = 'trace.demo.notice.' + indicatorId;
    const id = localStorage.getItem(key);
    const author = localStorage.getItem(key + '.author');
    if (!id || !author) return null;
    return {
      action_id: id,
      generated_by_me: viewer === author,
      status: 'draft' as const,
      documents: MOCK_NOTICE_DOCS.map((d) => ({ ...d, version: 'v1-draft' })),
    };
  },

  async draftNotice(
    indicatorId: string,
    payload: {
      language: string;
      justification_facts: string;
      actor: string;
      addressee_kind?: string;
      include_bsa_certificate?: boolean;
    },
    token?: string,
  ): Promise<{
    action_id: string;
    status: 'draft' | 'final';
    approved_by?: string;
    documents: NoticeDocumentItem[];
  }> {
    const live = await tryFetch<{
      action_id: string;
      status: 'draft' | 'final';
      documents: NoticeDocumentItem[];
    }>(`/v1/actions/${indicatorId}/notice`, {
      method: 'POST',
      headers: makeHeaders(token),
      body: JSON.stringify({
        language: payload.language,
        justification_facts: payload.justification_facts,
        include_bsa_certificate: payload.include_bsa_certificate ?? true,
        addressee_kind: payload.addressee_kind ?? 'registrar',
      }),
    });
    if (live) return live;
    const actionId = crypto.randomUUID();
    const key = 'trace.demo.notice.' + indicatorId;
    localStorage.setItem(key + '.author', payload.actor);
    localStorage.setItem(key, actionId);
    const record = {
      action_id: actionId,
      status: 'draft' as const,
      documents: MOCK_NOTICE_DOCS.map((d) => ({ ...d, version: 'v1-draft' })),
    };
    noticeStatusStore = { ...noticeStatusStore, [actionId]: record };
    auditStore = [
      {
        id: auditStore.length + 1,
        ts: new Date().toISOString(),
        actor: payload.actor,
        action: 'action:notice_draft',
        object_ref: `action:${actionId}`,
        prev_hash: auditStore[0]?.hash || '0'.repeat(64),
        hash: `d0${Date.now().toString(16)}`.padEnd(64, 'a'),
        details: { indicator_id: indicatorId, language: payload.language },
      },
      ...auditStore,
    ];
    return record;
  },

  async approveNotice(
    actionId: string,
    approverId: string,
    version: string | undefined,
    reason: string,
    token?: string,
  ): Promise<{
    action_id: string;
    status: 'final';
    approved_by: string;
    documents: NoticeDocumentItem[];
  }> {
    const live = await tryFetch<{
      action_id: string;
      status: 'final';
      approved_by: string;
      documents: NoticeDocumentItem[];
    }>(`/v1/actions/${actionId}/approve`, {
      method: 'POST',
      headers: makeHeaders(token),
      body: JSON.stringify({ version, final_remarks: reason }),
    });
    if (live) return live;
    const key = Object.keys(localStorage).find(
      (k) => k.startsWith('trace.demo.notice.') && localStorage.getItem(k) === actionId,
    );
    if (!key || localStorage.getItem(key + '.author') === approverId) {
      throw Error('Independent approval required');
    }
    localStorage.removeItem(key);
    localStorage.removeItem(key + '.author');
    const record = {
      action_id: actionId,
      status: 'final' as const,
      approved_by: approverId,
      documents: MOCK_NOTICE_DOCS.map((d) => ({ ...d, version: 'v1-draft' })),
    };
    noticeStatusStore = { ...noticeStatusStore, [actionId]: record };
    auditStore = [
      {
        id: auditStore.length + 1,
        ts: new Date().toISOString(),
        actor: approverId,
        action: 'notice:approve',
        object_ref: `action:${actionId}`,
        prev_hash: auditStore[0]?.hash || '0'.repeat(64),
        hash: `f1${Date.now().toString(16)}`.padEnd(64, 'b'),
        details: { approved_by: approverId, status: 'final' },
      },
      ...auditStore,
    ];
    return record;
  },

  async listAlerts(token?: string, severity = '', openOnly = false): Promise<AlertItem[]> {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (openOnly) params.set('unacked_only', 'true');
    const url = params.size ? '/v1/alerts?' + params.toString() : '/v1/alerts';
    const live = await tryFetch<{ items: AlertItem[] }>(url, {
      headers: makeHeaders(token),
    });
    if (live) {
      const rows = (Array.isArray(live) ? live : live.items) as Array<
        AlertItem & {
          acknowledged_by?: string;
          details?: Partial<AlertItem> & {
            diff?: Record<string, {
              before?: unknown;
              after?: unknown;
              old?: unknown;
              new?: unknown;
              old_value?: unknown;
              new_value?: unknown;
              source?: string;
              timestamp?: string;
              transition?: string;
            }>;
          };
        }
      >;
      return rows.map((a) => ({
        ...a,
        acknowledged: !!a.acknowledged_by || a.acknowledged,
        diff_summary:
          a.details?.diff_summary ??
          a.diff_summary ??
          Object.fromEntries(
            Object.entries(a.details?.diff ?? {}).map(([key, diff]) => [
              key,
              {
                before: JSON.stringify(diff.before ?? diff.old_value ?? diff.old),
                after: JSON.stringify(diff.after ?? diff.new_value ?? diff.new),
                source: diff.source,
                timestamp: diff.timestamp,
                transition: diff.transition,
              },
            ]),
          ),
        triage_summary: a.details?.triage_summary ?? a.triage_summary,
        recommended_action: a.details?.recommended_action ?? a.recommended_action,
      }));
    }
    return [...alertsStore];
  },

  async ackAlert(id: string, token?: string): Promise<AlertItem[]> {
    await tryFetch(`/v1/alerts/${id}/ack`, { method: 'POST', headers: makeHeaders(token) });
    if (!USE_MOCK) return this.listAlerts(token);
    alertsStore = alertsStore.map((a) => (a.id === id ? { ...a, acknowledged: true } : a));
    return [...alertsStore];
  },

  async listAudit(token?: string): Promise<AuditLogItem[]> {
    const live = await tryFetch<{ items: AuditLogItem[] }>('/v1/audit', {
      headers: makeHeaders(token),
    });
    if (live) {
      const rows = (Array.isArray(live) ? live : live.items) as Array<
        AuditLogItem & { seq_no: number; event_hash: string }
      >;
      return rows.map((a) => ({
        ...a,
        id: a.seq_no ?? a.id,
        seq_no: a.seq_no ?? a.id,
        hash: a.hash ?? a.event_hash,
      }));
    }
    return [...auditStore];
  },

  async verifyAuditChain(
    token?: string,
  ): Promise<{ valid: boolean; checked: number; first_broken_seq?: number | null }> {
    const live = await tryFetch<{ valid: boolean; checked_count: number }>('/v1/audit/verify-chain', {
      headers: makeHeaders(token),
    });
    if (live) return { ...live, checked: live.checked_count };
    return { valid: true, checked: auditStore.length };
  },

  async verifyEvidenceCapture(
    captureId: string,
    token?: string,
  ): Promise<{
    capture_id: string;
    valid: boolean;
    artefacts_checked: number;
  }> {
    const live = await tryFetch<{
      capture_id: string;
      valid: boolean;
      checked_artefacts: number;
      first_broken_seq?: number | null;
    }>(`/v1/evidence/${captureId}/verify`, { headers: makeHeaders(token) });
    if (live) return { ...live, artefacts_checked: live.checked_artefacts };
    return { capture_id: captureId, valid: true, artefacts_checked: 6 };
  },

  async dryRunRuleset(
    yamlContent: string,
    token?: string,
  ): Promise<{
    total_replayed: number;
    upgraded_count: number;
    downgraded_count: number;
    candidate_ruleset_version?: string;
    deltas?: Array<{
      assessment_id: string;
      old_percentage: number;
      new_percentage: number;
      old_level: string;
      new_level: string;
      notice_blocked_changed: boolean;
    }>;
  }> {
    const live = await tryFetch<{
      total_replayed: number;
      upgraded_count: number;
      downgraded_count: number;
      candidate_ruleset_version?: string;
      deltas?: Array<{
        assessment_id: string;
        old_percentage: number;
        new_percentage: number;
        old_level: string;
        new_level: string;
        notice_blocked_changed: boolean;
      }>;
    }>('/v1/config/rulesets/dry-run', {
      method: 'POST',
      headers: makeHeaders(token),
      body: JSON.stringify({ yaml_content: yamlContent, limit: 100 }),
    });
    if (live) return live;
    return { total_replayed: 142, upgraded_count: 6, downgraded_count: 1 };
  },
};
