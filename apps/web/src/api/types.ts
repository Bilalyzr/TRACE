export const FRD_FRAUD_CATEGORIES: readonly string[] = [
  'investment_trading_scam',
  'job_recruitment_scam',
  'instant_loan_scam',
  'bank_impersonation',
  'customer_care_scam',
  'upi_payment_fraud',
  'government_scheme_impersonation',
  'kyc_update_phishing',
  'part_time_task_scam',
  'crypto_investment_fraud',
  'ecommerce_fraud',
  'courier_customs_scam',
  'digital_arrest_extortion',
  'sextortion',
  'romance_honeytrap',
  'remote_access_malware',
  'fake_apk_distribution',
  'lottery_gift_scam',
  'utility_bill_scam',
  'charity_donation_scam',
  'other_cyber_fraud',
] as const;

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type VerificationStatus =
  'pending' | 'confirmed' | 'rejected' | 'requires_further_examination' | 'benign_false_positive';

export function getRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

export function getRiskBadgeClass(level: RiskLevel | string): string {
  switch (level.toLowerCase()) {
    case 'critical':
      return 'critical risk-red';
    case 'high':
      return 'high risk-orange';
    case 'medium':
      return 'medium risk-amber';
    default:
      return 'low risk-emerald';
  }
}

export interface IndicatorSummary {
  id: string;
  indicator_type: string;
  canonical_value: string;
  registry_status: string;
  is_whitelisted: boolean;
  complaint_count: number;
  admiralty_grade: string;
  cluster_id: string | null;
  unit: string;
  district: string;
  risk_score: number;
  risk_level: RiskLevel;
  ai_confidence: number;
  verification_status: VerificationStatus;
  first_seen_at: string;
  last_seen_at: string;
}

export interface IndicatorConsolidated {
  indicator_id: string;
  complaint_ids: string[];
  url: string;
  final_url: string;
  domain: string;
  website_type_ai: string | null;
  website_type_verified: string | null;
  blacklist_status: string;
  blacklist_source: string | null;
  domain_created_at: string | null;
  hosting_ips: string[];
  payment_modes: string[];
  // Live API returns a status string ("Identified"/"Not Identified"); the gateway
  // names come back under payment_gateway_names. Demo fixtures send an array.
  payment_gateway: string | string[];
  payment_gateway_names?: string[];
  anonymous_transfer: boolean;
  suspicious_payment_indicators: string[];
  payment_red_flags: string[];
  website_red_flags: string[];
  payment_risk_percentage: number;
  red_flag_percentage: number;
  risk_level: RiskLevel;
  ai_confidence: number;
  evidence_available: boolean;
  evidence_artefact_count: number;
  human_verification_status: VerificationStatus;
  verification_id?: string | null;
  assessment_revision?: string | null;
  override_id?: number | null;
  blockers?: string[];
  verified_by?: string | null;
  reviewer_remarks: string;
  action_recommended: string;
  captured_at: string | null;
  cluster_id: string | null;
  is_whitelisted: boolean;
  review_suggested: boolean;
  assessment_id: string | null;
}

export interface GraphNode {
  data: {
    id: string;
    label: string;
    indicator_type: string;
    cluster_id?: string | null;
    risk_level?: string;
    is_seed?: boolean;
  };
}

export interface GraphEdge {
  data: {
    id: string;
    source: string;
    target: string;
    edge_type: string;
    strength: 'exact' | 'weak' | 'similarity';
    weight: number;
    evidence?: string;
  };
}

export interface WeakEdgeHypothesis {
  id: string;
  src: string;
  dst: string;
  reason: string;
  evidence_ids: string[];
  evidence_ref?: Record<string, unknown>;
  version?: string;
  reviewer?: string;
  rationale?: string;
  decided_at?: string;
  confidence: number;
  status: 'pending' | 'approved' | 'rejected';
}

export interface AlertItem {
  id: string;
  indicator_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  diff_summary: Record<string, { before: string; after: string }>;
  triage_summary: string;
  recommended_action: string;
  acknowledged: boolean;
  created_at: string;
}

export interface AuditLogItem {
  id: number;
  ts: string;
  actor: string;
  action: string;
  object_ref: string;
  prev_hash: string;
  hash: string;
  details: Record<string, unknown>;
}

export interface KPIMetrics {
  g1_baseline_minutes?: number;
  g1_estimated_minutes_saved?: number | null;
  g1_completed_investigations?: number;
  g3_sla_eligible?: number;
  g3_sla_met?: number;
  g3_sla_pending?: number;
  g3_sla_ratio?: number | null;
  window_start?: string;
  window_end?: string;
  recent_batches?: Array<
    Pick<
      BatchSummary,
      'batch_id' | 'file_sha256' | 'total_rows' | 'valid_rows' | 'rejected_rows' | 'duplicate_rows'
    > & { created_at: string }
  >;

  g2_repeat_indicator_count: number;
  g2_repeat_recognition_ratio: number | null;
  g4_evidence_hashed_rate: number | null;
  g5_whitelist_conflicts_guarded: number;
  g6_avg_indicators_per_cluster: number | null;
  total_indicators: number;
  confirmed_assessments: number;
  total_actions: number;
  final_notices_issued: number;
}

export interface NoticeDocumentItem {
  document_id: string;
  format: string;
  sha256: string;
  storage_uri: string;
  pdf_engine?: string | null;
  version: string;
}

export interface ExplainFlag {
  id: string;
  group: string;
  description: string;
  weight: number;
  applicable: boolean;
  triggered: boolean;
  evidence_id?: string;
}

export interface BatchSummary {
  batch_id: string;
  filename: string;
  file_sha256: string;
  status: string;
  total_rows: number;
  valid_rows: number;
  rejected_rows: number;
  duplicate_rows: number;
  profile_name: string;
  detected_columns: Record<string, string>;
  rejections: Array<{ row_number: number; field: string; reason: string }>;
}
