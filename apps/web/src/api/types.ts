export const FRD_FRAUD_CATEGORIES: readonly string[] = [
  'investment_trading_scam',
  'job_recruitment_scam',
  'instant_loan_app_scam',
  'customer_care_impersonation',
  'digital_arrest_extortion',
  'govt_scheme_impersonation',
  'kyc_banking_phishing',
  'upi_qr_payment_scam',
  'ecommerce_marketplace_fraud',
  'crypto_ponzi_fraud',
  'apk_malware_dropper',
  'parcel_customs_scam',
  'sextortion_blackmail',
  'romance_matrimonial_scam',
  'otp_card_vishing',
  'utility_bill_scam',
  'lottery_prize_scam',
  'remote_access_tech_support',
  'illegal_betting_gaming',
  'mule_payment_infrastructure',
  'other_cyber_fraud',
] as const;

export const ALL_CLASSIFICATION_CATEGORIES: readonly string[] = [
  ...FRD_FRAUD_CATEGORIES,
  'suspicious_undetermined',
  'benign_legitimate',
] as const;

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unknown';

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
    case 'unknown':
      return 'muted';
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
  risk_score: number | null;
  risk_level: RiskLevel;
  ai_confidence: number | null;
  verification_status: VerificationStatus;
  review_freshness?: string;
  pending_reassessment?: boolean;
  first_seen_at: string;
  last_seen_at: string;
}

export interface IndicatorConsolidated {
  indicator_id: string;
  complaint_ids: string[];
  url: string;
  final_url: string | null;
  domain: string;
  website_type_ai: string | null;
  fraud_type_ai?: string | null;
  website_type_verified?: string | null;
  review_categories?: string[];
  fraud_type_verified?: string | null;
  registry_status?: string;
  blacklist_status: string;
  blacklist_source: string | null;
  blacklist_observed_at?: string | null;
  blacklist_reason?: string | null;
  blacklist_confidence?: string | number | null;
  domain_age_days?: number | null;
  domain_created_at: string | null;
  domain_expiry_date?: string | null;
  domain_status?: string[];
  registrar?: string | null;
  registrar_abuse_email?: string | null;
  nameservers?: string[];
  mx_records?: string[];
  hosting_ips: string[];
  historical_dns_ip?: string[];
  hosting_provider?: string | null;
  hosting_asn?: string | null;
  cdn_provider?: string | null;
  tls_issuer?: string | null;
  tls_valid_until?: string | null;
  domain_intel_sources?: string[];
  domain_intel_timestamp?: string | null;
  payment_modes: string[];
  // Live API returns a status string ("Identified"/"Not Identified"); the gateway
  // names come back under payment_gateway_names. Demo fixtures send an array.
  payment_gateway: string | string[];
  payment_gateway_names?: string[];
  gateway_domain?: string | null;
  beneficiary_information?: string | null;
  anonymous_transfer: boolean | null;
  illegal_unauthorised_gateway?: string | null;
  suspicious_payment_indicator?: string | null;
  suspicious_payment_indicators: string[];
  payment_red_flags: string[];
  payment_red_flag_count?: number;
  payment_red_flag_explanations?: Array<{
    id: string;
    description: string;
    weight?: number | null;
    evidence_id?: string | null;
  }>;
  website_red_flags: string[];
  payment_risk_percentage: number | null;
  red_flag_percentage: number | null;
  raw_red_flag_percentage?: number | null;
  applicable_criteria_count?: number;
  weighted_risk_score?: number;
  applicable_weight_sum?: number;
  risk_level: RiskLevel;
  ai_confidence: number | null;
  http_status?: number | null;
  failure_code?: string | null;
  failure_detail?: string | null;
  title?: string | null;
  redirect_chain?: Array<Record<string, unknown>>;
  page_flags?: Record<string, unknown>;
  evidence_available: boolean;
  evidence_status?: string;
  evidence_status_label?: string;
  evidence_artefact_count: number;
  evidence_verified_artefact_count?: number;
  evidence_integrity_error?: string | null;
  qr_artifact_ids?: string[];
  ocr_artifact_ids?: string[];
  earlier_capture_id?: string | null;
  bound_capture_id?: string | null;
  latest_capture_id?: string | null;
  review_freshness?: string;
  pending_reassessment?: boolean;
  stale_reason?: string | null;
  gateway_unauthorised_source?: string | null;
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
    evidence_ref?: Record<string, unknown>;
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
  diff_summary: Record<
    string,
    { before: string; after: string; source?: string; timestamp?: string; transition?: string }
  >;
  triage_summary: string;
  recommended_action: string;
  acknowledged: boolean;
  created_at: string;
}

export interface AuditLogItem {
  id: number;
  seq_no?: number;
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
  pending_assessments?: number;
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
export interface ReviewEntry {
  verification_id: string;
  reviewer: string;
  verified_at: string;
  decision: string;
  remarks: string | null;
  snapshot: {
    final_category: string | null;
    confirmed_flags: string[];
    rejected_flags: string[];
    prior_triggered_flags: string[];
    supporting_evidence_ids: string[];
  } | null;
}
