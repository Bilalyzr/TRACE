import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import { DashboardPage } from '@/pages/DashboardPage';
import { IndicatorWorkbenchPage } from '@/pages/IndicatorWorkbenchPage';

const mocks = vi.hoisted(() => ({
  getKpis: vi.fn(),
  listIndicators: vi.fn(),
  listAlerts: vi.fn(),
  getIndicator: vi.fn(),
  explainAssessment: vi.fn(),
  getTimeline: vi.fn(),
}));

vi.mock('@/lib/mode', () => ({ demo: false }));
vi.mock('@/auth/auth', () => ({
  useAuth: () => ({
    user: {
      id: 'usr-sup-p16',
      username: 'sup.chennai',
      roles: ['supervisor'],
      unit: 'cyber-chennai',
      district: 'chennai',
      accessToken: 'tok-p16',
      authTime: Math.floor(Date.now() / 1000),
    },
    requireStepUpAuth: vi.fn(),
  }),
}));
vi.mock('@/api/client', async () => {
  const actual = await vi.importActual<typeof import('@/api/client')>('@/api/client');
  return {
    ...actual,
    traceApi: {
      ...actual.traceApi,
      getKpis: mocks.getKpis,
      listIndicators: mocks.listIndicators,
      listAlerts: mocks.listAlerts,
      getIndicator: mocks.getIndicator,
      getExplainFlags: mocks.explainAssessment,
      getTimeline: mocks.getTimeline,
    },
  };
});

function wrap(ui: React.ReactElement, initialEntry = '/') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path="/" element={ui} />
          <Route path="/indicators/:indicatorId" element={ui} />
          <Route path="/monitoring" element={<div data-testid="monitoring-dest">Monitoring</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Phase 16 Dashboard DS-01, EN/TA parity & Section C UI parity (6.9.3)', () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage('en');
  });

  it('shows zero demo records and unavailable metrics on empty state (6.1.3, 6.1.5)', async () => {
    mocks.getKpis.mockResolvedValue({
      total_indicators: 0,
      pending_assessments: 0,
      confirmed_assessments: 0,
      total_actions: 0,
      final_notices_issued: 0,
      g1_estimated_minutes_saved: null,
      g2_repeat_indicator_count: 0,
      g2_repeat_recognition_ratio: null,
      g3_sla_eligible: 0,
      g3_sla_met: 0,
      g3_sla_ratio: null,
      g4_evidence_hashed_rate: null,
      g5_whitelist_conflicts_guarded: 0,
      g6_avg_indicators_per_cluster: null,
      recent_batches: [],
    });
    mocks.listIndicators.mockResolvedValue([]);
    mocks.listAlerts.mockResolvedValue([]);

    wrap(<DashboardPage />);

    await waitFor(() => {
      expect(screen.getByTestId('dashboard-pending-count')).toHaveTextContent('0');
    });
    expect(screen.getByTestId('dashboard-confirmed-count')).toHaveTextContent('0');
    expect(screen.getByTestId('time-saved')).toHaveTextContent('N/A');
    expect(screen.getByTestId('sla-count')).toHaveTextContent('N/A');
    expect(screen.queryByText(/sbi-kyc/i)).not.toBeInTheDocument();
  });

  it('distinguishes loading failure from zero records (6.1.6)', async () => {
    mocks.getKpis.mockRejectedValue(new Error('503 Service Unavailable'));
    mocks.listIndicators.mockResolvedValue([]);
    mocks.listAlerts.mockResolvedValue([]);

    wrap(<DashboardPage />);

    const alerts = await screen.findAllByRole('alert');
    expect(alerts.length).toBeGreaterThan(0);
  });

  it('renders exact Pending/Confirmed counts and preserves state across EN↔TA toggle', async () => {
    mocks.getKpis.mockResolvedValue({
      total_indicators: 3,
      pending_assessments: 2,
      confirmed_assessments: 1,
      total_actions: 1,
      final_notices_issued: 1,
      g1_estimated_minutes_saved: 45,
      g2_repeat_indicator_count: 1,
      g2_repeat_recognition_ratio: 0.33,
      g3_sla_eligible: 2,
      g3_sla_met: 2,
      g3_sla_ratio: 1.0,
      g4_evidence_hashed_rate: 1.0,
      g5_whitelist_conflicts_guarded: 0,
      g6_avg_indicators_per_cluster: 2.0,
      recent_batches: [],
    });
    mocks.listIndicators.mockResolvedValue([]);
    mocks.listAlerts.mockResolvedValue([
      {
        id: 'al-99',
        indicator_id: 'ind-99',
        severity: 'high',
        title: 'Payment ID rotated on syn001.example.in',
        diff_summary: { payment_identifiers: { before: 'a@ybl', after: 'b@okaxis' } },
        triage_summary: 'Rotated VPA',
        recommended_action: 'reassess',
        acknowledged: false,
        created_at: '2027-01-01T16:00:00Z',
      },
    ]);

    wrap(<DashboardPage />);
    await waitFor(() => {
      expect(screen.getByTestId('dashboard-pending-count')).toHaveTextContent('2');
    });
    expect(screen.getByTestId('dashboard-confirmed-count')).toHaveTextContent('1');
    const alertLink = screen.getByRole('link', { name: /Payment ID rotated/i });
    expect(alertLink).toHaveAttribute('href', '/monitoring');

    await i18n.changeLanguage('ta');
    await waitFor(() => {
      expect(screen.getByTestId('dashboard-pending-count')).toHaveTextContent('2');
    });
    expect(screen.getByText('சரிபார்ப்பு நிலுவையில்')).toBeInTheDocument();
  });

  it('renders Section C API values accurately in IndicatorWorkbenchPage (6.9.3)', async () => {
    mocks.getIndicator.mockResolvedValue({
      indicator_id: 'ind-oracle',
      complaint_ids: ['SYN-COMP-ORACLE'],
      url: 'https://syn-oracle.example.in/jobs/apply',
      final_url: 'https://syn-oracle.example.in/jobs/apply',
      domain: 'syn-oracle.example.in',
      website_type_ai: 'job_portal',
      fraud_type_ai: 'job_fraud',
      fraud_type_verified: 'job_offer_fraud',
      registry_status: 'previously_reported',
      blacklist_status: 'not_found',
      blacklist_source: 'Fixture intelligence feed',
      domain_age_days: 30,
      registrar: 'Oracle Registrar Ltd',
      hosting_ips: ['198.51.100.77'],
      hosting_provider: 'Oracle Hosting',
      payment_modes: ['upi_qr'],
      payment_gateway: 'Not Identified',
      payment_gateway_names: [],
      beneficiary_information: 'Visible',
      anonymous_transfer: true,
      illegal_unauthorised_gateway: 'No',
      suspicious_payment_indicator: 'Yes',
      suspicious_payment_indicators: ['oracle@okaxis'],
      payment_red_flags: ['P01'],
      website_red_flags: [],
      payment_risk_percentage: 60,
      red_flag_percentage: 60,
      raw_red_flag_percentage: 50,
      applicable_criteria_count: 2,
      weighted_risk_score: 3,
      applicable_weight_sum: 5,
      risk_level: 'high',
      ai_confidence: 0.8,
      evidence_available: true,
      evidence_status: 'available_verified',
      evidence_status_label: 'Available & Verified',
      evidence_artefact_count: 2,
      human_verification_status: 'confirmed',
      reviewer_remarks: 'Synthetic evidence reviewed',
      action_recommended: 'notice',
      captured_at: '2027-01-01T10:00:00Z',
      cluster_id: null,
      is_whitelisted: false,
      review_suggested: false,
      assessment_id: 'ass-oracle',
    });
    mocks.explainAssessment.mockResolvedValue({
      ruleset_version: '2027.01.01-oracle',
      applicable_count: 2,
      weighted_score: 3,
      applicable_weight_sum: 5,
      raw_red_flag_percentage: 50,
      flags: [
        {
          id: 'P01',
          group: 'payment',
          applicable: true,
          triggered: true,
          weight: 3,
          description: 'Anonymous transfer enabled',
        },
      ],
    });
    mocks.getTimeline.mockResolvedValue([]);

    wrap(<IndicatorWorkbenchPage />, '/indicators/ind-oracle');

    await waitFor(() => {
      expect(screen.getByTestId('workbench-raw-pct')).toHaveTextContent('50%');
    });
    expect(screen.getByText('job_portal')).toBeInTheDocument();
    expect(screen.getByTestId('section-c')).toHaveTextContent('job_fraud');
    expect(screen.getAllByText('Synthetic evidence reviewed').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/60%/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByTestId('section-c')).toHaveTextContent('2027-01-01T10:00:00Z');
    await screen.findByText('2027.01.01-oracle', { exact: false });
    const tab = screen.getByRole('tab', { name: i18n.t('workbench.paymentRiskTable') });
    fireEvent.keyDown(tab, { key: 'Enter' });
    const panel = await screen.findByRole('tabpanel', { name: i18n.t('workbench.paymentRiskTable') });
    const expected = {
      paymentModes: 'upi_qr',
      paymentGatewayStatus: 'Not Identified',
      gatewayDomain: '—',
      beneficiaryInfo: 'Visible',
      anonymousTransfer: i18n.t('common.yes'),
      suspiciousPaymentFlag: 'Yes',
      illegalGateway: 'No',
      redFlags: '1',
      paymentRiskPct: '60%',
      paymentExplanations: 'P01: Anonymous transfer enabled',
      paymentVerification: i18n.t('desk.confirmed'),
    };
    for (const [key, value] of Object.entries(expected)) {
      const label = within(panel).getByRole('cell', { name: i18n.t('workbench.' + key) });
      expect(label.nextElementSibling).toHaveTextContent(value);
    }
  });
});
