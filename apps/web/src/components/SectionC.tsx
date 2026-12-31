import type { IndicatorConsolidated } from '@/api/types';
import { defang } from '@/lib/utils';

export function SectionC({ record: r, tamil }: { record: IndicatorConsolidated; tamil: boolean }) {
  const tr = (en: string, ta: string) => (tamil ? ta : en);
  const unknown = tr('Unknown', 'தெரியவில்லை');
  const yes = tr('Yes', 'ஆம்'),
    no = tr('No', 'இல்லை');
  const labels: Record<string, string> = {
    Yes: yes,
    No: no,
    Unknown: unknown,
    unknown,
    not_found: no,
    'Not Identified': tr('Not identified', 'கண்டறியப்படவில்லை'),
    job_portal: tr('Job/recruitment site', 'வேலைவாய்ப்புத் தளம்'),
    job_recruitment_scam: tr('Suspected fake recruitment', 'போலி வேலைவாய்ப்பு சந்தேகம்'),
    pending: tr('Pending', 'நிலுவையில்'),
    confirmed: tr('Confirmed', 'உறுதிப்படுத்தப்பட்டது'),
    verify: tr('Verify', 'சரிபார்க்கவும்'),
    notice: tr('Notice', 'அறிவிப்பு'),
    high: tr('High', 'அதிகம்'),
    medium: tr('Medium', 'நடுத்தரம்'),
    low: tr('Low', 'குறைவு'),
    critical: tr('Critical', 'மிக அதிகம்'),
  };
  const label = (v?: string | null) => (v ? (Object.hasOwn(labels, v) ? labels[v] : v) : unknown);
  const flags = (ids: string[]) =>
    ids.length
      ? ids.join(', ') + ' (' + ids.length + ')'
      : r.red_flag_percentage == null
        ? unknown
        : '0';
  const pct = (n?: number | null) => (n == null ? unknown : n + '%');
  const fields = [
    ['Complaint ID', 'புகார் எண்', r.complaint_ids.join(', ')],
    ['URL', 'உள்ளீட்டு முகவரி', defang(r.url)],
    ['Final URL', 'இறுதி முகவரி', r.final_url && defang(r.final_url)],
    ['Domain', 'டொமைன்', r.domain && defang(r.domain)],
    ['Website type · AI', 'தள வகை · AI', label(r.website_type_ai)],
    ['Fraud type · AI', 'மோசடி வகை · AI', label(r.fraud_type_ai)],
    ['Blacklist status', 'தடைப்பட்டியல் நிலை', label(r.blacklist_status)],
    ['Blacklist source', 'தடைப்பட்டியல் மூலம்', r.blacklist_source],
    [
      'Domain age',
      'டொமைன் வயது',
      r.domain_age_days == null ? unknown : r.domain_age_days + tr(' days', ' நாட்கள்'),
    ],
    [
      'Hosting / IP',
      'சேவையகம் / IP',
      [r.hosting_provider, r.hosting_ips.map(defang).join(', ')].filter(Boolean).join(' / '),
    ],
    ['Payment mode', 'பணம் செலுத்தும் முறை', r.payment_modes.join(', ').toUpperCase()],
    [
      'Payment gateway',
      'கட்டண நுழைவாயில்',
      Array.isArray(r.payment_gateway) ? r.payment_gateway.join(', ') : label(r.payment_gateway),
    ],
    [
      'Anonymous transfer',
      'அநாமதேயப் பரிமாற்றம்',
      r.anonymous_transfer == null ? unknown : r.anonymous_transfer ? yes : no,
    ],
    [
      'Suspicious payment indicator',
      'சந்தேகப் பரிவர்த்தனை குறியீடு',
      label(r.suspicious_payment_indicator),
    ],
    ['Payment red flags', 'பணம் தொடர்பான எச்சரிக்கைகள்', flags(r.payment_red_flags)],
    ['Website red flags', 'தள எச்சரிக்கைகள்', flags(r.website_red_flags)],
    [
      'Red flags · weighted / raw',
      'எச்சரிக்கைகள் · எடை / எண்ணிக்கை',
      pct(r.red_flag_percentage) + ' / ' + pct(r.raw_red_flag_percentage),
    ],
    ['Risk level', 'ஆபத்து நிலை', label(r.risk_level)],
    [
      'AI confidence',
      'AI நம்பகத்தன்மை',
      r.ai_confidence == null ? unknown : r.ai_confidence.toFixed(2),
    ],
    ['Evidence available', 'ஆதாரம் உள்ளது', r.evidence_available ? yes : no],
    ['Human verification', 'மனித சரிபார்ப்பு', label(r.human_verification_status)],
    ['Reviewer remarks', 'ஆய்வாளர் குறிப்புகள்', r.reviewer_remarks || '—'],
    ['Recommended action', 'பரிந்துரைக்கப்பட்ட நடவடிக்கை', label(r.action_recommended)],
    ['Captured · UTC', 'பதிவு நேரம் · UTC', r.captured_at],
  ];
  return (
    <details className="card" data-testid="section-c">
      <summary className="cursor-pointer font-medium">
        {tr('Website record · Section C', 'தள விவரம் · பிரிவு C')}
      </summary>
      {r.pending_reassessment && (
        <p role="status">
          {tr('Prior review · reassessment pending', 'முந்தைய ஆய்வு · மறுமதிப்பீடு நிலுவையில்')}
        </p>
      )}
      <dl className="grid gap-4 py-4 sm:grid-cols-2 lg:grid-cols-3">
        {fields.map(([en, ta, value]) => (
          <div key={en} className="min-w-0">
            <dt className="text-xs text-[var(--slate)]">{tamil ? ta : en}</dt>
            <dd className="break-words">{value || unknown}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}
