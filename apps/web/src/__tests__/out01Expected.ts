export function expectedCells(state: string, tamil: boolean) {
  const unknown = tamil ? 'தெரியவில்லை' : 'Unknown';
  const yes = tamil ? 'ஆம்' : 'Yes',
    no = tamil ? 'இல்லை' : 'No';
  const pending = tamil ? 'நிலுவையில்' : 'Pending',
    verify = tamil ? 'சரிபார்க்கவும்' : 'Verify';
  const reviewed = state === 'confirmed' || state === 'stale';
  return state === 'unavailable'
    ? [
        'SYN-E2E02',
        'hxxp://trace-unavailable[.]test/down',
        unknown,
        'trace-unavailable[.]test',
        ...Array(12).fill(unknown),
        unknown + ' / ' + unknown,
        unknown,
        unknown,
        no,
        pending,
        '—',
        verify,
        '2027-01-01T10:00:00Z',
      ]
    : [
        'SYN-001',
        'hxxp://trace-fixture[.]test/job',
        'hxxp://trace-fixture[.]test/job-info',
        'trace-fixture[.]test',
        tamil ? 'வேலைவாய்ப்புத் தளம்' : 'Job/recruitment site',
        tamil ? 'போலி வேலைவாய்ப்பு சந்தேகம்' : 'Suspected fake recruitment',
        no,
        'Fixture intelligence feed',
        tamil ? '30 நாட்கள்' : '30 days',
        'Fixture Host / 192[.]0[.]2[.]10',
        'UPI',
        tamil ? 'கண்டறியப்படவில்லை' : 'Not identified',
        no,
        yes,
        'P02 (1)',
        '0',
        '60% / 50%',
        tamil ? 'அதிகம்' : 'High',
        '0.80',
        state === 'stale' ? no : yes,
        reviewed ? (tamil ? 'உறுதிப்படுத்தப்பட்டது' : 'Confirmed') : pending,
        reviewed ? 'Synthetic evidence reviewed' : '—',
        state === 'confirmed' ? (tamil ? 'அறிவிப்பு' : 'Notice') : verify,
        '2027-01-01T10:00:00Z',
      ];
}
