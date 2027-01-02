import type { ReviewEntry } from '@/api/types';

export function needsSource(id: string, source?: string | null) {
  return id === 'P08' && !source?.trim();
}

export function ReviewHistory({ entries, tamil }: { entries?: ReviewEntry[]; tamil: boolean }) {
  if (!entries?.length) return null;
  return (
    <details className="break-words">
      <summary>{tamil ? 'மதிப்பாய்வு வரலாறு' : 'Review history'} ({entries.length})</summary>
      {entries.map(({ verification_id, verified_at, reviewer, decision, remarks, snapshot: s }) => (
        <article key={verification_id} className="my-2 border-t py-2">
          <p>{verified_at} · {reviewer} · {decision}</p>
          <p>{remarks}</p>
          {s ? (
            <>
              <p>{tamil ? 'வகை' : 'Category'} · {s.final_category ?? '—'}</p>
              <p>{tamil ? 'முந்தைய குறிகள்' : 'Previously triggered'} · {s.prior_triggered_flags.join(', ') || '—'}</p>
              <p>{tamil ? 'உறுதிப்படுத்தியவை' : 'Confirmed'} · {s.confirmed_flags.join(', ') || '—'}</p>
              <p>{tamil ? 'நிராகரித்தவை' : 'Rejected'} · {s.rejected_flags.join(', ') || '—'}</p>
              <p>{tamil ? 'ஆதாரங்கள்' : 'Evidence'} · {s.supporting_evidence_ids.join(', ') || '—'}</p>
            </>
          ) : <p>{tamil ? 'பழைய மதிப்பாய்வு விவரங்கள் கிடைக்கவில்லை' : 'Legacy review details unavailable'}</p>}
        </article>
      ))}
    </details>
  );
}
