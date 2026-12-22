-- Run as a role with access to these four columns after the TRACE migration.
CREATE OR REPLACE VIEW public.trace_operational_metrics AS
SELECT 'repeat_ratio'::text AS name,
       coalesce(avg((complaint_count > 1)::int), 0)::double precision AS value
FROM public.indicator
UNION ALL
SELECT 'alerts_1h', count(*)::double precision
FROM public.alert
WHERE created_at >= now() - interval '1 hour'
UNION ALL
SELECT 'first_capture_p95',
       percentile_cont(0.95) WITHIN GROUP (ORDER BY seconds)
FROM (
    SELECT extract(epoch FROM min(c.captured_at) - i.first_seen_at) AS seconds
    FROM public.indicator i JOIN public.capture c ON c.indicator_id = i.id
    WHERE i.first_seen_at >= now() - interval '24 hours'
      AND c.captured_at >= i.first_seen_at
    GROUP BY i.id, i.first_seen_at
) elapsed
HAVING count(*) > 0;
REVOKE ALL ON public.trace_operational_metrics FROM PUBLIC;
