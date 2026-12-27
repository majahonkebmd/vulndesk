-- Initial read models; no public application grant. RLS policies arrive in M5.
CREATE VIEW public.vulnerability_severity WITH (security_invoker = true) AS
SELECT v.*,
       CASE WHEN cvss_score IS NULL THEN 'unknown'
            WHEN cvss_score = 0 THEN 'none'
            WHEN cvss_score < 4 THEN 'low'
            WHEN cvss_score < 7 THEN 'medium'
            WHEN cvss_score < 9 THEN 'high'
            ELSE 'critical' END AS severity
FROM public.vulnerability AS v;

-- Latest imported date, not necessarily today. Consumers LEFT JOIN for unknown.
CREATE VIEW public.latest_epss WITH (security_invoker = true) AS
SELECT DISTINCT ON (cve_id) cve_id, score_date, epss, percentile
FROM public.epss_score
ORDER BY cve_id, score_date DESC;
