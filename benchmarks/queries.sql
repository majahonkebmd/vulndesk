-- Q1: literal CVE ID/description substring; matches repository search semantics.
-- Result set is intentionally unpaginated for equality checking.
SELECT v.cve_id,v.severity,v.cvss_score
FROM public.vulnerability_severity v
WHERE (strpos(lower(v.cve_id),lower(%s))>0 OR strpos(lower(v.description),lower(%s))>0)
ORDER BY v.cve_id;

-- Q2: read-only expansion of M7 internal team_matches, executed as the
-- isolated owner to reproduce the access path of the controlled routine.
SELECT DISTINCT a.asset_id,ap.cve_id
FROM public.asset a
JOIN public.asset_software s ON s.asset_id=a.asset_id
JOIN public.vuln_affected_product ap ON ap.product_id=s.product_id
WHERE a.team_id=%s AND s.version_norm IS NOT NULL
AND public.version_matches(s.version_norm,ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive)
ORDER BY a.asset_id,ap.cve_id;

-- Q3: top 25 prioritized current matches with latest EPSS (same rank as M7).
SELECT r.*
FROM public.finding_risk r
WHERE r.team_id=%s AND r.current_match
ORDER BY r.in_kev DESC,r.cvss_score DESC NULLS LAST,r.epss DESC NULLS LAST,r.criticality DESC,r.finding_id ASC
LIMIT 25;
-- Q4 is imported verbatim from db/queries/dashboard.sql.
