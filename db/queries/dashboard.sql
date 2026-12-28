-- FR-13: one statement/snapshot for all dashboard measures. Run as vulndesk_web
-- with the verified transaction-local session digest. NULL team = all RLS-visible teams.
WITH scope AS (SELECT %s::integer AS team_id),
visible_assets AS (
    SELECT a.asset_id FROM public.asset a CROSS JOIN scope s
    WHERE s.team_id IS NULL OR a.team_id = s.team_id
),
visible_findings AS (
    SELECT r.* FROM public.finding_risk r CROSS JOIN scope s
    WHERE s.team_id IS NULL OR r.team_id = s.team_id
),
current_findings AS (SELECT * FROM visible_findings WHERE current_match),
active_tickets AS (
    SELECT t.ticket_id, t.status, t.priority, t.due_date,
           r.finding_id, r.hostname, r.team_name, r.cve_id
    FROM public.ticket t JOIN visible_findings r ON r.finding_id = t.finding_id
    WHERE t.status <> 'closed'
),
overdue_tickets AS (
    SELECT * FROM active_tickets
    WHERE due_date < (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date
),
severity_counts AS (
    SELECT severity, count(*) AS total FROM current_findings GROUP BY severity
),
top_risks AS (
    SELECT finding_id, hostname, team_name, cve_id, in_kev, cvss_score,
           severity, epss, criticality, status
    FROM current_findings
    ORDER BY in_kev DESC, cvss_score DESC NULLS LAST, epss DESC NULLS LAST,
             criticality DESC, finding_id ASC
    LIMIT 10
),
next_overdue AS (
    SELECT * FROM overdue_tickets ORDER BY due_date, priority, ticket_id LIMIT 10
)
SELECT (SELECT count(*) FROM visible_assets) AS assets,
       (SELECT count(*) FROM current_findings) AS current_matches,
       (SELECT count(*) FROM active_tickets) AS open_tickets,
       (SELECT count(*) FROM overdue_tickets) AS overdue_tickets,
       (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date AS report_date,
       COALESCE((SELECT jsonb_object_agg(severity,total) FROM severity_counts),'{}'::jsonb) AS severity_counts,
       COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY in_kev DESC, cvss_score DESC NULLS LAST,
           epss DESC NULLS LAST, criticality DESC, finding_id) FROM top_risks r),'[]'::jsonb) AS top_findings,
       COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY due_date,priority,ticket_id) FROM next_overdue t),'[]'::jsonb) AS overdue_rows;
