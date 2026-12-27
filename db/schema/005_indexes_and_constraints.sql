-- Integrity indexes; retain these in both benchmark conditions.
CREATE UNIQUE INDEX vendor_name_ci ON public.vendor (lower(name));
CREATE UNIQUE INDEX product_vendor_name_ci ON public.product (vendor_id, lower(name));
ALTER TABLE public.vuln_affected_product ADD CONSTRAINT affected_range_identity UNIQUE NULLS NOT DISTINCT (cve_id, product_id, ver_from, from_inclusive, ver_until, until_inclusive);
CREATE UNIQUE INDEX team_name_ci ON public.team (lower(name));
CREATE UNIQUE INDEX app_user_username_ci ON public.app_user (lower(username COLLATE "C"));
CREATE UNIQUE INDEX app_user_email_ci ON public.app_user (lower(email)) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX asset_team_hostname_ci ON public.asset (team_id, lower(hostname));
CREATE UNIQUE INDEX finding_asset_cve ON public.finding (asset_id, cve_id);
CREATE UNIQUE INDEX one_active_ticket_per_finding ON public.ticket (finding_id) WHERE status <> 'closed';
