-- M9 candidate performance-only indexes; baseline keeps all integrity indexes.
CREATE INDEX m9_affected_product_cve_idx ON public.vuln_affected_product(product_id,cve_id) INCLUDE (ver_from,from_inclusive,ver_until,until_inclusive);
CREATE INDEX m9_epss_latest_idx ON public.epss_score(cve_id,score_date DESC) INCLUDE (epss,percentile);
