-- M9 measured covering index; baseline keeps all integrity indexes.
CREATE INDEX m9_affected_product_cve_idx ON public.vuln_affected_product(product_id,cve_id) INCLUDE (ver_from,from_inclusive,ver_until,until_inclusive);
