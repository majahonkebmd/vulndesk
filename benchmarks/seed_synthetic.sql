-- Fictional controlled workload: 2,000 CVE-shaped IDs, 2,000 products,
-- 120,000 supported ranges and 6,000 dated EPSS snapshots.
-- Not real vulnerability intelligence. Only benchmark database executes this.
INSERT INTO public.vendor(name)
SELECT 'Bench Vendor '||lpad(n::text,3,'0') FROM generate_series(1,100) n;
INSERT INTO public.product(vendor_id,name)
SELECT ((n-1)%100)+1,'bench-product-'||lpad(n::text,5,'0') FROM generate_series(1,2000) n;
INSERT INTO public.vulnerability(cve_id,published_at,modified_at,description,cvss_score)
SELECT 'CVE-2026-'||(990000000+n),'2026-01-01','2026-01-02',
       'Synthetic benchmark record '||n,
       CASE WHEN n%19=0 THEN NULL ELSE (n%101)/10.0 END
FROM generate_series(1,2000) n;
INSERT INTO public.cwe(cwe_id,name)
SELECT 990000+n,'Synthetic benchmark weakness '||n FROM generate_series(1,40) n;
INSERT INTO public.vulnerability_cwe(cve_id,cwe_id)
SELECT 'CVE-2026-'||(990000000+n),990001+n%40 FROM generate_series(1,2000) n;
INSERT INTO public.kev_entry(cve_id,date_added)
SELECT 'CVE-2026-'||(990000000+n),'2026-01-02' FROM generate_series(1,2000) n WHERE n%50=0;
INSERT INTO public.vuln_affected_product(cve_id,product_id,ver_from,from_inclusive,ver_until,until_inclusive)
SELECT 'CVE-2026-'||(990000000+n),1+((n*37+j*131)%2000),ARRAY[1]::bigint[],true,ARRAY[3]::bigint[],false
FROM generate_series(1,2000) n CROSS JOIN generate_series(0,59) j;
INSERT INTO public.epss_score(cve_id,score_date,epss,percentile)
SELECT 'CVE-2026-'||(990000000+n),DATE '2026-01-01'+d,
       ((n*31+d*17)%1000)/1000.0,((n*19+d*13)%1000)/1000.0
FROM generate_series(1,2000) n CROSS JOIN generate_series(0,2) d;
