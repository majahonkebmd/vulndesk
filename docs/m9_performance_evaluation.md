# M9 — Benchmarking and physical design optimization

## Objective and experimental design

NFR-03 requires before/after performance evidence, equal query results, analyzed PostgreSQL execution plans and a provisional p95 below one second for search/dashboard HTTP requests. This milestone adds a reproducible benchmark harness, an isolated disposable database profile, a measured index migration and regression tests. It deliberately does not alter the conceptual model, schema constraints, RLS, role permissions, query semantics or remediation workflow.

The benchmark applies the exact nine M0–M8 migration files to a fresh PostgreSQL 16 cluster, keeping all primary, unique, partial and other baseline indexes. After generating the frozen workload and running VACUUM ANALYZE, it warms each case three times, measures 20 repetitions (client time), and captures one analyzed plan with buffers for each of four SQL cases. Then it applies the only new migration and repeats identical measurements with the same fixed dataset. Every query's ordered result count and SHA-256 digest must match. The benchmark also verifies fingerprints of all measured rows and retains the definitions of baseline indexes. Two authenticated loopback HTTP endpoints are measured with the same analyst account and actual restricted web login and RLS (HTML delivery, not browser paint or network transit).

## Dataset and cases

The controlled synthetic catalog is not real vulnerability intelligence. It contains 100 vendors, 2,000 products, 2,000 fictional CVEs, 40 CWEs, 2,000 CVE–CWE links, 40 KEV-style entries, 120,000 affected-version ranges and 6,000 dated EPSS scores. Six teams contain 60 fictional assets and 120 asset-software rows, including unsupported version inputs; the real stored-record version predicate produces 6,840 current findings and 1,368 fictional open SLA tickets and corresponding creation events. All measurements use the same first team, with 1,140 matches. Catalog search uses a literal CVE ID.

| Case | Workload |
| --- | --- |
| Q1 | Literal CVE ID/description substring search, unpaginated result set |
| Q2 | Explicit-team read-only M7 version matching join and deduplication |
| Q3 | M7 risk ordering and latest EPSS, top 25 rows |
| Q4 | Actual M8 dashboard SQL including aggregate and SLA metrics |
| HTTP catalog | Actual paginated catalog search route |
| HTTP dashboard | Actual dashboard route |

The synthetic workload is deliberately range-heavy; its numbers differ from the verified M4 real public catalog (8,049 CVEs, 31,677 total catalog rows). The actual M4 bundle resides on the developer's Windows machine and is not tracked in Git. A public-catalog mode verifies the existing M4 bundle/manifest and generates the same size of fictional inventory, using only supported version candidates. See [run instructions](../benchmarks/README.md). The synthetic evidence is not a claim about public-catalog or production latency.

## Candidate selection

The existing affected-range uniqueness index begins with CVE ID to enforce domain integrity. The matching join starts with a product ID from the installed-software inventory, so a separate covering B-tree with product ID first is appropriate:

```sql
CREATE INDEX m9_affected_product_cve_idx
    ON public.vuln_affected_product(product_id, cve_id)
    INCLUDE (ver_from, from_inclusive, ver_until, until_inclusive);
```

INCLUDE stores the comparison columns in the secondary index so that a suitable query can use an index-only scan without changing version comparison rules. The uniqueness index remains in place. The additional index costs storage and write maintenance.

A first formal run tried this index **and** an EPSS covering index. Q2 improved 42.47% (26.23 to 15.09 ms); its analyzed shared-hit count fell from 1,850 to 80, and the new index-only scan required zero heap fetches. However, Q3 median rose from 730.22 to 884.46 ms (21.12% slower), and its analyzed plan did not list the proposed EPSS index. Q4's change was negligible. The experiment does not isolate the effect of each candidate or prove that EPSS indexing caused the slowdown; there may be cache, statistics and policy/function overhead. As the EPSS index had no convincing formal benefit, it is not applied by the final migration. Full [rejected trial evidence](../benchmarks/results/two-index-trial/README.md) including original candidate SQL, plans, raw timing and metadata is preserved.

An earlier smoke run of a product-filter query took too long to be practical at scale; the catalog measurement was changed to the existing literal CVE search before formal measurement. Q1 is a comparison/control, not a B-tree text-search optimization. Literal substring search uses `strpos`; an ordinary B-tree would not accelerate arbitrary substring matching. The protocol is a fixed-order warm-cache experiment, not a randomized or concurrent load experiment.

## Selected-index confirmation: measured results

Linux x86-64, PostgreSQL 16.2, Python 3.12.16; 28 December 2026. Each case has 20 measured repetitions after 3 warm-ups per condition. Times are milliseconds (lower is better); percent change is the reduction in median latency, so negative is a slowdown.

| Case | Baseline median | Indexed median | Baseline p95 | Indexed p95 | Median reduction |
| --- | ---: | ---: | ---: | ---: | ---: |
| Q1_catalog | 179.75 | 203.73 | 213.32 | 248.72 | -13.34% |
| Q2_match | 27.16 | 18.26 | 33.91 | 26.37 | +32.77% |
| Q3_risk | 713.40 | 774.91 | 932.03 | 825.61 | -8.62% |
| Q4_dashboard | 752.03 | 760.87 | 821.17 | 906.44 | -1.18% |
| HTTP_catalog | 417.09 | 445.80 | 563.26 | 569.43 | -6.88% |
| HTTP_dashboard | 769.98 | 838.04 | 894.67 | 971.47 | -8.84% |

### Plan and storage evidence

| Case | Baseline plan execution (ms) | Indexed plan execution (ms) | Baseline shared hits | Indexed shared hits |
| --- | ---: | ---: | ---: | ---: |
| Q1_catalog | 212.96 | 211.80 | 6,027 | 14,027 |
| Q2_match | 30.11 | 16.07 | 1,850 | 80 |
| Q3_risk | 833.31 | 702.83 | 28,646 | 57,890 |
| Q4_dashboard | 706.69 | 831.74 | 33,439 | 63,295 |

Q2 used the new index-only scan with zero heap fetches; shared hits fell **95.68%** (1,850 to 80), and the median improved **32.77% (1.49× speedup)**. Its p95 dropped from 33.91 to 26.37 ms. The earlier two-index trial also showed the same access path and a 42.47% reduction, supporting selection of the product-first index. The final index occupied 13,574,144 bytes (12.95 MiB). All sampled plans had zero shared reads under this warm-cache protocol. Buffer counts are accesses, not distinct physical disk pages.

Q1, Q3 and Q4 medians did not improve. Do not claim universal query speedup: the chosen index targets product-first matching. Q3 p95 fell but median increased; both catalog and dashboard HTTP medians increased. Both indexed HTTP p95 values were below the provisional 1-second threshold (569.43 ms and 971.47 ms), reported as measured, not a production guarantee. One dashboard sample exceeded 1 second. An independent regression run overlapped some of the final indexed dashboard HTTP measurements; possible CPU contention is a limitation. The SQL measurements and HTTP catalog measurements preceded this overlap. Revalidate on the Windows host without concurrent tests. Different cache/planner states and nested authorization functions may also contribute to variation; the experiment does not establish causal attribution for the nonmatching cases.

### Correctness and evidence

- Q1_catalog: 1 returned rows, identical SHA-256 result digest on every measured iteration in both conditions.
- Q2_match: 1,140 returned rows, identical SHA-256 result digest on every measured iteration in both conditions.
- Q3_risk: 25 returned rows, identical SHA-256 result digest on every measured iteration in both conditions.
- Q4_dashboard: 1 returned rows, identical SHA-256 result digest on every measured iteration in both conditions.

All 14 measured catalog/operational table counts and row digests matched, combined data SHA-256 `4b88afd54570797be6ed9d9b6924e2fd35d9877cd5189d7ecd235f899441f0b3`. Original integrity index definitions remained unchanged. The full source-linked evidence (240 raw samples, 8 analyzed JSON plans, summary, fingerprints and index definitions) is in [selected-index results](../benchmarks/results/synthetic/README.md).

**Validation:** All 137 automated tests passed on isolated Linux PostgreSQL 16.2 (10.90 seconds), including schema and checksum replay, RLS/permissions, M7 concurrency and transaction rollback, M8 dashboard and M9 index/isolation regression. [Validation record](../tests/results/m9_validation.md).

Windows Docker runtime verification of migration 011 and the real public catalog benchmark remain pending. A clean independent public-data experiment and a controlled concurrent workload would improve external validity. The final submission can distinguish this synthetic evidence from the public experiment rather than pooling the timings.

## Windows acceptance update (28 December 2026, PR #11 merged)

The developer supplied Docker logs: **137 passed in 6.16s**, migration 011 applied, all checksums matched, both services healthy and PostgreSQL 16.16 SELECT 1 passed. Public-catalog benchmark run `20261228T135028133467Z` loaded 8,049 CVEs, 4,074 ranges, 8,049 EPSS scores, six teams, 60 assets, 120 software rows, 307 findings and 61 tickets/events. It returned 64 matches for Q2 in both conditions and reported identical measured data/SQL results and retained integrity indexes. The exact terminal summary is preserved at [public Windows summary](../benchmarks/results/public-windows-summary.csv). Q2 median 1.338 to 1.181 ms (11.737% reduction); indexed HTTP p95 873.487 and 460.248 ms, both below 1 s. Other medians increased. The public raw samples/plans/manifest remain on the owner's machine and must be included in the submission ZIP; the summary is developer-supplied, not locally inspected raw evidence. PR #11 acceptance comment records these results. M9 is merged; do not pool the two datasets.
