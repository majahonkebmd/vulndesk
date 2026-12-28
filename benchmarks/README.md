# M9 — Reproducible before/after PostgreSQL benchmark

## Safety and modes

The benchmark uses a **dedicated disposable PostgreSQL 16 cluster** (`benchmark-db`, database/owner `vulndesk_benchmark`), not the development database or the regular test database. The cluster is on its own internal Compose network; no port is published and no persistent volume is mounted. The runner refuses nonempty databases, the wrong owner/database, a preexisting web role, or missing explicit benchmark opt-in. It never resets or drops data. Only the benchmark service's output directory and optional verified M4 data directory are mounted; the latter is read-only.

Two catalog modes are supported:

- **Synthetic (default):** reproducible fictional 2,000 CVE-shaped records, 2,000 products, 120,000 supported affected-version criteria and 6,000 dated EPSS rows. The purpose is a controlled many-range workload, not an estimate of actual vulnerability prevalence. Sixty fictional team-owned assets (two software slots per asset) yield stored-record matches and fictional open tickets.
- **Public:** the existing verified M4 `catalog.json.gz` and `manifest.json` in `data/processed/` are checked by the existing loader. The runner uses that real catalog unchanged and creates the same size of fictional inventory from supported product-version candidates. Actual catalog/operation counts and the original bundle checksum are recorded. No downloading is needed.

The modes are separate experiments. Do not compare the synthetic baseline with public indexed output.

## Run on Windows / Docker

From repository root, create the output directory (one-time):

```powershell
New-Item -ItemType Directory -Force benchmarks/local-results
docker compose --profile benchmark rm -sf benchmark-db
docker compose --profile benchmark run --rm --build benchmark
```

The default is 3 warm-ups and 20 measured repetitions **for each query and HTTP endpoint in each condition**. Each execution writes a new timestamped directory under `benchmarks/local-results/`. A complete run can take several minutes, especially on the larger public catalog under RLS. Do not run other heavy workloads during measurement. Do not remove any development or test database volumes.

To run the verified public M4 catalog experiment instead (or in addition), ensure the two existing M4 bundle files are present, then recreate **only** the disposable benchmark DB:

```powershell
docker compose --profile benchmark rm -sf benchmark-db
docker compose --profile benchmark run --rm --build benchmark --out /benchmark-output --public-dir /seed-data
```

A quick developer smoke run may use `--repeats 2 --warmups 1`; it is not the final evidence. Preserve the 20/3 configuration for submission. If a run fails, inspect the error and recreate only `benchmark-db`; do not reuse a partially loaded database. To stop the isolated DB after recording outputs: `docker compose --profile benchmark rm -sf benchmark-db`.

## Protocol

1. Refuse unsafe target or nonempty cluster. Apply the exact M0–M8 migration prefix, provision restricted web login and load the frozen catalog/operation fixture.
2. Run VACUUM (ANALYZE). Record all baseline index definitions/sizes, PostgreSQL settings, row counts and ordered row digests for measured tables. Auth/session metadata is excluded from data digest; timestamps for fictional tickets are set relative to run time.
3. Execute warm-ups and the 20 measurements for the four SQL queries. The SQL client wall-clock time includes query execution, result transfer and fetch; digest computation is outside the timing. Use the same bound inputs, disable prepared statement reuse, and run SQL in read-only transactions. Query Q2 executes the exact matching join under the isolated owner to model the M7 internal helper. Q1/Q3/Q4 use the actual restricted PostgreSQL web login with a verified analyst session and existing RLS.
4. Capture one analyzed JSON execution plan with buffers per query (separate from wall-clock samples). Exercise two actual loopback HTTP GET routes with a real Flask login/cookie and restricted database connection, after recorded warm-ups. This includes request handling, session touch, repository work and HTML response, not browser rendering or remote network latency.
5. Apply only `011_performance_indexes.sql` through the checksum-tracked runner. VACUUM (ANALYZE) again. Rerun the same inputs, repetitions and endpoints. Confirm every baseline index definition is retained, only the selected new nonunique indexes appear, measured-table fingerprints remain identical and each SQL result count and SHA-256 digest is identical across both conditions.
6. Summarize median, nearest-rank p95, median improvement and speedup. Negative improvement is a slowdown. Review buffer and index evidence before drawing conclusions; no guaranteed performance gain or sub-second claim.

### Queries

| ID | Measurement | Scope |
| --- | --- | --- |
| Q1 | Catalog CVE-ID/description literal substring search (complete matching result set) | Approved analyst, catalog read |
| Q2 | Read-only product/version join and deduplicated asset–CVE matches; same predicate as M7 private helper | Owner, explicit benchmark team |
| Q3 | Top 25 current findings using M7 priority order and latest EPSS | Analyst, own team |
| Q4 | Actual M8 dashboard SQL, including severity aggregates and overdue tickets | Analyst, own team |
| HTTP_catalog | Actual paginated catalog route with same literal search | Analyst session |
| HTTP_dashboard | Actual dashboard route | Analyst session |

No substring text index was added: the existing literal `strpos(lower(...),lower(...))` semantics are not an ordinary B-tree search. Q1 acts as a useful comparison/control for unchanged query semantics. No RLS policy, permissions, integrity index, workflow lock or query semantics was relaxed.

## Output files

- `baseline.csv`, `indexed.csv`: raw sample per condition, query, repeat, duration in milliseconds; SQL result count and digest.
- `summary.csv`: one row per SQL or HTTP case; median, p95, percent change and speedup.
- `plans/*.json`: eight `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plans.
- `evidence.json`: run metadata, catalog recipe/bundle checksum, input parameters, source file checksums, PostgreSQL settings, measured data fingerprints, query signatures, index sizes/definitions and plan metrics.

Curated measured synthetic evidence lives in `benchmarks/results/`; personal repeat runs under `local-results/` are ignored by Git. The HTTP p95 comparison against the provisional <1 second target applies to the measured environment only. The run order is warm-cache baseline followed by indexed; cache and planner statistics can vary; no concurrency or production-load claim is made.

### Index selection

Migration 011 contains only the selected product-first covering index. A full preliminary two-index trial found no convincing benefit from the extra EPSS covering candidate, so that candidate was removed before deployment. Its original SQL and measurements are in [two-index trial evidence](results/two-index-trial/README.md). See the [M9 performance evaluation](../docs/m9_performance_evaluation.md) for the final confirmation results.
