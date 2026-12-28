# M9 validation — 28 December 2026

## Executed locally

- M1–M9 dependency-free source validators: **passed**.
- Final migration applied to isolated PostgreSQL 16.2 benchmark and test clusters. All baseline migration checksums and integrity indexes retained.
- `python -m pytest -q` with `VULNDESK_REQUIRE_DB=1` on an isolated PostgreSQL 16.2 Linux cluster: **137 passed in 10.90s**. Python 3.12.16; pinned project packages. No Docker runtime on the agent host; actual PostgreSQL server and actual restricted web credentials used.
- New `test_m9_benchmark.py`: nearest-rank p95 and improvement summary; bound query/source parity and canonical digest; actual valid nonunique selected index, rejected index absent, original partial unique workflow index retained, normal test DB refused by both baseline-prefix and benchmark guard.
- Synthetic `python -m benchmarks.run_benchmarks --repeats 20 --warmups 3`: two completed trials. The final selected-index run contains 240 samples (4 SQL + 2 HTTP cases, 20 repeats each, 2 conditions), 8 analyzed plans, equal query digests and unchanged measured data. See [evaluation](../../docs/m9_performance_evaluation.md), [raw results](../../benchmarks/results/synthetic/README.md), and [rejected trial](../../benchmarks/results/two-index-trial/README.md).

| Requirement | Evidence | Actual outcome |
| --- | --- | --- |
| PERF-01 | Frozen synthetic workload, baseline index definitions retained | PASS, both runs |
| PERF-02 | Matched row signatures, 240 samples, plans, buffers, index size | PASS, both runs |
| PERF-03 | Actual authenticated HTTP p95 on final synthetic run | 569.43 ms search, 971.47 ms dashboard; threshold met in this run, dashboard timing partially overlapped separate regression and is not a clean latency guarantee |
| NFR-01/02/06 | Full cumulative suite including RLS, integrity and concurrent workflow | 137 passed |

## Windows acceptance pending

Follow [M9 deployment](../../docs/07_deployment.md) and [benchmark instructions](../../benchmarks/README.md). Verify Docker tests, apply only the appended migration to the existing development database, check checksums and healthy services. Run the public catalog mode with the existing M4 bundle/manifest and no concurrent tests. Its actual results must be recorded separately. No real-public-catalog timing or Windows M9 execution is asserted yet.

**Windows acceptance update (28 December 2026):** PR #11 merged following developer-supplied evidence of 137 passed in 6.16s, migration 011 applied, checksums matched and healthy services. Public-catalog run passed equal results and data/integrity checks; exact six-case summary preserved in benchmarks/results/public-windows-summary.csv. Indexed matching median improved 11.737%; HTTP p95 873.487/460.248 ms. Full public raw evidence remains on the developer's local machine and is required for M10 packaging.
