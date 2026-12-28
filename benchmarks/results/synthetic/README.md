# Selected-index confirmation, 2026-12-28

Actual PostgreSQL 16.2 Linux run using the checked-in migration 011 and benchmark runner. Three warm-ups plus 20 measured repetitions per query and condition. The dataset fingerprints, SQL result digests and baseline integrity index definitions matched. The evidence source hashes match the checked-in files. A separate local regression run overlapped part of the indexed HTTP dashboard timing; the measured SQL cases and the catalog HTTP timing were completed before that overlap. CPU contention is a possible confound for the dashboard HTTP comparison; repeat on Windows with no concurrent tests. No timings were discarded or adjusted. See the [evaluation report](../../../docs/m9_performance_evaluation.md).

CSV line endings are normalized to LF for Git; all sample values are unchanged.
