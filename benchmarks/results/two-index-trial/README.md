# Rejected two-index configuration (2026-12-28)

This is a completed 20-repeat, 3-warmup synthetic experiment, preserved unchanged for audit of the M9 index selection. It used the same workload and protocol as the subsequent selected-index run but included both covering indexes listed in `candidate_indexes.sql`. The runner differed from the final runner only in the `INDEX_NAMES` tuple, which included `m9_epss_latest_idx`. The original candidate migration and source SHA-256 values are preserved.

Q2 median fell from 26.232 ms to 15.092 ms (42.47% reduction). The Q2 plan used an index-only scan with zero heap fetches and 80 vs 1,850 shared hit blocks. Q3 median instead increased from 730.221 ms to 884.461 ms, and the top-level analyzed Q3 plan did not list the EPSS candidate index. This does not isolate the causal effect of the EPSS index: measurement order, planner statistics and nested security functions can affect costs. The smaller earlier pilot used the EPSS candidate, but the formal trial did not give convincing evidence of a sustained gain. Therefore only the product-first covering index is selected for deployment, and the complete benchmark is repeated with that migration. Do not apply the trial SQL to development.

CSV line endings are normalized to LF for Git; all sample values are unchanged.
