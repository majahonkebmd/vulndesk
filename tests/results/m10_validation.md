# M10 verification record — 28 December 2026

| Check | Actual | Evidence / scope |
| --- | --- | --- |
| M9 Docker acceptance | 137 passed in 6.16s; migration 011, checksum and health PASS | Owner terminal, PR #11 merged |
| Public benchmark | 64 Q2 matches unchanged; median reduction 11.737%; HTTP p95 873.487/460.248 ms | Owner summary CSV and PR #11 comment |
| Full M10 regression | 141 passed in 14.61s | Fresh isolated Linux PostgreSQL 16.2 with real restricted web login |
| Concurrent claim demo | 1 passed in 0.68s | Actual independent-session test, exactly one winner/conflict/claim event |
| Fresh migrations + seed | 10 migrations applied; imported/loaded | Isolated test-only fictional fixture, PostgreSQL 16.2 |
| Persistence | PASS across actual PostgreSQL stop/start; exact replay already_imported/already_loaded | m10_local_persistence.json, synthetic test-only; not Docker |
| Desktop/mobile browser | M8 Chromium checks passed at 1280, 390, 360 CSS pixels | M8 evidence; app code unchanged by M9/M10 |
| Windows M10 fresh project + named-volume restart | Pending | Owner must perform acceptance steps |
| Public raw evidence and submission ZIP | Pending | Local public data and artifact verification required |
| Demo video and e-Learning upload | Pending | Owner records ≤10 minutes and submits by Jan 3, 2027 |

No new logical schema or workflow behavior. The M10 regression includes four additional tests for persistence comparison and archive safety/rejected synthetic evidence. The local database restart check verifies a probe asset and all measured table fingerprints, seed history and migration status; database-level persistence is distinct from Docker named-volume recreation. User credentials/auth activity are excluded from fingerprint output. No public raw benchmark files or Windows M10 verification were invented.
