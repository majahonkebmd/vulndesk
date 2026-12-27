# VulnDesk — M4 data collection, preprocessing and reproducible seeding

> M5 upgrade note: the historical M4 commands below ran migrations inside the owner-backed app container. Beginning in M5 use the separate owner migration service documented in [M5 deployment](m5_auth_isolation.md); do not reimport an existing verified snapshot.

## Scope and status

M3 was merged in PR #5 after **57 PostgreSQL tests passed** and the original six schema migrations and their checksums were verified. M4 adds an executable data pipeline, a compressed source-shaped synthetic fixture, manifest checks and database tests. The owner successfully ran the public collection, preparation, bundle verification, 78-test Docker suite, metadata migration and real development import on Windows on 2026-12-27. Exact replay and all six demonstration version checks passed. The committed fixture is fictional and never counts as public vulnerability intelligence.

See [data README](../data/README.md) for source selection and paths. The 15 conceptual/public base tables remain unchanged. No migration SQL already applied in M3 is edited.

## Pipeline and invariants

| Stage | Implementation | Evidence / output |
| --- | --- | --- |
| Fetch | `db/seed/fetch_data.py` | NVD API paginated in 12 fixed week windows by default; official CWE archive, KEV feed or official mirror, dated historical EPSS archive; per-file URLs, retrieval dates, sizes and SHA-256 |
| Prepare | `db/seed/prepare_data.py`, `cvss.py` | Validate raw hashes, page counts/window metadata and domains; canonicalize, preserve unknowns, deduplicate; count unsupported/skipped cases |
| Bundle | `db/seed/bundle.py` | Deterministic sorted JSON gzip and manifest with compressed and content hashes, unique natural keys, FK-compatible references, row counts and source metadata |
| Load | `db/seed/load_data.py` | One transaction per catalog import; batch writes in FK-safe order; advisory lock, exact counts, recorded bundle/manifest digests |
| Demo | `db/seed/generate_demo_data.py` | Two fictional teams, six local demo users across four roles, six assets and installed software; check reference match, nonmatch and unsupported case using actual SQL range predicate |

### Selection and preparation

- NVD: retain valid CVE identifier, non-rejected records, English description and UTC timestamps. Duplicate CVEs use the latest modification timestamp; equal-time conflicting duplicates fail. The sample is a course subset, not a claim of global coverage.
- CVSS: select v3.1 metrics from NVD-preferred then primary then stable source order. Inconsistent or invalid candidate metrics are excluded; if valid score-only exists, retain it without a vector; missing evidence remains NULL. Compute base score locally using FIRST's v3.1 equations/rounding; accept valid vector orderings and optional metrics, store canonical base-only vector and matching score. No severity is stored.
- CWE: actual weakness definitions, not placeholder categories; skip unknown/nonexistent or placeholder links; unique pair identity.
- CPE: only positive application criteria with literal simple vendor/product names and all remaining attributes wildcard are supported. CPE name case-folding provides identity without guessing aliases. Numeric exact versions and supported open/closed/unbounded intervals preserve the M2 contract. All-versions requires explicit wildcard source with no bounds. Reject nonnumeric versions, escaped names, non-application parts, platform/edition restrictions, AND/negated configurations, non-vulnerable criteria within a node, inverted/equal-exclusive intervals and conflicting bounds. Retaining a supported OR alternative never promotes an unsupported alternative. This intentionally reduces coverage; a missing match never establishes safety.
- KEV: only sample CVEs, valid source dates; Known ransomware use=true, explicit No=false, Unknown or missing=NULL. KEV absence means not present in the imported selected snapshot.
- EPSS: require dated header/model version to match requested snapshot; only sample CVEs; exact decimal probability/percentile values. No invented historical scores or zeros for missing rows.

### Integrity and snapshot semantics

Public data is batch inserted in FK-safe order: vendor, product, vulnerability, CWE, classification, KEV, affected product, EPSS. On the first seed import the public catalog must be empty and no seed history may exist; unexpected existing data aborts. M4 adds `008_seed_metadata.sql` as the next ordered migration, defining a technical `vulndesk_meta.seed_import` singleton ledger (not an extra application base relation). M3's original empty 006 placeholder is left unused because inserting it into the old migration prefix would invalidate existing histories.

The loader checks bundle and manifest hashes, counts, duplicate identifiers, parent references, range semantics and score consistency before writes. One coherent catalog per development/test database is deliberately supported: identical seed bundle/manifest is a no-op after verifying live counts; a different snapshot is rejected instead of mixing stale affected criteria or KEV statuses. No delete or automatic reset. A failed batch, invalid demo data, or name collision rolls back all newly inserted records and ledger. Updates to an imported catalog require an explicit future reconciliation strategy; a fresh intentionally separate database is another option. Do not delete the existing named development volume.

The demo uses a same-product/same-CVE supported match and one version not matching any imported range for that pair. Two teams each get match/nonmatch/unsupported fixtures (six assets total). Hostnames use fictional .example.test labels; no findings/tickets are fabricated ahead of M7. Nonmatch refers to the **reference CVE only**, not safety against all CVEs. A new password is prompted with terminal echo disabled; one local demo password for all demo accounts, each independently salted with Argon2id. Do not reuse any real password. The demo rerun preserves existing roles, passwords and inventory. Actual authentication and restricted-DB users/RLS arrive in M5.

## Verification commands (Windows PowerShell)

First ensure Docker Desktop runs, then from repository root:

```powershell
python scripts/validate_m1.py
python scripts/validate_m2.py
python scripts/validate_m3.py
python scripts/validate_m4.py
docker compose --profile test rm -sf test-db
docker compose --profile test run --rm --build test
```

Expected M4 suite: original 57 cases + 16 offline and five new live seed tests (78 total, no skips under the test profile). The live tests use only vulndesk_test and roll back fixture transactions; the fictional catalog cannot be imported into vulndesk_dev.

If the suite passes, acquire and prepare the real snapshot **on the host**:

```powershell
python -m db.seed.fetch_data --sample quarterly --out data/raw/m4
python -m db.seed.prepare_data --raw data/raw/m4 --out data/processed
python -m db.seed.load_data --verify-only --bundle data/processed/catalog.json.gz --manifest data/processed/manifest.json
```

The first command uses the network and honors NVD throttling (6.2 seconds before each request, bounded retries). The latter two are offline. Do not use a synthetic fixture for this step. If a source rejects a request or validation fails, retain the raw directory and report the error; do not bypass validation.

Apply the appended migration to the existing persistent database (no recreation), then import:

```powershell
docker compose up --build -d --wait
docker compose exec app python -m scripts.migrate
docker compose exec app python -m scripts.migrate --check
docker compose --profile seed run --rm --build seed --demo
docker compose --profile seed run --rm seed
```

The first seed command prompts for a unique local demonstration password (minimum 12 characters, no plaintext output) and prints actual catalog counts plus reference match/nonmatch evidence. The second confirms an exact replay: `already_imported` and `already_loaded` without resetting credentials. To load without demo users, omit `--demo`; add it on a later exact replay.

For the report retain the public `data/processed/catalog.json.gz` and `manifest.json`, printed counts, source metadata, skip totals, and actual test output. Do not claim a row count until measured. Optionally check ledger count with a read-only query:

```powershell
docker compose exec db psql -U vulndesk_dev -d vulndesk_dev -c "SELECT kind, demo_loaded, manifest->'counts' AS counts FROM vulndesk_meta.seed_import;"
```

## Recorded offline fixture checks

```text
PASS: original six migrations retained; seed ledger appended as 008; seed Python source compiles
Ran 16 tests
OK
M4 offline validation passed; live source download and PostgreSQL ingestion still require verification.
```

| Fixture catalog (synthetic only) | Rows |
| --- | ---: |
| vendor | 1 |
| product | 2 |
| vulnerability | 3 |
| cwe | 1 |
| vulnerability_cwe | 2 |
| kev_entry | 2 |
| vuln_affected_product | 3 |
| epss_score | 2 |

Fixture compressed SHA-256: `8b81f69ac2d9ab9243fa1013374b5f8bf54b4970d1fb87c4da45d8370e66f0e9`. Tests regenerated the same uncompressed content, verified checksum/tamper rejection, malformed ranges, CVSS scoring, duplicate/orphan detection, mocked pagination and KEV fallback, unknown values and two-team demo selection. The fixture preserves expected skips for compound/negated criteria, nonnumeric version and duplicate records. Five new real PostgreSQL tests are written for replay, mismatched snapshot refusal, untracked catalog refusal, rollback and demo matching/password preservation.

## Acceptance gate

- Offline source preparation and fixture check: **PASS**.
- Live Docker integration suite: **PASS — 78 passed in 0.94s**.
- Real public bundle with measured row counts, skip totals and checksum: **PASS**. Source-specific release dates/hashes are retained in the owner's local manifest; the full manifest was not supplied in the terminal excerpt.
- Development seed and exact replay, verified reference match/nonmatch: **PASS**.

## Observed Windows runtime evidence — 2026-12-27

Implementation commit: `8ada1762310274c01a88060aa9c02c69a719c9b8` (PR #6). Source: owner's supplied terminal log. The offline checker ran 16 tests, and the Docker profile reported:

```text
78 passed in 0.94s
Applied: 008_seed_metadata.sql
Schema migrations complete.
All migrations applied; checksums match.
```

All 12 NVD window responses, CWE ZIP, KEV JSON and dated EPSS gzip downloaded successfully; raw manifest completed. Preparation and verify-only both reported the same verified public bundle checksum. The command used the default quarterly publication-date sample (2023–2025) and configured EPSS date 2026-05-14; CVE identifiers may include earlier years than their NVD publication dates. The source-specific metadata and actual source hashes remain in the local manifest. The real bundle is local and intentionally not committed.

### Catalog counts (first import and exact replay)

| Relation | Rows |
| --- | ---: |
| vendor | 748 |
| product | 1,118 |
| vulnerability | 8,049 |
| cwe | 985 |
| vulnerability_cwe | 8,627 |
| kev_entry | 27 |
| vuln_affected_product | 4,074 |
| epss_score | 8,049 |
| **Total public catalog rows** | **31,677** |

Bundle SHA-256: `723122b1737a45a90c802c7193d73ff09f1616e9b27860961219321084da8325`

### Recorded skip/reason counters

| Counter | Count |
| --- | ---: |
| cpe_compound_or_negated_configuration | 21,147 |
| cpe_duplicate_criterion | 4 |
| cpe_no_configuration | 1,923 |
| cpe_nonapplication_or_escaped | 12,585 |
| cpe_platform_or_edition | 4,759 |
| cpe_unsupported_bound | 174 |
| cpe_unsupported_identity | 95 |
| cpe_unsupported_version | 311 |
| cvss_v31_missing | 246 |
| cwe_duplicate_link | 1,544 |
| cwe_placeholder_or_invalid_link | 751 |
| cwe_unknown_id | 21 |
| epss_outside_sample | 325,206 |
| kev_outside_sample | 1,840 |
| kev_ransomware_unknown | 21 |

Counters refer to different units (e.g. configuration, criterion, link, CVE without metric, or out-of-sample enrichment row); do not sum them or infer a CVE-level rejection percentage. The supported affected-product count is below the aspirational 100,000-row target and intentionally conservative. The dataset is adequate for normal functional development; larger benchmark coverage is a separate future experiment.

### Demonstration data and idempotence

First import returned `status: imported`, `kind: public`, `demo_status: loaded`. Exact replay returned `status: already_imported` and `demo_status: already_loaded`, the same checksum and all eight identical catalog counts. Two fictional teams, six users, six assets and six software rows were created (20 operational rows total).

All six actual PostgreSQL match cases agreed with expected results: for each team the supported version matched the reference CVE, a different numeric version did not match it, and the unsupported version was not automatically matched. The nonmatch is not proof of safety. No findings or tickets were fabricated. Early preparation before the raw manifest existed and invalid local demo password attempts failed safely; subsequent ordered collection and valid password confirmation succeeded without bypassing validation.

M4 completion evidence is therefore recorded. Restricted access and actual application authentication remain M5, and complete workflow validation remains later work. The supplied logs did not independently expose the full source manifest or the exact database contents beyond reported counts/checksums and tested predicates.

References: [NVD API](https://nvd.nist.gov/developers/vulnerabilities), [NVD API guidance](https://nvd.nist.gov/developers/start-here), [MITRE CWE downloads](https://cwe.mitre.org/data/downloads), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS data](https://www.first.org/epss/data), [FIRST CVSS v3.1 equations and rounding](https://www.first.org/cvss/v3-1/specification-document).
