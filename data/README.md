# VulnDesk data snapshots

The loader accepts one compressed, checksummed catalog and its manifest. Real public data is downloaded on your host, then processed locally. No raw feed, credentials or actual organization inventory is committed.

## Data paths

| Path | Purpose |
| --- | --- |
| `data/raw/m4/` | Downloaded NVD pages, CWE ZIP, CISA KEV JSON, dated EPSS CSV gzip and raw manifest (ignored by Git) |
| `data/processed/catalog.json.gz` | Prepared portable catalog (ignored; keep with the manifest for submission) |
| `data/processed/manifest.json` | Source URLs/dates, raw file hashes, filters, real row/skip counts and bundle checksums |
| `tests/fixtures/m4/` | Committed compressed **FICTIONAL** source-shaped fixture and manifest, permitted only in test DB |

The raw manifest is written only after every required source is fetched. If a download fails, retain the partial directory for inspection and use a new empty path on retry. After preparation, the bundle and manifest alone suffice for offline database loading; no network necessary. Save these two generated files together for the course report/submission.

## Public sources

- [NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities): sample CVE publication windows, current record content as retrieved. Default: first seven days of each calendar quarter of 2023–2025 (12 non-contiguous windows, **not** full three-year coverage). Optional `--sample expanded` uses 28 days per quarter; `--sample pilot` one week. No guarantee of 100,000 supported affected rows; report actual counts.
- [MITRE CWE](https://cwe.mitre.org/data/downloads): official current XML ZIP; capture version/date and checksum.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and its [official mirror](https://github.com/cisagov/kev-data): capture catalog version/release date and use only entries among sample CVEs.
- [FIRST EPSS](https://www.first.org/epss/data), [official historical archive](https://github.com/empiricalsec/epss_scores): default fixed 2026-05-14 snapshot; select other completed dates explicitly using `--epss-date YYYY-MM-DD`. Do not describe a dated snapshot as today's score.

NVD API key (optional): set NVD_API_KEY in your local shell only. It is sent only as an HTTP header, never written to data, logs or manifests. No exploit payloads, live-host scanning or network probing.

## Reproduction from repository root

```powershell
python -m db.seed.fetch_data --sample quarterly --out data/raw/m4
python -m db.seed.prepare_data --raw data/raw/m4 --out data/processed
python -m db.seed.load_data --verify-only --bundle data/processed/catalog.json.gz --manifest data/processed/manifest.json
```

Perform Docker tests and append the seed metadata migration before loading development data (see [M4 guide](../docs/m4_data_pipeline.md)). The seed profile mounts only processed data, read-only. It may prompt for a new local-only demonstration password.

The data preparation scripts use the Python standard library. The database loader uses psycopg and Argon2id (in Docker requirements). The bundle contains no usernames, passwords or hashes. Fictional inventory is derived reproducibly from the accepted criteria at load time; the user's local demonstration password is salted and hashed separately.

## Verified development snapshot (2026-12-27)

The owner successfully fetched the quarterly sample and prepared, verified and imported the public bundle containing 8,049 CVEs, 4,074 supported affected-product criteria and 31,677 total catalog rows. Bundle SHA-256: `723122b1737a45a90c802c7193d73ff09f1616e9b27860961219321084da8325`. Save the actual local compressed file and matching manifest together; they are not committed here. Full row/skip counts and replay evidence are in [M4 validation](../docs/m4_data_pipeline.md).
