"""Download bounded public source snapshots on the host; never contact live hosts."""
import argparse
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler, urlopen

from .common import DataError, calendar_date, sha256, write_json

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWE = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
KEV = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
       "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")
DEFAULT_EPSS_DATE = "2026-05-14"  # fixed historical file, not today's estimate
MAX_BYTES = 100 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    # Never forward a private NVD API key to another host.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def windows(sample):
    starts = ([date(2025, 1, 1)] if sample == "pilot"
              else [date(year, month, 1) for year in range(2023, 2026)
                    for month in (1, 4, 7, 10)])
    days=28 if sample=="expanded" else 7
    return [(d.isoformat() + "T00:00:00.000Z",
             (d + timedelta(days=days-1)).isoformat() + "T23:59:59.999Z") for d in starts]


def download(url, *, nvd=False):
    headers = {"User-Agent": "VulnDesk academic DBMS snapshot/1.0",
               "Accept": "application/json" if nvd else "*/*"}
    key = os.getenv("NVD_API_KEY")
    if nvd and key:
        headers["apiKey"] = key
    opener = build_opener(NoRedirect()).open if nvd else urlopen
    for attempt in range(4):
        if nvd:
            time.sleep(6.2)  # conservative public rate limit, even when keyed
        try:
            with opener(Request(url, headers=headers), timeout=90) as response:
                payload = response.read(MAX_BYTES + 1)
                if not payload or len(payload) > MAX_BYTES:
                    raise DataError("Source response empty or larger than configured safety limit.")
                return payload
        except HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 3:
                raise DataError(f"Source HTTP {exc.code}: {url}") from None
            # Bounded, polite retry. Do not expose the API key or response body.
            try:
                wait = max(6, min(90, int(exc.headers.get("Retry-After", "6"))))
            except (TypeError, ValueError):
                wait = 15
            time.sleep(wait * (attempt + 1))
        except (URLError, TimeoutError):
            if attempt == 3:
                raise DataError(f"Source connection failed: {url}") from None
            time.sleep(6 * (attempt + 1))
    raise DataError("Source download failed")


def fetch(out, sample, epss_date):
    epss_date = calendar_date(epss_date)
    if date.fromisoformat(epss_date) >= datetime.now(timezone.utc).date():
        raise DataError("Choose an already-published historical EPSS date.")
    out = Path(out)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise DataError("Output raw directory must be new or empty. Keep prior snapshots intact.")
    out.mkdir(parents=True, exist_ok=True)
    sources = []

    def save(name, kind, url, data, **metadata):
        p = out / name
        p.write_bytes(data)
        sources.append(dict(file=name, kind=kind, url=url,
                            retrieved_at=datetime.now(timezone.utc).isoformat(),
                            sha256=sha256(data), bytes=len(data), **metadata))
        print(f"Fetched {name}: {len(data):,} bytes", flush=True)

    intervals = windows(sample)
    for w, (start, end) in enumerate(intervals):
        offset, expected = 0, None
        while True:
            params = urlencode({"pubStartDate": start, "pubEndDate": end,
                                "startIndex": offset, "resultsPerPage": 2000})
            url = f"{NVD}?{params}&noRejected"
            payload = download(url, nvd=True)
            result = json.loads(payload)
            rows = result.get("vulnerabilities")
            total = result.get("totalResults")
            if (not isinstance(rows, list) or type(total) is not int or total < 0
                    or result.get("startIndex") != offset or (expected is not None and expected != total)
                    or offset + len(rows) > total or (not rows and offset < total)):
                raise DataError("Inconsistent NVD pagination; retry with a new raw directory.")
            expected = total
            save(f"nvd-{w:02d}-{offset:06d}.json", "nvd", url, payload,
                 window=w, start_index=offset, total_results=total,
                 records=len(rows), api_timestamp=result.get("timestamp"))
            offset += len(rows)
            if offset >= total:
                break

    save("cwe.zip", "cwe", CWE, download(CWE))
    for url in KEV:
        try:
            payload = download(url)
            # Require the expected CISA shape before accepting a source.
            result = json.loads(payload)
            if not isinstance(result.get("vulnerabilities"), list):
                raise DataError("Unexpected KEV format")
        except (DataError, ValueError) as exc:
            if url == KEV[-1]:
                raise DataError("Both CISA sources unavailable or invalid.") from exc
            continue
        save("kev.json", "kev", url, payload)
        break
    epss_url = f"https://github.com/empiricalsec/epss_scores/raw/refs/heads/main/{epss_date[:4]}/epss_scores-{epss_date}.csv.gz"
    save("epss.csv.gz", "epss", epss_url, download(epss_url), score_date=epss_date)
    manifest = {"format": 1, "kind": "public", "sample": sample,
                "nvd_windows": intervals, "epss_date": epss_date, "sources": sources}
    write_json(out / "raw_manifest.json", manifest)
    print(f"Completed raw snapshot: {out / 'raw_manifest.json'}")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/raw/m4")
    parser.add_argument("--sample", choices=("quarterly", "pilot", "expanded"), default="quarterly")
    parser.add_argument("--epss-date", default=DEFAULT_EPSS_DATE)
    args = parser.parse_args()
    try:
        fetch(args.out, args.sample, args.epss_date)
    except (DataError, ValueError, OSError) as exc:
        parser.exit(1, f"Fetch failed: {exc}\nIncomplete raw snapshot is not usable; retry in a new directory.\n")


if __name__ == "__main__":
    main()
