"""Validate and read a portable gzip catalog plus its provenance manifest."""
import gzip
import io
import json
from datetime import datetime
from pathlib import Path
import re

from .common import (FORMAT,TABLES,NAME_RE,DataError,calendar_date,counts,cve_id,
                     json_bytes,number,sha256,timestamp,valid_range)
from .cvss import base_vector, base_score

FIELDS = {
    "vendor": ("name",), "product": ("vendor","name"),
    "vulnerability": ("cve_id","published_at","modified_at","description","cvss_score","cvss_vector"),
    "cwe": ("cwe_id","name"), "vulnerability_cwe": ("cve_id","cwe_id"),
    "kev_entry": ("cve_id","date_added","due_date","ransomware_use"),
    "vuln_affected_product": ("cve_id","vendor","product","ver_from","from_inclusive",
                              "ver_until","until_inclusive","all_versions_explicit"),
    "epss_score": ("cve_id","score_date","epss","percentile"),
}
KEYS = {
    "vendor": ("name",), "product": ("vendor","name"), "vulnerability": ("cve_id",),
    "cwe": ("cwe_id",), "vulnerability_cwe": ("cve_id","cwe_id"), "kev_entry": ("cve_id",),
    "vuln_affected_product": ("cve_id","vendor","product","ver_from","from_inclusive","ver_until","until_inclusive"),
    "epss_score": ("cve_id","score_date"),
}


def require(condition, message):
    if not condition:
        raise DataError(message)


def text_present(value):
    return isinstance(value,str) and bool(value.strip()) and "\x00" not in value


def identity(value):
    return isinstance(value,str) and NAME_RE.fullmatch(value) and value not in {"-","."} and value==value.lower()


def validate_snapshot(snapshot,manifest):
    require(isinstance(snapshot,dict) and isinstance(manifest,dict), "Invalid snapshot shape.")
    require(snapshot.get("format")==manifest.get("format")==FORMAT and
            snapshot.get("kind")==manifest.get("kind") and snapshot["kind"] in {"public","synthetic"},
            "Invalid snapshot format/kind.")
    require(isinstance(manifest.get("sources"),list) and
            {s.get("kind") for s in manifest["sources"]} == {"nvd","cwe","kev","epss"},
            "Missing source provenance.")
    from .fetch_data import NVD, CWE, KEV
    for source in manifest["sources"]:
        kind,url=source.get("kind"),source.get("url")
        require(isinstance(url,str) and re.fullmatch(r"[0-9a-f]{64}",source.get("sha256","")) is not None
                and type(source.get("bytes")) is int and source["bytes"]>0,
                "Invalid source provenance.")
        if snapshot["kind"]=="synthetic":
            require(url.startswith("fixture://"),"Synthetic sources must be labeled.")
        else:
            expected_epss=manifest["epss"]["score_date"]
            allowed=(url.startswith(NVD+"?") if kind=="nvd" else url==CWE if kind=="cwe"
                     else url in KEV if kind=="kev" else
                     url==f"https://github.com/empiricalsec/epss_scores/raw/refs/heads/main/{expected_epss[:4]}/epss_scores-{expected_epss}.csv.gz")
            require(allowed,"Public snapshot has an unexpected/non-public source URL.")
    for digest in ("bundle_sha256","content_sha256","raw_manifest_sha256"):
        require(isinstance(manifest.get(digest),str) and re.fullmatch(r"[0-9a-f]{64}",manifest[digest]) is not None,
                "Invalid manifest checksum.")
    require(isinstance(manifest.get("skip_counts"),dict) and
            all(type(n) is int and n>=0 for n in manifest["skip_counts"].values()), "Invalid skip counts.")
    tables=snapshot.get("tables")
    require(isinstance(tables,dict) and set(tables)==set(TABLES) and
            all(isinstance(tables[t],list) for t in TABLES), "Missing or extra base catalog table.")
    require(counts(tables)==manifest.get("counts"), "Bundle count mismatch.")
    require(tables["vulnerability"] and tables["cwe"] and tables["vuln_affected_product"],
            "Catalog must include CVEs, CWE definitions and supported affected rows.")
    for table,rows in tables.items():
        seen=set()
        for row in rows:
            require(isinstance(row,dict) and set(row)==set(FIELDS[table]),f"Invalid columns: {table}")
            key=json_bytes([row[k] for k in KEYS[table]])
            require(key not in seen, f"Duplicate key: {table}")
            seen.add(key)
    vendors={r["name"] for r in tables["vendor"] if identity(r["name"])}
    require(len(vendors)==len(tables["vendor"]), "Invalid vendor identity.")
    products=set()
    for row in tables["product"]:
        require(row["vendor"] in vendors and identity(row["name"]), "Invalid product identity or orphan vendor.")
        products.add((row["vendor"],row["name"]))
    cves=set()
    for row in tables["vulnerability"]:
        cves.add(cve_id(row["cve_id"]))
        pub,mod=timestamp(row["published_at"]),timestamp(row["modified_at"])
        require(pub==row["published_at"] and mod==row["modified_at"] and
                datetime.fromisoformat(mod)>=datetime.fromisoformat(pub) and text_present(row["description"]),
                "Invalid vulnerability timestamp or description.")
        score,vector=row["cvss_score"],row["cvss_vector"]
        if score is not None:
            require(number(score,10,score=True)==score,"Invalid CVSS score.")
        if vector is not None:
            canon,m=base_vector(vector)
            require(canon==vector and base_score(m)==score,"Invalid CVSS vector or inconsistent score.")
    cwes=set()
    for row in tables["cwe"]:
        n=row["cwe_id"]
        require(type(n) is int and 0<n<=2147483647 and text_present(row["name"]),"Invalid CWE definition.")
        cwes.add(n)
    for row in tables["vulnerability_cwe"]:
        require(row["cve_id"] in cves and type(row["cwe_id"]) is int and row["cwe_id"] in cwes,"Orphan CWE link.")
    for row in tables["kev_entry"]:
        require(row["cve_id"] in cves and calendar_date(row["date_added"])==row["date_added"],
                "Invalid KEV row.")
        due=row["due_date"]
        require(due is None or calendar_date(due)==due>=row["date_added"],"Invalid KEV due date.")
        require(row["ransomware_use"] is None or type(row["ransomware_use"]) is bool,"Invalid ransomware flag.")
    for row in tables["vuln_affected_product"]:
        require(row["cve_id"] in cves and (row["vendor"],row["product"]) in products,"Orphan affected row.")
        require(valid_range(row["ver_from"],row["from_inclusive"],row["ver_until"],row["until_inclusive"]),
                "Invalid affected range.")
        both=row["ver_from"] is None and row["ver_until"] is None
        require(type(row["all_versions_explicit"]) is bool and row["all_versions_explicit"]==both,
                "Unbounded criterion must be explicitly approved.")
    epss_date=calendar_date(manifest["epss"]["score_date"])
    for row in tables["epss_score"]:
        require(row["cve_id"] in cves and row["score_date"]==epss_date and
                number(row["epss"],1)==row["epss"] and number(row["percentile"],1)==row["percentile"],
                "Invalid EPSS row or unexpected score date.")
    return tables


def read_bundle(bundle_path,manifest_path):
    manifest=json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    path=Path(bundle_path)
    require(path.stat().st_size<=128*1024*1024,"Compressed bundle exceeds safety limit.")
    payload=path.read_bytes()
    require(len(payload)==manifest.get("bundle_bytes") and sha256(payload)==manifest.get("bundle_sha256"),
            "Compressed bundle checksum/size mismatch.")
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as gz:
        data=gz.read(300*1024*1024+1)
    require(len(data)<=300*1024*1024 and sha256(data)==manifest.get("content_sha256"),"Content checksum or size mismatch.")
    snapshot=json.loads(data)
    validate_snapshot(snapshot,manifest)
    return snapshot,manifest
