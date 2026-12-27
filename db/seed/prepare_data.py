"""Create a deterministic compressed, validated catalog bundle from verified raw files."""
import argparse
from collections import Counter
import csv
from datetime import datetime
import gzip
import io
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from .common import (FORMAT, TABLES, NAME_RE, DataError, calendar_date, counts, cve_id,
                     json_bytes, normalize_version, number, read_json, sha256, timestamp,
                     valid_range, write_json)
from .cvss import choose_metric


def criteria_range(match):
    """Accept only positive unconstrained application CPEs and numeric ranges."""
    if not isinstance(match, dict) or match.get("vulnerable") is not True:
        raise DataError("cpe_nonvulnerable_or_invalid")
    raw = match.get("criteria")
    if not isinstance(raw, str):
        raise DataError("cpe_invalid")
    parts = raw.split(":")
    if len(parts) != 13 or parts[:3] != ["cpe", "2.3", "a"]:
        raise DataError("cpe_nonapplication_or_escaped")
    vendor, product, version = parts[3:6]
    if (not NAME_RE.fullmatch(vendor) or not NAME_RE.fullmatch(product)
            or vendor in {'-','.'} or product in {'-','.'}):
        raise DataError("cpe_unsupported_identity")
    if any(p != "*" for p in parts[6:]):
        raise DataError("cpe_platform_or_edition")
    if any(key.startswith("version") and key not in {"versionStartIncluding","versionStartExcluding",
                                                    "versionEndIncluding","versionEndExcluding"} for key in match):
        raise DataError("cpe_unknown_range_field")
    lo, hi, li, ui = None, None, None, None
    for direction, names in (("start", ("versionStartIncluding", "versionStartExcluding")),
                             ("end", ("versionEndIncluding", "versionEndExcluding"))):
        present = [k for k in names if k in match]
        if len(present) > 1:
            raise DataError("cpe_duplicate_bound")
        if present:
            k = present[0]
            norm = normalize_version(match[k])
            if norm is None:
                raise DataError("cpe_unsupported_bound")
            if direction == "start":
                lo, li = list(norm), k.endswith("Including")
            else:
                hi, ui = list(norm), k.endswith("Including")
    if version != "*":
        if lo is not None or hi is not None:
            raise DataError("cpe_exact_and_range")
        norm = normalize_version(version)
        if norm is None:
            raise DataError("cpe_unsupported_version")
        lo, hi, li, ui = list(norm), list(norm), True, True
    if not valid_range(lo, li, hi, ui):
        raise DataError("cpe_invalid_interval")
    return {"vendor": vendor.lower(), "product": product.lower(),
            "ver_from":lo, "from_inclusive":li, "ver_until":hi, "until_inclusive":ui,
            "all_versions_explicit": version == "*" and lo is None and hi is None}


def affected_rows(cve, skips):
    configs = cve.get("configurations", [])
    if not isinstance(configs, list) or not configs:
        skips["cpe_no_configuration"] += 1
        return
    for conf in configs:
        if not isinstance(conf, dict):
            skips["cpe_invalid_configuration"] += 1
            continue
        nodes = conf.get("nodes")
        # Missing operator is only unambiguous for one node. Never flatten AND/negation.
        if (not isinstance(nodes, list) or not nodes or conf.get("negate", False) is not False
                or conf.get("operator", "OR" if len(nodes) == 1 else None) != "OR"):
            skips["cpe_compound_or_negated_configuration"] += 1
            continue
        for node in nodes:
            if (not isinstance(node, dict) or node.get("operator") != "OR"
                    or node.get("negate", False) is not False or node.get("children")
                    or node.get("nodes") or not isinstance(node.get("cpeMatch"), list)):
                skips["cpe_compound_or_negated_node"] += 1
                continue
            if any(not isinstance(m, dict) or m.get("vulnerable") is not True for m in node["cpeMatch"]):
                skips["cpe_nonvulnerable_or_invalid_node"] += 1
                continue
            for match in node["cpeMatch"]:
                try:
                    yield {"cve_id": cve["id"], **criteria_range(match)}
                except DataError as exc:
                    skips[str(exc)] += 1


def read_cwes(payload, skips):
    with ZipFile(io.BytesIO(payload)) as z:
        candidates = [i for i in z.infolist() if i.filename.lower().endswith(".xml")]
        if len(candidates) != 1 or candidates[0].file_size > 60 * 1024 * 1024:
            raise DataError("Unexpected or oversized CWE XML archive.")
        root = ET.fromstring(z.read(candidates[0]))
    rows = {}
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1] != "Weakness":
            continue
        try:
            key = int(item.get("ID", ""))
            name = item.get("Name", "").strip()
            if not 0 < key <= 2147483647 or not name:
                raise ValueError
        except ValueError:
            skips["cwe_invalid_definition"] += 1
            continue
        if key in rows and rows[key]["name"] != name:
            raise DataError("Conflicting CWE definitions.")
        rows[key] = {"cwe_id":key,"name":name}
    if not rows:
        raise DataError("CWE source contains no weakness definitions.")
    return rows, {"version":root.get("Version"),"date":root.get("Date")}


def read_nvd(pages, cwes, skips):
    selected = {}
    for page in pages:
        for wrapper in page["vulnerabilities"]:
            try:
                cve = wrapper["cve"]
                key = cve_id(cve["id"])
                if str(cve.get("vulnStatus","")).lower() in {"rejected","reject"}:
                    skips["nvd_rejected"] += 1
                    continue
                published, modified = timestamp(cve["published"]), timestamp(cve["lastModified"])
                if datetime.fromisoformat(modified) < datetime.fromisoformat(published):
                    raise DataError("nvd_invalid_date_order")
                description = next((d["value"].strip() for d in cve.get("descriptions",[])
                                    if d.get("lang") == "en" and isinstance(d.get("value"),str)
                                    and d["value"].strip()), "")
                if not description or "\x00" in description:
                    raise DataError("nvd_missing_english_description")
            except (KeyError, TypeError, AttributeError, DataError) as exc:
                skips[str(exc) if isinstance(exc,DataError) else "nvd_invalid_record"] += 1
                continue
            if key in selected:
                old = selected[key]
                skips["nvd_duplicate_cve"] += 1
                if modified < old[0]:
                    continue
                if modified == old[0]:
                    if cve != old[3]:
                        raise DataError(f"Conflicting duplicate NVD record for {key}.")
                    continue
            selected[key] = (modified,published,description,cve)
    if not selected:
        raise DataError("No valid CVE records in selected NVD snapshot.")
    vulnerabilities, affected, links = [], {}, set()
    for key,(modified,published,description,cve) in sorted(selected.items()):
        score, vector = choose_metric(cve, skips)
        vulnerabilities.append(dict(cve_id=key,published_at=published,modified_at=modified,
                                    description=description,cvss_score=score,cvss_vector=vector))
        for item in cve.get("weaknesses") or []:
            if not isinstance(item,dict):
                skips["cwe_invalid_link"] += 1
                continue
            for desc in item.get("description") or []:
                value = desc.get("value") if isinstance(desc,dict) else None
                if not isinstance(value,str) or not re.fullmatch(r"CWE-[0-9]{1,10}",value):
                    skips["cwe_placeholder_or_invalid_link"] += 1
                    continue
                n = int(value[4:])
                if n not in cwes:
                    skips["cwe_unknown_id"] += 1
                    continue
                if (key,n) in links:
                    skips["cwe_duplicate_link"] += 1
                links.add((key,n))
        for row in affected_rows(cve, skips):
            fingerprint = json_bytes(row)
            if fingerprint in affected:
                skips["cpe_duplicate_criterion"] += 1
            affected[fingerprint] = row
    return vulnerabilities, list(affected.values()), [{"cve_id":k,"cwe_id":n} for k,n in sorted(links)]


def read_kev(payload, selected, skips):
    document = json.loads(payload)
    entries = document.get("vulnerabilities")
    if not isinstance(entries,list) or document.get("count") != len(entries):
        raise DataError("KEV catalog count or structure mismatch.")
    rows = {}
    for entry in entries:
        try:
            key = cve_id(entry["cveID"])
            if key not in selected:
                skips["kev_outside_sample"] += 1
                continue
            added = calendar_date(entry["dateAdded"])
            due = calendar_date(entry["dueDate"]) if entry.get("dueDate") else None
            if due is not None and due < added:
                raise DataError("kev_invalid_date_order")
            flag = entry.get("knownRansomwareCampaignUse")
            ransomware = True if flag == "Known" else False if flag == "No" else None
            if ransomware is None:
                skips["kev_ransomware_unknown"] += 1
            row = dict(cve_id=key,date_added=added,due_date=due,ransomware_use=ransomware)
        except (KeyError,TypeError,DataError) as exc:
            skips[str(exc) if isinstance(exc,DataError) else "kev_invalid_record"] += 1
            continue
        if key in rows and rows[key] != row:
            raise DataError(f"Conflicting KEV record for {key}.")
        if key in rows:
            skips["kev_duplicate"] += 1
        rows[key] = row
    return list(rows.values()), {"catalogVersion":document.get("catalogVersion"),"dateReleased":document.get("dateReleased")}


def read_epss(payload, selected, expected_date, skips):
    rows = {}
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as zipped, io.TextIOWrapper(zipped, encoding="utf-8-sig",newline="") as f:
        header = f.readline().strip()
        date_match = re.search(r"score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})(?:T|,|$)", header)
        model_match = re.search(r"model_version:([^,]+)", header)
        if not header.startswith("#") or not date_match or not model_match or date_match[1] != expected_date:
            raise DataError("EPSS metadata does not match requested historical score date.")
        reader = csv.DictReader(f)
        if not reader.fieldnames or not {"cve","epss","percentile"} <= set(reader.fieldnames):
            raise DataError("Unexpected EPSS CSV columns.")
        for rec in reader:
            try:
                key = cve_id(rec["cve"])
                if key not in selected:
                    skips["epss_outside_sample"] += 1
                    continue
                row = dict(cve_id=key,score_date=expected_date,epss=number(rec["epss"],1),
                           percentile=number(rec["percentile"],1))
            except (KeyError,DataError):
                skips["epss_invalid_record"] += 1
                continue
            if key in rows and rows[key] != row:
                raise DataError(f"Conflicting EPSS record for {key}.")
            if key in rows:
                skips["epss_duplicate"] += 1
            rows[key] = row
    return list(rows.values()), {"model_version":model_match[1],"score_date":expected_date}


def verified_sources(raw):
    manifest = read_json(raw / "raw_manifest.json")
    if manifest.get("format") != FORMAT or manifest.get("kind") not in {"public","synthetic"}:
        raise DataError("Unrecognized raw snapshot.")
    pages, payloads, seen, offsets = [], {}, set(), {}
    intervals = manifest["nvd_windows"]
    for source in manifest["sources"]:
        name, kind = source["file"], source["kind"]
        if Path(name).name != name or name in seen:
            raise DataError("Invalid or duplicate raw path.")
        seen.add(name)
        p = raw / name
        if p.stat().st_size > 100*1024*1024:
            raise DataError("Raw file exceeds safety limit.")
        data = p.read_bytes()
        if len(data) != source["bytes"] or sha256(data) != source["sha256"]:
            raise DataError(f"Raw checksum mismatch: {name}")
        if kind == "nvd":
            page = json.loads(data)
            w = source["window"]
            offset, total = offsets.get(w,(0,source["total_results"]))
            if (type(w) is not int or not 0 <= w < len(intervals) or source["start_index"] != offset
                    or page.get("startIndex") != offset or page.get("totalResults") != total
                    or source["total_results"] != total or not isinstance(page.get("vulnerabilities"),list)
                    or len(page["vulnerabilities"]) != source["records"] or offset+source["records"]>total):
                raise DataError("Invalid NVD page manifest.")
            start,end=(datetime.fromisoformat(timestamp(v)) for v in intervals[w])
            for wrapper in page["vulnerabilities"]:
                try:
                    pub=datetime.fromisoformat(timestamp(wrapper["cve"]["published"]))
                except (KeyError,TypeError,DataError):
                    continue  # malformed records are counted by the NVD parser
                if not start<=pub<=end:
                    raise DataError("NVD record outside declared publication window.")
            offsets[w] = (offset+source["records"],total)
            pages.append(page)
        elif kind in {"cwe","kev","epss"} and kind not in payloads:
            payloads[kind] = data
        else:
            raise DataError("Unexpected or duplicated source kind.")
    if (set(offsets) != set(range(len(intervals))) or any(a != b for a,b in offsets.values())
            or set(payloads) != {"cwe","kev","epss"}):
        raise DataError("Incomplete raw snapshot.")
    return manifest,pages,payloads


def prepare(raw, out):
    raw, out = Path(raw), Path(out)
    manifest,pages,sources = verified_sources(raw)
    skips = Counter()
    cwes,cwe_info = read_cwes(sources["cwe"],skips)
    vulnerabilities,affected,links = read_nvd(pages,cwes,skips)
    selected = {v["cve_id"] for v in vulnerabilities}
    kev,kev_info = read_kev(sources["kev"],selected,skips)
    epss,epss_info = read_epss(sources["epss"],selected,calendar_date(manifest["epss_date"]),skips)
    products = {(a["vendor"],a["product"]) for a in affected}
    tables = {
        "vendor": [{"name":name} for name in sorted({v for v,_ in products})],
        "product": [{"vendor":v,"name":p} for v,p in sorted(products)],
        "vulnerability": vulnerabilities, "cwe": list(cwes.values()),
        "vulnerability_cwe": links, "kev_entry": kev,
        "vuln_affected_product": affected, "epss_score": epss,
    }
    if not affected:
        raise DataError("No supported application criteria; choose a broader NVD sample.")
    for name in TABLES:
        tables[name] = sorted(tables[name], key=json_bytes)
    snapshot = {"format": FORMAT,"kind":manifest["kind"],"tables":tables}
    data = json_bytes(snapshot)
    out.mkdir(parents=True,exist_ok=True)
    bundle_path, meta_path = out / "catalog.json.gz", out / "manifest.json"
    if bundle_path.exists() or meta_path.exists():
        raise DataError("Processed output already exists; use a new directory.")
    stream = io.BytesIO()
    with gzip.GzipFile(filename="",fileobj=stream,mode="wb",mtime=0) as gz:
        gz.write(data)
    compressed = stream.getvalue()
    metadata = {"format":FORMAT,"kind":manifest["kind"],"selection":manifest["sample"],
                "nvd_windows":manifest["nvd_windows"],"sources":manifest["sources"],
                "raw_manifest_sha256":sha256((raw/"raw_manifest.json").read_bytes()),
                "cwe":cwe_info,"kev":kev_info,"epss":epss_info,
                "counts":counts(tables),"skip_counts":dict(sorted(skips.items())),
                "bundle_file":"catalog.json.gz","bundle_sha256":sha256(compressed),
                "content_sha256":sha256(data),"bundle_bytes":len(compressed)}
    # Validate the processed contract before writing either file.
    from .bundle import validate_snapshot
    validate_snapshot(snapshot,metadata)
    bundle_path.write_bytes(compressed)
    write_json(meta_path,metadata)
    print(json.dumps({"kind":metadata["kind"],"counts":metadata["counts"],"skip_counts":metadata["skip_counts"],
                      "bundle_sha256":metadata["bundle_sha256"]},indent=2))
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", default="data/raw/m4")
    parser.add_argument("--out", default="data/processed")
    args = parser.parse_args()
    try:
        prepare(args.raw,args.out)
    except (DataError,ValueError,KeyError,TypeError,OSError,ET.ParseError) as exc:
        parser.exit(1,f"Preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
