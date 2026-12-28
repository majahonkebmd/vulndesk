"""Build an explicit, verified submission ZIP from committed repository files.

Includes the private local public bundle and benchmark evidence only in the
local archive; never pushes, uploads, mutates databases, or copies .env.
The demo video is submitted separately (course requires <=10 minutes).
"""
import argparse
import csv
import hashlib
import io
import json
import math
from pathlib import Path, PurePosixPath
import subprocess
import zipfile

from benchmarks.run_benchmarks import summarize
from db.seed.bundle import read_bundle

ROOT=Path(__file__).resolve().parents[1]
REPORT="docs/report/VulnDesk_Final_Report.pdf"
CASES={"Q1_catalog","Q2_match","Q3_risk","Q4_dashboard","HTTP_catalog","HTTP_dashboard"}
SQL_CASES={q for q in CASES if q.startswith("Q")}
RAW_FILES=("baseline.csv","indexed.csv","summary.csv","evidence.json")
PLAN_FILES=tuple(f"plans/{condition}_{q}.json" for condition in ("baseline","indexed") for q in sorted(SQL_CASES))


def permitted(path):
    p=PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or any(part in {".git",".venv","venv","__pycache__",".pytest_cache",".local-db","pgdata"} for part in p.parts):
        return False
    if any(part.startswith(".env") and part!=".env.example" for part in p.parts):
        return False
    if p.parts[:2] in {("data","raw"),("data","downloads"),("data","processed"),("benchmarks","local-results")}:
        return False
    return not p.name.endswith((".dump",".backup",".pgdump",".pem",".key"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_public_results(directory, manifest):
    e=json.loads((directory/"evidence.json").read_text(encoding="utf-8"))
    if (e.get("status")!="passed" or e["recipe"]["kind"]!="public" or
        e["recipe"]["bundle_sha256"]!=manifest["bundle_sha256"] or
        e["inputs"]["repeats"]!=20 or e["inputs"]["warmups"]!=3 or
        not e["result_equivalence"] or not e["migrations_unchanged"]):
        raise ValueError("Benchmark must be a complete, correct 20/3 run on the included public bundle.")
    for name,count in manifest["counts"].items():
        if e["data_fingerprint"][name]["rows"]!=count:
            raise ValueError(f"Benchmark catalog count differs: {name}")
    rows=[]
    for condition in ("baseline","indexed"):
        with (directory/f"{condition}.csv").open(encoding="utf-8-sig",newline="") as stream:
            records=list(csv.DictReader(stream))
        if len(records)!=120 or {(r["query"],int(r["repeat"])) for r in records}!={(q,n) for q in CASES for n in range(1,21)}:
            raise ValueError(f"Incomplete {condition} timing samples.")
        for r in records:
            if r["condition"]!=condition or not math.isfinite(float(r["ms"])) or not 0<float(r["ms"])<90000:
                raise ValueError("Invalid timing sample.")
            if r["query"] in SQL_CASES:
                sig=e["query_signatures"][r["query"]]
                if int(r["rows"])!=sig["rows"] or r["result_sha256"]!=sig["sha256"]:
                    raise ValueError("Result signature mismatch.")
            r["ms"]=float(r["ms"]); rows.append(r)
    calculated={r["query"]:r for r in summarize(rows)}
    with (directory/"summary.csv").open(encoding="utf-8-sig",newline="") as stream:
        given=list(csv.DictReader(stream))
    if len(given)!=6 or {r["query"] for r in given}!=CASES:
        raise ValueError("Summary must have all six measured cases.")
    for row in given:
        for k,v in calculated[row["query"]].items():
            if k!="query" and (not math.isfinite(float(row[k])) or abs(float(row[k])-v)>0.0011):
                raise ValueError(f"Summary mismatch for {row['query']} / {k}.")
    for name in PLAN_FILES:
        plan=json.loads((directory/name).read_text(encoding="utf-8"))
        if len(plan)!=1 or "Plan" not in plan[0] or "Execution Time" not in plan[0]:
            raise ValueError(f"Missing analyzed plan: {name}")
    sources={"runner":"benchmarks/run_benchmarks.py","queries":"benchmarks/queries.sql",
             "seed_synthetic":"benchmarks/seed_synthetic.sql","dashboard":"db/queries/dashboard.sql",
             "index_migration":"db/schema/011_performance_indexes.sql"}
    for label,source in sources.items():
        raw=(ROOT/source).read_bytes()
        lf=raw.replace(b"\r\n",b"\n")
        allowed={digest(raw),digest(lf),digest(lf.replace(b"\n",b"\r\n"))}
        if e["source_sha256"][label] not in allowed:
            raise ValueError(f"Benchmark source differs: {source}")
    return [directory/name for name in (*RAW_FILES,*PLAN_FILES)]


def write_verified_zip(output,data):
    output.parent.mkdir(parents=True,exist_ok=True)
    if output.exists():
        raise ValueError("Output already exists; select a new name.")
    with zipfile.ZipFile(output,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for path,value in sorted(data.items()):
            archive.writestr("vulndesk/"+path,value)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None or set(archive.namelist())!={"vulndesk/"+p for p in data}:
            raise ValueError("Archive CRC/path verification failed.")
        for path,value in data.items():
            if digest(archive.read("vulndesk/"+path))!=digest(value):
                raise ValueError(f"Archive checksum mismatch: {path}")

def build(output, data_dir, results_dir, persistence=None):
    if subprocess.check_output(["git","status","--porcelain","--untracked-files=no"],cwd=ROOT).strip():
        raise ValueError("Commit or restore tracked changes first. Package is built from exact HEAD.")
    snapshot,manifest=read_bundle(data_dir/"catalog.json.gz",data_dir/"manifest.json")
    if snapshot["kind"]!="public":
        raise ValueError("Submission needs the verified public M4 data, not the synthetic fixture.")
    artifacts=validate_public_results(results_dir,manifest)
    if persistence:
        state=json.loads(persistence.read_text(encoding="utf-8-sig"))
        if state.get("status")!="PASS" or state["capture"]["bundle_sha256"]!=manifest["bundle_sha256"]:
            raise ValueError("Persistence evidence is not a passing capture for this bundle.")
    else:
        raise ValueError("Provide passing fresh-project persistence evidence via --persistence.")
    head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
    data={}
    with zipfile.ZipFile(io.BytesIO(subprocess.check_output(["git","archive","--format=zip","HEAD"],cwd=ROOT))) as source:
        for entry in source.infolist():
            if entry.is_dir():
                continue
            if not permitted(entry.filename) or (entry.external_attr>>16)&0o170000==0o120000:
                raise ValueError(f"Forbidden tracked path: {entry.filename}")
            data[entry.filename]=source.read(entry)
    required={"README.md","Dockerfile","docker-compose.yml",".env.example","requirements.txt",REPORT,
              "docs/schema_contract.json","docs/er_diagram/overview.svg","demo/demo_script.md","tests/test_cases.md"}
    if not required<=data.keys() or not data[REPORT].startswith(b"%PDF-"):
        raise ValueError("Final committed report or required submission files missing.")
    for name in ("catalog.json.gz","manifest.json"):
        data[f"data/processed/{name}"]=(data_dir/name).read_bytes()
    for path in artifacts:
        data["benchmarks/results/public/"+path.relative_to(results_dir).as_posix()]=path.read_bytes()
    data["tests/results/windows_persistence.json"]=persistence.read_bytes()
    inventory={"commit":head,"bundle_sha256":manifest["bundle_sha256"],
               "demo_video":"Submit separately; duration <=10 minutes.",
               "files":{path:{"bytes":len(value),"sha256":digest(value)} for path,value in sorted(data.items())}}
    data["SUBMISSION_MANIFEST.json"]=(json.dumps(inventory,indent=2)+"\n").encode()
    write_verified_zip(output,data)
    print(json.dumps({"status":"PASS","zip":str(output),"commit":head,"files":len(data),"bytes":output.stat().st_size,"sha256":digest(output.read_bytes())},indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",required=True,type=Path)
    parser.add_argument("--data-dir",type=Path,default=ROOT/"data/processed")
    parser.add_argument("--public-results",required=True,type=Path)
    parser.add_argument("--persistence",required=True,type=Path)
    args=parser.parse_args()
    try:
        build(args.out,args.data_dir,args.public_results,args.persistence)
    except (ValueError,OSError,KeyError,TypeError,subprocess.CalledProcessError) as exc:
        parser.exit(1,f"Packaging refused: {exc}\n")


if __name__=="__main__":
    main()
