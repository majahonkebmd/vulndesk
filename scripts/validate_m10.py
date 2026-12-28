"""Offline M10 submission source/evidence check, not a substitute for Windows acceptance."""
import csv
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def main():
    for folder in ("app","db","scripts","benchmarks","tests"):
        for path in (ROOT/folder).rglob("*.py"):
            compile(path.read_text(encoding="utf-8"),str(path),"exec")
    print("PASS: all Python sources compile")
    required=("README.md","docs/report/final_report.md","docs/report/VulnDesk_Final_Report.pdf",
        "docs/report/figures/dashboard-desktop.png","docs/report/figures/er-overview.png",
        "docs/schema_contract.json","docs/07_deployment.md","docs/submission_checklist.md",
        "demo/demo_script.md","tests/results/m10_validation.md","tests/results/m10_local_persistence.json",
        "scripts/package_submission.py","scripts/deployment_evidence.py")
    for path in required:
        assert (ROOT/path).stat().st_size>0,path
    assert (ROOT/"docs/report/VulnDesk_Final_Report.pdf").read_bytes().startswith(b"%PDF-")
    contract=json.loads((ROOT/"docs/schema_contract.json").read_text())
    assert len(contract["tables"])==15 and sum(len(t["foreign_keys"]) for t in contract["tables"])==20
    print("PASS: final report, design contract, reference docs, demo and submission tools")
    result=json.loads((ROOT/"tests/results/m10_local_persistence.json").read_text())
    assert result["status"]=="PASS" and result["before"]["state_sha256"]==result["after"]["state_sha256"]
    assert result["before"]["seed_kind"]=="synthetic" and result["exact_replay"]=="already_imported"
    with (ROOT/"benchmarks/results/public-windows-summary.csv").open(newline="") as stream:
        rows={r["query"]:r for r in csv.DictReader(stream)}
    assert len(rows)==6 and all(int(r["repeats"])==20 for r in rows.values())
    assert float(rows["Q2_match"]["median_improvement_pct"])==11.737
    assert all(float(rows[q]["indexed_p95_ms"])<1000 for q in ("HTTP_catalog","HTTP_dashboard"))
    print("PASS: recorded local persistence and developer-supplied public benchmark summary")
    print("M10 offline validation passed. Windows fresh-project, actual submission ZIP and video still require owner verification.")


if __name__=="__main__":
    main()
