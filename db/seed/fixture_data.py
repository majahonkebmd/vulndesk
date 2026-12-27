"""Generate a source-shaped, entirely fictional fixture for the disposable test DB."""
import argparse
import gzip
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from .common import json_bytes, sha256, write_json
from .prepare_data import prepare

FIRST="CVE-2099-0001"
SECOND="CVE-2099-0002"
THIRD="CVE-2099-0003"
VECTOR="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def cpe(version="*",vendor="fictional_vendor",product="fictional_app",**bounds):
    return {"vulnerable":True,"criteria":f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*",**bounds}


def cve(key,configs,*,metric=False,weakness=True):
    return {"cve":{"id":key,"vulnStatus":"Analyzed","published":"2025-01-01T00:00:00.000",
                   "lastModified":"2025-01-02T00:00:00.000",
                   "descriptions":[{"lang":"en","value":"FICTIONAL test-only vulnerability, not public intelligence."}],
                   "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary",
                       "cvssData":{"version":"3.1","baseScore":9.8,"vectorString":VECTOR}}]} if metric else {},
                   "weaknesses":[{"description":[{"lang":"en","value":"CWE-999999"},{"lang":"en","value":"NVD-CWE-noinfo"}]}] if weakness else [],
                   "configurations":configs}}


def make_raw(out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    sources=[]
    def save(name,kind,payload,**extra):
        (out/name).write_bytes(payload)
        sources.append(dict(file=name,kind=kind,url="fixture://"+name,sha256=sha256(payload),
                            bytes=len(payload),retrieved_at="2025-01-02T00:00:00+00:00",**extra))
    interval=cpe(versionStartIncluding="01.2.0",versionEndExcluding="2")
    node=lambda matches:{"operator":"OR","negate":False,"cpeMatch":matches}
    rows=[
        cve(FIRST,[{"nodes":[node([interval,interval])]},
                   {"operator":"AND","nodes":[node([cpe("3")]),node([cpe("4")])]},
                   {"nodes":[{"operator":"OR","negate":True,"cpeMatch":[cpe("8")]}]}],metric=True),
        cve(SECOND,[{"nodes":[node([cpe("release-beta")])]}],weakness=False),
        cve(THIRD,[{"nodes":[node([cpe("01.2.0"),cpe(product="fictional_all")])]}]),
    ]
    save("nvd-00-000000.json","nvd",json_bytes({"startIndex":0,"totalResults":3,"vulnerabilities":rows}),
         window=0,start_index=0,total_results=3,records=3,api_timestamp="2025-01-02T00:00:00")
    archive=io.BytesIO()
    with ZipFile(archive,"w",compression=ZIP_DEFLATED) as z:
        item=ZipInfo("cwe.xml",date_time=(2025,1,1,0,0,0))
        item.compress_type=ZIP_DEFLATED
        z.writestr(item,'<Weakness_Catalog xmlns="urn:fictional" Version="test" Date="2025-01-01"><Weaknesses><Weakness ID="999999" Name="FICTIONAL test weakness"/></Weaknesses></Weakness_Catalog>')
    save("cwe.zip","cwe",archive.getvalue())
    kev=[{"cveID":FIRST,"dateAdded":"2025-01-02","dueDate":"2025-01-09","knownRansomwareCampaignUse":"Known"},
         {"cveID":SECOND,"dateAdded":"2025-01-02","dueDate":"2025-01-09","knownRansomwareCampaignUse":"Unknown"},
         {"cveID":"CVE-2099-9999","dateAdded":"2025-01-02"}]
    save("kev.json","kev",json_bytes({"catalogVersion":"TEST","dateReleased":"2025-01-02","count":len(kev),"vulnerabilities":kev}))
    stream=io.BytesIO()
    with gzip.GzipFile(filename="",fileobj=stream,mode="wb",mtime=0) as gz:
        gz.write(f"#model_version:TEST,score_date:2025-01-03T00:00:00+0000\ncve,epss,percentile\n{FIRST},0.125,0.75\n{FIRST},0.125,0.75\n{SECOND},0.01,0.1\nCVE-2099-9999,0.5,0.5\n".encode())
    save("epss.csv.gz","epss",stream.getvalue(),score_date="2025-01-03")
    write_json(out/"raw_manifest.json",{"format":1,"kind":"synthetic","sample":"synthetic-fixture",
              "nvd_windows":[["2025-01-01T00:00:00.000Z","2025-01-07T23:59:59.999Z"]],
              "epss_date":"2025-01-03","sources":sources})


def build_fixture(out):
    with TemporaryDirectory() as tmp:
        make_raw(tmp)
        return prepare(tmp,out)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",required=True)
    build_fixture(parser.parse_args().out)
