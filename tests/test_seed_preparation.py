"""M4 offline source-shaped and portable bundle regression tests (stdlib unittest)."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import json
from urllib.parse import urlparse,parse_qs

from db.seed.bundle import read_bundle, validate_snapshot
from db.seed.common import DataError, matches, json_bytes, sha256
from db.seed.cvss import base_vector,base_score,choose_metric
from db.seed.fetch_data import windows,fetch,NVD,CWE,KEV
from db.seed.fixture_data import FIRST,SECOND,THIRD,VECTOR,cpe,make_raw,build_fixture
from db.seed.generate_demo_data import make_demo
from db.seed.prepare_data import criteria_range,prepare

FIXTURE=Path(__file__).resolve().parent/"fixtures/m4"


class SeedPreparationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot,self.manifest=read_bundle(FIXTURE/"catalog.json.gz",FIXTURE/"manifest.json")
        self.tables=self.snapshot["tables"]

    def test_source_windows_are_bounded_and_stratified(self):
        self.assertEqual(len(windows("quarterly")),12)
        self.assertEqual(len(windows("pilot")),1)
        self.assertEqual(windows("expanded")[0][1],"2023-01-28T23:59:59.999Z")
        self.assertEqual(windows("quarterly")[0][0],"2023-01-01T00:00:00.000Z")
        self.assertEqual(windows("quarterly")[-1][1],"2025-10-07T23:59:59.999Z")

    def test_mock_fetch_pagination_and_official_kev_fallback(self):
        with TemporaryDirectory() as tmp:
            raw=Path(tmp)/"fixture";make_raw(raw)
            source=json.loads((raw/"nvd-00-000000.json").read_text())
            calls=[]
            def fake_download(url,*,nvd=False):
                calls.append(url)
                if url.startswith(NVD):
                    index=int(parse_qs(urlparse(url).query)["startIndex"][0])
                    return json_bytes({"startIndex":index,"totalResults":2,"vulnerabilities":[source["vulnerabilities"][index]]})
                if url==CWE:
                    return (raw/"cwe.zip").read_bytes()
                if url==KEV[0]:
                    raise DataError("mock unavailable")
                if url==KEV[1]:
                    return (raw/"kev.json").read_bytes()
                return (raw/"epss.csv.gz").read_bytes()
            with patch("db.seed.fetch_data.download",side_effect=fake_download):
                manifest=fetch(Path(tmp)/"download","pilot","2025-01-03")
            nvd=[s for s in manifest["sources"] if s["kind"]=="nvd"]
            self.assertEqual([s["start_index"] for s in nvd],[0,1])
            self.assertEqual(next(s["url"] for s in manifest["sources"] if s["kind"]=="kev"),KEV[1])
            self.assertEqual(len(calls),6)
            self.assertTrue((Path(tmp)/"download/raw_manifest.json").exists())

    def test_incomplete_pagination_does_not_write_manifest(self):
        with TemporaryDirectory() as tmp:
            out=Path(tmp)/"download"
            with patch("db.seed.fetch_data.download",return_value=json_bytes({"startIndex":0,"totalResults":1,"vulnerabilities":[]})):
                with self.assertRaisesRegex(DataError,"pagination"):
                    fetch(out,"pilot","2025-01-03")
            self.assertFalse((out/"raw_manifest.json").exists())

    def test_checked_in_compressed_fixture_counts(self):
        self.assertEqual(self.snapshot["kind"],"synthetic")
        self.assertEqual(self.manifest["counts"],dict(vendor=1,product=2,vulnerability=3,cwe=1,
                             vulnerability_cwe=2,kev_entry=2,vuln_affected_product=3,epss_score=2))
        for key in ("cpe_compound_or_negated_configuration","cpe_compound_or_negated_node",
                    "cpe_unsupported_version","cpe_duplicate_criterion","epss_duplicate",
                    "kev_outside_sample","cwe_placeholder_or_invalid_link"):
            self.assertGreater(self.manifest["skip_counts"][key],0)

    def test_regenerate_fixture_same_content(self):
        with TemporaryDirectory() as tmp:
            meta=build_fixture(tmp)
            self.assertEqual(meta["content_sha256"],self.manifest["content_sha256"])
            self.assertEqual(meta["counts"],self.manifest["counts"])
            self.assertEqual(meta["skip_counts"],self.manifest["skip_counts"])

    def test_raw_tamper_rejected(self):
        with TemporaryDirectory() as tmp:
            raw=Path(tmp)/"raw";make_raw(raw)
            p=raw/"nvd-00-000000.json";p.write_bytes(p.read_bytes()+b" ")
            with self.assertRaisesRegex(DataError,"checksum"):
                prepare(raw,Path(tmp)/"out")

    def test_compressed_tamper_rejected(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"catalog.json.gz";p.write_bytes((FIXTURE/"catalog.json.gz").read_bytes()+b"!")
            with self.assertRaisesRegex(DataError,"checksum"):
                read_bundle(p,FIXTURE/"manifest.json")

    def test_duplicate_orphan_and_unapproved_range_rejected(self):
        for mutation in ("duplicate","orphan","range"):
            snapshot=deepcopy(self.snapshot);meta=deepcopy(self.manifest)
            rows=snapshot["tables"]["vuln_affected_product"]
            if mutation=="duplicate":
                rows.append(deepcopy(rows[0]))
                meta["counts"]["vuln_affected_product"]+=1
            elif mutation=="orphan":
                rows[0]["cve_id"]="CVE-2099-9999"
            else:
                rows[0].update(ver_from=None,from_inclusive=None,ver_until=None,until_inclusive=None,
                               all_versions_explicit=False)
            with self.assertRaises(DataError):
                validate_snapshot(snapshot,meta)

    def test_cannot_relabel_fixture_as_public(self):
        snapshot=deepcopy(self.snapshot);meta=deepcopy(self.manifest)
        snapshot["kind"]=meta["kind"]="public"
        with self.assertRaisesRegex(DataError,"source URL"):
            validate_snapshot(snapshot,meta)

    def test_cvss_reorder_and_score(self):
        canonical,metrics=base_vector("CVSS:3.1/S:U/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H/E:F")
        self.assertEqual(canonical,VECTOR)
        self.assertEqual(base_score(metrics),"9.8")
        _,changed=base_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(base_score(changed),"10.0")
        _,none=base_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        self.assertEqual(base_score(none),"0.0")

    def test_cvss_invalid_duplicate_and_mismatch(self):
        for bad in (VECTOR+"/AV:N",VECTOR.replace("AV:N","AV:Z"),VECTOR.replace("/C:H","")):
            with self.assertRaises(DataError):
                base_vector(bad)
        skips=Counter()
        cve={"metrics":{"cvssMetricV31":[{"cvssData":{"version":"3.1","baseScore":5.0,"vectorString":VECTOR}}]}}
        self.assertEqual(choose_metric(cve,skips),(None,None))
        self.assertEqual(skips["cvss_score_vector_mismatch"],1)

    def test_cvss_missing_is_unknown(self):
        known={r["cve_id"]:r for r in self.tables["vulnerability"]}
        self.assertEqual(known[FIRST]["cvss_score"],"9.8")
        self.assertIsNone(known[SECOND]["cvss_score"])
        self.assertIsNone(known[THIRD]["cvss_vector"])

    def test_exact_range_and_explicit_wildcard(self):
        exact=criteria_range(cpe("01.2.0"))
        self.assertEqual(exact["ver_from"],[1,2]);self.assertEqual(exact["ver_until"],[1,2])
        self.assertTrue(matches("1.2",exact));self.assertFalse(matches("1.3",exact))
        bounded=criteria_range(cpe(versionStartIncluding="1.2",versionEndExcluding="2"))
        self.assertTrue(matches("01.2.0",bounded));self.assertFalse(matches("2.0",bounded))
        all_versions=criteria_range(cpe())
        self.assertTrue(all_versions["all_versions_explicit"])
        self.assertFalse(matches("beta",all_versions))

    def test_unsupported_criteria_never_broaden(self):
        bad=[cpe("1.0rc"),cpe("1",versionStartIncluding="1"),
             cpe(versionStartIncluding="2",versionEndIncluding="1"),
             cpe(versionStartExcluding="1",versionEndIncluding="1"),
             cpe(versionStartIncluding="1",versionStartExcluding="1"),
             cpe(vendor="-"),cpe(vendor="*"),cpe(vendor="vendor\\:alias"),
             {**cpe(),"vulnerable":False},{**cpe(),"criteria":cpe()["criteria"].replace(":a:",":o:")},
             {**cpe(),"criteria":cpe()["criteria"][:-1]+"windows"}]
        for row in bad:
            with self.subTest(row=row),self.assertRaises(DataError):
                criteria_range(row)

    def test_missing_scores_and_kev_unknown(self):
        self.assertEqual({r["cve_id"] for r in self.tables["epss_score"]},{FIRST,SECOND})
        flags={r["cve_id"]:r["ransomware_use"] for r in self.tables["kev_entry"]}
        self.assertIs(flags[FIRST],True);self.assertIsNone(flags[SECOND])

    def test_demo_reproducible_and_two_teams(self):
        demo=make_demo(self.tables)
        self.assertEqual(demo,make_demo(self.tables))
        self.assertEqual(len(demo["teams"]),2)
        self.assertEqual(len(demo["assets"]),6)
        self.assertEqual(sum(a["expected_match"] for a in demo["assets"]),2)
        self.assertEqual(demo["reference_cve"],FIRST)
        self.assertTrue(all(a["hostname"].endswith(".example.test") for a in demo["assets"]))


if __name__=="__main__":
    unittest.main()
