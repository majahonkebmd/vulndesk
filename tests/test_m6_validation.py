"""Dependency-free validation and range-label tests for M6."""
from datetime import date
import unittest

import importlib.util
from pathlib import Path

spec=importlib.util.spec_from_file_location("m6_validation",(Path(__file__).resolve().parents[1]/"app/validation.py"))
validation=importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)
asset_fields=validation.asset_fields
software_fields=validation.software_fields
software_key=validation.software_key
asset_filters=validation.asset_filters
catalog_filters=validation.catalog_filters
page_number=validation.page_number
range_label=validation.range_label
cve_key=validation.cve_key


class ValidationTests(unittest.TestCase):
    def test_valid_asset(self):
        self.assertEqual(asset_fields({"hostname":"  server  ","ip_address":"2001:0db8::1",
            "environment":"prod","criticality":"5"}),("server","2001:db8::1","prod",5))
        self.assertIsNone(asset_fields({"hostname":"server","environment":"dev","criticality":"1"})[1])
        self.assertEqual(asset_fields({"hostname":"server","ip_address":"192.0.2.8",
            "environment":"staging","criticality":"2"})[1],"192.0.2.8")

    def test_invalid_asset(self):
        good={"hostname":"server","ip_address":"192.0.2.8","environment":"dev","criticality":"1"}
        for key,value in [("hostname"," "),("hostname","a\x00b"),("ip_address","192.0.2.1/24"),
                          ("ip_address","fe80::1%eth0"),("ip_address","999.2.3.4"),
                          ("environment","other"),("criticality","0"),("criticality","6")]:
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                asset_fields({**good,key:value})

    def test_original_version_and_date(self):
        fields=software_fields({"product_id":"1","version_text":" 1.0-beta+build ","installed_at":"2026-12-27"})
        self.assertEqual(fields,(1," 1.0-beta+build ",date(2026,12,27)))
        self.assertEqual(software_key({"old_product_id":"1","old_version_text":" 1.0-beta+build "}),(1," 1.0-beta+build "))

    def test_invalid_software(self):
        for fields in [{"product_id":"0","version_text":"1"},{"product_id":"1","version_text":" "},
                       {"product_id":"x","version_text":"1"},{"product_id":"1","version_text":"1","installed_at":"2026-02-30"},
                       {"product_id":"1","version_text":"1","installed_at":"20261227"}]:
            with self.subTest(fields=fields),self.assertRaises(ValueError):
                software_fields(fields)

    def test_filters_and_pages(self):
        self.assertEqual(asset_filters({})["team_id"],None)
        self.assertEqual(asset_filters({"criticality":"5","product":"x%_"})["product"],"x%_")
        self.assertEqual(catalog_filters({"q":"' OR 1=1 --","severity":"unknown","kev":"no"})["q"],"' OR 1=1 --")
        self.assertEqual(page_number({}),1)
        for bad in ["0","-1","1.2","100001","١","999999999999999"]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                page_number({"page":bad})
        with self.assertRaises(ValueError): catalog_filters({"severity":"urgent"})
        with self.assertRaises(ValueError): asset_filters({"team_id":"2147483648"})

    def test_range_labels(self):
        self.assertEqual(range_label([1],True,[1],True),"Exactly 1")
        self.assertEqual(range_label([1,2],False,[2],True),"> 1.2 and ≤ 2")
        self.assertEqual(range_label(None,None,[3,1],False),"< 3.1")
        self.assertEqual(range_label([4],True,None,None),"≥ 4")
        self.assertIn("explicit",range_label(None,None,None,None))
        self.assertEqual(cve_key("cve-2026-0001"),"CVE-2026-0001")
        with self.assertRaises(ValueError): cve_key("bad")


if __name__=="__main__":
    unittest.main()
