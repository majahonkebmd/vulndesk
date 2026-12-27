"""Dependency-free validation tests."""
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("m7_validation",Path(__file__).resolve().parents[1]/"app/workflow_validation.py")
w=importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


class WorkflowValidation(unittest.TestCase):
    def test_priorities_and_sla(self):
        self.assertEqual([w.priority(str(i)) for i in range(1,5)],[1,2,3,4])
        self.assertEqual(w.SLA_DAYS,{1:7,2:14,3:30,4:90})
        for bad in ("0","5","1.0","-1",""):
            with self.assertRaises(ValueError): w.priority(bad)

    def test_bigint_and_fields(self):
        self.assertEqual(w.positive_bigint("9223372036854775807"),w.MAX_BIGINT)
        for bad in ("0","-1","9223372036854775808","1e3","١"):
            with self.assertRaises(ValueError): w.positive_bigint(bad)
        self.assertEqual(w.action_fields({"action":"claim"}),("claim",None,None,None))
        self.assertEqual(w.action_fields({"action":"assign","assignee_id":"42"}),("assign",42,None,None))

    def test_note_and_resolution(self):
        self.assertEqual(w.action_fields({"action":"close","resolution":"fixed","note":"  verified\nmanual review  "}),
                         ("close",None,"verified\nmanual review","fixed"))
        for form in ({"action":"close","resolution":"fixed"},{"action":"resolve","note":" "},
                     {"action":"comment","note":"\x00"},{"action":"return","note":"x"*2001},
                     {"action":"start","assignee_id":"1"},{"action":"claim","resolution":"fixed"},
                     {"action":"assign","assignee_id":"2147483648"},{"action":"close","resolution":"unknown","note":"review"}):
            with self.subTest(form=form),self.assertRaises(ValueError): w.action_fields(form)


if __name__=="__main__":
    unittest.main()
