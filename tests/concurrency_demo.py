"""Run the real two-session ticket claim test; no writes to the development DB."""
import os
import sys

import pytest


def main():
    if os.getenv("DB_NAME")!="vulndesk_test" or os.getenv("VULNDESK_REQUIRE_DB")!="1":
        print("Use docker compose --profile test run --rm test python -m tests.concurrency_demo")
        return 2
    print("Two real independently authenticated analyst sessions race for one open ticket.",flush=True)
    status=pytest.main(["-v","-s","tests/test_m7_workflow.py::test_concurrent_claim_one_winner"])
    if status==0:
        print("PASS: one successful claim, one VD001 conflict, one claim audit event; winner owns ticket.")
    return status


if __name__=="__main__":
    sys.exit(main())
