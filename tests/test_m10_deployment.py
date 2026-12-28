"""M10 restart evidence and package integrity helpers."""
from scripts.deployment_evidence import compare


def test_persistence_comparison_detects_changed_state():
    before={"probe_identity":[1,2],"tables":{"asset":{"count":5,"ordered_digest":"x"}},
            "server_version_num":160002,"state_sha256":"a"}
    after=dict(before,server_version_num=160016,state_sha256="b")
    assert compare(before,after)
    assert not compare(before,dict(after,probe_identity=[2,2]))
    assert not compare(before,dict(after,tables={"asset":{"count":5,"ordered_digest":"y"}}))


def test_package_path_allowlist():
    from scripts.package_submission import permitted
    assert permitted(".env.example")
    assert permitted("docs/report/VulnDesk_Final_Report.pdf")
    for path in (".env","data/raw/x","data/processed/bundle","benchmarks/local-results/out",
                 ".git/config","../other","/absolute","app/private.pem"):
        assert not permitted(path)


def test_package_refuses_synthetic_benchmark():
    from pathlib import Path
    import pytest
    from scripts.package_submission import validate_public_results
    root=Path(__file__).resolve().parents[1]
    with pytest.raises(ValueError,match="public bundle"):
        validate_public_results(root/"benchmarks/results/synthetic",{"bundle_sha256":"unused"})


def test_verified_zip_round_trip_and_no_overwrite(tmp_path):
    from zipfile import ZipFile
    import pytest
    from scripts.package_submission import write_verified_zip
    target=tmp_path/"test-only.zip"
    write_verified_zip(target,{"README.md":b"test-only", "data/processed/test.bin":bytes(range(256))})
    with ZipFile(target) as z:
        assert z.testzip() is None
        assert z.read("vulndesk/README.md")==b"test-only"
        assert z.read("vulndesk/data/processed/test.bin")==bytes(range(256))
    with pytest.raises(ValueError,match="already exists"):
        write_verified_zip(target,{"README.md":b"do not replace"})
