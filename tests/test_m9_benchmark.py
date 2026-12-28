"""M9 reproducibility helpers, read-only index suffix and isolation guard."""
import os

import pytest

from app import db
from app.repositories.reports import DASHBOARD_SQL
from benchmarks.run_benchmarks import INDEX_NAMES, check_empty, digest, percentile95, queries, summarize
from scripts import migrate


def test_nearest_rank_p95_and_median_speedup():
    assert percentile95(list(range(1,21))) == 19
    assert percentile95([1,2]) == 2
    with pytest.raises(ValueError):
        percentile95([])
    raw = [{"query":"Q1","condition":condition,"ms":x}
           for condition,values in (("baseline",[10,20,30]),("indexed",[5,10,15])) for x in values]
    row = summarize(raw)[0]
    assert row["baseline_median_ms"] == 20 and row["indexed_median_ms"] == 10
    assert row["median_improvement_pct"] == 50 and row["speedup"] == 2


def test_query_bindings_and_canonical_digest():
    items = queries(7,"literal %_ product")
    assert items["Q1_catalog"][1] == ("literal %_ product","literal %_ product")
    assert items["Q2_match"][1:] == ((7,),"owner")
    assert items["Q3_risk"][1:] == ((7,),"web")
    assert items["Q4_dashboard"][0] == DASHBOARD_SQL.rstrip().rstrip(";")
    assert digest({"b":1,"a":2}) == digest({"a":2,"b":1})
    assert digest([1,2]) != digest([2,1])


@pytest.mark.skipif(os.getenv("VULNDESK_REQUIRE_DB")!="1",reason="Requires PostgreSQL test profile.")
def test_m9_indexes_and_baseline_cannot_target_normal_test_db(monkeypatch):
    assert os.getenv("DB_NAME")=="vulndesk_test"
    with db.connect() as conn:
        monkeypatch.setenv("VULNDESK_BENCHMARK","1")
        with pytest.raises(RuntimeError,match="dedicated PostgreSQL 16 vulndesk_benchmark"):
            check_empty(conn)
        migrate.apply_migrations(conn)
        with pytest.raises(migrate.MigrationError,match="restricted to vulndesk_benchmark"):
            migrate.apply_migrations(conn,benchmark_baseline=True)
        assert migrate.pending_migrations(conn)==[]
        with conn.transaction():
            results=conn.execute("""SELECT idx.relname,i.indisunique,i.indisvalid
                    FROM pg_index i JOIN pg_class idx ON idx.oid=i.indexrelid
                    WHERE idx.relname=ANY(%s) ORDER BY idx.relname""",(list(INDEX_NAMES),)).fetchall()
            assert results==[(name,False,True) for name in sorted(INDEX_NAMES)]
            assert conn.execute("SELECT to_regclass('public.m9_epss_latest_idx') IS NULL").fetchone()==(True,)
            assert conn.execute("SELECT indisunique FROM pg_index WHERE indexrelid='public.one_active_ticket_per_finding'::regclass").fetchone()==(True,)
