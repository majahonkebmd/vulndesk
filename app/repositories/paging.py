"""Shared bounded, deterministic SQL pagination."""
from dataclasses import dataclass

from psycopg.rows import dict_row

from app.validation import PAGE_SIZE


@dataclass
class Page:
    rows: list
    number: int
    total: int
    size: int = PAGE_SIZE

    @property
    def pages(self):
        return max(1, (self.total + self.size - 1) // self.size)


def paginate(conn, select, from_where, params, order_by, page):
    # SQL fragments come only from repository constants, never client input.
    total = conn.execute("SELECT count(*) " + from_where, params).fetchone()[0]
    page = min(page, max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE))
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(select + " " + from_where + " " + order_by + " LIMIT %s OFFSET %s",
                    (*params, PAGE_SIZE, (page - 1) * PAGE_SIZE))
        return Page(cur.fetchall(), page, total)
