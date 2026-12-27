"""Read-only catalog views, joins and date-aware score presentation."""
from psycopg.rows import dict_row

from .paging import paginate

BASE = """FROM public.vulnerability_severity v LEFT JOIN public.kev_entry k ON k.cve_id=v.cve_id"""


def search(conn, filters, page):
    clauses, params = [], []
    if filters["q"]:
        clauses.append("(strpos(lower(v.cve_id),lower(%s))>0 OR strpos(lower(v.description),lower(%s))>0)")
        params.extend((filters["q"], filters["q"]))
    if filters["severity"]:
        clauses.append("v.severity=%s")
        params.append(filters["severity"])
    if filters["kev"]:
        clauses.append("k.cve_id IS NOT NULL" if filters["kev"]=="yes" else "k.cve_id IS NULL")
    if filters["vendor"] or filters["product"]:
        conditions = ["ap.cve_id=v.cve_id"]
        for key, column in (("vendor","ve.name"),("product","p.name")):
            if filters[key]:
                conditions.append("strpos(lower("+column+"),lower(%s))>0")
                params.append(filters[key])
        clauses.append("""EXISTS (SELECT 1 FROM public.vuln_affected_product ap
            JOIN public.product p ON p.product_id=ap.product_id
            JOIN public.vendor ve ON ve.vendor_id=p.vendor_id WHERE """ + " AND ".join(conditions) + ")")
    source = BASE + (" WHERE " + " AND ".join(clauses) if clauses else "")
    return paginate(conn, """SELECT v.cve_id,v.published_at,left(v.description,250) AS excerpt,
        v.cvss_score,v.severity,(k.cve_id IS NOT NULL) AS in_kev""",
        source, params, "ORDER BY v.cve_id", page)


def detail(conn, cve_id):
    with conn.cursor(row_factory=dict_row) as cur:
        record = cur.execute("""SELECT v.*,k.date_added,k.due_date,k.ransomware_use,
            (k.cve_id IS NOT NULL) AS in_kev,e.score_date,e.epss,e.percentile
            """ + BASE + """ LEFT JOIN public.latest_epss e ON e.cve_id=v.cve_id WHERE v.cve_id=%s""",
            (cve_id,)).fetchone()
        if record is None:
            return None
        record["weaknesses"] = cur.execute("""SELECT c.cwe_id,c.name FROM public.vulnerability_cwe vc
            JOIN public.cwe c ON c.cwe_id=vc.cwe_id WHERE vc.cve_id=%s ORDER BY c.cwe_id""",
            (cve_id,)).fetchall()
        record["affected"] = cur.execute("""SELECT ap.affected_id,ve.name AS vendor,p.name AS product,
            ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive
            FROM public.vuln_affected_product ap JOIN public.product p ON p.product_id=ap.product_id
            JOIN public.vendor ve ON ve.vendor_id=p.vendor_id WHERE ap.cve_id=%s
            ORDER BY lower(ve.name),lower(p.name),ap.affected_id""", (cve_id,)).fetchall()
        return record
