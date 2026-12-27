"""Team-owned inventory queries. The non-owner web connection enforces M5 RLS."""
from psycopg.rows import dict_row

from .paging import paginate


def search_assets(conn, filters, page):
    clauses, params = [], []
    q = filters["q"]
    if q:
        clauses.append("(strpos(lower(a.hostname),lower(%s)) > 0 OR strpos(lower(host(a.ip_address)),lower(%s)) > 0 OR a.ip_address = %s::inet)")
        # Compare canonical IP exactly when parseable; otherwise compare only literal text.
        from ipaddress import ip_address
        try:
            exact = str(ip_address(q)) if "%" not in q and "/" not in q else None
        except ValueError:
            exact = None
        params.extend((q,q,exact))
    for key, predicate in (("team_id","a.team_id=%s"),("environment","a.environment=%s"),("criticality","a.criticality=%s")):
        if filters[key] is not None and filters[key] != "":
            clauses.append(predicate)
            params.append(filters[key])
    if filters["product"]:
        clauses.append("""EXISTS (SELECT 1 FROM public.asset_software s
            JOIN public.product p ON p.product_id=s.product_id
            JOIN public.vendor v ON v.vendor_id=p.vendor_id
            WHERE s.asset_id=a.asset_id AND
            (strpos(lower(p.name),lower(%s))>0 OR strpos(lower(v.name),lower(%s))>0))""")
        params.extend((filters["product"],filters["product"]))
    source = "FROM public.asset a JOIN public.team t ON t.team_id=a.team_id"
    if clauses:
        source += " WHERE " + " AND ".join(clauses)
    return paginate(conn, """SELECT a.asset_id,a.hostname,host(a.ip_address) AS ip_address,
        a.environment,a.criticality,a.team_id,t.name AS team_name,
        (SELECT count(*) FROM public.asset_software s WHERE s.asset_id=a.asset_id) AS software_count""",
        source, params, "ORDER BY a.asset_id", page)


def get_asset(conn, asset_id):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("""SELECT a.asset_id,a.team_id,t.name AS team_name,a.hostname,
            host(a.ip_address) AS ip_address,a.environment,a.criticality,a.created_at
            FROM public.asset a JOIN public.team t ON t.team_id=a.team_id WHERE a.asset_id=%s""",
            (asset_id,)).fetchone()


def create_asset(conn, team_id, fields):
    return conn.execute("""INSERT INTO public.asset(team_id,hostname,ip_address,environment,criticality)
        VALUES (%s,%s,%s::inet,%s,%s) RETURNING asset_id""", (team_id,*fields)).fetchone()[0]


def update_asset(conn, asset_id, fields):
    return conn.execute("""UPDATE public.asset SET hostname=%s,ip_address=%s::inet,
        environment=%s,criticality=%s WHERE asset_id=%s""", (*fields,asset_id)).rowcount


def delete_asset(conn, asset_id):
    # FK RESTRICT on ticket->finding protects every historical ticket atomically.
    return conn.execute("DELETE FROM public.asset WHERE asset_id=%s", (asset_id,)).rowcount


SOFTWARE_SELECT = """SELECT s.asset_id,s.product_id,v.name AS vendor,p.name AS product,
    s.version_text,s.version_norm,s.installed_at"""
SOFTWARE_SOURCE = """FROM public.asset_software s JOIN public.product p ON p.product_id=s.product_id
    JOIN public.vendor v ON v.vendor_id=p.vendor_id WHERE s.asset_id=%s"""


def list_software(conn, asset_id, page):
    return paginate(conn, SOFTWARE_SELECT, SOFTWARE_SOURCE, (asset_id,),
                    "ORDER BY s.product_id,s.version_text", page)


def get_software(conn, asset_id, key):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(SOFTWARE_SELECT + " " + SOFTWARE_SOURCE +
            " AND s.product_id=%s AND s.version_text=%s", (asset_id,*key)).fetchone()


def create_software(conn, asset_id, fields):
    conn.execute("""INSERT INTO public.asset_software(asset_id,product_id,version_text,installed_at)
        VALUES (%s,%s,%s,%s)""",(asset_id,*fields))


def update_software(conn, asset_id, key, fields):
    return conn.execute("""UPDATE public.asset_software SET product_id=%s,version_text=%s,installed_at=%s
        WHERE asset_id=%s AND product_id=%s AND version_text=%s""",(*fields,asset_id,*key)).rowcount


def delete_software(conn, asset_id, key):
    return conn.execute("""DELETE FROM public.asset_software
        WHERE asset_id=%s AND product_id=%s AND version_text=%s""",(asset_id,*key)).rowcount


def list_products(conn):
    # Current imported catalog has ~1,100 products; keep a native, keyboard-usable selector.
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("""SELECT p.product_id,v.name AS vendor,p.name AS product
            FROM public.product p JOIN public.vendor v ON v.vendor_id=p.vendor_id
            ORDER BY lower(v.name),lower(p.name),p.product_id""").fetchall()
