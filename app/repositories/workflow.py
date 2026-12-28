"""Scoped finding/risk and remediation queries; writes only via controlled routines."""
from psycopg.rows import dict_row
from .paging import paginate

RISK_ORDER="ORDER BY r.in_kev DESC,r.cvss_score DESC NULLS LAST,r.epss DESC NULLS LAST,r.criticality DESC,r.finding_id ASC"
TICKET_SOURCE="""FROM public.ticket t JOIN public.finding_risk r ON r.finding_id=t.finding_id"""
TICKET_SELECT="""SELECT t.*,r.team_id,r.team_name,r.hostname,r.asset_id,r.cve_id,r.current_match,
                         r.severity,r.cvss_score"""


def find_results(conn, filters, page):
    clauses,params=[],[]
    for key,predicate in (("team_id","r.team_id=%s"),("status","r.status=%s"),("severity","r.severity=%s")):
        if filters[key] is not None and filters[key]!="":
            clauses.append(predicate);params.append(filters[key])
    if filters["current"]!="all":
        clauses.append("r.current_match=%s");params.append(filters["current"]=="yes")
    if filters["q"]:
        clauses.append("(strpos(lower(r.hostname),lower(%s))>0 OR strpos(lower(r.cve_id),lower(%s))>0)")
        params.extend((filters["q"],filters["q"]))
    source="FROM public.finding_risk r" + (" WHERE "+" AND ".join(clauses) if clauses else "")
    return paginate(conn,"SELECT r.*",source,params,RISK_ORDER,page)


def finding(conn,finding_id):
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute("SELECT * FROM public.finding_risk WHERE finding_id=%s",(finding_id,)).fetchone()


def finding_history(conn,finding_id,page):
    return paginate(conn,"SELECT t.ticket_id,t.status,t.priority,t.due_date,t.created_at,t.closed_at,t.resolution",
        "FROM public.ticket t WHERE t.finding_id=%s",(finding_id,),"ORDER BY t.ticket_id DESC",page)


def refresh(conn,team):
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute("SELECT * FROM vulndesk_workflow.refresh_team(%s)",(team,)).fetchone()


def create_ticket(conn,finding_id,priority):
    return conn.execute("SELECT vulndesk_workflow.create_ticket(%s,%s)",(finding_id,priority)).fetchone()[0]


def tickets(conn,filters,page,actor_id):
    clauses,params=[],[]
    for key,predicate in (("team_id","r.team_id=%s"),("status","t.status=%s"),("priority","t.priority=%s")):
        if filters[key] is not None and filters[key]!="":
            clauses.append(predicate);params.append(filters[key])
    if filters.get("active")=="yes" or filters.get("overdue")=="yes":
        clauses.append("t.status<>'closed'")
    if filters.get("overdue")=="yes":
        clauses.append("t.due_date < (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date")
    if filters["mine"]=="yes":
        clauses.append("t.assignee_id=%s");params.append(actor_id)
    if filters["q"]:
        clauses.append("(strpos(lower(r.hostname),lower(%s))>0 OR strpos(lower(r.cve_id),lower(%s))>0)")
        params.extend((filters["q"],filters["q"]))
    source=TICKET_SOURCE+(" WHERE "+" AND ".join(clauses) if clauses else "")
    return paginate(conn,TICKET_SELECT,source,params,"ORDER BY t.due_date,t.ticket_id",page)


def ticket(conn,ticket_id):
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(TICKET_SELECT+" "+TICKET_SOURCE+" WHERE t.ticket_id=%s",(ticket_id,)).fetchone()


def events(conn,ticket_id,page):
    return paginate(conn,"SELECT e.*","FROM public.ticket_event e WHERE e.ticket_id=%s",
        (ticket_id,),"ORDER BY e.created_at,e.event_id",page)


def participants(conn,ticket_id):
    return dict(conn.execute("SELECT user_id,username FROM vulndesk_workflow.ticket_people(%s)",(ticket_id,)).fetchall())


def eligible_analysts(conn,team_id):
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute("SELECT * FROM vulndesk_workflow.eligible_analysts(%s)",(team_id,)).fetchall()


def act(conn,ticket_id,fields):
    conn.execute("SELECT vulndesk_workflow.move_ticket(%s,%s,%s,%s,%s)",(ticket_id,*fields))
