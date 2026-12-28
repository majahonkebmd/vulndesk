"""Findings, remediation tickets and audit history; all mutations require CSRF."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from app.auth import require_roles
from app import validation as v
from app import workflow_validation as w
from app.repositories import accounts, workflow

bp=Blueprint("workflow",__name__)
READ=("admin","analyst","viewer")
WRITE=("admin","analyst")


def invalid(exc):
    return render_template("error.html",message=str(exc)),400


def check_team(team_id):
    if team_id is not None and g.actor["role"]!="admin" and team_id!=g.actor["team_id"]:
        abort(404)
    teams=accounts.list_teams(g.conn)
    if team_id is not None and not any(t["team_id"]==team_id for t in teams):
        abort(404)
    return teams


def visible_finding(finding_id):
    if not 1<=finding_id<=w.MAX_BIGINT:
        abort(404)
    result=workflow.finding(g.conn,finding_id)
    if result is None:
        abort(404)
    return result


def visible_ticket(ticket_id):
    if not 1<=ticket_id<=w.MAX_BIGINT:
        abort(404)
    result=workflow.ticket(g.conn,ticket_id)
    if result is None:
        abort(404)
    return result


@bp.get("/findings/")
@require_roles(*READ)
def findings():
    try:
        filters={"q":v.text(request.args.get("q",""),"search"),
            "team_id":v.integer(request.args.get("team_id",""),"team",optional=True),
            "status":v.choice(request.args.get("status",""),"status",w.FINDING_STATUSES,optional=True),
            "severity":v.choice(request.args.get("severity",""),"severity",v.SEVERITIES,optional=True),
            "current":v.choice(request.args.get("current","yes"),"match status",("yes","no","all"))}
        page=v.page_number(request.args)
    except ValueError as exc:
        return invalid(exc)
    teams=check_team(filters["team_id"])
    result=workflow.find_results(g.conn,filters,page)
    return render_template("findings.html",result=result,filters=filters,teams=teams,
        statuses=w.FINDING_STATUSES,severities=v.SEVERITIES)


@bp.post("/findings/refresh")
@require_roles(*WRITE)
def refresh():
    try:
        team=v.integer(request.form.get("team_id",""),"target team",optional=g.actor["role"]!="admin")
    except ValueError as exc:
        return invalid(exc)
    if g.actor["role"]!="admin":
        if team is not None and team!=g.actor["team_id"]:
            abort(404)
        team=g.actor["team_id"]
    check_team(team)
    result=workflow.refresh(g.conn,team)
    flash(f"Refresh completed: {result['matched']} supported match(es), "
          f"{result['nonmatching_history']} nonmatching historical finding(s), "
          f"{result['unsupported_software']} unsupported installed version(s).")
    return redirect(url_for("workflow.findings",team_id=team,current="all"),code=303)


@bp.get("/findings/<int:finding_id>")
@require_roles(*READ)
def finding_detail(finding_id):
    item=visible_finding(finding_id)
    try:
        page=v.page_number(request.args)
    except ValueError as exc:
        return invalid(exc)
    history=workflow.finding_history(g.conn,finding_id,page)
    return render_template("finding_detail.html",item=item,result=history,sla=w.SLA_DAYS)


@bp.post("/findings/<int:finding_id>/ticket")
@require_roles(*WRITE)
def create_ticket(finding_id):
    visible_finding(finding_id)
    try:
        priority=w.priority(request.form.get("priority",""))
    except ValueError as exc:
        return invalid(exc)
    ticket_id=workflow.create_ticket(g.conn,finding_id,priority)
    return redirect(url_for("workflow.ticket_detail",ticket_id=ticket_id),code=303)


@bp.get("/tickets/")
@require_roles(*READ)
def tickets():
    try:
        filters={"q":v.text(request.args.get("q",""),"search"),
            "team_id":v.integer(request.args.get("team_id",""),"team",optional=True),
            "status":v.choice(request.args.get("status",""),"status",w.TICKET_STATUSES,optional=True),
            "priority":v.integer(request.args.get("priority",""),"priority",maximum=4,optional=True),
            "mine":v.choice(request.args.get("mine",""),"assignment filter",("yes",""),optional=True),
            "active":v.choice(request.args.get("active",""),"active filter",("yes",""),optional=True),
            "overdue":v.choice(request.args.get("overdue",""),"overdue filter",("yes",""),optional=True)}
        page=v.page_number(request.args)
    except ValueError as exc:
        return invalid(exc)
    teams=check_team(filters["team_id"])
    result=workflow.tickets(g.conn,filters,page,g.actor["user_id"])
    return render_template("tickets.html",result=result,filters=filters,teams=teams,statuses=w.TICKET_STATUSES)


@bp.get("/tickets/<int:ticket_id>")
@require_roles(*READ)
def ticket_detail(ticket_id):
    item=visible_ticket(ticket_id)
    try:
        page=v.page_number(request.args)
    except ValueError as exc:
        return invalid(exc)
    result=workflow.events(g.conn,ticket_id,page)
    people=workflow.participants(g.conn,ticket_id)
    eligible=workflow.eligible_analysts(g.conn,item["team_id"]) if g.actor["role"]=="admin" and item["status"]!="closed" else []
    return render_template("ticket_detail.html",item=item,result=result,people=people,eligible=eligible)


@bp.post("/tickets/<int:ticket_id>/action")
@require_roles(*WRITE)
def ticket_action(ticket_id):
    visible_ticket(ticket_id)
    try:
        fields=w.action_fields(request.form)
    except ValueError as exc:
        return invalid(exc)
    workflow.act(g.conn,ticket_id,fields)
    flash("Ticket action recorded.")
    return redirect(url_for("workflow.ticket_detail",ticket_id=ticket_id),code=303)
