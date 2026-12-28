"""Read-only dashboard; optional team filter is not an authorization credential."""
from flask import Blueprint, abort, g, render_template, request

from app.auth import require_roles
from app.repositories import accounts, reports
from app.validation import integer

bp = Blueprint("dashboard", __name__)


@bp.get("/dashboard/")
@require_roles("admin", "analyst", "viewer")
def index():
    try:
        team_id = integer(request.args.get("team_id", ""), "team", optional=True)
    except ValueError as exc:
        return render_template("error.html", message=str(exc)), 400
    if g.actor["role"] != "admin":
        if team_id is not None and team_id != g.actor["team_id"]:
            abort(404)
        team_id = g.actor["team_id"]
    teams = accounts.list_teams(g.conn)
    team = next((t for t in teams if t["team_id"] == team_id), None)
    if team_id is not None and team is None:
        abort(404)
    report = reports.dashboard(g.conn, team_id)
    return render_template("dashboard.html", report=report, teams=teams,
                           team_id=team_id, scope_name=team["name"] if team else "All teams")
