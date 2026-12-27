"""Admin-only account approval and team management."""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for
from app.auth import require_roles
from app.repositories import accounts

bp = Blueprint("admin",__name__,url_prefix="/admin")


@bp.get("/")
@require_roles("admin")
def index():
    return render_template("admin.html", users=accounts.list_users(g.conn), teams=accounts.list_teams(g.conn))


@bp.post("/users/<int:user_id>")
@require_roles("admin")
def change_user(user_id):
    role=request.form.get("role")
    active=request.form.get("active")
    team=request.form.get("team_id","").strip()
    if role not in {"pending","viewer","analyst","admin"} or active not in {"true","false"}:
        abort(400)
    if team and (not team.isascii() or not team.isdecimal() or len(team)>10 or not 0<int(team)<=2147483647):
        abort(400)
    team_id=int(team) if team else None
    if (role in {"analyst","viewer"}) != (team_id is not None):
        abort(400)
    accounts.change_user(g.conn,user_id,role,team_id,active=="true")
    return redirect(url_for("admin.index"),code=303)


@bp.post("/users/<int:user_id>/delete")
@require_roles("admin")
def delete_user(user_id):
    accounts.delete_user(g.conn,user_id)
    return redirect(url_for("admin.index"),code=303)


def team_name():
    name=request.form.get("name","").strip()
    if not name or len(name)>120 or "\x00" in name:
        abort(400)
    return name


@bp.post("/teams")
@require_roles("admin")
def create_team():
    accounts.create_team(g.conn,team_name())
    return redirect(url_for("admin.index"),code=303)


@bp.post("/teams/<int:team_id>")
@require_roles("admin")
def rename_team(team_id):
    accounts.rename_team(g.conn,team_id,team_name())
    return redirect(url_for("admin.index"),code=303)


@bp.post("/teams/<int:team_id>/delete")
@require_roles("admin")
def delete_team(team_id):
    accounts.delete_team(g.conn,team_id)
    return redirect(url_for("admin.index"),code=303)
