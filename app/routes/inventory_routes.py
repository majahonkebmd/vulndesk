"""Browser inventory routes; RLS is the independent database authorization layer."""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for
from psycopg.errors import ForeignKeyViolation

from app.auth import require_roles
from app import validation as validate
from app.repositories import accounts, inventory

bp = Blueprint("inventory", __name__, url_prefix="/assets")
READ = ("admin", "analyst", "viewer")
WRITE = ("admin", "analyst")


def get_asset(asset_id):
    if not 1 <= asset_id <= validate.MAX_ID:
        abort(404)
    asset = inventory.get_asset(g.conn, asset_id)
    if asset is None:
        abort(404)
    return asset


def bad_input(exc):
    return render_template("error.html", message=str(exc)), 400


def asset_form(asset=None, error=None, values=None, status=200):
    teams = accounts.list_teams(g.conn)
    return render_template("asset_form.html", asset=asset, teams=teams,
        values=values if values is not None else (asset or {}),
        environments=validate.ENVIRONMENTS, error=error), status


@bp.get("/")
@require_roles(*READ)
def index():
    try:
        filters = validate.asset_filters(request.args)
        page = validate.page_number(request.args)
    except ValueError as exc:
        return bad_input(exc)
    # Cross-team filter values must never disclose whether an other-team ID exists.
    if g.actor["role"] != "admin" and filters["team_id"] not in (None,g.actor["team_id"]):
        abort(404)
    teams = accounts.list_teams(g.conn)
    if filters["team_id"] is not None and not any(t["team_id"]==filters["team_id"] for t in teams):
        abort(404)
    result = inventory.search_assets(g.conn, filters, page)
    return render_template("assets.html", result=result, filters=filters, teams=teams,
                           environments=validate.ENVIRONMENTS)


@bp.get("/<int:asset_id>")
@require_roles(*READ)
def detail(asset_id):
    asset = get_asset(asset_id)
    try:
        page = validate.page_number(request.args)
    except ValueError as exc:
        return bad_input(exc)
    result = inventory.list_software(g.conn, asset_id, page)
    return render_template("asset_detail.html", asset=asset, result=result)


@bp.route("/new", methods=["GET", "POST"])
@require_roles(*WRITE)
def create():
    if request.method == "GET":
        values = {"environment":"dev", "criticality":3}
        if g.actor["role"] == "admin" and request.args.get("team_id"):
            try:
                values["team_id"] = validate.integer(request.args["team_id"], "team")
            except ValueError as exc:
                return bad_input(exc)
            if not any(t["team_id"]==values["team_id"] for t in accounts.list_teams(g.conn)):
                abort(404)
        return asset_form(values=values)
    try:
        fields = validate.asset_fields(request.form)
        if g.actor["role"] == "admin":
            team_id = validate.integer(request.form.get("team_id",""), "target team")
            if not any(t["team_id"]==team_id for t in accounts.list_teams(g.conn)):
                abort(404)
        else:
            team_id = g.actor["team_id"]
            if "team_id" in request.form and validate.integer(request.form["team_id"],"team") != team_id:
                abort(404)
    except ValueError as exc:
        return asset_form(error=str(exc), values=request.form, status=400)
    asset_id = inventory.create_asset(g.conn, team_id, fields)
    return redirect(url_for("inventory.detail",asset_id=asset_id),code=303)


@bp.route("/<int:asset_id>/edit", methods=["GET", "POST"])
@require_roles(*WRITE)
def edit(asset_id):
    asset = get_asset(asset_id)
    if request.method == "GET":
        return asset_form(asset=asset)
    try:
        if "team_id" in request.form and validate.integer(request.form["team_id"],"team") != asset["team_id"]:
            abort(400)  # Team transfer is never an inventory edit.
        fields = validate.asset_fields(request.form)
    except ValueError as exc:
        return asset_form(asset=asset,error=str(exc),values=request.form,status=400)
    if inventory.update_asset(g.conn, asset_id, fields) != 1:
        abort(404)
    return redirect(url_for("inventory.detail",asset_id=asset_id),code=303)


@bp.route("/<int:asset_id>/delete",methods=["GET","POST"])
@require_roles(*WRITE)
def delete(asset_id):
    asset = get_asset(asset_id)
    if request.method == "GET":
        return render_template("asset_delete.html",asset=asset)
    try:
        deleted = inventory.delete_asset(g.conn,asset_id)
    except ForeignKeyViolation:
        # The failed statement is rolled back by the request transaction.
        return render_template("error.html",message="This asset has remediation ticket history and cannot be deleted."),409
    if deleted != 1:
        abort(404)
    return redirect(url_for("inventory.index"),code=303)


def software_form(asset, software=None, values=None, error=None, status=200):
    return render_template("software_form.html", asset=asset, software=software,
        values=values if values is not None else (software or {}),
        products=inventory.list_products(g.conn),error=error),status


@bp.route("/<int:asset_id>/software/new",methods=["GET","POST"])
@require_roles(*WRITE)
def software_create(asset_id):
    asset = get_asset(asset_id)
    if request.method == "GET":
        return software_form(asset)
    try:
        fields = validate.software_fields(request.form)
    except ValueError as exc:
        return software_form(asset,values=request.form,error=str(exc),status=400)
    inventory.create_software(g.conn,asset_id,fields)
    return redirect(url_for("inventory.detail",asset_id=asset_id),code=303)


@bp.route("/<int:asset_id>/software/edit",methods=["GET","POST"])
@require_roles(*WRITE)
def software_edit(asset_id):
    asset = get_asset(asset_id)
    try:
        key = validate.software_key(request.form if request.method=="POST" else request.args)
    except ValueError as exc:
        return bad_input(exc)
    software = inventory.get_software(g.conn,asset_id,key)
    if software is None:
        abort(404)
    if request.method == "GET":
        return software_form(asset,software)
    try:
        fields = validate.software_fields(request.form)
    except ValueError as exc:
        return software_form(asset,software,request.form,str(exc),400)
    if inventory.update_software(g.conn,asset_id,key,fields) != 1:
        abort(404)
    return redirect(url_for("inventory.detail",asset_id=asset_id),code=303)


@bp.route("/<int:asset_id>/software/delete",methods=["GET","POST"])
@require_roles(*WRITE)
def software_delete(asset_id):
    asset = get_asset(asset_id)
    try:
        key = validate.software_key(request.form if request.method=="POST" else request.args)
    except ValueError as exc:
        return bad_input(exc)
    software = inventory.get_software(g.conn,asset_id,key)
    if software is None:
        abort(404)
    if request.method == "GET":
        return render_template("software_delete.html",asset=asset,software=software)
    if inventory.delete_software(g.conn,asset_id,key) != 1:
        abort(404)
    return redirect(url_for("inventory.detail",asset_id=asset_id),code=303)
