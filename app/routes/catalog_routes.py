"""Read-only CVE catalog for approved accounts."""
from flask import Blueprint, abort, g, render_template, request

from app.auth import require_roles
from app import validation as validate
from app.repositories import catalog

bp = Blueprint("catalog",__name__,url_prefix="/catalog")
READ = ("admin","analyst","viewer")


@bp.get("/")
@require_roles(*READ)
def index():
    try:
        filters = validate.catalog_filters(request.args)
        page = validate.page_number(request.args)
    except ValueError as exc:
        return render_template("error.html",message=str(exc)),400
    result = catalog.search(g.conn,filters,page)
    return render_template("catalog.html",result=result,filters=filters,severities=validate.SEVERITIES)


@bp.get("/<cve_id>")
@require_roles(*READ)
def detail(cve_id):
    try:
        key = validate.cve_key(cve_id)
    except ValueError:
        abort(404)
    item = catalog.detail(g.conn,key)
    if item is None:
        abort(404)
    return render_template("cve_detail.html",item=item)
