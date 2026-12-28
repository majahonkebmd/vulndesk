"""Flask factory, request-scoped transactions and verified session context."""
import os
import re

import psycopg
from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for

from . import auth, db, errors
from .repositories import accounts
from .routes.auth_routes import bp as auth_bp
from .routes.admin_routes import bp as admin_bp
from .routes.inventory_routes import bp as inventory_bp
from .routes.catalog_routes import bp as catalog_bp
from .routes.workflow_routes import bp as workflow_bp
from .routes.dashboard import bp as dashboard_bp
from .validation import range_label


def create_app(config=None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("VULNDESK_SESSION_SECRET"),
        SESSION_COOKIE_NAME="vulndesk_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("VULNDESK_SECURE_COOKIE")=="1",
        MAX_CONTENT_LENGTH=32768,
        MAX_FORM_MEMORY_SIZE=32768,
    )
    if config:
        app.config.update(config)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(inventory_bp)
    app.register_blueprint(catalog_bp)
    app.register_blueprint(workflow_bp)
    app.register_blueprint(dashboard_bp)
    app.jinja_env.globals["range_label"] = range_label
    app.jinja_env.globals["csrf_token"] = auth.csrf_token

    @app.before_request
    def request_context():
        g.actor=None
        if request.endpoint in {"health","static"} or request.endpoint is None:
            return
        if not app.secret_key or len(app.secret_key)<32:
            abort(503)
        if request.method not in {"GET","HEAD","OPTIONS"} and not auth.valid_csrf(request.form.get("csrf_token")):
            abort(400)
        g.conn=db.connect_web()
        token=session.get("token")
        # Never trust a role, team or user ID from cookies, headers, form or query string.
        digest=auth.digest(token) if isinstance(token,str) and re.fullmatch(r"[0-9a-f]{64}",token) else ""
        g.conn.execute("SELECT pg_catalog.set_config('vulndesk.session_digest',%s,true)", (digest,))
        if digest:
            touched=g.conn.execute("SELECT vulndesk_auth.touch_session()").fetchone()[0]
            # Refresh session in a short separate transaction, before locking operational rows.
            g.conn.commit()
            g.conn.execute("SELECT pg_catalog.set_config('vulndesk.session_digest',%s,true)", (digest,))
            if touched:
                g.actor=accounts.actor(g.conn)
        if token and not g.actor:
            session.clear()

    @app.after_request
    def finish_request(response):
        conn=g.get("conn")
        if conn is not None:
            try:
                if response.status_code<400:
                    conn.commit()
                else:
                    conn.rollback()
            except psycopg.Error:
                conn.rollback()
                session.clear()
                response=app.make_response(("Database operation could not be completed.",503))
        if request.endpoint!="static":
            response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Content-Security-Policy"]="default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        return response

    @app.teardown_request
    def close_request(error):
        conn=g.pop("conn",None)
        if conn is not None:
            conn.close()

    @app.errorhandler(psycopg.Error)
    def handle_db(error):
        return errors.database_error(error)

    @app.errorhandler(db.DatabaseConfigurationError)
    def handle_config(error):
        return render_template("error.html",message="Application database configuration unavailable."),503

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(503)
    def handle_http(error):
        return render_template("error.html",message={
            400:"Invalid request or expired form. Reload the page and try again.",
            403:"You are not authorized to perform this action.",
            404:"Page not found.",
            413:"Request too large.",
            503:"Application configuration unavailable.",
        }[error.code]),error.code

    @app.get("/")
    def home():
        if not g.actor:
            return redirect(url_for("auth.login"))
        if g.actor["role"]=="pending":
            return render_template("pending.html")
        return redirect(url_for("dashboard.index"))

    @app.get("/health")
    def health():
        """Existing M0 connectivity endpoint (not schema readiness)."""
        try:
            ready = db.check_connection()
        except (psycopg.Error, db.DatabaseConfigurationError):
            ready = False
        if not ready:
            return jsonify(status="unhealthy", database="unavailable"), 503
        return jsonify(status="healthy", database="connected"), 200

    return app
