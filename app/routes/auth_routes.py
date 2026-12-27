"""Register, sign in, approval notice and sign out."""
import secrets

from flask import Blueprint, g, redirect, render_template, request, session, url_for

from app import auth
from app.repositories import accounts

bp = Blueprint("auth", __name__)


@bp.route("/register", methods=["GET","POST"])
def register():
    if g.actor:
        return redirect(url_for("home"))
    if request.method == "POST":
        try:
            fields = auth.registration_fields(request.form)
        except ValueError as exc:
            return render_template("register.html", error=str(exc)), 400
        accounts.register(g.conn,fields)
        return render_template("login.html", message="Registration received. An administrator must approve your account.")
    return render_template("register.html")


@bp.route("/login", methods=["GET","POST"])
def login():
    if g.actor:
        return redirect(url_for("home"))
    if request.method == "POST":
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        record=accounts.login_record(g.conn,username) if auth.USERNAME.fullmatch(username) else None
        eligible=record and record["is_active"] and not record["locked"]
        # Limit password verification input while still doing dummy work for unknown/locked rows.
        valid_input=0<len(password)<=256 and "\x00" not in password
        verified=auth.verify_password(record["password_hash"] if eligible else auth.DUMMY_HASH,
                                      password if valid_input else "invalid")
        if eligible:
            token=secrets.token_hex(32)
            if accounts.finish_login(g.conn,record["user_id"],bool(verified and valid_input),auth.digest(token)):
                session.clear()
                session["token"]=token
                auth.csrf_token()
                return redirect(url_for("home"),code=303)
        # Return the same form for all failures; commit the counter, never reveal account state.
        return render_template("login.html",error=auth.LOGIN_FAILURE)
    return render_template("login.html")


@bp.post("/logout")
def logout():
    g.conn.execute("SELECT vulndesk_auth.logout()")
    session.clear()
    return redirect(url_for("auth.login"),code=303)
