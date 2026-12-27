"""Safe user-facing database error mapping; never reveal SQL or credentials."""
from flask import render_template

MESSAGES = {
    "23505": (409, "That record already exists."),
    "23514": (400, "The value or operation violates a rule. Check the role, team, active work or last administrator."),
    "23503": (409, "The record is in use or the reference is invalid."),
    "23502": (400, "A required value is missing."),
    "42501": (403, "You are not authorized to perform this action."),
    "40001": (409, "The record changed concurrently. Try again."),
    "40P01": (409, "The record changed concurrently. Try again."),
}


def database_error(error):
    status, message = MESSAGES.get(error.sqlstate, (503, "The database operation could not be completed."))
    return render_template("error.html", message=message), status
