"""Flask application factory."""

import psycopg
from flask import Flask, jsonify

from . import db


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/health")
    def health():
        """Report readiness, including actual database connectivity."""
        try:
            ready = db.check_connection()
        except (psycopg.Error, db.DatabaseConfigurationError):
            ready = False

        if not ready:
            return jsonify(status="unhealthy", database="unavailable"), 503

        return jsonify(status="healthy", database="connected"), 200

    return app
