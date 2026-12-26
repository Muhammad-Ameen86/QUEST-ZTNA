"""QUEST Identity-Based Zero Trust Network Access application."""

import logging

from flask import Flask

from . import config


def create_app():
    # Configure logging first: later imports may log while loading.
    logging.basicConfig(
        filename=config.LOG_FILE,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    app = Flask(__name__)
    app.secret_key = config.SECRET_KEY
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
    )

    from .routes import register_routes

    register_routes(app)
    return app
