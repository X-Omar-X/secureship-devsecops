"""SecureShip REST API, attached to the Flask app when DATABASE_URL is set."""

from __future__ import annotations

import os

from flask import Flask

from storage.database import create_session_factory

from .routes import api

MIN_TOKEN_LENGTH = 16


def register_api(app: Flask, database_url: str, token: str | None = None) -> None:
    token = token or os.environ.get("SECURESHIP_API_TOKEN", "")
    # Findings describe your weaknesses: refuse to serve them without a real token.
    if len(token) < MIN_TOKEN_LENGTH or not token.isascii():
        raise RuntimeError(
            f"SECURESHIP_API_TOKEN must be set to at least {MIN_TOKEN_LENGTH} ASCII characters")
    app.config["SECURESHIP_API_TOKEN"] = token
    app.config.setdefault("MAX_CONTENT_LENGTH", 10 * 1024 * 1024)
    app.extensions["secureship_sessions"] = create_session_factory(database_url)
    app.register_blueprint(api, url_prefix="/api")
