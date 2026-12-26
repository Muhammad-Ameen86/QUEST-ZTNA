"""Health check."""

from datetime import datetime

from flask import jsonify

from ..config import RADIUS_AVAILABLE


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/health")
    def health():

        return jsonify(
            {
                "application": "QUEST Identity-Based ZTNA",
                "status": "Running",
                "radius": ("Available" if RADIUS_AVAILABLE else "Unavailable"),
                "server_time": datetime.now().isoformat(),
                "monitoring": "Active",
            }
        )
