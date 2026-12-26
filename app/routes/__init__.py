"""HTTP routes, grouped by feature."""

from . import auth, dashboards, monitoring, session_api, soc_auth, system


def register_routes(app):
    for module in (auth, dashboards, session_api, soc_auth, monitoring, system):
        module.register(app)
