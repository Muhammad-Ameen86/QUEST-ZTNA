"""Department dashboards with least-privilege checks."""

from flask import redirect, render_template, session, url_for

from ..services.events import add_security_event, clear_active_session
from ..services.sessions import verify_session
from ..utils import get_client_ip


def render_department_dashboard(department, template, other_department):
    """Validate the session, enforce the department and render its dashboard."""
    valid, reason = verify_session()

    if not valid:
        expired = reason == "Session expired"
        add_security_event(
            "Session Expired" if expired else "Access Denied",
            username=session.get("display_name", "Unknown"),
            department=session.get("department", "Unknown"),
            client_ip=session.get("client_ip", get_client_ip()),
            resource=department,
            status="FAILED" if expired else "DENIED",
            message="The one-hour session timeout was reached." if expired else reason,
        )
        if expired:
            clear_active_session(session.get("username"), "Expired")
        session.clear()
        return redirect(url_for("login"))

    username = session.get("display_name", session["username"])

    if session["department"] != department:
        add_security_event(
            "Access Denied",
            username=username,
            department=session["department"],
            client_ip=get_client_ip(),
            resource=department,
            status="DENIED",
            message=f"{other_department} user attempted to access {department} resources.",
        )
        return redirect(url_for("denied"))

    add_security_event(
        "Resource Access",
        username=username,
        department=session["department"],
        client_ip=get_client_ip(),
        resource=f"{department} Dashboard",
        status="ALLOWED",
        message=f"{department} resource accessed successfully.",
    )
    return render_template(template, username=username, department=session["department"])


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/cyber")
    def cyber():
        return render_department_dashboard("Cyber Security", "cyber_dashboard.html", "Finance")

    @app.route("/finance")
    def finance():
        return render_department_dashboard("Finance", "finance_dashboard.html", "Cyber Security")
