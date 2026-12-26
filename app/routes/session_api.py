"""Continuous verification and session information APIs."""

from datetime import datetime

from flask import jsonify, session

from ..config import SESSION_TIMEOUT, VERIFICATION_INTERVAL
from ..services.events import add_security_event, clear_active_session, monitor_lock, monitor_state
from ..services.sessions import verify_session
from ..utils import get_client_ip


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/verify-session")
    def continuous_verification():

        username = session.get("username", "Unknown")

        display_name = session.get("display_name", username)

        department = session.get("department", "Unknown")

        client_ip = get_client_ip()

        valid, reason = verify_session()

        if not valid:

            add_security_event(
                "Session Verified",
                username=display_name,
                department=department,
                client_ip=client_ip,
                status="FAILED",
                message=("Continuous verification failed: " + reason),
            )

            session.clear()

            if "terminated by administrator" not in reason.lower():
                clear_active_session(username, "Verification Failed")

            return jsonify({"valid": False, "reason": reason, "action": "logout"}), 401

        # --------------------------------------------------------
        # Update Flask session
        # --------------------------------------------------------

        verification_time = datetime.now().isoformat()

        session["last_verification"] = verification_time

        # --------------------------------------------------------
        # Update centralized monitoring state
        # --------------------------------------------------------

        with monitor_lock:

            active = monitor_state.get("active_session")

            if (
                active
                and active["username"] == username
                and active.get("session_id") == session.get("session_id")
                and active.get("status") == "Active"
            ):

                active["last_verification"] = verification_time

                active["status"] = "Active"

        # --------------------------------------------------------
        # Record event
        # --------------------------------------------------------

        add_security_event(
            "Session Verified",
            username=display_name,
            department=department,
            client_ip=client_ip,
            status="SUCCESS",
            message=("Continuous identity verification " "completed successfully."),
        )

        return jsonify(
            {
                "valid": True,
                "username": display_name,
                "department": department,
                "message": "Session verified",
                "verification_interval": VERIFICATION_INTERVAL,
            }
        )

    @app.route("/session-info")
    def session_info():

        valid, reason = verify_session()

        if not valid:

            return jsonify({"authenticated": False, "reason": reason}), 401

        login_time = datetime.fromisoformat(session["login_time"])

        elapsed = datetime.now() - login_time

        remaining = SESSION_TIMEOUT - elapsed

        remaining_seconds = max(0, int(remaining.total_seconds()))

        return jsonify(
            {
                "authenticated": True,
                "username": session["display_name"],
                "login_username": session["username"],
                "department": session["department"],
                "client_ip": session.get("client_ip"),
                "login_time": session["login_time"],
                "last_verification": session.get("last_verification"),
                "remaining_seconds": remaining_seconds,
            }
        )
