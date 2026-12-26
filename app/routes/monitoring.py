"""SOC dashboard, live data feed and session termination."""

from datetime import datetime

from flask import jsonify, render_template, request, session

from ..config import (
    MONITOR_REFRESH_INTERVAL,
    RADIUS_AVAILABLE,
    SESSION_TIMEOUT,
    SOC_ADMIN_USERNAME,
    VERIFICATION_INTERVAL,
)
from ..services.events import add_security_event, monitor_lock, monitor_state
from ..services.sessions import revoke_user_session
from ..services.soc import soc_admin_api_required, soc_admin_required, valid_soc_csrf
from ..utils import get_client_ip


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/monitoring")
    @soc_admin_required
    def monitoring():

        add_security_event(
            "Monitoring Access",
            username=session.get("soc_admin_username", SOC_ADMIN_USERNAME),
            department="Security Monitoring",
            client_ip=get_client_ip(),
            status="INFO",
            message=("Security monitoring dashboard opened."),
        )

        return render_template(
            "monitoring.html",
            csrf_token=session.get("soc_admin_csrf"),
            admin_username=session.get("soc_admin_username", SOC_ADMIN_USERNAME),
        )

    @app.route("/monitor-data")
    @soc_admin_api_required
    def monitor_data():

        now = datetime.now()

        # --------------------------------------------------------
        # Copy monitoring data safely
        # --------------------------------------------------------

        with monitor_lock:

            active = monitor_state.get("active_session")

            statistics = dict(monitor_state["statistics"])

            events = list(monitor_state["events"][:30])

            # Copy active session so we don't expose
            # the internal object directly.

            if active:

                active = dict(active)

        # --------------------------------------------------------
        # Active session information
        # --------------------------------------------------------

        if active:

            session_id = active.get("session_id")

            username = active.get("display_name", active.get("username"))

            login_username = active.get("username")

            department = active.get("department")

            client_ip = active.get("client_ip")

            login_time_string = active.get("login_time")

            last_verification = active.get("last_verification")

            try:

                login_time = datetime.fromisoformat(login_time_string)

                elapsed = now - login_time

                remaining = SESSION_TIMEOUT - elapsed

                remaining_seconds = max(0, int(remaining.total_seconds()))

            except Exception:

                remaining_seconds = 0

            session_status = active.get("status", "Active")

            # Automatically show expired state

            if remaining_seconds <= 0 and session_status == "Active":

                session_status = "Expired"

        else:

            session_id = None

            username = None

            login_username = None

            department = None

            client_ip = None

            login_time_string = None

            last_verification = None

            remaining_seconds = 0

            session_status = "No Active Session"

        # --------------------------------------------------------
        # Human-readable security events
        # --------------------------------------------------------

        human_events = []

        for event in events:

            human_events.append(
                {
                    "time": event.get("time", "-"),
                    "event": event.get("event", "Security Event"),
                    "username": event.get("username", "Unknown"),
                    "department": event.get("department", "Unknown"),
                    "client_ip": event.get("client_ip", "Unknown"),
                    "resource": event.get("resource", "-"),
                    "status": event.get("status", "INFO"),
                    "message": event.get("message", ""),
                }
            )

        # --------------------------------------------------------
        # Return real-time monitoring information
        # --------------------------------------------------------

        return jsonify(
            {
                "monitoring_active": True,
                "server_time": now.isoformat(),
                "server_time_display": now.strftime("%Y-%m-%d %H:%M:%S"),
                "authenticated": (active is not None and session_status == "Active"),
                "session_id": session_id,
                "username": username,
                "login_username": login_username,
                "department": department,
                "client_ip": client_ip,
                "radius": ("Available" if RADIUS_AVAILABLE else "Unavailable"),
                "session_status": session_status,
                "login_time": login_time_string,
                "last_verification": last_verification,
                "remaining_seconds": remaining_seconds,
                "verification_interval": VERIFICATION_INTERVAL,
                "monitor_refresh_interval": MONITOR_REFRESH_INTERVAL,
                "statistics": statistics,
                "recent_events": human_events,
            }
        )

    @app.route("/monitoring/terminate-session", methods=["POST"])
    @soc_admin_api_required
    def terminate_active_user_session():
        if not valid_soc_csrf():
            return jsonify({"ok": False, "error": "Invalid CSRF token"}), 403

        body = request.get_json(silent=True) or {}
        requested_session_id = body.get("session_id") or request.form.get("session_id")
        reason = (
            body.get("reason") or request.form.get("reason") or "Terminated by SOC administrator"
        ).strip()
        reason = reason[:200]

        with monitor_lock:
            active = monitor_state.get("active_session")

            if not active or active.get("status") != "Active":
                return (
                    jsonify(
                        {"ok": False, "error": "There is no active user session to terminate."}
                    ),
                    409,
                )

            active_session_id = active.get("session_id")
            if not active_session_id:
                return (
                    jsonify(
                        {"ok": False, "error": "Active session has no server session identifier."}
                    ),
                    409,
                )

            # Protect against terminating a different session after the dashboard
            # refreshed or a new user logged in.
            if requested_session_id and requested_session_id != active_session_id:
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "The active session changed. Refresh the dashboard and try again.",
                        }
                    ),
                    409,
                )

            login_username = active.get("username", "Unknown")
            display_name = active.get("display_name", login_username)
            department = active.get("department", "Unknown")
            client_ip = active.get("client_ip", "Unknown")
            terminated_at = datetime.now().isoformat()
            admin_name = session.get("soc_admin_username", SOC_ADMIN_USERNAME)

            active["status"] = "Terminated by Administrator"
            active["terminated_at"] = terminated_at
            active["terminated_by"] = admin_name
            active["termination_reason"] = reason

        # Add to the central revocation registry outside the monitor_state lock.
        revoke_user_session(active_session_id, reason, admin_name)

        add_security_event(
            "Session Terminated",
            username=display_name,
            department=department,
            client_ip=client_ip,
            resource="Authenticated User Session",
            status="SUCCESS",
            message=(
                f"SOC administrator {admin_name} terminated session "
                f"{active_session_id[:10]}... Reason: {reason}"
            ),
        )

        return jsonify(
            {
                "ok": True,
                "message": f"Session for {display_name} was terminated.",
                "username": display_name,
                "session_id": active_session_id,
                "terminated_at": terminated_at,
                "reason": reason,
            }
        )
