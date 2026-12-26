"""In-memory security events, statistics and the monitored session."""

import logging
import threading
from datetime import datetime

from ..users import USERS

logger = logging.getLogger(__name__)


monitor_lock = threading.Lock()


monitor_state = {
    "active_session": None,
    "statistics": {
        "successful_logins": 0,
        "failed_logins": 0,
        "access_denied": 0,
        "verification_success": 0,
        "verification_failed": 0,
        "resource_access": 0,
        "logouts": 0,
        "session_expired": 0,
        "admin_login_success": 0,
        "admin_login_failed": 0,
        "admin_session_terminations": 0,
    },
    "events": [],
}


def add_security_event(
    event_type,
    username="Unknown",
    department="Unknown",
    client_ip="Unknown",
    resource="-",
    status="INFO",
    message="",
):

    now = datetime.now()

    event = {
        "timestamp": now.isoformat(),
        "time": now.strftime("%H:%M:%S"),
        "event": event_type,
        "username": username,
        "department": department,
        "client_ip": client_ip,
        "resource": resource,
        "status": status,
        "message": message,
    }

    with monitor_lock:

        monitor_state["events"].insert(0, event)

        # Keep latest 100 events
        monitor_state["events"] = monitor_state["events"][:100]

        stats = monitor_state["statistics"]

        # -------------------------
        # Statistics
        # -------------------------

        if event_type == "Login":

            if status == "SUCCESS":

                stats["successful_logins"] += 1

            elif status == "FAILED":

                stats["failed_logins"] += 1

        elif event_type == "Access Denied":

            stats["access_denied"] += 1

        elif event_type == "Session Verified":

            if status == "SUCCESS":

                stats["verification_success"] += 1

            elif status == "FAILED":

                stats["verification_failed"] += 1

        elif event_type == "Resource Access":

            if status == "ALLOWED":

                stats["resource_access"] += 1

        elif event_type == "Logout":

            stats["logouts"] += 1

        elif event_type == "Session Expired":

            stats["session_expired"] += 1

        elif event_type == "Admin Login":

            if status == "SUCCESS":

                stats["admin_login_success"] += 1

            elif status == "FAILED":

                stats["admin_login_failed"] += 1

        elif event_type == "Session Terminated":

            if status == "SUCCESS":

                stats["admin_session_terminations"] += 1

    # Also write to normal application log

    logger.info(
        "%s | user=%s | department=%s | ip=%s | resource=%s | status=%s | %s",
        event_type,
        username,
        department,
        client_ip,
        resource,
        status,
        message,
    )


def set_active_session(username, department, client_ip, login_time, session_id):

    with monitor_lock:
        monitor_state["active_session"] = {
            "session_id": session_id,
            "username": username,
            "display_name": USERS.get(username, {}).get("name", username),
            "department": department,
            "client_ip": client_ip,
            "login_time": login_time,
            "last_verification": login_time,
            "status": "Active",
        }


def clear_active_session(username=None, reason="Logout"):

    with monitor_lock:

        active = monitor_state.get("active_session")

        if active is not None:

            if username is None or active["username"] == username:

                # Preserve an administrator termination as the strongest state.
                # A later browser logout must not hide the SOC action.
                if active.get("status") == "Terminated by Administrator":
                    return

                active["status"] = reason

                active["logout_time"] = datetime.now().isoformat()
