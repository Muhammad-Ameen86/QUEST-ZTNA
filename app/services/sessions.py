"""User session validation and server-side revocation."""

from datetime import datetime, timedelta

from flask import session

from ..config import SESSION_TIMEOUT
from .events import monitor_lock

# session_id -> revocation details. Held in memory, so cleared on restart.
revoked_user_sessions = {}


def revoke_user_session(session_id, reason, terminated_by):
    with monitor_lock:
        revoked_user_sessions[session_id] = {
            "reason": reason,
            "terminated_by": terminated_by,
            "terminated_at": datetime.now().isoformat(),
        }

        # Avoid unbounded growth in a long-running demo process.
        cutoff = datetime.now() - timedelta(hours=24)
        stale_ids = []
        for sid, info in revoked_user_sessions.items():
            try:
                if datetime.fromisoformat(info["terminated_at"]) < cutoff:
                    stale_ids.append(sid)
            except Exception:
                stale_ids.append(sid)
        for sid in stale_ids:
            revoked_user_sessions.pop(sid, None)


def verify_session():

    if "username" not in session:
        return False, "No authenticated session"

    if "department" not in session:
        return False, "Department information missing"

    if "login_time" not in session:
        return False, "Login timestamp missing"

    user_session_id = session.get("session_id")
    if not user_session_id:
        return False, "Server session identifier missing"

    # Central revocation check: this is what makes SOC termination effective.
    with monitor_lock:
        revoked = revoked_user_sessions.get(user_session_id)

    if revoked:
        reason = revoked.get("reason", "Terminated by security administrator")
        return False, "Session terminated by administrator: " + reason

    try:
        login_time = datetime.fromisoformat(session["login_time"])
    except Exception:
        return False, "Invalid session timestamp"

    elapsed = datetime.now() - login_time
    if elapsed > SESSION_TIMEOUT:
        return False, "Session expired"

    return True, "Session valid"
