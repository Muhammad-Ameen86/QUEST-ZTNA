"""SOC administrator session, access decorators and CSRF check."""

import secrets
from datetime import datetime
from functools import wraps

from flask import jsonify, redirect, request, session, url_for

from ..config import ADMIN_SESSION_TIMEOUT


def clear_soc_admin_session():
    for key in (
        "soc_admin_pending",
        "soc_admin_pending_time",
        "soc_admin_2fa_attempts",
        "soc_admin_setup_secret",
        "soc_admin_authenticated",
        "soc_admin_username",
        "soc_admin_login_time",
        "soc_admin_csrf",
    ):
        session.pop(key, None)


def verify_soc_admin_session():
    if not session.get("soc_admin_authenticated"):
        return False

    login_time_string = session.get("soc_admin_login_time")
    if not login_time_string:
        return False

    try:
        login_time = datetime.fromisoformat(login_time_string)
    except Exception:
        return False

    if datetime.now() - login_time > ADMIN_SESSION_TIMEOUT:
        clear_soc_admin_session()
        return False

    return True


def soc_admin_required(view_function):
    @wraps(view_function)
    def wrapped(*args, **kwargs):
        if not verify_soc_admin_session():
            return redirect(url_for("monitoring_admin_login"))
        return view_function(*args, **kwargs)

    return wrapped


def soc_admin_api_required(view_function):
    @wraps(view_function)
    def wrapped(*args, **kwargs):
        if not verify_soc_admin_session():
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "SOC administrator authentication required",
                        "action": "admin_login",
                    }
                ),
                401,
            )
        return view_function(*args, **kwargs)

    return wrapped


def valid_soc_csrf():
    expected = session.get("soc_admin_csrf", "")
    body = request.get_json(silent=True) or {}
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or body.get("csrf_token")
        or ""
    )
    return bool(expected) and secrets.compare_digest(expected, provided)
