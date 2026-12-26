"""SOC administrator login, 2FA and logout."""

import secrets
from datetime import datetime, timedelta

import pyotp
from flask import redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from ..config import SOC_ADMIN_PASSWORD_HASH, SOC_ADMIN_USERNAME
from ..services.events import add_security_event
from ..services.soc import clear_soc_admin_session, verify_soc_admin_session
from ..services.totp import get_soc_admin_totp_secret
from ..utils import get_client_ip


def begin_soc_admin_login(username, password, client_ip):
    username_ok = secrets.compare_digest(username, SOC_ADMIN_USERNAME)
    password_ok = check_password_hash(SOC_ADMIN_PASSWORD_HASH, password)

    if not (username_ok and password_ok):
        add_security_event(
            "Admin Login",
            username=username or "Unknown",
            department="Security Monitoring",
            client_ip=client_ip,
            status="FAILED",
            message="SOC administrator password authentication failed.",
        )
        return False

    _, created = get_soc_admin_totp_secret(create_if_missing=True)
    clear_soc_admin_session()
    session["soc_admin_pending"] = True
    session["soc_admin_pending_time"] = datetime.now().isoformat()
    session["soc_admin_2fa_attempts"] = 0
    session["soc_admin_setup_secret"] = bool(created)

    add_security_event(
        "Admin Login",
        username=SOC_ADMIN_USERNAME,
        department="Security Monitoring",
        client_ip=client_ip,
        status="PENDING",
        message="Administrator password verified; TOTP verification required.",
    )
    return True


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/monitoring/login", methods=["GET", "POST"])
    def monitoring_admin_login():
        if verify_soc_admin_session():
            return redirect(url_for("monitoring"))

        error = None

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            client_ip = get_client_ip()

            if not begin_soc_admin_login(username, password, client_ip):
                error = "Invalid administrator username or password."
            else:
                return redirect(url_for("monitoring_admin_totp"))

        return render_template(
            "monitoring_admin_login.html",
            error=error,
            admin_username=SOC_ADMIN_USERNAME,
            using_default_password=False,
        )

    @app.route("/monitoring/verify-2fa", methods=["GET", "POST"])
    def monitoring_admin_totp():
        if not session.get("soc_admin_pending"):
            return redirect(url_for("monitoring_admin_login"))

        try:
            pending_time = datetime.fromisoformat(session["soc_admin_pending_time"])
            if datetime.now() - pending_time > timedelta(minutes=5):
                clear_soc_admin_session()
                return redirect(url_for("monitoring_admin_login"))
        except Exception:
            clear_soc_admin_session()
            return redirect(url_for("monitoring_admin_login"))

        secret, _ = get_soc_admin_totp_secret(create_if_missing=False)
        if not secret:
            clear_soc_admin_session()
            return redirect(url_for("monitoring_admin_login"))

        error = None
        if request.method == "POST":
            code = request.form.get("totp_code", "").replace(" ", "").strip()
            attempts = int(session.get("soc_admin_2fa_attempts", 0)) + 1
            session["soc_admin_2fa_attempts"] = attempts

            if attempts > 5:
                add_security_event(
                    "Admin Login",
                    username=SOC_ADMIN_USERNAME,
                    department="Security Monitoring",
                    client_ip=get_client_ip(),
                    status="FAILED",
                    message="SOC administrator 2FA attempt limit exceeded.",
                )
                clear_soc_admin_session()
                return redirect(url_for("monitoring_admin_login"))

            if not pyotp.TOTP(secret).verify(code, valid_window=1):
                add_security_event(
                    "Admin Login",
                    username=SOC_ADMIN_USERNAME,
                    department="Security Monitoring",
                    client_ip=get_client_ip(),
                    status="FAILED",
                    message="SOC administrator TOTP verification failed.",
                )
                error = "Invalid or expired 6-digit authenticator code."
            else:
                setup_was_new = bool(session.get("soc_admin_setup_secret"))
                clear_soc_admin_session()
                session["soc_admin_authenticated"] = True
                session["soc_admin_username"] = SOC_ADMIN_USERNAME
                session["soc_admin_login_time"] = datetime.now().isoformat()
                session["soc_admin_csrf"] = secrets.token_urlsafe(32)

                add_security_event(
                    "Admin Login",
                    username=SOC_ADMIN_USERNAME,
                    department="Security Monitoring",
                    client_ip=get_client_ip(),
                    status="SUCCESS",
                    message=(
                        "SOC administrator authenticated with password and TOTP."
                        + (" New 2FA secret enrolled." if setup_was_new else "")
                    ),
                )
                return redirect(url_for("monitoring"))

        provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
            name=SOC_ADMIN_USERNAME, issuer_name="QUEST ZTNA SOC"
        )

        return render_template(
            "monitoring_admin_totp.html",
            error=error,
            setup_required=bool(session.get("soc_admin_setup_secret")),
            setup_secret=secret if session.get("soc_admin_setup_secret") else None,
            provisioning_uri=provisioning_uri if session.get("soc_admin_setup_secret") else None,
        )

    @app.route("/monitoring/logout")
    def monitoring_admin_logout():
        admin_name = session.get("soc_admin_username", SOC_ADMIN_USERNAME)
        if session.get("soc_admin_authenticated"):
            add_security_event(
                "Monitoring Access",
                username=admin_name,
                department="Security Monitoring",
                client_ip=get_client_ip(),
                status="INFO",
                message="SOC administrator logged out of monitoring dashboard.",
            )
        clear_soc_admin_session()
        return redirect(url_for("monitoring_admin_login"))
