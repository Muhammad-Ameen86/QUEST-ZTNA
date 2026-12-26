"""Login, TOTP verification, logout and access-denied pages."""

import secrets
from datetime import datetime

import pyotp
from flask import redirect, render_template, request, session, url_for

from ..config import SOC_ADMIN_USERNAME
from ..services.events import add_security_event, clear_active_session, set_active_session
from ..services.radius import RadiusUnavailableError, create_radius_request
from ..services.totp import TOTP_SECRETS
from ..users import USERS
from ..utils import get_client_ip
from .soc_auth import begin_soc_admin_login


def register(app):
    """Attach these routes to the Flask app."""

    @app.route("/", methods=["GET", "POST"])
    def login():

        if request.method == "POST":

            username = request.form.get("username", "").strip()

            password = request.form.get("password", "")

            client_ip = get_client_ip()

            # ----------------------------------------------------
            # Basic validation
            # ----------------------------------------------------

            if not username or not password:

                add_security_event(
                    "Login",
                    username=username or "Unknown",
                    client_ip=client_ip,
                    status="FAILED",
                    message=("Username or password was empty."),
                )

                return redirect(url_for("denied"))

            if username == SOC_ADMIN_USERNAME:
                if begin_soc_admin_login(username, password, client_ip):
                    return redirect(url_for("monitoring_admin_totp"))
                return render_template(
                    "login.html", error="Invalid administrator username or password."
                ), 401

            # ----------------------------------------------------
            # FreeRADIUS authentication
            # ----------------------------------------------------

            try:
                authenticated = create_radius_request(username, password)
            except RadiusUnavailableError:
                add_security_event(
                    "Login",
                    username=username,
                    client_ip=client_ip,
                    status="FAILED",
                    message="FreeRADIUS is unavailable.",
                )
                return render_template(
                    "login.html",
                    error="The authentication server is unavailable. Check FreeRADIUS and UDP port 1812.",
                ), 503

            if not authenticated:

                add_security_event(
                    "Login",
                    username=username,
                    client_ip=client_ip,
                    status="FAILED",
                    message=("FreeRADIUS rejected the credentials."),
                )

                return redirect(url_for("denied"))

            # ----------------------------------------------------
            # Authorized identity check
            # ----------------------------------------------------

            username_lower = username.lower()

            if username_lower not in USERS:

                add_security_event(
                    "Access Denied",
                    username=username,
                    client_ip=client_ip,
                    status="DENIED",
                    message=("Authenticated identity is not " "authorized for this application."),
                )

                return redirect(url_for("denied"))

            # ----------------------------------------------------
            # Get user information
            # ----------------------------------------------------

            user_info = USERS[username_lower]

            display_name = user_info["name"]

            department = user_info["department"]

            # ----------------------------------------------------
            # Store temporary authentication state
            # ----------------------------------------------------

            session.clear()

            session["pending_username"] = username_lower
            session["pending_display_name"] = display_name
            session["pending_department"] = department
            session["pending_client_ip"] = client_ip

            # ----------------------------------------------------
            # Security event — password verified
            # ----------------------------------------------------

            add_security_event(
                "Login",
                username=display_name,
                department=department,
                client_ip=client_ip,
                status="PENDING",
                message=("FreeRADIUS authentication successful. " "TOTP verification required."),
            )

            # ----------------------------------------------------
            # Continue to TOTP verification
            # ----------------------------------------------------

            return redirect(url_for("verify_totp"))

        return render_template("login.html")

    @app.route("/verify-totp", methods=["GET", "POST"])
    def verify_totp():

        username = session.get("pending_username")

        if not username:
            return redirect(url_for("login"))

        username = username.lower()

        if request.method == "POST":

            code = request.form.get("totp_code", "").strip()
            user_totp = TOTP_SECRETS.get(username)

            if not user_totp or not user_totp.get("secret"):
                add_security_event(
                    "Login",
                    username=username,
                    client_ip=session.get("pending_client_ip", get_client_ip()),
                    status="FAILED",
                    message="No TOTP secret configured for this user.",
                )

                session.clear()

                return redirect(url_for("denied"))

            totp = pyotp.TOTP(user_totp["secret"])

            if not totp.verify(code, valid_window=1):

                add_security_event(
                    "Login",
                    username=username,
                    client_ip=session.get("pending_client_ip", get_client_ip()),
                    status="FAILED",
                    message="Invalid or expired TOTP code.",
                )

                return render_template(
                    "verify_totp.html",
                    username=username,
                    error="Invalid or expired verification code.",
                )

            # ----------------------------------------------------
            # TOTP SUCCESS — CREATE REAL SESSION
            # ----------------------------------------------------

            user_info = USERS.get(username)

            if not user_info:
                session.clear()
                return redirect(url_for("denied"))

            display_name = user_info["name"]
            department = user_info["department"]

            client_ip = session.get("pending_client_ip", get_client_ip())

            login_time = datetime.now().isoformat()
            user_session_id = secrets.token_urlsafe(32)

            # Remove temporary authentication data
            session.pop("pending_username", None)
            session.pop("pending_client_ip", None)

            # Create authenticated session
            session["username"] = username
            session["display_name"] = display_name
            session["department"] = department
            session["login_time"] = login_time
            session["last_verification"] = login_time
            session["client_ip"] = client_ip
            session["session_id"] = user_session_id

            # Monitoring
            set_active_session(username, department, client_ip, login_time, user_session_id)

            add_security_event(
                "Login",
                username=display_name,
                department=department,
                client_ip=client_ip,
                status="SUCCESS",
                message="User authenticated through FreeRADIUS and TOTP.",
            )

            # Department dashboard
            if department == "Cyber Security":
                return redirect(url_for("cyber"))

            return redirect(url_for("finance"))

        return render_template("verify_totp.html", username=username)

    @app.route("/logout")
    def logout():

        username = session.get("username", "Unknown")

        display_name = session.get("display_name", username)

        department = session.get("department", "Unknown")

        client_ip = session.get("client_ip", get_client_ip())

        # --------------------------------------------------------
        # Record logout BEFORE clearing session
        # --------------------------------------------------------

        add_security_event(
            "Logout",
            username=display_name,
            department=department,
            client_ip=client_ip,
            status="SUCCESS",
            message=("User manually ended the " "authenticated session."),
        )

        # --------------------------------------------------------
        # Update monitoring state
        # --------------------------------------------------------

        clear_active_session(username, "Logged Out")

        # --------------------------------------------------------
        # Destroy Flask session
        # --------------------------------------------------------

        session.clear()

        return redirect(url_for("login"))

    @app.route("/denied")
    def denied():

        return render_template("access_denied.html")
