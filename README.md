# 🛡️ QUEST Identity-Based Zero Trust Network Access

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/Flask-3.x-black)
![Auth](https://img.shields.io/badge/Auth-FreeRADIUS%20%2B%20TOTP-green)
![Status](https://img.shields.io/badge/Status-Research%20prototype-orange)

A lab prototype that applies Zero Trust ideas to web access: **verify every user, allow only their own department, and keep checking the session.**

## 📑 Contents
[Features](#-features) · [Architecture](#-architecture) · [Requirements](#-requirements) · [Installation](#-installation) · [FreeRADIUS setup](#-freeradius-setup-on-pfsense) · [Running](#-running-and-signing-in) · [Testing](#-testing) · [Troubleshooting](#-troubleshooting) · [Structure](#-project-structure) · [Limitations](#-security-and-limitations)

## ✨ Features
- Password authentication through FreeRADIUS
- TOTP two-factor authentication
- Separate Cyber Security and Finance dashboards
- Session checks, 1-hour timeout and administrator termination
- SOC monitoring dashboard with its own two-factor login
- Security event logging

## 🏗 Architecture
```mermaid
flowchart TD
    U[User browser] --> F[Flask application]
    F <-->|RADIUS, UDP 1812| R[FreeRADIUS on pfSense]
    F --> T[TOTP verification]
    T --> D[Department dashboard]
    F <--> S[SOC dashboard]
    F --> L[Event log]
```
The Flask application makes and enforces the access decisions. pfSense hosts FreeRADIUS. This project does not configure firewall rules or a VPN.

## 📋 Requirements
| Item | Purpose |
|---|---|
| Python 3.10 or newer | Runs the application |
| Git | Downloads the code |
| pfSense with the FreeRADIUS package | Checks user passwords |
| Authenticator app | Generates 6-digit codes |

The application host and pfSense must be able to reach each other over the network.

## ⚙ Installation

### 1. Download
```bash
git clone https://github.com/Muhammad-Ameen86/quest-ztna.git
cd quest-ztna
```

### 2. Create a virtual environment
**Windows (PowerShell)**
```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process RemoteSigned
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```
**Linux / macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### 3. Configure `.env`
| Variable | Meaning |
|---|---|
| `FLASK_SECRET_KEY` | Long random value: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `SOC_ADMIN_USERNAME` | SOC account name (default `socadmin`) |
| `SOC_ADMIN_PASSWORD` | SOC password of your choice |
| `RADIUS_SERVER` | IP address of pfSense |
| `RADIUS_PORT` | Usually `1812` |
| `RADIUS_SECRET` | Must match the NAS client secret in pfSense |
| `FLASK_DEBUG` | Keep `false` |
| `SESSION_COOKIE_SECURE` | `true` only when served over HTTPS |

Never commit `.env`.

### 4. Enrol users for two-factor authentication
```bash
python -m scripts.create_totp_secrets
```
In your authenticator app choose **Enter a setup key**, use the username as the account name, and paste the `secret` value from that user's line. Keep it time-based. Secrets are saved in `totp_secrets.json`; do not share it.

## 📡 FreeRADIUS setup on pfSense
1. Install **freeradius3** under *System → Package Manager*.
2. *Services → FreeRADIUS → Interfaces*: add an **Authentication** interface on the pfSense IP (or `*`), port `1812`.
3. *NAS / Clients*: add the **application host's IP** with a strong shared secret. Use the same value for `RADIUS_SECRET`.
4. *Users*: create the accounts below and give each a password.
5. Make sure the firewall allows UDP 1812 from the application host.
6. Restart the FreeRADIUS service after changes.

| Department | Usernames |
|---|---|
| Cyber Security | `ahmed`, `adnan`, `usman`, `hamza`, `hassan` |
| Finance | `ali`, `bilal`, `umer`, `saad`, `faizan` |

Create the usernames with the same spelling and case that you will type. To add users, edit `app/users.py`, add them in FreeRADIUS and run step 4 again.

## ▶ Running and signing in
```bash
python run.py
```
| Page | URL | Sign in with |
|---|---|---|
| User portal | http://127.0.0.1:5000/ | FreeRADIUS username and password, then TOTP |
| SOC dashboard | http://127.0.0.1:5000/monitoring/login | SOC account from `.env`, then TOTP |
| Health | http://127.0.0.1:5000/health | No sign-in |

On the first SOC login the page shows a setup key; add it to your authenticator. Stop the server with `Ctrl+C`. Restart it after changing `.env`.

## 🧪 Testing
```bash
python -m tests.evaluate
```
This needs no pfSense because RADIUS is simulated. It checks rejected logins, department isolation, timeout, termination and CSRF protection. Lines beginning with `WEAKNESS` mean a known problem was **reproduced**.

## 🔧 Troubleshooting
Check the log first: `Get-Content ztna_access.log -Tail 20` (Windows) or `tail -n 20 ztna_access.log`.

| Problem | Likely cause and fix |
|---|---|
| Access denied with `RADIUS_ERROR ... Timeout` | pfSense is off or unreachable, the client IP is not listed, or the secret differs |
| `FileNotFoundError` | `radius_dictionary` is missing from the project root |
| `FreeRADIUS rejected the credentials` | Wrong username or password |
| `TemplateNotFound` | Run from the project root; check `app/templates/` |
| `Missing environment variable` | Complete `.env` |
| `No module named 'app'` or `'tests'` | Run commands from the project folder |
| TOTP code rejected | Set the phone and computer clocks to automatic |
| RADIUS shows "Available" but logins fail | That indicator is a fixed value, not a live check |

`ping` can fail because of firewall rules, so also check the FreeRADIUS log on pfSense.

## 📂 Project structure
```text
quest-ztna/
├── app/
│   ├── __init__.py      # application factory
│   ├── config.py        # settings from .env
│   ├── users.py         # users and departments
│   ├── routes/          # web endpoints
│   ├── services/        # RADIUS, TOTP, sessions, events, SOC
│   └── templates/       # pages
├── scripts/             # TOTP enrolment
├── tests/evaluate.py    # security tests
├── radius_dictionary
├── requirements.txt
├── .env.example
└── run.py
```

## 🔒 Security and limitations
**Not ready for production.**
- No rate limit on user TOTP attempts.
- A copied session cookie stays valid after logout until it expires.
- Only the most recent session can be terminated.
- RADIUS requests lack Message-Authenticator (see CVE-2024-3596, BlastRADIUS).
- No HTTPS by default, and the Flask development server is used.
- Events and revocations are lost on restart.
- `X-Forwarded-For` is trusted, and user login and logout lack CSRF tokens.

## Authors
- **Muhammad Ameen Rajper** (Information Technology), [GitHub](https://github.com/Muhammad-Ameen86)
- **Zehra Batool** (Cyber Security), [GitHub](https://github.com/zehra218)

QUEST Nawabshah

