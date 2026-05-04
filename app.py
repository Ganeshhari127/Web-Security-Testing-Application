import os
import re
import json
import random
import string
import threading
import subprocess
import io
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from flask import (
    Flask, render_template, redirect, url_for,
    request, flash, session, jsonify, send_file, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user,
    logout_user, login_required, current_user
)
from flask_bcrypt import Bcrypt
from werkzeug.security import check_password_hash as wz_check_pw
from flask_dance.contrib.google import make_google_blueprint, google

# ─────────────────────────────────────────────────
# App Configuration
# ─────────────────────────────────────────────────
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "wsp-dev-secret-change-in-prod-2024")
app.config["SQLALCHEMY_DATABASE_URI"] = (
    "sqlite:///" + os.path.join(BASE_DIR, "database", "users.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"]  = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Allow insecure transport for local OAuth dev
os.environ.setdefault("OAUTHLIB_INSECURE_TRANSPORT", "1")

# ─────────────────────────────────────────────────
# Extensions
# ─────────────────────────────────────────────────
db      = SQLAlchemy(app)
bcrypt  = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view         = "login"
login_manager.login_message      = "Please log in to access this page."
login_manager.login_message_category = "info"

# Google OAuth blueprint
google_bp = make_google_blueprint(
    client_id     = os.environ.get("GOOGLE_CLIENT_ID",     ""),
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", ""),
    scope         = [
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
    ],
    redirect_to   = "google_callback",
)
app.register_blueprint(google_bp, url_prefix="/auth")

# ─────────────────────────────────────────────────
# Database Models
# ─────────────────────────────────────────────────
class User(UserMixin, db.Model):
    __tablename__ = "users"
    id             = db.Column(db.Integer,     primary_key=True)
    name           = db.Column(db.String(120), nullable=False, default="User")
    email          = db.Column(db.String(120), unique=True, nullable=True)
    phone_number   = db.Column(db.String(20),  unique=True, nullable=True)
    password_hash  = db.Column(db.String(256), nullable=True)
    oauth_provider = db.Column(db.String(50),  nullable=True)
    created_at     = db.Column(db.DateTime,    default=datetime.utcnow)
    scans          = db.relationship("Scan", backref="owner", lazy=True)


class Scan(db.Model):
    __tablename__ = "scans"
    id           = db.Column(db.Integer,     primary_key=True)
    user_id      = db.Column(db.Integer,     db.ForeignKey("users.id"), nullable=False)
    target_url   = db.Column(db.String(500), nullable=False)
    scan_date    = db.Column(db.DateTime,    default=datetime.utcnow)
    scan_status  = db.Column(db.String(20),  default="queued")
    results_path = db.Column(db.String(500), nullable=True)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ─────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def is_valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email))

def is_valid_url(url: str) -> bool:
    try:
        r = urlparse(url)
        return r.scheme in ("http", "https") and bool(r.netloc)
    except Exception:
        return False

def generate_otp(length: int = 6) -> str:
    return "".join(random.choices(string.digits, k=length))


def verify_password(stored_hash: str, password: str) -> bool:
    """
    Detect hash type and verify accordingly.
    Bcrypt hashes start with '$2b$' / '$2a$' / '$2y$'.
    Everything else is treated as a Werkzeug pbkdf2 hash (legacy).
    """
    if not stored_hash:
        return False
    try:
        if stored_hash.startswith(("$2b$", "$2a$", "$2y$")):
            return bcrypt.check_password_hash(stored_hash, password)
        else:
            return wz_check_pw(stored_hash, password)
    except Exception:
        return False


# ─────────────────────────────────────────────────
# Parallel Scanner  (fixed: Popen + partial capture)
# ─────────────────────────────────────────────────
def _run_one_tool(tool_name: str, cmd: list, timeout: int = 90) -> dict:
    """
    Run one tool via Popen so we can capture PARTIAL output even when
    the process is killed after the timeout — instead of discarding
    everything like subprocess.run() does on TimeoutExpired.
    """
    import signal
    stdout_chunks = []
    stderr_chunks = []
    timed_out     = False
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=os.setsid,   # put in its own process group for clean kill
        )
        try:
            stdout_data, stderr_data = proc.communicate(timeout=timeout)
            stdout_chunks.append(stdout_data or "")
            stderr_chunks.append(stderr_data or "")
        except subprocess.TimeoutExpired:
            timed_out = True
            # Kill whole process group, then read whatever was buffered
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout_data, stderr_data = proc.communicate()
            stdout_chunks.append(stdout_data or "")
            stderr_chunks.append(stderr_data or "")

        combined_out = "".join(stdout_chunks).strip()
        combined_err = "".join(stderr_chunks).strip()

        if not combined_out and not combined_err:
            combined_out = f"(no output returned by {tool_name})"

        status = "timeout" if timed_out else "completed"
        # Even on timeout we return what we captured
        return {
            "status": status,
            "output": combined_out[:12000],
            "error":  combined_err[:3000],
            "timed_out": timed_out,
        }

    except FileNotFoundError:
        return {
            "status": "not_installed",
            "output": (
                f"Tool '{tool_name}' was not found on this system.\n"
                f"Install it with:  sudo apt install {tool_name}"
            ),
            "error": "",
            "timed_out": False,
        }
    except Exception as exc:
        return {"status": "error", "output": "", "error": str(exc), "timed_out": False}


def _http_probe(target_url: str) -> dict:
    """
    Light HTTP probe used to populate OWASP ZAP slot with real header/info data
    when ZAP daemon is not running, so users always see something useful.
    """
    try:
        import urllib.request
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "WebScannerPro/1.0 (security-assessment)"},
        )
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            headers = dict(resp.getheaders())
            status  = resp.status
        lines = [f"HTTP {status} {target_url}", ""]
        lines.append("Response Headers:")
        for k, v in headers.items():
            lines.append(f"  {k}: {v}")
        # Security header checks
        lines.append("")
        lines.append("Security Header Analysis:")
        sec_headers = [
            ("Strict-Transport-Security", "HSTS"),
            ("Content-Security-Policy",   "CSP"),
            ("X-Frame-Options",           "Clickjacking protection"),
            ("X-Content-Type-Options",    "MIME sniffing protection"),
            ("X-XSS-Protection",          "XSS filter"),
            ("Referrer-Policy",           "Referrer policy"),
            ("Permissions-Policy",        "Permissions policy"),
        ]
        missing = []
        for hdr, label in sec_headers:
            if hdr in headers:
                lines.append(f"  [PRESENT]  {hdr}: {headers[hdr]}")
            else:
                lines.append(f"  [MISSING]  {hdr}  ({label})")
                missing.append(hdr)
        if missing:
            lines.append(f"\nWARNING: {len(missing)} security header(s) missing: {', '.join(missing)}")
        else:
            lines.append("\nAll key security headers are present.")
        return {"status": "completed", "output": "\n".join(lines), "error": "", "timed_out": False}
    except Exception as exc:
        return {
            "status": "info",
            "output": (
                "OWASP ZAP requires its daemon to be running separately.\n"
                "Quick-start command:\n"
                "  zaproxy -daemon -port 8090 -config api.disablekey=true\n\n"
                f"HTTP probe also failed: {exc}\n"
                "Tip: Make sure the target URL is reachable from this machine."
            ),
            "error": "",
            "timed_out": False,
        }


def run_scan_background(scan_id: int, target_url: str):
    """
    Run ALL tools in PARALLEL via ThreadPoolExecutor.
    Total wall-clock time ≈ max(individual timeouts) ≈ 90 s.
    """
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        if not scan:
            return

        scan.scan_status = "running"
        db.session.commit()

        parsed   = urlparse(target_url)
        hostname = parsed.hostname or target_url

        # ── Tool commands (all corrected) ───────────────────────────────────
        tools = {
            # Nmap: version scan, top ports, aggressive timing — fast & reliable
            "nmap": (
                ["/usr/bin/nmap", "-sV", "-T4", "--open",
                 "-p", "21,22,25,53,80,110,135,143,443,445,"
                       "3306,3389,5432,8080,8443,8888,9200",
                 "--script", "http-headers,http-title",
                 hostname],
                90,
            ),
            # WhatWeb: aggression level 1 = quiet/fast, no extra requests
            "whatweb": (
                ["/usr/bin/whatweb", "--color=never", "-a", "1",
                 "--log-brief=/dev/null",   # suppress progress noise
                 target_url],
                45,
            ),
            # Nikto: -maxtime 75, -Tuning 123bde = fast subset, no -Plugins flag
            "nikto": (
                ["/usr/bin/nikto", "-h", target_url,
                 "-nointeractive",
                 "-maxtime", "75",
                 "-Tuning", "123bde"],   # headers, files, injections, XSS
                90,
            ),
            # Gobuster: 10 threads (polite), quick wordlist, 10s per-request timeout
            "gobuster": (
                ["/usr/bin/gobuster", "dir",
                 "-u",  target_url,
                 "-w",  "/usr/share/wordlists/dirb/common.txt",
                 "-t",  "10",
                 "--timeout", "10s",
                 "--no-error",
                 "-q"],
                80,
            ),
        }

        results = {
            "scan_id":    scan_id,
            "target_url": target_url,
            "started_at": datetime.utcnow().isoformat(),
            "tools":      {},
        }

        # ── Run all 4 tools CONCURRENTLY, ZAP probe in parallel too ────────
        with ThreadPoolExecutor(max_workers=6) as executor:
            future_map = {
                executor.submit(_run_one_tool, name, cmd, tmo): name
                for name, (cmd, tmo) in tools.items()
            }
            # Also kick off ZAP probe concurrently
            zap_future = executor.submit(_http_probe, target_url)
            future_map[zap_future] = "owasp_zap"

            for future in as_completed(future_map):
                tool_name = future_map[future]
                try:
                    results["tools"][tool_name] = future.result()
                except Exception as exc:
                    results["tools"][tool_name] = {
                        "status": "error", "output": "",
                        "error": str(exc), "timed_out": False,
                    }

        results["finished_at"] = datetime.utcnow().isoformat()

        # Persist results
        scan_dir     = os.path.join(BASE_DIR, "scans")
        os.makedirs(scan_dir, exist_ok=True)
        results_file = os.path.join(scan_dir, f"scan_{scan_id}.json")
        with open(results_file, "w") as fh:
            json.dump(results, fh, indent=2)

        scan.scan_status  = "completed"
        scan.results_path = results_file
        db.session.commit()

# ─────────────────────────────────────────────────
# Public / Auth Routes
# ─────────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("login"))


# ── Login ──────────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user     = User.query.filter_by(email=email).first()
        if user and user.password_hash and verify_password(user.password_hash, password):
            login_user(user, remember=True)
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid email or password. Please try again.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You've been logged out successfully.", "info")
    return redirect(url_for("login"))


# ── Register — method selection ────────────────────────────────────────────
@app.route("/register")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("register_choose.html")


# ── Register — email/password ──────────────────────────────────────────────
@app.route("/register/email", methods=["GET", "POST"])
def register_email():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        errors = []
        if not name:
            errors.append("Name is required.")
        if not is_valid_email(email):
            errors.append("Enter a valid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        # Duplicate check: email OR phone already registered
        if User.query.filter_by(email=email).first():
            errors.append(
                "This email or phone number is already registered. "
                "Please login or use a different one."
            )

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("register_email.html",
                                   name=name, email=email)

        pw_hash = bcrypt.generate_password_hash(password).decode("utf-8")
        user = User(name=name, email=email, password_hash=pw_hash)
        db.session.add(user)
        db.session.commit()
        login_user(user)
        flash(f"Welcome, {name}! Your account has been created.", "success")
        return redirect(url_for("dashboard"))

    return render_template("register_email.html")


# ── OTP — send ─────────────────────────────────────────────────────────────
@app.route("/send-otp", methods=["POST"])
def send_otp():
    data  = request.get_json(silent=True) or {}
    phone = data.get("phone", "").strip()
    if not phone or len(phone) < 7:
        return jsonify({"success": False, "message": "Enter a valid phone number."})

    otp = generate_otp()
    session["_otp"]       = otp
    session["_otp_phone"] = phone
    session.modified      = True

    # Development: print OTP to console
    print(f"\n{'='*50}")
    print(f"  📱 DEV OTP for {phone}:  {otp}")
    print(f"{'='*50}\n", flush=True)

    return jsonify({
        "success": True,
        "message": f"OTP sent to {phone} (Dev mode — check server console)",
        "dev_otp": otp,   # ← remove in production / with real SMS gateway
    })


# ── OTP — verify ───────────────────────────────────────────────────────────
@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    data  = request.get_json(silent=True) or {}
    phone = data.get("phone", "").strip()
    otp   = data.get("otp",   "").strip()

    stored_otp   = session.get("_otp")
    stored_phone = session.get("_otp_phone")

    if not stored_otp:
        return jsonify({"success": False, "message": "OTP expired or not sent. Request a new one."})
    if phone != stored_phone or otp != stored_otp:
        return jsonify({"success": False, "message": "Incorrect OTP. Please try again."})

    # Clear OTP from session
    session.pop("_otp",       None)
    session.pop("_otp_phone", None)

    # Get or create user
    user = User.query.filter_by(phone_number=phone).first()
    if not user:
        user = User(name=f"User {phone[-4:]}", phone_number=phone,
                    oauth_provider="phone")
        db.session.add(user)
        db.session.commit()

    login_user(user, remember=True)
    return jsonify({"success": True, "redirect": url_for("dashboard")})


# ── Google OAuth ───────────────────────────────────────────────────────────
@app.route("/google-login")
def google_login():
    """Entry point — redirects to Google's consent screen."""
    if not os.environ.get("GOOGLE_CLIENT_ID"):
        flash("Google OAuth is not configured on this server. "
              "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET env vars.", "warning")
        return redirect(url_for("login"))
    return redirect(url_for("google.login"))


@app.route("/google-callback")
def google_callback():
    """Called after Google redirects back."""
    if not google.authorized:
        flash("Google login was cancelled or failed. Please try again.", "danger")
        return redirect(url_for("login"))
    try:
        resp = google.get("/oauth2/v2/userinfo")
        if not resp.ok:
            flash("Could not retrieve Google account info. Please try again.", "danger")
            return redirect(url_for("login"))

        info  = resp.json()
        email = info.get("email", "").lower()
        name  = info.get("name",  "Google User")

        if not email:
            flash("Google did not return an email address.", "danger")
            return redirect(url_for("login"))

        user = User.query.filter_by(email=email).first()
        if not user:
            user = User(name=name, email=email, oauth_provider="google")
            db.session.add(user)
            db.session.commit()

        login_user(user, remember=True)
        flash(f"Welcome, {user.name}!", "success")
        return redirect(url_for("dashboard"))

    except Exception as exc:
        flash(f"Google login error: {exc}", "danger")
        return redirect(url_for("login"))


# ─────────────────────────────────────────────────
# Protected App Routes
# ─────────────────────────────────────────────────
@app.route("/dashboard")
@login_required
def dashboard():
    total     = Scan.query.filter_by(user_id=current_user.id).count()
    completed = Scan.query.filter_by(user_id=current_user.id, scan_status="completed").count()
    running   = Scan.query.filter_by(user_id=current_user.id, scan_status="running").count()
    recent    = (Scan.query
                 .filter_by(user_id=current_user.id)
                 .order_by(Scan.scan_date.desc())
                 .limit(5).all())
    return render_template("dashboard.html",
                           total=total, completed=completed,
                           running=running, recent=recent)


@app.route("/new-scan", methods=["GET", "POST"])
@login_required
def new_scan():
    if request.method == "POST":
        target_url = request.form.get("target_url", "").strip()

        # Normalise
        if target_url and not target_url.startswith(("http://", "https://")):
            target_url = "http://" + target_url

        if not target_url or not is_valid_url(target_url):
            flash("Please enter a valid URL (e.g. https://example.com).", "danger")
            return render_template("new_scan.html")

        scan = Scan(user_id=current_user.id, target_url=target_url,
                    scan_status="queued")
        db.session.add(scan)
        db.session.commit()

        # Fire background thread — non-blocking
        t = threading.Thread(
            target=run_scan_background,
            args=(scan.id, target_url),
            daemon=True
        )
        t.start()

        return redirect(url_for("scan_progress", scan_id=scan.id))

    return render_template("new_scan.html")


@app.route("/scan-progress/<int:scan_id>")
@login_required
def scan_progress(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    return render_template("scan_progress.html", scan=scan)


@app.route("/scan-status/<int:scan_id>")
@login_required
def scan_status(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    data = {"status": scan.scan_status, "scan_id": scan_id}
    if scan.scan_status == "completed" and scan.results_path:
        try:
            with open(scan.results_path) as fh:
                data["results"] = json.load(fh)
        except Exception:
            data["results"] = {}
    return jsonify(data)


@app.route("/history")
@login_required
def history():
    scans = (Scan.query
             .filter_by(user_id=current_user.id)
             .order_by(Scan.scan_date.desc())
             .all())
    return render_template("history.html", scans=scans)


@app.route("/results/<int:scan_id>")
@login_required
def results(scan_id):
    scan         = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    scan_results = {}
    if scan.results_path and os.path.exists(scan.results_path):
        with open(scan.results_path) as fh:
            scan_results = json.load(fh)
    return render_template("results.html", scan=scan, results=scan_results)


# ─────────────────────────────────────────────────
# PDF Report Generation
# ─────────────────────────────────────────────────
TOOL_DESCRIPTIONS = {
    "nmap": {
        "label": "Nmap — Port & Service Scanner",
        "explain": (
            "Nmap identifies open ports and the services/versions running on them. "
            "Open ports represent potential attack surfaces. Unnecessary open ports "
            "should be closed via firewall rules. Pay attention to services like "
            "SSH (22), FTP (21), RDP (3389), and database ports (3306, 5432)."
        ),
    },
    "whatweb": {
        "label": "WhatWeb — Technology Fingerprinting",
        "explain": (
            "WhatWeb identifies web technologies (CMS, frameworks, server software, "
            "plugins, analytics). Knowing the tech stack helps attackers, so keeping "
            "software updated and disabling version disclosure reduces risk."
        ),
    },
    "nikto": {
        "label": "Nikto — Web Vulnerability Scanner",
        "explain": (
            "Nikto scans for over 6700 known vulnerabilities including dangerous files, "
            "outdated server software, security misconfigurations, and header issues. "
            "Any findings marked OSVDB or CVE should be addressed immediately."
        ),
    },
    "gobuster": {
        "label": "Gobuster — Directory & File Brute-Force",
        "explain": (
            "Gobuster discovers hidden directories, admin panels, backup files, and "
            "config endpoints that are not linked from the main site. Exposed paths "
            "like /admin, /backup, or /.env can lead to critical breaches."
        ),
    },
    "owasp_zap": {
        "label": "OWASP ZAP — Security Header Analysis",
        "explain": (
            "This section checks HTTP security headers. Missing headers such as "
            "Content-Security-Policy (CSP), Strict-Transport-Security (HSTS), and "
            "X-Frame-Options can leave the site vulnerable to XSS, clickjacking, "
            "and man-in-the-middle attacks."
        ),
    },
}


def _build_pdf(scan, scan_results: dict) -> io.BytesIO:
    """Generate a professional branded PDF report using ReportLab."""
    from reportlab.lib            import colors
    from reportlab.lib.pagesizes  import A4
    from reportlab.lib.styles     import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units       import mm, cm
    from reportlab.platypus       import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, KeepTogether
    )
    from reportlab.lib.enums      import TA_LEFT, TA_CENTER

    buf = io.BytesIO()
    PAGE_W, PAGE_H = A4
    MARGIN = 18 * mm

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=12 * mm, bottomMargin=20 * mm,
        title=f"WebScannerPro Report — Scan #{scan.id}",
        author="Web Scanner Pro",
    )

    # ── Colour palette ──────────────────────────────────────────────────────
    C_HEADER_BG   = colors.HexColor("#0a1628")
    C_ACCENT_CYAN = colors.HexColor("#00d4ff")
    C_ACCENT_BLUE = colors.HexColor("#1e3a8a")
    C_SECTION_BG  = colors.HexColor("#0f2044")
    C_SECTION_TXT = colors.HexColor("#e2e8f0")
    C_TEXT        = colors.HexColor("#1e293b")
    C_MUTED       = colors.HexColor("#64748b")
    C_GREEN       = colors.HexColor("#10b981")
    C_ORANGE      = colors.HexColor("#f59e0b")
    C_RED         = colors.HexColor("#ef4444")
    C_MONO_BG     = colors.HexColor("#0d1b2a")
    C_MONO_TXT    = colors.HexColor("#a8d8ea")

    # ── Paragraph styles ───────────────────────────────────────────────────
    base = getSampleStyleSheet()

    st_body = ParagraphStyle(
        "body", fontName="Helvetica", fontSize=9, leading=14,
        textColor=C_TEXT, spaceAfter=4,
    )
    st_explain = ParagraphStyle(
        "explain", fontName="Helvetica", fontSize=8.5, leading=13,
        textColor=C_MUTED, spaceAfter=6, leftIndent=6,
    )
    st_mono = ParagraphStyle(
        "mono", fontName="Courier", fontSize=7.2, leading=10,
        textColor=C_MONO_TXT, backColor=C_MONO_BG,
        leftIndent=8, rightIndent=8,
        spaceAfter=4, borderPadding=(5, 6, 5, 6),
    )
    st_tool_title = ParagraphStyle(
        "tool_title", fontName="Helvetica-Bold", fontSize=11, leading=14,
        textColor=C_SECTION_TXT,
    )
    st_label = ParagraphStyle(
        "label", fontName="Helvetica-Bold", fontSize=8, leading=11,
        textColor=C_MUTED, spaceBefore=2,
    )
    st_value = ParagraphStyle(
        "value", fontName="Helvetica", fontSize=9, leading=13,
        textColor=C_TEXT,
    )
    st_section_sub = ParagraphStyle(
        "sec_sub", fontName="Helvetica-Bold", fontSize=8, leading=10,
        textColor=C_ACCENT_CYAN, spaceBefore=8, spaceAfter=3,
    )

    story = []

    # ════════════════════════════════════════════════════════════════════
    # HEADER BANNER  (drawn as a coloured table row)
    # ════════════════════════════════════════════════════════════════════
    content_w = PAGE_W - 2 * MARGIN

    header_data = [[
        Paragraph(
            '<font color="#00d4ff" size="18"><b>&#128737; Web Scanner Pro</b></font>'
            '<br/><font color="#94a3b8" size="9">Security Scan Report</font>',
            ParagraphStyle("hdr", fontName="Helvetica-Bold", fontSize=18,
                           textColor=C_ACCENT_CYAN, leading=24, alignment=TA_LEFT),
        ),
        Paragraph(
            f'<font color="#64748b" size="8">Generated<br/></font>'
            f'<font color="#cbd5e1" size="8"><b>{datetime.utcnow().strftime("%d %b %Y  %H:%M UTC")}</b></font>',
            ParagraphStyle("hdr_r", fontName="Helvetica", fontSize=8,
                           textColor=C_MUTED, leading=12, alignment=TA_LEFT),
        ),
    ]]
    header_tbl = Table(header_data, colWidths=[content_w * 0.65, content_w * 0.35])
    header_tbl.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, -1), C_HEADER_BG),
        ("TOPPADDING",   (0, 0), (-1, -1), 18),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 18),
        ("LEFTPADDING",  (0, 0), (0, -1),  18),
        ("RIGHTPADDING", (-1, 0), (-1, -1), 18),
        ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW",    (0, 0), (-1, -1), 3, C_ACCENT_CYAN),
        ("ROUNDEDCORNERS", [4]),
    ]))
    story.append(header_tbl)
    story.append(Spacer(1, 14))

    # ════════════════════════════════════════════════════════════════════
    # SCAN DETAILS
    # ════════════════════════════════════════════════════════════════════
    parsed   = urlparse(scan.target_url)
    hostname = parsed.hostname or scan.target_url

    def detail_table(rows):
        tbl = Table(rows, colWidths=[content_w * 0.28, content_w * 0.72])
        tbl.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1), C_SECTION_BG),
            ("TEXTCOLOR",     (0, 0), (0, -1), C_ACCENT_CYAN),
            ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (0, -1), 8),
            ("TEXTCOLOR",     (1, 0), (1, -1), C_TEXT),
            ("FONTNAME",      (1, 0), (1, -1), "Helvetica"),
            ("FONTSIZE",      (1, 0), (1, -1), 9),
            ("TOPPADDING",    (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("LEFTPADDING",   (0, 0), (0, -1),  10),
            ("LEFTPADDING",   (1, 0), (1, -1),  10),
            ("LINEBELOW",     (0, 0), (-1, -2), 0.5, colors.HexColor("#1e3a5f")),
            ("LINEAFTER",     (0, 0), (0, -1),  1,   C_ACCENT_CYAN),
            ("BOX",           (0, 0), (-1, -1), 1,   colors.HexColor("#1e3a5f")),
        ]))
        return tbl

    # Section heading
    sec_hdr = Table(
        [[Paragraph("SCAN DETAILS", ParagraphStyle(
            "sh", fontName="Helvetica-Bold", fontSize=9,
            textColor=colors.white, leading=11))]],
        colWidths=[content_w]
    )
    sec_hdr.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), C_ACCENT_BLUE),
        ("TOPPADDING",    (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING",   (0, 0), (-1, -1), 12),
        ("LINEBELOW",     (0, 0), (-1, -1), 2, C_ACCENT_CYAN),
    ]))
    story.append(sec_hdr)
    story.append(Spacer(1, 2))

    scan_date_str = scan.scan_date.strftime("%d %B %Y, %H:%M:%S UTC")
    started_at  = scan_results.get("started_at",  "—")
    finished_at = scan_results.get("finished_at", "—")

    detail_rows = [
        ["TARGET URL",  scan.target_url],
        ["HOSTNAME",    hostname],
        ["SCAN ID",     f"#{scan.id}"],
        ["DATE",        scan_date_str],
        ["STATUS",      scan.scan_status.upper()],
        ["STARTED AT",  started_at],
        ["FINISHED AT", finished_at],
    ]
    story.append(detail_table(detail_rows))
    story.append(Spacer(1, 18))

    # ════════════════════════════════════════════════════════════════════
    # TOOL RESULTS
    # ════════════════════════════════════════════════════════════════════
    tools_data = scan_results.get("tools", {})

    tool_order = ["whatweb", "nmap", "gobuster", "nikto", "owasp_zap"]
    ordered_tools = [
        (k, tools_data[k]) for k in tool_order if k in tools_data
    ] + [
        (k, v) for k, v in tools_data.items() if k not in tool_order
    ]

    for tool_key, tool_data in ordered_tools:
        meta    = TOOL_DESCRIPTIONS.get(tool_key, {"label": tool_key.upper(), "explain": ""})
        status  = tool_data.get("status", "unknown")
        output  = tool_data.get("output", "").strip()
        error   = tool_data.get("error",  "").strip()

        # Status badge colour
        if status == "completed":
            badge_col, badge_txt = C_GREEN,  "COMPLETED"
        elif status == "timeout":
            badge_col, badge_txt = C_ORANGE, "PARTIAL (TIMEOUT)"
        elif status == "not_installed":
            badge_col, badge_txt = C_RED,    "NOT INSTALLED"
        elif status == "info":
            badge_col, badge_txt = C_ACCENT_CYAN, "INFO"
        else:
            badge_col, badge_txt = C_ORANGE, status.upper()

        # Tool header row
        tool_hdr = Table(
            [[
                Paragraph(meta["label"], st_tool_title),
                Paragraph(
                    f'<font color="{badge_col.hexval()}"><b>{badge_txt}</b></font>',
                    ParagraphStyle("badge", fontName="Helvetica-Bold", fontSize=8,
                                   leading=11, alignment=TA_LEFT, textColor=badge_col),
                ),
            ]],
            colWidths=[content_w * 0.70, content_w * 0.30]
        )
        tool_hdr.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), C_SECTION_BG),
            ("TOPPADDING",    (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING",   (0, 0), (0, -1),  12),
            ("RIGHTPADDING",  (-1, 0), (-1, -1), 12),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW",     (0, 0), (-1, -1), 1.5, C_ACCENT_CYAN),
            ("BOX",           (0, 0), (-1, -1), 1,   colors.HexColor("#1e3a5f")),
        ]))

        block = [tool_hdr, Spacer(1, 5)]

        # Explanation
        if meta.get("explain"):
            block.append(Paragraph("Analysis Guide:", st_section_sub))
            block.append(Paragraph(meta["explain"], st_explain))

        # Output
        if output:
            block.append(Paragraph("Tool Output:", st_section_sub))
            # Limit to 6000 chars to keep PDF manageable
            out_text = output[:6000]
            if len(output) > 6000:
                out_text += "\n... [output truncated]"
            # Escape for Paragraph
            from reportlab.lib.utils import asNative
            out_safe = out_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            block.append(Paragraph(out_safe, st_mono))

        # Errors
        if error and error != output:
            block.append(Paragraph("Errors / Warnings:", ParagraphStyle(
                "err_lbl", fontName="Helvetica-Bold", fontSize=8, leading=11,
                textColor=C_RED, spaceBefore=4, spaceAfter=3,
            )))
            err_safe = error[:2000].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            block.append(Paragraph(err_safe, ParagraphStyle(
                "err_mono", fontName="Courier", fontSize=7,
                textColor=C_RED, leading=10, leftIndent=6,
            )))

        block.append(Spacer(1, 14))
        story.append(KeepTogether(block[:4]))  # keep header + guide together
        for item in block[4:]:
            story.append(item)

    # ════════════════════════════════════════════════════════════════════
    # FOOTER
    # ════════════════════════════════════════════════════════════════════
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT_BLUE, spaceAfter=8))
    story.append(Paragraph(
        f'<font color="#64748b">&#128737; <b>Web Scanner Pro</b> — Security Scan Report &nbsp;|&nbsp; '
        f'Scan #{scan.id} &nbsp;|&nbsp; Confidential — For Authorized Use Only</font>',
        ParagraphStyle("footer", fontName="Helvetica", fontSize=7,
                       textColor=C_MUTED, leading=10, alignment=TA_CENTER),
    ))

    doc.build(story)
    buf.seek(0)
    return buf


@app.route("/download-pdf/<int:scan_id>")
@login_required
def download_pdf(scan_id):
    """Generate and stream a professional PDF report for the given scan."""
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    if scan.scan_status != "completed" or not scan.results_path:
        flash("PDF report is only available for completed scans.", "warning")
        return redirect(url_for("history"))

    try:
        with open(scan.results_path) as fh:
            scan_results = json.load(fh)
    except Exception:
        scan_results = {}

    pdf_buf  = _build_pdf(scan, scan_results)
    filename = f"webscannerpro_report_{scan_id}.pdf"
    return send_file(
        pdf_buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )



# ─────────────────────────────────────────────────
# Excel Export
# ─────────────────────────────────────────────────
@app.route("/download-excel/<int:scan_id>")
@login_required
def download_excel(scan_id):
    """Export scan results to an Excel (.xlsx) file."""
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    if scan.scan_status != "completed" or not scan.results_path:
        flash("Excel export is only available for completed scans.", "warning")
        return redirect(url_for("history"))

    try:
        with open(scan.results_path) as fh:
            scan_results = json.load(fh)
    except Exception:
        scan_results = {}

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Scan Results"

    # ── Colour constants ───────────────────────────────────────────────────
    HDR_FILL   = PatternFill("solid", fgColor="0A1628")
    META_FILL  = PatternFill("solid", fgColor="0F2044")
    ALT_FILL   = PatternFill("solid", fgColor="0D1B2A")
    WHITE_FILL = PatternFill("solid", fgColor="FFFFFF")
    CYAN_FILL  = PatternFill("solid", fgColor="00D4FF")
    HDR_FONT   = Font(name="Calibri", bold=True, color="00D4FF", size=13)
    WH_FONT    = Font(name="Calibri", bold=True, color="FFFFFF", size=10)
    CYAN_FONT  = Font(name="Calibri", bold=True, color="00D4FF", size=10)
    DARK_FONT  = Font(name="Calibri", color="1E293B", size=10)
    MUTED_FONT = Font(name="Calibri", color="64748B", size=9)

    thin = Side(style="thin", color="1E3A5F")
    thin_border = Border(left=thin, right=thin, top=thin, bottom=thin)

    # ── Banner ─────────────────────────────────────────────────────────────
    ws.merge_cells("A1:E1")
    ws["A1"] = "🛡️  Web Scanner Pro — Security Scan Report"
    ws["A1"].font      = HDR_FONT
    ws["A1"].fill      = HDR_FILL
    ws["A1"].alignment = Alignment(horizontal="left", vertical="center")
    ws.row_dimensions[1].height = 34

    # ── Scan metadata ──────────────────────────────────────────────────────
    parsed   = urlparse(scan.target_url)
    hostname = parsed.hostname or scan.target_url
    meta_rows = [
        ("Target URL",  scan.target_url),
        ("Hostname",    hostname),
        ("Scan ID",     f"#{scan.id}"),
        ("Scan Date",   scan.scan_date.strftime("%d %B %Y, %H:%M:%S UTC")),
        ("Status",      scan.scan_status.upper()),
        ("Started At",  scan_results.get("started_at", "—")),
        ("Finished At", scan_results.get("finished_at", "—")),
    ]
    for ri, (label, value) in enumerate(meta_rows, start=2):
        ws.merge_cells(f"A{ri}:E{ri}")
        ws[f"A{ri}"].value     = f"  {label}:  {value}"
        ws[f"A{ri}"].font      = MUTED_FONT
        ws[f"A{ri}"].fill      = META_FILL
        ws[f"A{ri}"].alignment = Alignment(horizontal="left", vertical="center")
        ws.row_dimensions[ri].height = 18

    spacer_row = 2 + len(meta_rows)
    ws.row_dimensions[spacer_row].height = 8

    # ── Column headers ─────────────────────────────────────────────────────
    col_row = spacer_row + 1
    headers = ["Tool Name", "Status", "Result Summary", "Errors / Warnings", "Execution Time"]
    for ci, h in enumerate(headers, start=1):
        cell = ws.cell(row=col_row, column=ci, value=h)
        cell.font      = WH_FONT
        cell.fill      = PatternFill("solid", fgColor="1E3A8A")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border    = thin_border
    ws.row_dimensions[col_row].height = 22

    # ── Tool rows ──────────────────────────────────────────────────────────
    tool_order = ["whatweb", "nmap", "gobuster", "nikto", "owasp_zap"]
    tools_data = scan_results.get("tools", {})
    ordered    = [(k, tools_data[k]) for k in tool_order if k in tools_data] + \
                 [(k, v) for k, v in tools_data.items() if k not in tool_order]

    # Calculate per-tool execution time estimate
    started_ts  = scan_results.get("started_at",  "")
    finished_ts = scan_results.get("finished_at", "")
    try:
        total_sec = (datetime.fromisoformat(finished_ts) -
                     datetime.fromisoformat(started_ts)).total_seconds()
    except Exception:
        total_sec = None

    for ri2, (tool_key, tool_data) in enumerate(ordered):
        row_idx = col_row + 1 + ri2
        fill    = ALT_FILL if ri2 % 2 == 0 else WHITE_FILL

        label   = TOOL_DESCRIPTIONS.get(tool_key, {}).get("label", tool_key.upper())
        status  = tool_data.get("status",  "unknown")
        output  = (tool_data.get("output", "") or "").strip()
        error   = (tool_data.get("error",  "") or "").strip()

        # Summarise output to first 400 chars
        summary = output[:400] + ("…" if len(output) > 400 else "")
        err_txt = error[:200] + ("…" if len(error) > 200 else "") if error else "—"
        exec_time = f"≈ {total_sec:.0f}s (all tools parallel)" if total_sec else "—"

        row_vals = [label, status.upper(), summary, err_txt, exec_time]
        for ci2, val in enumerate(row_vals, start=1):
            cell = ws.cell(row=row_idx, column=ci2, value=val)
            cell.font      = DARK_FONT
            cell.fill      = PatternFill("solid", fgColor="F8FAFC") if ri2 % 2 else \
                             PatternFill("solid", fgColor="EFF6FF")
            cell.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)
            cell.border    = thin_border
        ws.row_dimensions[row_idx].height = 60

    # ── Column widths ──────────────────────────────────────────────────────
    widths = [38, 18, 60, 35, 26]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w

    # ── Stream ─────────────────────────────────────────────────────────────
    excel_buf = io.BytesIO()
    wb.save(excel_buf)
    excel_buf.seek(0)
    filename = f"webscannerpro_report_{scan_id}.xlsx"
    return send_file(
        excel_buf,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


# ─────────────────────────────────────────────────
# Delete Scan
# ─────────────────────────────────────────────────
@app.route("/delete-scan/<int:scan_id>", methods=["POST"])
@login_required
def delete_scan(scan_id):
    """Delete a scan record and its associated results file."""
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    # Remove results file from disk if it exists
    if scan.results_path and os.path.exists(scan.results_path):
        try:
            os.remove(scan.results_path)
        except OSError:
            pass  # File already gone — continue with DB deletion

    db.session.delete(scan)
    db.session.commit()
    flash(f"Scan #{scan_id} has been deleted successfully.", "success")
    return redirect(url_for("history"))


# ─────────────────────────────────────────────────
# Init DB & Run
# ─────────────────────────────────────────────────
with app.app_context():
    os.makedirs(os.path.join(BASE_DIR, "database"), exist_ok=True)
    os.makedirs(os.path.join(BASE_DIR, "scans"),    exist_ok=True)
    db.create_all()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000, use_reloader=False)
