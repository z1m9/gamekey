import hmac
import os
import secrets
import time
from collections import defaultdict
from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
import gk_core

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("GK_SESSION_SECRET") or secrets.token_hex(32),
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=16 * 1024,
)
gk_core.init_db()
login_failures = defaultdict(list)

def signing_ready():
    try:
        gk_core.signing_key()
        return True
    except (ValueError, RuntimeError, TypeError):
        return False

def payload():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

@app.post("/activate")
def activate():
    d = payload()
    key, device = d.get("key"), d.get("device")
    if not isinstance(key, str) or not isinstance(device, str) or len(key)>100 or len(device)>256:
        return jsonify({"error": "invalid_request"}), 400
    if not signing_ready():
        return jsonify({"error": "service_not_configured"}), 503
    code, body = gk_core.activate(key, device)
    return jsonify(body), code

@app.post("/validate")
def validate():
    d = payload()
    token, device = d.get("token"), d.get("device")
    if not isinstance(token, str) or not isinstance(device, str) or len(token)>8192 or len(device)>256:
        return jsonify({"error": "invalid_request"}), 400
    if not signing_ready():
        return jsonify({"error": "service_not_configured"}), 503
    code, body = gk_core.validate(token, device)
    return jsonify(body), code

@app.get("/")
def home():
    return redirect(url_for("health"))

@app.get("/health")
def health():
    ready = signing_ready()
    if ready:
        try:
            with gk_core.db() as conn:
                conn.execute("SELECT 1")
        except Exception:
            app.logger.error("Database readiness check failed")
            ready = False
    return jsonify({"ok": ready, "product": gk_core.PRODUCT_ID}), 200 if ready else 503

@app.get("/public-key")
def public_key():
    if not signing_ready():
        return jsonify({"error": "service_not_configured"}), 503
    return jsonify({"product": gk_core.PRODUCT_ID, "public_key": gk_core.public_key_b64u(), "encoding": "base64url", "algorithm": "Ed25519"})

def admin_configured():
    return len(os.environ.get("GK_ADMIN_PASSWORD", "")) >= 16 and len(os.environ.get("GK_SESSION_SECRET", "")) >= 32

def csrf():
    return session.setdefault("csrf", secrets.token_urlsafe(32))

def require_csrf():
    if not hmac.compare_digest(csrf(), request.form.get("csrf", "")):
        abort(400)

def require_admin():
    if not admin_configured():
        abort(503)
    if not session.get("admin"):
        abort(403)

@app.after_request
def headers(response):
    if request.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return response

@app.route("/admin/login", methods=["GET", "POST"])
def login():
    if not admin_configured():
        return render_template("admin.html", mode="setup"), 503
    error = None
    if request.method == "POST":
        require_csrf()
        ip = request.remote_addr or "unknown"
        now = time.monotonic()
        login_failures[ip] = [t for t in login_failures[ip] if now-t<300]
        if len(login_failures[ip]) >= 8:
            return render_template("admin.html", mode="login", csrf=csrf(), error="Too many attempts. Try again in five minutes."), 429
        if hmac.compare_digest(request.form.get("password", "").encode(), os.environ["GK_ADMIN_PASSWORD"].encode()):
            login_failures.pop(ip, None)
            session.clear()
            session["admin"] = True
            csrf()
            return redirect(url_for("dashboard"))
        login_failures[ip].append(now)
        error = "Incorrect password."
    return render_template("admin.html", mode="login", csrf=csrf(), error=error)

@app.get("/admin")
def dashboard():
    if not admin_configured():
        return render_template("admin.html", mode="setup"), 503
    if not session.get("admin"):
        return redirect(url_for("login"))
    with gk_core.db() as conn:
        rows = conn.execute("""SELECT k.*, COUNT(b.device) AS used_devices
            FROM keys k LEFT JOIN bindings b ON b.key_id=k.id
            GROUP BY k.id ORDER BY k.id DESC LIMIT 250""").fetchall()
        totals = conn.execute("""SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN enabled=1 AND (expires_at IS NULL OR expires_at>%s) THEN 1 ELSE 0 END),0) AS active
            FROM keys""", (int(time.time()),)).fetchone()
    return render_template("admin.html", mode="dashboard", csrf=csrf(), rows=rows,
                           totals=totals, now=int(time.time()), display_key=gk_core.display_key)

@app.post("/admin/create")
def create_key():
    require_admin()
    require_csrf()
    try:
        days = int(request.form.get("days", ""))
        count = int(request.form.get("count", "1"))
        if days not in (7, 30) or not 1 <= count <= 20: raise ValueError()
    except ValueError:
        abort(400)
    gk_core.generate_keys(count, plan="weekly" if days == 7 else "monthly", days=days)
    return redirect(url_for("dashboard"))

@app.post("/admin/<int:key_id>/toggle")
def toggle(key_id):
    require_admin()
    require_csrf()
    with gk_core.db() as conn:
        conn.execute("UPDATE keys SET enabled=1-enabled WHERE id=%s", (key_id,))
    return redirect(url_for("dashboard"))

@app.post("/admin/logout")
def logout():
    require_admin()
    require_csrf()
    session.clear()
    return redirect(url_for("login"))

@app.template_filter("datefmt")
def datefmt(value):
    return time.strftime("%d %b %Y", time.gmtime(value)) if value is not None else "Never"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
