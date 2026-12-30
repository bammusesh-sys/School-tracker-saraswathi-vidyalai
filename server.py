"""
School Tracker v2 — Modular Flask REST API Server.

Key design principles:
- Strict CSP with NO 'unsafe-inline' and NO external CDN dependencies.
- Live session re-verification against SQLite (`get_user_live`) on every request:
  disabling a user, changing a role, or revoking a class takes effect immediately.
- Zero shared JSON blobs and zero default-allow filters.
- Complete CSRF protection on every mutating route.
"""

import hmac
import logging
import os
import re
import secrets
import time
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory, session

import db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("school_tracker_v2.server")

BASE_DIR = os.path.dirname(__file__)
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")
SETUP_TOKEN_FILE = os.path.join(BASE_DIR, ".setup_token")
BACKUP_FILENAME_RE = re.compile(r"^school_tracker_v2_\d{4}-\d{2}-\d{2}\.db$")


def _load_or_create_secret(env_name: str, file_path: str) -> str:
    env_val = os.environ.get(env_name)
    if env_val:
        return env_val
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            val = f.read().strip()
            if val:
                return val
    val = secrets.token_hex(32)
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(val)
    try:
        os.chmod(file_path, 0o600)
    except OSError:
        pass
    return val


app = Flask(__name__, static_folder="public", static_url_path="")
app.secret_key = _load_or_create_secret("SECRET_KEY", SECRET_FILE)
SETUP_TOKEN = _load_or_create_secret("SETUP_TOKEN", SETUP_TOKEN_FILE)
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
TEACHER_MANAGE_ROSTER = os.environ.get("TEACHER_MANAGE_ROSTER", "0") == "1"
HOST = os.environ.get("HOST", "127.0.0.1")

_secure_cookie = (
    os.environ.get("FORCE_HTTPS", "0") == "1"
    or os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_secure_cookie,
)

db.init_db()


def _client_ip() -> str:
    if TRUST_PROXY:
        fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            return fwd
    return request.remote_addr or "local"


def _is_localhost_client() -> bool:
    return (request.remote_addr or "") in ("127.0.0.1", "::1")


def get_csrf_token() -> str:
    tok = session.get("csrf_token")
    if not tok:
        tok = secrets.token_hex(24)
        session["csrf_token"] = tok
    return tok


def current_user() -> dict | None:
    uid = session.get("user_id")
    if uid is None:
        return None
    u = db.get_user_live(int(uid))
    if not u:
        session.clear()
        return None
    return u


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            return jsonify({"error": "Authentication required"}), 401
        return fn(*args, **kwargs)
    return wrapper


def require_principal(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            return jsonify({"error": "Authentication required"}), 401
        if u["role"] != "principal":
            return jsonify({"error": "Principal role required"}), 403
        return fn(*args, **kwargs)
    return wrapper


def require_csrf(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token", "")
            provided = request.headers.get("X-CSRF-Token", "")
            if not expected or not hmac.compare_digest(expected, provided):
                return jsonify({"error": "Invalid or missing CSRF token"}), 403
        return fn(*args, **kwargs)
    return wrapper


def require_class_access(class_id: str) -> dict | tuple:
    u = current_user()
    if not u:
        return jsonify({"error": "Authentication required"}), 401
    if not db.user_has_class_access(u, class_id):
        return jsonify({"error": "Access denied for this class"}), 403
    return u


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'",
    )
    return resp


@app.route("/")
def index():
    return send_from_directory("public", "index.html")


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "version": "2.11", "has_users": db.user_count() > 0})


# ---------- Authentication ----------
@app.route("/api/auth/me")
def api_auth_me():
    return jsonify({
        "has_users": db.user_count() > 0,
        "is_localhost": _is_localhost_client(),
        "user": current_user(),
        "csrf_token": get_csrf_token(),
    })


@app.route("/api/auth/setup", methods=["POST"])
@require_csrf
def api_auth_setup():
    if db.user_count() > 0:
        return jsonify({"error": "Principal account already exists"}), 400
    body = request.get_json(silent=True) or {}
    provided_token = str(body.get("setup_token") or request.headers.get("X-Setup-Token", ""))
    if not _is_localhost_client() and not hmac.compare_digest(SETUP_TOKEN, provided_token):
        return jsonify({"error": "Initial setup requires localhost or the token from .setup_token"}), 403
    try:
        uid = db.create_user(
            str(body.get("username") or ""),
            str(body.get("display_name") or ""),
            "principal",
            str(body.get("password") or ""),
            actor="setup",
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    session.clear()
    session["user_id"] = uid
    return jsonify({"ok": True, "user": db.get_user_live(uid), "csrf_token": get_csrf_token()})


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    ip = _client_ip()
    now = time.time()
    wait = db.check_login_lockout(ip, username, now)
    if wait > 0:
        return jsonify({"error": f"Too many failed attempts. Try again in {wait}s."}), 429
    user = db.authenticate_user(username, password)
    if not user:
        lock = db.record_login_failure(ip, username, now)
        if lock > 0:
            return jsonify({"error": f"Too many failed attempts. Locked for {lock}s."}), 429
        return jsonify({"error": "Invalid username or password"}), 401
    db.clear_login_failures(ip, username)
    session.clear()
    session["user_id"] = user["id"]
    return jsonify({"ok": True, "user": user, "csrf_token": get_csrf_token()})


@app.route("/api/auth/logout", methods=["POST"])
@require_csrf
def api_auth_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/auth/change-password", methods=["POST"])
@require_auth
@require_csrf
def api_change_password():
    u = current_user()
    body = request.get_json(silent=True) or {}
    err = db.change_password(
        u["id"],
        str(body.get("current_password") or ""),
        str(body.get("new_password") or ""),
        actor=u["username"],
    )
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"ok": True})


# ---------- Principal: Users & Class Assignments ----------
@app.route("/api/users", methods=["GET"])
@require_principal
def api_list_users():
    return jsonify({"users": db.list_users()})


@app.route("/api/users", methods=["POST"])
@require_principal
@require_csrf
def api_create_user():
    u = current_user()
    body = request.get_json(silent=True) or {}
    class_ids = body.get("class_ids") if isinstance(body.get("class_ids"), list) else []
    try:
        uid = db.create_user(
            str(body.get("username") or ""),
            str(body.get("display_name") or ""),
            str(body.get("role") or "teacher"),
            str(body.get("password") or ""),
            class_ids=class_ids,
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "Username already exists or invalid user data"}), 400
    return jsonify({"ok": True, "user": db.get_user_live(uid)}), 201


@app.route("/api/users/<int:user_id>", methods=["PATCH"])
@require_principal
@require_csrf
def api_update_user(user_id: int):
    u = current_user()
    body = request.get_json(silent=True) or {}
    is_active = body.get("is_active") if "is_active" in body else None
    role = body.get("role") if "role" in body else None
    try:
        updated = db.update_user_status_or_role(
            user_id,
            is_active=bool(is_active) if is_active is not None else None,
            role=str(role) if role is not None else None,
            actor=u["username"],
        )
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "user": updated})


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_user(user_id: int):
    u = current_user()
    if u["id"] == user_id:
        return jsonify({"error": "Cannot delete your own active Principal account"}), 400
    try:
        db.delete_user(user_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/users/<int:user_id>/classes", methods=["PUT"])
@require_principal
@require_csrf
def api_assign_classes(user_id: int):
    u = current_user()
    body = request.get_json(silent=True) or {}
    if not isinstance(body.get("class_ids"), list):
        return jsonify({"error": "class_ids must be a list"}), 400
    try:
        assigned = db.assign_teacher_classes(user_id, body["class_ids"], actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "class_ids": assigned})


# ---------- Classes & Students ----------
@app.route("/api/classes", methods=["GET"])
@require_auth
def api_list_classes():
    return jsonify({"classes": db.list_classes_for_user(current_user())})


@app.route("/api/classes", methods=["POST"])
@require_principal
@require_csrf
def api_create_class():
    u = current_user()
    body = request.get_json(silent=True) or {}
    try:
        cls = db.create_class(
            str(body.get("name") or ""),
            str(body.get("grade") or ""),
            str(body.get("section") or ""),
            str(body.get("academic_year") or ""),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "class": cls}), 201


@app.route("/api/classes/<class_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_class(class_id: str):
    try:
        db.delete_class(class_id, actor=current_user()["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/students", methods=["GET"])
def api_list_students(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"students": db.list_students(class_id)})


@app.route("/api/classes/<class_id>/students", methods=["POST"])
@require_principal
@require_csrf
def api_create_student(class_id: str):
    body = request.get_json(silent=True) or {}
    try:
        stu = db.create_student(
            class_id,
            str(body.get("name") or ""),
            str(body.get("roll") or ""),
            str(body.get("parent_phone") or ""),
            str(body.get("birthday") or ""),
            actor=current_user()["username"],
        )
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "student": stu}), 201


@app.route("/api/classes/<class_id>/students/<student_id>", methods=["PATCH"])
@require_csrf
def api_update_student(class_id: str, student_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    is_principal = u["role"] == "principal"
    if not is_principal and not TEACHER_MANAGE_ROSTER:
        return jsonify({"error": "Principal role required to edit student roster"}), 403
    body = request.get_json(silent=True) or {}
    try:
        stu = db.update_student(class_id, student_id, body, allow_transfer=is_principal, actor=u["username"])
    except db.AccessDeniedError as exc:
        return jsonify({"error": str(exc)}), 403
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "student": stu})


@app.route("/api/classes/<class_id>/students/<student_id>/transfers", methods=["GET"])
def api_student_transfers(class_id: str, student_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"student_id": student_id, "transfers": db.list_student_transfers(student_id)})


@app.route("/api/classes/<class_id>/students/<student_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_student(class_id: str, student_id: str):
    try:
        db.delete_student(student_id, actor=current_user()["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# ---------- Attendance (Class-Scoped) ----------
@app.route("/api/classes/<class_id>/attendance", methods=["GET"])
def api_get_attendance(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    date_key = str(request.args.get("date") or db.utc_now()[:10])
    return jsonify({"class_id": class_id, "date": date_key, **db.get_attendance_with_revision(class_id, date_key)})


@app.route("/api/classes/<class_id>/attendance", methods=["PUT"])
@require_csrf
def api_put_attendance(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    date_key = str(body.get("date") or "").strip()
    records = body.get("records")
    if not date_key or not isinstance(records, dict):
        return jsonify({"error": "Expected 'date' and 'records' object"}), 400
    expected_rev = body.get("expected_revision")
    if expected_rev is None:
        return jsonify({"error": "expected_revision is required"}), 400
    try:
        expected_rev = int(expected_rev)
    except (TypeError, ValueError):
        return jsonify({"error": "expected_revision must be an integer"}), 400
    try:
        res = db.save_attendance(class_id, date_key, records, actor=u["username"], expected_revision=expected_rev)
    except db.ConflictError as exc:
        return jsonify({"error": "conflict", "message": str(exc), "current_revision": exc.current_revision}), 409
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, **res})


# ---------- Tests & Scores (Class-Scoped) ----------
@app.route("/api/classes/<class_id>/tests", methods=["GET"])
def api_list_tests(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"tests": db.list_tests(class_id)})


@app.route("/api/classes/<class_id>/tests", methods=["POST"])
@require_csrf
def api_create_test(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        tst = db.create_test(
            class_id,
            str(body.get("name") or ""),
            str(body.get("subject") or ""),
            str(body.get("term") or "Term 1"),
            body.get("max_marks"),
            str(body.get("date") or db.utc_now()[:10]),
            actor=u["username"],
        )
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "test": tst}), 201


@app.route("/api/classes/<class_id>/tests/<test_id>", methods=["PATCH"])
@require_csrf
def api_update_test(class_id: str, test_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        tst = db.update_test(class_id, test_id, body, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "test": tst})


@app.route("/api/classes/<class_id>/tests/<test_id>", methods=["DELETE"])
@require_csrf
def api_delete_test(class_id: str, test_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_test(class_id, test_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/tests/<test_id>/scores", methods=["PUT"])
@require_csrf
def api_put_scores(class_id: str, test_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    scores = body.get("scores")
    if not isinstance(scores, dict):
        return jsonify({"error": "Expected 'scores' object"}), 400
    expected_rev = body.get("expected_revision")
    if expected_rev is None:
        return jsonify({"error": "expected_revision is required"}), 400
    try:
        expected_rev = int(expected_rev)
    except (TypeError, ValueError):
        return jsonify({"error": "expected_revision must be an integer"}), 400
    try:
        res = db.save_test_scores(class_id, test_id, scores, actor=u["username"], expected_revision=expected_rev)
    except db.ConflictError as exc:
        return jsonify({"error": "conflict", "message": str(exc), "current_revision": exc.current_revision}), 409
    except db.AccessDeniedError as exc:
        return jsonify({"error": str(exc)}), 403
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, **res})


# ---------- Homework, Journals & Behaviour (Class-Scoped) ----------
@app.route("/api/classes/<class_id>/homework", methods=["GET"])
def api_list_homework(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"homework": db.list_homework(class_id)})


@app.route("/api/classes/<class_id>/homework", methods=["POST"])
@require_csrf
def api_create_homework(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_homework(
            class_id,
            str(body.get("subject") or ""),
            str(body.get("title") or ""),
            str(body.get("due_date") or ""),
            str(body.get("notes") or ""),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item}), 201


@app.route("/api/classes/<class_id>/homework/<hw_id>", methods=["PATCH"])
@require_csrf
def api_update_homework(class_id: str, hw_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.update_homework(class_id, hw_id, body, actor=u["username"], expected_revision=body.get("expected_revision"))
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item})


@app.route("/api/classes/<class_id>/homework/<hw_id>", methods=["DELETE"])
@require_csrf
def api_delete_homework(class_id: str, hw_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_homework(class_id, hw_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/journals", methods=["GET"])
def api_list_journals(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"journals": db.list_journals(class_id)})


@app.route("/api/classes/<class_id>/journals", methods=["POST"])
@require_csrf
def api_create_journal(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_journal(
            class_id,
            str(body.get("date") or db.utc_now()[:10]),
            str(body.get("summary") or ""),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item}), 201


@app.route("/api/classes/<class_id>/journals/<journal_id>", methods=["PATCH"])
@require_csrf
def api_update_journal(class_id: str, journal_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.update_journal(class_id, journal_id, body, actor=u["username"], expected_revision=body.get("expected_revision"))
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item})


@app.route("/api/classes/<class_id>/journals/<journal_id>", methods=["DELETE"])
@require_csrf
def api_delete_journal(class_id: str, journal_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_journal(class_id, journal_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/behaviour", methods=["GET"])
def api_list_behaviour(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"notes": db.list_behaviour_notes(class_id)})


@app.route("/api/classes/<class_id>/behaviour", methods=["POST"])
@require_csrf
def api_create_behaviour(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_behaviour_note(
            class_id,
            str(body.get("student_id") or ""),
            str(body.get("date") or db.utc_now()[:10]),
            str(body.get("kind") or "info"),
            str(body.get("note") or ""),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item}), 201


@app.route("/api/classes/<class_id>/behaviour/<note_id>", methods=["PATCH"])
@require_csrf
def api_update_behaviour(class_id: str, note_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.update_behaviour_note(class_id, note_id, body, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "item": item})


@app.route("/api/classes/<class_id>/behaviour/<note_id>", methods=["DELETE"])
@require_csrf
def api_delete_behaviour(class_id: str, note_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_behaviour_note(class_id, note_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# ---------- School-Wide Notices (Read-only for teachers; Principal writes) ----------
@app.route("/api/notices", methods=["GET"])
@require_auth
def api_list_notices():
    return jsonify({"notices": db.list_notices()})


@app.route("/api/notices", methods=["POST"])
@require_principal
@require_csrf
def api_create_notice():
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_notice(str(body.get("title") or ""), str(body.get("body") or ""), actor=current_user()["username"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True, "notice": item}), 201


@app.route("/api/notices/<notice_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_notice(notice_id: str):
    try:
        db.delete_notice(notice_id, actor=current_user()["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# ---------- Audit Log & Daily Backups (Principal-only) ----------
@app.route("/api/audit", methods=["GET"])
@require_principal
def api_audit():
    return jsonify({"audit": db.list_audit(100)})


@app.route("/api/backups", methods=["GET"])
@require_principal
def api_list_backups():
    return jsonify({"daily_backups": db.list_daily_backups()})


@app.route("/api/backups/create", methods=["POST"])
@require_principal
@require_csrf
def api_create_backup():
    fn = db.create_daily_backup()
    return jsonify({"ok": True, "filename": fn})


@app.route("/api/backups/<filename>", methods=["GET"])
@require_principal
def api_download_backup(filename: str):
    if not BACKUP_FILENAME_RE.match(filename):
        return jsonify({"error": "Invalid backup filename"}), 400
    full_path = os.path.join(db.BACKUP_DIR, filename)
    ok, digest = db.verify_backup_file(full_path)
    if not ok:
        return jsonify({"error": "Backup file missing or failed SQLite integrity check"}), 500
    resp = send_from_directory(db.BACKUP_DIR, filename, as_attachment=True)
    resp.headers["X-Backup-SHA256"] = digest
    return resp




# =====================================================================
# v2.3 Normalized Domain Endpoints (Timetable, Points, Seating, Leaves, Duty)
# =====================================================================

# --- Timetable ---
@app.route("/api/classes/<class_id>/timetable", methods=["GET"])
def api_list_timetable(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify(db.get_timetable_with_revision(class_id))


@app.route("/api/classes/<class_id>/timetable", methods=["POST"])
@require_csrf
def api_upsert_timetable(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    if "expected_revision" not in body:
        return jsonify({"error": "expected_revision is required"}), 400
    try:
        res = db.upsert_timetable_slot_v25(
            class_id,
            body.get("day_of_week"),
            body.get("period_no"),
            str(body.get("subject") or ""),
            str(body.get("teacher_name") or ""),
            str(body.get("room") or ""),
            actor=u["username"],
            teacher_user_id=body.get("teacher_user_id"),
            expected_revision=body.get("expected_revision"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.ConflictError as exc:
        return jsonify({"error": str(exc), "current_revision": exc.current_revision}), 409
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify(res), 201


@app.route("/api/classes/<class_id>/timetable/<slot_id>", methods=["DELETE"])
@require_csrf
def api_delete_timetable(class_id: str, slot_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_timetable_slot(class_id, slot_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# --- Class Points ---
@app.route("/api/classes/<class_id>/points", methods=["GET"])
def api_list_points(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"points": db.list_class_points(class_id)})


@app.route("/api/classes/<class_id>/points", methods=["POST"])
@require_csrf
def api_create_point(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_class_point(
            class_id,
            str(body.get("student_id") or ""),
            body.get("points"),
            str(body.get("category") or "general"),
            str(body.get("reason") or ""),
            str(body.get("awarded_date") or db.utc_now()[:10]),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"point": item}), 201


@app.route("/api/classes/<class_id>/points/<point_id>", methods=["DELETE"])
@require_csrf
def api_delete_point(class_id: str, point_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_class_point(class_id, point_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# --- Seating Assignments ---
@app.route("/api/classes/<class_id>/seating", methods=["GET"])
def api_list_seating(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify(db.get_seating_with_revision(class_id))


@app.route("/api/classes/<class_id>/seating", methods=["PUT"])
@require_csrf
def api_replace_seating(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    if "expected_revision" not in body:
        return jsonify({"error": "expected_revision is required"}), 400
    try:
        result = db.replace_seating(
            class_id,
            body.get("assignments"),
            actor=u["username"],
            expected_revision=body.get("expected_revision"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.ConflictError as exc:
        return jsonify({"error": str(exc), "current_revision": exc.current_revision}), 409
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify(result)


# --- Leave Requests ---
@app.route("/api/classes/<class_id>/leaves", methods=["GET"])
def api_list_leaves(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"leaves": db.list_leaves(class_id)})


@app.route("/api/classes/<class_id>/leaves", methods=["POST"])
@require_csrf
def api_create_leave(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_leave(
            class_id,
            str(body.get("student_id") or ""),
            str(body.get("start_date") or ""),
            str(body.get("end_date") or ""),
            str(body.get("reason") or ""),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"leave": item}), 201


@app.route("/api/classes/<class_id>/leaves/<leave_id>", methods=["PATCH"])
@require_principal
@require_csrf
def api_update_leave(class_id: str, leave_id: str):
    u = current_user()
    body = request.get_json(silent=True) or {}
    try:
        item = db.update_leave_status(class_id, leave_id, str(body.get("status") or ""), actor=u["username"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"leave": item})


# --- Duty Roster ---
@app.route("/api/duty", methods=["GET"])
@require_auth
def api_list_duty():
    return jsonify({"duties": db.list_duty_roster()})


@app.route("/api/duty", methods=["POST"])
@require_principal
@require_csrf
def api_create_duty():
    u = current_user()
    body = request.get_json(silent=True) or {}
    try:
        item = db.create_duty(
            str(body.get("duty_date") or ""),
            str(body.get("area") or ""),
            str(body.get("assignee") or ""),
            str(body.get("shift") or "morning"),
            actor=u["username"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"duty": item}), 201


@app.route("/api/duty/<duty_id>", methods=["PATCH"])
@require_principal
@require_csrf
def api_update_duty(duty_id: str):
    u = current_user()
    body = request.get_json(silent=True) or {}
    try:
        item = db.update_duty_status(duty_id, str(body.get("status") or ""), actor=u["username"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"duty": item})


@app.route("/api/duty/<duty_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_duty(duty_id: str):
    u = current_user()
    try:
        db.delete_duty(duty_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})




# =====================================================================
# v2.5 Phase 2 Routes: Goals, Calendar, Syllabus, Lessons, Exams, Clubs, Reading
# =====================================================================

@app.route("/api/classes/<class_id>/goals", methods=["GET"])
def api_list_goals(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"goals": db.list_goals(class_id)})


@app.route("/api/classes/<class_id>/goals", methods=["POST"])
@require_csrf
def api_create_goal(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"goal": db.create_goal(class_id, str(b.get("title") or ""), str(b.get("target_date") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/goals/<goal_id>", methods=["PATCH"])
@require_csrf
def api_update_goal(class_id: str, goal_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"goal": db.update_goal_status(class_id, goal_id, str(b.get("status") or ""), actor=u["username"])})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/goals/<goal_id>", methods=["DELETE"])
@require_csrf
def api_delete_goal(class_id: str, goal_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_goal(class_id, goal_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/calendar", methods=["GET"])
@require_auth
def api_list_calendar():
    return jsonify({"events": db.list_calendar_events()})


@app.route("/api/calendar", methods=["POST"])
@require_principal
@require_csrf
def api_create_calendar():
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"event": db.create_calendar_event(str(b.get("event_date") or ""), str(b.get("title") or ""), str(b.get("category") or "event"), str(b.get("notes") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/calendar/<event_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_calendar(event_id: str):
    u = current_user()
    try:
        db.delete_calendar_event(event_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/syllabus", methods=["GET"])
def api_list_syllabus(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"items": db.list_syllabus(class_id)})


@app.route("/api/classes/<class_id>/syllabus", methods=["POST"])
@require_csrf
def api_create_syllabus(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"item": db.create_syllabus_item(class_id, str(b.get("subject") or ""), str(b.get("unit") or ""), str(b.get("topic") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/syllabus/<item_id>", methods=["PATCH"])
@require_csrf
def api_update_syllabus(class_id: str, item_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"item": db.update_syllabus_status(class_id, item_id, str(b.get("status") or ""), actor=u["username"])})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/syllabus/<item_id>", methods=["DELETE"])
@require_csrf
def api_delete_syllabus(class_id: str, item_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_syllabus_item(class_id, item_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/lessons", methods=["GET"])
def api_list_lessons(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"lessons": db.list_lessons(class_id)})


@app.route("/api/classes/<class_id>/lessons", methods=["POST"])
@require_csrf
def api_create_lesson(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"lesson": db.create_lesson(class_id, str(b.get("lesson_date") or ""), str(b.get("subject") or ""), str(b.get("title") or ""), str(b.get("notes") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/lessons/<lesson_id>", methods=["DELETE"])
@require_csrf
def api_delete_lesson(class_id: str, lesson_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_lesson(class_id, lesson_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/exams", methods=["GET"])
def api_list_exams(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"exams": db.list_exams(class_id)})


@app.route("/api/classes/<class_id>/exams", methods=["POST"])
@require_csrf
def api_create_exam(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"exam": db.create_exam(class_id, str(b.get("exam_date") or ""), str(b.get("subject") or ""), str(b.get("title") or ""), b.get("max_marks"), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/exams/<exam_id>", methods=["DELETE"])
@require_csrf
def api_delete_exam(class_id: str, exam_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_exam(class_id, exam_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/clubs", methods=["GET"])
def api_list_clubs(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"members": db.list_clubs(class_id)})


@app.route("/api/classes/<class_id>/clubs", methods=["POST"])
@require_csrf
def api_create_club(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"member": db.create_club_member(class_id, str(b.get("student_id") or ""), str(b.get("club_name") or ""), str(b.get("role") or "member"), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/clubs/<club_id>", methods=["DELETE"])
@require_csrf
def api_delete_club(class_id: str, club_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_club_member(class_id, club_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/classes/<class_id>/reading", methods=["GET"])
def api_list_reading(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    return jsonify({"logs": db.list_reading_logs(class_id)})


@app.route("/api/classes/<class_id>/reading", methods=["POST"])
@require_csrf
def api_create_reading(class_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"log": db.create_reading_log(class_id, str(b.get("student_id") or ""), str(b.get("book_title") or ""), str(b.get("log_date") or ""), b.get("pages", 0), str(b.get("notes") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/classes/<class_id>/reading/<log_id>", methods=["DELETE"])
@require_csrf
def api_delete_reading(class_id: str, log_id: str):
    u = require_class_access(class_id)
    if not isinstance(u, dict):
        return u
    try:
        db.delete_reading_log(class_id, log_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


# =====================================================================
# v2.5 Phase 3 Sensitive Principal-Only Routes (read AND write gated)
# =====================================================================

@app.route("/api/fees", methods=["GET"])
@require_principal
def api_list_fees():
    return jsonify({"fees": db.list_fee_records()})


@app.route("/api/fees", methods=["POST"])
@require_principal
@require_csrf
def api_create_fee():
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"fee": db.create_fee_record(str(b.get("student_id") or ""), str(b.get("term") or ""), b.get("amount_due"), b.get("amount_paid", 0), str(b.get("due_date") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/fees/<fee_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_fee(fee_id: str):
    u = current_user()
    try:
        db.delete_fee_record(fee_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/health-records", methods=["GET"])
@require_principal
def api_list_health_records():
    return jsonify({"records": db.list_health_records()})


@app.route("/api/health-records", methods=["POST"])
@require_principal
@require_csrf
def api_create_health_record():
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"record": db.create_health_record(str(b.get("student_id") or ""), str(b.get("category") or ""), str(b.get("summary") or ""), str(b.get("recorded_date") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/health-records/<record_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_health_record(record_id: str):
    u = current_user()
    try:
        db.delete_health_record(record_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/first-aid", methods=["GET"])
@require_principal
def api_list_first_aid():
    return jsonify({"logs": db.list_first_aid_logs()})


@app.route("/api/first-aid", methods=["POST"])
@require_principal
@require_csrf
def api_create_first_aid():
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"log": db.create_first_aid_log(str(b.get("student_id") or ""), str(b.get("incident_date") or ""), str(b.get("description") or ""), str(b.get("action_taken") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/first-aid/<log_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_first_aid(log_id: str):
    u = current_user()
    try:
        db.delete_first_aid_log(log_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})


@app.route("/api/gate-passes", methods=["GET"])
@require_principal
def api_list_gate_passes():
    return jsonify({"passes": db.list_gate_passes()})


@app.route("/api/gate-passes", methods=["POST"])
@require_principal
@require_csrf
def api_create_gate_pass():
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"pass": db.create_gate_pass(str(b.get("student_id") or ""), str(b.get("pass_date") or ""), str(b.get("out_time") or ""), str(b.get("reason") or ""), actor=u["username"])}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/gate-passes/<pass_id>", methods=["PATCH"])
@require_principal
@require_csrf
def api_update_gate_pass(pass_id: str):
    u = current_user()
    b = request.get_json(silent=True) or {}
    try:
        return jsonify({"pass": db.update_gate_pass_status(pass_id, str(b.get("status") or ""), actor=u["username"])})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/gate-passes/<pass_id>", methods=["DELETE"])
@require_principal
@require_csrf
def api_delete_gate_pass(pass_id: str):
    u = current_user()
    try:
        db.delete_gate_pass(pass_id, actor=u["username"])
    except db.NotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"ok": True})



from routes.v26_bp import build_v26_blueprint  # noqa: E402
app.register_blueprint(build_v26_blueprint(db, require_auth, require_principal, require_csrf, require_class_access, current_user))
from routes.v27_bp import build_v27_blueprint  # noqa: E402
app.register_blueprint(build_v27_blueprint(db, require_auth, require_principal, require_csrf, current_user))
from routes.v28_bp import build_v28_blueprint  # noqa: E402
app.register_blueprint(build_v28_blueprint(db, require_auth, require_principal, require_csrf, current_user))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug_on = os.environ.get("DEBUG", "0") == "1"
    if HOST not in ("127.0.0.1", "localhost", "::1") and debug_on:
        log.warning("DANGER: DEBUG=1 enabled on non-localhost host %s!", HOST)
    log.info("School Tracker v2 running at http://%s:%s", HOST, port)
    if db.user_count() == 0:
        log.info("First-time setup pending. Remote setup token is stored in %s", SETUP_TOKEN_FILE)
    app.run(host=HOST, port=port, debug=debug_on)
