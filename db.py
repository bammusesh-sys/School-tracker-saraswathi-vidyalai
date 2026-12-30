"""
School Tracker v2 — Normalized SQLite Database Layer.

Zero JSON blobs. Every entity lives in its own relational table with strict
FOREIGN KEY (ON DELETE CASCADE), CHECK constraints, and explicit RBAC ownership
via `teacher_classes(user_id, class_id)`.
"""

import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.environ.get("TRACKER_DB_PATH", os.path.join(os.path.dirname(__file__), "school_tracker_v2.db"))
BACKUP_DIR = os.environ.get("TRACKER_BACKUP_DIR", os.path.join(os.path.dirname(__file__), "backups"))
MAX_DAILY_BACKUPS = int(os.environ.get("MAX_DAILY_BACKUPS", "30"))
MAX_AUDIT_ROWS = int(os.environ.get("MAX_AUDIT_ROWS", "5000"))
PHONE_RE = re.compile(r"^[0-9+\-\s()]{0,30}$")
VALID_ATT_STATUSES = {"P", "A", "L"}
VALID_BEH_KINDS = {"positive", "concern", "info"}
PBKDF2_ITERATIONS = int(os.environ.get("PBKDF2_ITERATIONS", "600000"))
BACKOFF_STEPS = (60, 120, 300, 900, 1800)
COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "1234567890",
    "qwerty1234", "admin12345", "school1234", "welcome123", "letmein123",
    "principal1", "teacher123", "changeme12", "iloveyou12", "abc1234567",
}


class AccessDeniedError(Exception):
    pass


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    def __init__(self, message: str, current_revision: int):
        super().__init__(message)
        self.current_revision = current_revision


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


SCHEMA_SQL = [
    """CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('principal', 'teacher')),
        is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_iters INTEGER NOT NULL DEFAULT 600000,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS classes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        grade TEXT DEFAULT '',
        section TEXT DEFAULT '',
        academic_year TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS teacher_classes (
        user_id INTEGER NOT NULL,
        class_id TEXT NOT NULL,
        PRIMARY KEY (user_id, class_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS students (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        roll TEXT DEFAULT '',
        name TEXT NOT NULL,
        parent_phone TEXT DEFAULT '',
        birthday TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS attendance (
        date TEXT NOT NULL,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('P', 'A', 'L')),
        marked_by TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (date, class_id, student_id),
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS tests (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        name TEXT NOT NULL,
        subject TEXT DEFAULT '',
        term TEXT DEFAULT 'Term 1',
        max_marks REAL NOT NULL CHECK (max_marks > 0),
        date TEXT DEFAULT '',
        scores_revision INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS test_scores (
        test_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        marks REAL CHECK (marks IS NULL OR marks >= 0),
        updated_by TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (test_id, student_id),
        FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS homework (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        subject TEXT DEFAULT '',
        title TEXT NOT NULL,
        due_date TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS journals (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        date TEXT NOT NULL,
        summary TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS behaviour_notes (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        date TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('positive', 'concern', 'info')),
        note TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS notices (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        details TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS login_attempts (
        ip TEXT NOT NULL,
        username TEXT NOT NULL,
        fails INTEGER NOT NULL DEFAULT 0,
        strikes INTEGER NOT NULL DEFAULT 0,
        locked_until REAL NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL,
        PRIMARY KEY (ip, username)
    )""",
    """CREATE TABLE IF NOT EXISTS ip_login_attempts (
        ip TEXT PRIMARY KEY,
        fails INTEGER NOT NULL DEFAULT 0,
        locked_until REAL NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_students_class ON students(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_attendance_date ON attendance(date)",
    "CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance(student_id)",
    "CREATE INDEX IF NOT EXISTS idx_tests_class ON tests(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_homework_class ON homework(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_journals_class ON journals(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_behaviour_class ON behaviour_notes(class_id)",
    """CREATE TABLE IF NOT EXISTS attendance_revisions (
        class_id TEXT NOT NULL,
        date TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (class_id, date),
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS student_transfers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id TEXT NOT NULL,
        from_class_id TEXT NOT NULL,
        to_class_id TEXT NOT NULL,
        effective_date TEXT NOT NULL,
        actor TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
        FOREIGN KEY (from_class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (to_class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_teacher_classes_class ON teacher_classes(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_behaviour_student ON behaviour_notes(student_id)",
    "CREATE INDEX IF NOT EXISTS idx_transfers_student ON student_transfers(student_id)",
    """CREATE TABLE IF NOT EXISTS timetable_slots (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        day_of_week INTEGER NOT NULL CHECK(day_of_week BETWEEN 1 AND 7),
        period_no INTEGER NOT NULL CHECK(period_no BETWEEN 1 AND 12),
        subject TEXT NOT NULL,
        teacher_name TEXT NOT NULL DEFAULT '',
        teacher_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        room TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        UNIQUE(class_id, day_of_week, period_no),
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_timetable_class ON timetable_slots(class_id)",
    """CREATE TABLE IF NOT EXISTS class_points (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        points INTEGER NOT NULL CHECK(points BETWEEN -100 AND 100),
        category TEXT NOT NULL DEFAULT 'general',
        reason TEXT NOT NULL DEFAULT '',
        awarded_date TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_points_class ON class_points(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_points_student ON class_points(student_id)",
    """CREATE TABLE IF NOT EXISTS seating_assignments (
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        seat_row INTEGER NOT NULL CHECK(seat_row BETWEEN 1 AND 30),
        seat_col INTEGER NOT NULL CHECK(seat_col BETWEEN 1 AND 30),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (class_id, student_id),
        UNIQUE (class_id, seat_row, seat_col),
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS leave_requests (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_leaves_class ON leave_requests(class_id)",
    "CREATE INDEX IF NOT EXISTS idx_leaves_student ON leave_requests(student_id)",
    """CREATE TABLE IF NOT EXISTS duty_roster (
        id TEXT PRIMARY KEY,
        duty_date TEXT NOT NULL,
        area TEXT NOT NULL,
        assignee TEXT NOT NULL,
        shift TEXT NOT NULL DEFAULT 'morning',
        status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled', 'completed', 'missed')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_duty_date ON duty_roster(duty_date)",
    """CREATE TABLE IF NOT EXISTS seating_revisions (
        class_id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_students_class_roll_unique ON students(class_id, LOWER(TRIM(roll))) WHERE TRIM(roll) != ''",
    """CREATE TABLE IF NOT EXISTS timetable_revisions (
        class_id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    # --- Phase 2: Academics & Student Life ---
    """CREATE TABLE IF NOT EXISTS goals (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        title TEXT NOT NULL,
        target_date TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'completed', 'dropped')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_goals_class ON goals(class_id)",
    """CREATE TABLE IF NOT EXISTS calendar_events (
        id TEXT PRIMARY KEY,
        event_date TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'event',
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_calendar_date ON calendar_events(event_date)",
    """CREATE TABLE IF NOT EXISTS syllabus_items (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        unit TEXT NOT NULL,
        topic TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'in_progress', 'done')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_syllabus_class ON syllabus_items(class_id)",
    """CREATE TABLE IF NOT EXISTS lessons (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        lesson_date TEXT NOT NULL,
        subject TEXT NOT NULL,
        title TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_lessons_class ON lessons(class_id)",
    """CREATE TABLE IF NOT EXISTS exams (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        exam_date TEXT NOT NULL,
        subject TEXT NOT NULL,
        title TEXT NOT NULL,
        max_marks REAL NOT NULL CHECK(max_marks > 0),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_exams_class ON exams(class_id)",
    """CREATE TABLE IF NOT EXISTS clubs (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        club_name TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        UNIQUE(class_id, student_id, club_name),
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_clubs_class ON clubs(class_id)",
    """CREATE TABLE IF NOT EXISTS reading_logs (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL,
        student_id TEXT NOT NULL,
        book_title TEXT NOT NULL,
        log_date TEXT NOT NULL,
        pages INTEGER NOT NULL DEFAULT 0 CHECK(pages >= 0),
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_reading_class ON reading_logs(class_id)",
    # --- Phase 3: Sensitive Principal-Only Tables ---
    """CREATE TABLE IF NOT EXISTS fee_records (
        id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        term TEXT NOT NULL,
        amount_due REAL NOT NULL CHECK(amount_due >= 0),
        amount_paid REAL NOT NULL DEFAULT 0 CHECK(amount_paid >= 0),
        due_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'unpaid' CHECK(status IN ('unpaid', 'partial', 'paid')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_fees_student ON fee_records(student_id)",
    """CREATE TABLE IF NOT EXISTS health_records (
        id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        category TEXT NOT NULL CHECK(category IN ('allergy', 'condition', 'medication', 'checkup')),
        summary TEXT NOT NULL,
        recorded_date TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_health_student ON health_records(student_id)",
    """CREATE TABLE IF NOT EXISTS first_aid_logs (
        id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        incident_date TEXT NOT NULL,
        description TEXT NOT NULL,
        action_taken TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_first_aid_student ON first_aid_logs(student_id)",
    """CREATE TABLE IF NOT EXISTS gate_passes (
        id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        pass_date TEXT NOT NULL,
        out_time TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'issued' CHECK(status IN ('issued', 'returned', 'cancelled')),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_gate_passes_student ON gate_passes(student_id)",
]


def init_db():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            from db_modules import academic as _acad_mod, library as _lib_mod, revisions as _rev_mod, student_ops as _ops_mod
            for stmt in list(SCHEMA_SQL) + list(_rev_mod.SCHEMA_SQL) + list(_lib_mod.SCHEMA_SQL) + list(_ops_mod.SCHEMA_SQL) + list(_acad_mod.SCHEMA_SQL):
                conn.execute(stmt)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(tests)").fetchall()}
            if "scores_revision" not in cols:
                conn.execute("ALTER TABLE tests ADD COLUMN scores_revision INTEGER NOT NULL DEFAULT 0")
            tt_cols = {r["name"] for r in conn.execute("PRAGMA table_info(timetable_slots)").fetchall()}
            if "teacher_user_id" not in tt_cols:
                conn.execute("ALTER TABLE timetable_slots ADD COLUMN teacher_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL")
            lb_cols = {r["name"] for r in conn.execute("PRAGMA table_info(library_books)").fetchall()}
            if "is_archived" not in lb_cols:
                conn.execute("ALTER TABLE library_books ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0, 1))")
            _acad_mod.seed_defaults(conn, utc_now())
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def _clean_text(val: str, max_len: int, field: str, required: bool = False) -> str:
    s = ("" if val is None else str(val)).strip()
    if required and not s:
        raise ValueError(f"{field} is required")
    if len(s) > max_len:
        raise ValueError(f"{field} exceeds maximum length of {max_len} characters")
    return s


def _clean_phone(val: str) -> str:
    s = ("" if val is None else str(val)).strip()
    if not PHONE_RE.match(s):
        raise ValueError("Invalid parent_phone format (digits, +, -, spaces, parentheses; max 30 chars)")
    return s


def _clean_date(val: str, field: str = "Date", required: bool = False) -> str:
    s = ("" if val is None else str(val)).strip()
    if not s:
        if required:
            raise ValueError(f"{field} is required (YYYY-MM-DD)")
        return ""
    try:
        datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        raise ValueError(f"{field} must be a valid ISO date (YYYY-MM-DD)")
    return s


def _audit(conn: sqlite3.Connection, actor: str, action: str, resource: str, details: str = ""):
    conn.execute(
        "INSERT INTO audit_log (actor, action, resource, details, created_at) VALUES (?, ?, ?, ?, ?)",
        (actor, action, resource, details[:400], utc_now()),
    )
    if MAX_AUDIT_ROWS > 0:
        conn.execute(
            "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT ?)",
            (MAX_AUDIT_ROWS,),
        )


def _is_finite_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


# ---------- Rate Limiting ----------
def check_login_lockout(ip: str, username: str, now_ts: float) -> int:
    u = username.strip().lower()
    with get_conn() as conn:
        conn.execute("DELETE FROM login_attempts WHERE updated_at < ?", (now_ts - 86400,))
        conn.execute("DELETE FROM ip_login_attempts WHERE updated_at < ?", (now_ts - 86400,))
        row = conn.execute("SELECT locked_until FROM login_attempts WHERE ip=? AND username=?", (ip, u)).fetchone()
        ip_row = conn.execute("SELECT locked_until FROM ip_login_attempts WHERE ip=?", (ip,)).fetchone()
    locked_until = max(row["locked_until"] if row else 0.0, ip_row["locked_until"] if ip_row else 0.0)
    return int(locked_until - now_ts) + 1 if locked_until > now_ts else 0


def record_login_failure(ip: str, username: str, now_ts: float, max_fails: int = 5, ip_max_fails: int = 20, ip_lock_sec: int = 300) -> int:
    u = username.strip().lower()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT fails, strikes FROM login_attempts WHERE ip=? AND username=?", (ip, u)).fetchone()
        fails = (row["fails"] if row else 0) + 1
        strikes = row["strikes"] if row else 0
        locked_until = 0.0
        applied = 0
        if fails >= max_fails:
            fails = 0
            lock_sec = BACKOFF_STEPS[min(strikes, len(BACKOFF_STEPS) - 1)]
            strikes += 1
            locked_until = now_ts + lock_sec
            applied = lock_sec
        conn.execute(
            """INSERT INTO login_attempts (ip, username, fails, strikes, locked_until, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(ip, username) DO UPDATE SET
                   fails=excluded.fails, strikes=excluded.strikes,
                   locked_until=excluded.locked_until, updated_at=excluded.updated_at""",
            (ip, u, fails, strikes, locked_until, now_ts),
        )
        ip_row = conn.execute("SELECT fails FROM ip_login_attempts WHERE ip=?", (ip,)).fetchone()
        ip_fails = (ip_row["fails"] if ip_row else 0) + 1
        ip_locked = 0.0
        if ip_fails >= ip_max_fails:
            ip_fails = 0
            ip_locked = now_ts + ip_lock_sec
            applied = max(applied, ip_lock_sec)
        conn.execute(
            """INSERT INTO ip_login_attempts (ip, fails, locked_until, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET
                   fails=excluded.fails, locked_until=excluded.locked_until, updated_at=excluded.updated_at""",
            (ip, ip_fails, ip_locked, now_ts),
        )
        conn.execute("COMMIT")
    return applied


def clear_login_failures(ip: str, username: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM login_attempts WHERE ip=? AND username=?", (ip, username.strip().lower()))


# ---------- Password & User Lifecycle ----------
def validate_password_strength(password: str) -> str | None:
    if not isinstance(password, str) or len(password) < 10:
        return "Password must be at least 10 characters long"
    if password.strip().lower() in COMMON_PASSWORDS:
        return "Password is too common; choose a stronger password"
    if not any(c.isupper() for c in password):
        return "Password must include an uppercase letter"
    if not any(c.islower() for c in password):
        return "Password must include a lowercase letter"
    if not any(c.isdigit() for c in password):
        return "Password must include a digit"
    return None


def hash_password(password: str, salt: str | None = None, iterations: int | None = None) -> tuple[str, str, int]:
    iters = iterations if iterations is not None else PBKDF2_ITERATIONS
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters)
    return salt, dk.hex(), iters


def verify_password(password: str, salt: str, expected_hex: str, iterations: int) -> bool:
    _, actual_hex, _ = hash_password(password, salt, iterations)
    return hmac.compare_digest(actual_hex, expected_hex)


def user_count() -> int:
    with get_conn() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def get_teacher_class_ids(user_id: int) -> list[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT class_id FROM teacher_classes WHERE user_id = ? ORDER BY class_id",
            (user_id,),
        ).fetchall()
    return [r["class_id"] for r in rows]


def get_user_live(user_id: int) -> dict | None:
    """Fetch fresh active user record + assigned classes directly from SQLite."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, username, display_name, role, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if not row or not row["is_active"]:
        return None
    u = {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
    }
    u["class_ids"] = get_teacher_class_ids(row["id"]) if row["role"] == "teacher" else []
    return u


def user_has_class_access(user: dict | None, class_id: str) -> bool:
    if not user or not user.get("is_active", True):
        return False
    if user.get("role") == "principal":
        return True
    return str(class_id) in set(get_teacher_class_ids(int(user["id"])))


def create_user(username: str, display_name: str, role: str, password: str, class_ids: list[str] | None = None, actor: str = "system") -> int:
    if role not in ("principal", "teacher"):
        raise ValueError("Role must be 'principal' or 'teacher'")
    u = username.strip().lower()
    if len(u) < 3:
        raise ValueError("Username must be at least 3 characters")
    pw_err = validate_password_strength(password)
    if pw_err:
        raise ValueError(pw_err)
    salt, pw_hash, iters = hash_password(password)
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            if class_ids:
                existing = {r["id"] for r in conn.execute("SELECT id FROM classes").fetchall()}
                missing = sorted(set(str(c).strip() for c in class_ids) - existing)
                if missing:
                    raise ValueError(f"Unknown class IDs: {', '.join(missing)}")
            cur = conn.execute(
                """INSERT INTO users (username, display_name, role, is_active, password_salt, password_hash, password_iters, created_at)
                   VALUES (?, ?, ?, 1, ?, ?, ?, ?)""",
                (u, display_name.strip() or u, role, salt, pw_hash, iters, utc_now()),
            )
            uid = cur.lastrowid
            if role == "teacher" and class_ids:
                conn.executemany(
                    "INSERT OR IGNORE INTO teacher_classes (user_id, class_id) VALUES (?, ?)",
                    [(uid, str(cid).strip()) for cid in sorted(set(class_ids))],
                )
            _audit(conn, actor, "user_created", f"user:{uid}", f"{u} ({role})")
            conn.execute("COMMIT")
            return uid
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def authenticate_user(username: str, password: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            """SELECT id, username, display_name, role, is_active, password_salt, password_hash, password_iters
               FROM users WHERE username = ?""",
            (username.strip().lower(),),
        ).fetchone()
    if not row or not row["is_active"]:
        return None
    if not verify_password(password, row["password_salt"], row["password_hash"], row["password_iters"]):
        return None
    if row["password_iters"] < PBKDF2_ITERATIONS:
        ns, nh, ni = hash_password(password, iterations=PBKDF2_ITERATIONS)
        with get_conn() as conn:
            conn.execute(
                "UPDATE users SET password_salt=?, password_hash=?, password_iters=? WHERE id=?",
                (ns, nh, ni, row["id"]),
            )
    return get_user_live(row["id"])


def change_password(user_id: int, current_password: str, new_password: str, actor: str) -> str | None:
    pw_err = validate_password_strength(new_password)
    if pw_err:
        return pw_err
    with get_conn() as conn:
        row = conn.execute(
            "SELECT password_salt, password_hash, password_iters FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row:
            return "User not found"
        if not verify_password(current_password, row["password_salt"], row["password_hash"], row["password_iters"]):
            return "Current password is incorrect"
        ns, nh, ni = hash_password(new_password)
        conn.execute(
            "UPDATE users SET password_salt=?, password_hash=?, password_iters=? WHERE id=?",
            (ns, nh, ni, user_id),
        )
        _audit(conn, actor, "password_changed", f"user:{user_id}")
    return None


def list_users() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username, display_name, role, is_active, created_at FROM users ORDER BY role DESC, username ASC"
        ).fetchall()
        assigns = conn.execute("SELECT user_id, class_id FROM teacher_classes ORDER BY class_id").fetchall()
    by_user: dict[int, list[str]] = {}
    for a in assigns:
        by_user.setdefault(a["user_id"], []).append(a["class_id"])
    return [{**dict(r), "is_active": bool(r["is_active"]), "class_ids": by_user.get(r["id"], [])} for r in rows]


def update_user_status_or_role(user_id: int, is_active: bool | None = None, role: str | None = None, actor: str = "principal") -> dict:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT id, username, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise NotFoundError("User not found")
            new_role = role if role is not None else row["role"]
            if new_role not in ("principal", "teacher"):
                raise ValueError("Role must be 'principal' or 'teacher'")
            new_active = int(is_active) if is_active is not None else row["is_active"]
            # Protect the last remaining active principal from being demoted or disabled
            if row["role"] == "principal" and row["is_active"] == 1 and (new_role != "principal" or new_active == 0):
                other_principals = conn.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'principal' AND is_active = 1 AND id != ?",
                    (user_id,),
                ).fetchone()[0]
                if other_principals == 0:
                    raise ValueError("Cannot disable or demote the last active principal account")
            conn.execute("UPDATE users SET role=?, is_active=? WHERE id=?", (new_role, new_active, user_id))
            _audit(conn, actor, "user_updated", f"user:{user_id}", f"role={new_role}, is_active={bool(new_active)}")
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    return get_user_live(user_id) or {"id": user_id, "username": row["username"], "role": new_role, "is_active": bool(new_active)}


def delete_user(user_id: int, actor: str = "principal"):
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT username, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise NotFoundError("User not found")
            if row["role"] == "principal" and row["is_active"] == 1:
                other_principals = conn.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'principal' AND is_active = 1 AND id != ?",
                    (user_id,),
                ).fetchone()[0]
                if other_principals == 0:
                    raise ValueError("Cannot delete the last active principal account")
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            _audit(conn, actor, "user_deleted", f"user:{user_id}", row["username"])
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def assign_teacher_classes(user_id: int, class_ids: list[str], actor: str = "principal") -> list[str]:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            urow = conn.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
            if not urow:
                raise NotFoundError("User not found")
            if urow["role"] != "teacher":
                raise ValueError("Class assignments apply only to teacher accounts")
            existing = {r["id"] for r in conn.execute("SELECT id FROM classes").fetchall()}
            requested = sorted({str(cid).strip() for cid in (class_ids or []) if str(cid).strip()})
            missing = sorted(set(requested) - existing)
            if missing:
                raise ValueError(f"Unknown class IDs: {', '.join(missing)}")
            conn.execute("DELETE FROM teacher_classes WHERE user_id = ?", (user_id,))
            if requested:
                conn.executemany(
                    "INSERT INTO teacher_classes (user_id, class_id) VALUES (?, ?)",
                    [(user_id, cid) for cid in requested],
                )
            _audit(conn, actor, "teacher_classes_updated", f"user:{user_id}", f"{requested}")
            conn.execute("COMMIT")
            return requested
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


# ---------- Classes & Students (Principal writes; Teachers scoped reads) ----------
def create_class(name: str, grade: str = "", section: str = "", academic_year: str = "", actor: str = "principal") -> dict:
    nm = name.strip()
    if not nm:
        raise ValueError("Class name is required")
    cid = new_id("cls")
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO classes (id, name, grade, section, academic_year, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (cid, nm, grade.strip(), section.strip(), academic_year.strip(), now),
        )
        _audit(conn, actor, "class_created", f"class:{cid}", nm)
    return {"id": cid, "name": nm, "grade": grade.strip(), "section": section.strip(), "academic_year": academic_year.strip(), "created_at": now}


def list_classes_for_user(user: dict) -> list[dict]:
    with get_conn() as conn:
        if user.get("role") == "principal":
            rows = conn.execute("SELECT * FROM classes ORDER BY name").fetchall()
        else:
            allowed = get_teacher_class_ids(int(user["id"]))
            if not allowed:
                return []
            ph = ",".join("?" for _ in allowed)
            rows = conn.execute(f"SELECT * FROM classes WHERE id IN ({ph}) ORDER BY name", allowed).fetchall()
    return [dict(r) for r in rows]


def delete_class(class_id: str, actor: str = "principal"):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM classes WHERE id = ?", (class_id,))
        if cur.rowcount == 0:
            raise NotFoundError("Class not found")
        _audit(conn, actor, "class_deleted", f"class:{class_id}")


def create_student(class_id: str, name: str, roll: str = "", parent_phone: str = "", birthday: str = "", actor: str = "principal") -> dict:
    nm = _clean_text(name, 120, "Student name", required=True)
    rl = _clean_text(roll, 20, "Roll number")
    ph = _clean_phone(parent_phone)
    bd = _clean_date(birthday, "Birthday", required=False)
    sid = new_id("stu")
    now = utc_now()
    with get_conn() as conn:
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        if rl and conn.execute("SELECT 1 FROM students WHERE class_id = ? AND LOWER(TRIM(roll)) = LOWER(?)", (class_id, rl)).fetchone():
            raise ValueError(f"Roll number '{rl}' already exists in this class")
        conn.execute(
            "INSERT INTO students (id, class_id, roll, name, parent_phone, birthday, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (sid, class_id, rl, nm, ph, bd, now),
        )
        _audit(conn, actor, "student_created", f"student:{sid}", f"{nm} ({class_id})")
    return {"id": sid, "class_id": class_id, "roll": rl, "name": nm, "parent_phone": ph, "birthday": bd, "created_at": now}


def update_student(class_id: str, student_id: str, updates: dict, allow_transfer: bool = False, actor: str = "principal") -> dict:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT * FROM students WHERE id = ? AND class_id = ?", (student_id, class_id)).fetchone()
            if not row:
                raise NotFoundError("Student not found in this class")
            new_name = _clean_text(updates["name"], 120, "Student name", required=True) if "name" in updates else row["name"]
            new_roll = _clean_text(updates["roll"], 20, "Roll number") if "roll" in updates else row["roll"]
            new_phone = _clean_phone(updates["parent_phone"]) if "parent_phone" in updates else row["parent_phone"]
            new_bday = _clean_date(updates["birthday"], "Birthday", required=False) if "birthday" in updates else row["birthday"]
            new_cls = row["class_id"]
            if "class_id" in updates and str(updates["class_id"]).strip() != row["class_id"]:
                if not allow_transfer:
                    raise AccessDeniedError("Only Principal can transfer a student to another class")
                target = str(updates["class_id"]).strip()
                if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (target,)).fetchone():
                    raise NotFoundError("Target class not found")
                new_cls = target
            if new_roll and new_roll.strip() and conn.execute(
                "SELECT 1 FROM students WHERE class_id = ? AND LOWER(TRIM(roll)) = LOWER(?) AND id != ?",
                (new_cls, new_roll.strip(), student_id),
            ).fetchone():
                raise ValueError(f"Roll number '{new_roll.strip()}' already exists in this class")
            conn.execute(
                "UPDATE students SET class_id=?, name=?, roll=?, parent_phone=?, birthday=? WHERE id=?",
                (new_cls, new_name, new_roll, new_phone, new_bday, student_id),
            )
            if new_cls != class_id:
                eff_date = _clean_date(updates.get("effective_date") or utc_now()[:10], "Effective date", required=True)
                conn.execute(
                    """INSERT INTO student_transfers (student_id, from_class_id, to_class_id, effective_date, actor, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (student_id, class_id, new_cls, eff_date, actor, utc_now()),
                )
            detail = f"{new_name}" + (f" transferred {class_id}->{new_cls}" if new_cls != class_id else "")
            _audit(conn, actor, "student_updated", f"student:{student_id}", detail)
            updated = dict(conn.execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone())
            conn.execute("COMMIT")
            return updated
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def list_students(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM students WHERE class_id = ? ORDER BY CAST(roll AS INTEGER), name",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def delete_student(student_id: str, actor: str = "principal"):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM students WHERE id = ?", (student_id,))
        if cur.rowcount == 0:
            raise NotFoundError("Student not found")
        _audit(conn, actor, "student_deleted", f"student:{student_id}")


# ---------- Class-Scoped Attendance ----------
def get_attendance(class_id: str, date_key: str) -> dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT student_id, status FROM attendance WHERE class_id = ? AND date = ?",
            (class_id, date_key),
        ).fetchall()
    return {r["student_id"]: r["status"] for r in rows}


def get_attendance_with_revision(class_id: str, date_key: str) -> dict:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT student_id, status FROM attendance WHERE class_id = ? AND date = ?",
            (class_id, date_key),
        ).fetchall()
        rev = conn.execute(
            "SELECT revision, updated_at FROM attendance_revisions WHERE class_id = ? AND date = ?",
            (class_id, date_key),
        ).fetchone()
    return {
        "records": {r["student_id"]: r["status"] for r in rows},
        "revision": rev["revision"] if rev else 0,
        "updated_at": rev["updated_at"] if rev else None,
    }


def save_attendance(class_id: str, date_key: str, records: dict, actor: str, expected_revision: int) -> dict:
    date_key = _clean_date(date_key, "Attendance date", required=True)
    if expected_revision is None:
        raise ValueError("expected_revision is required")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            rev_row = conn.execute(
                "SELECT revision FROM attendance_revisions WHERE class_id = ? AND date = ?",
                (class_id, date_key),
            ).fetchone()
            cur_rev = rev_row["revision"] if rev_row else 0
            if expected_revision is not None and int(expected_revision) != cur_rev:
                raise ConflictError(
                    f"Attendance for {date_key} was updated by another user (revision {cur_rev})",
                    cur_rev,
                )
            valid_students = {
                r["id"] for r in conn.execute("SELECT id FROM students WHERE class_id = ?", (class_id,)).fetchall()
            }
            saved = 0
            for sid, status in records.items():
                if sid not in valid_students:
                    raise ValueError(f"Student '{sid}' does not belong to class '{class_id}'")
                if status not in VALID_ATT_STATUSES:
                    raise ValueError(f"Invalid status '{status}' for student '{sid}'; must be P, A, or L")
                conn.execute(
                    """INSERT INTO attendance (date, class_id, student_id, status, marked_by, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(date, class_id, student_id)
                       DO UPDATE SET status=excluded.status, marked_by=excluded.marked_by, updated_at=excluded.updated_at""",
                    (date_key, class_id, sid, status, actor, now),
                )
                saved += 1
            new_rev = cur_rev + 1
            conn.execute(
                """INSERT INTO attendance_revisions (class_id, date, revision, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(class_id, date) DO UPDATE SET revision=excluded.revision, updated_at=excluded.updated_at""",
                (class_id, date_key, new_rev, now),
            )
            _audit(conn, actor, "attendance_saved", f"class:{class_id}", f"{date_key}: {saved} students (rev {new_rev})")
            conn.execute("COMMIT")
            return {"saved": saved, "revision": new_rev, "updated_at": now}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


# ---------- Class-Scoped Tests & Normalized Scores ----------
def create_test(class_id: str, name: str, subject: str, term: str, max_marks: float, date_key: str, actor: str) -> dict:
    if not name.strip():
        raise ValueError("Test name is required")
    if not _is_finite_num(max_marks) or max_marks <= 0:
        raise ValueError("max_marks must be a positive finite number")
    date_key = _clean_date(date_key, "Test date", required=False)
    tid = new_id("tst")
    now = utc_now()
    with get_conn() as conn:
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            """INSERT INTO tests (id, class_id, name, subject, term, max_marks, date, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (tid, class_id, name.strip(), subject.strip(), term.strip() or "Term 1", float(max_marks), date_key.strip(), actor, now),
        )
        _audit(conn, actor, "test_created", f"test:{tid}", f"{name.strip()} ({class_id})")
    return {"id": tid, "class_id": class_id, "name": name.strip(), "subject": subject.strip(), "term": term.strip() or "Term 1", "max_marks": float(max_marks), "date": date_key.strip(), "scores": {}}


def list_tests(class_id: str) -> list[dict]:
    with get_conn() as conn:
        tests = conn.execute("SELECT * FROM tests WHERE class_id = ? ORDER BY date DESC, created_at DESC", (class_id,)).fetchall()
        scores = conn.execute(
            """SELECT ts.test_id, ts.student_id, ts.marks
               FROM test_scores ts INNER JOIN tests t ON t.id = ts.test_id
               WHERE t.class_id = ?""",
            (class_id,),
        ).fetchall()
    by_test: dict[str, dict[str, float | None]] = {}
    for s in scores:
        by_test.setdefault(s["test_id"], {})[s["student_id"]] = s["marks"]
    return [{**dict(t), "scores": by_test.get(t["id"], {})} for t in tests]


def update_test(class_id: str, test_id: str, updates: dict, actor: str) -> dict:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tests WHERE id = ? AND class_id = ?", (test_id, class_id)).fetchone()
        if not row:
            raise NotFoundError("Test not found in this class")
        name = _clean_text(updates["name"], 120, "Test name", required=True) if "name" in updates else row["name"]
        subject = _clean_text(updates["subject"], 80, "Subject") if "subject" in updates else row["subject"]
        term = _clean_text(updates["term"], 40, "Term") if "term" in updates else row["term"]
        date_k = _clean_date(updates["date"], "Date", required=False) if "date" in updates else row["date"]
        mx = updates.get("max_marks", row["max_marks"])
        if not _is_finite_num(mx) or float(mx) <= 0:
            raise ValueError("max_marks must be a positive finite number")
        conn.execute(
            "UPDATE tests SET name=?, subject=?, term=?, max_marks=?, date=? WHERE id=?",
            (name, subject, term, float(mx), date_k, test_id),
        )
        _audit(conn, actor, "test_updated", f"test:{test_id}", name)
        updated = dict(conn.execute("SELECT * FROM tests WHERE id = ?", (test_id,)).fetchone())
        scores = conn.execute("SELECT student_id, marks FROM test_scores WHERE test_id = ?", (test_id,)).fetchall()
        updated["scores"] = {s["student_id"]: s["marks"] for s in scores}
        return updated


def delete_test(class_id: str, test_id: str, actor: str):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM tests WHERE id = ? AND class_id = ?", (test_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Test not found in this class")
        _audit(conn, actor, "test_deleted", f"test:{test_id}", class_id)


def save_test_scores(class_id: str, test_id: str, scores: dict, actor: str, expected_revision: int) -> dict:
    if expected_revision is None:
        raise ValueError("expected_revision is required")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            trow = conn.execute("SELECT class_id, max_marks, scores_revision FROM tests WHERE id = ?", (test_id,)).fetchone()
            if not trow:
                raise NotFoundError("Test not found")
            if trow["class_id"] != class_id:
                raise AccessDeniedError("Test does not belong to this class")
            cur_rev = trow["scores_revision"] or 0
            if expected_revision is not None and int(expected_revision) != cur_rev:
                raise ConflictError(
                    f"Scores for test '{test_id}' were updated by another user (revision {cur_rev})",
                    cur_rev,
                )
            valid_students = {
                r["id"] for r in conn.execute("SELECT id FROM students WHERE class_id = ?", (class_id,)).fetchall()
            }
            saved = 0
            for sid, marks in scores.items():
                if sid not in valid_students:
                    raise ValueError(f"Student '{sid}' does not belong to class '{class_id}'")
                if marks is None or marks == "":
                    val = None
                elif _is_finite_num(marks) and 0 <= float(marks) <= trow["max_marks"]:
                    val = float(marks)
                else:
                    raise ValueError(f"Score for '{sid}' must be between 0 and {trow['max_marks']}")
                conn.execute(
                    """INSERT INTO test_scores (test_id, student_id, marks, updated_by, updated_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(test_id, student_id)
                       DO UPDATE SET marks=excluded.marks, updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                    (test_id, sid, val, actor, now),
                )
                saved += 1
            new_rev = cur_rev + 1
            conn.execute("UPDATE tests SET scores_revision = ? WHERE id = ?", (new_rev, test_id))
            _audit(conn, actor, "scores_saved", f"test:{test_id}", f"{saved} scores (rev {new_rev})")
            conn.execute("COMMIT")
            return {"saved": saved, "scores_revision": new_rev}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


# ---------- Class-Scoped Homework, Journals & Behaviour ----------
def create_homework(class_id: str, subject: str, title: str, due_date: str, notes: str, actor: str) -> dict:
    title = _clean_text(title, 160, "Homework title", required=True)
    subject = _clean_text(subject, 80, "Subject")
    notes = _clean_text(notes, 2000, "Notes")
    due_date = _clean_date(due_date, "Due date", required=False)
    hid = new_id("hw")
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO homework (id, class_id, subject, title, due_date, notes, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (hid, class_id, subject.strip(), title.strip(), due_date.strip(), notes.strip(), actor, now),
        )
        _audit(conn, actor, "homework_created", f"homework:{hid}", f"{class_id}: {title.strip()}")
    return {"id": hid, "class_id": class_id, "subject": subject.strip(), "title": title.strip(), "due_date": due_date.strip(), "notes": notes.strip(), "created_by": actor, "created_at": now}


def list_student_transfers(student_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM student_transfers WHERE student_id = ? ORDER BY id DESC",
            (student_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def list_homework(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM homework WHERE class_id = ? ORDER BY due_date DESC, created_at DESC", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def update_homework(class_id: str, hw_id: str, updates: dict, actor: str, expected_revision: int | None = None) -> dict:
    from db_modules import revisions as _rev_mod
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM homework WHERE id = ? AND class_id = ?", (hw_id, class_id)).fetchone()
        if not row:
            raise NotFoundError("Homework not found in this class")
        title = _clean_text(updates["title"], 160, "Homework title", required=True) if "title" in updates else row["title"]
        subject = _clean_text(updates["subject"], 80, "Subject") if "subject" in updates else row["subject"]
        due_date = _clean_date(updates["due_date"], "Due date", required=False) if "due_date" in updates else row["due_date"]
        notes = _clean_text(updates["notes"], 2000, "Notes") if "notes" in updates else row["notes"]
        conn.execute(
            "UPDATE homework SET subject=?, title=?, due_date=?, notes=? WHERE id=?",
            (subject, title, due_date, notes, hw_id),
        )
        new_rev = _rev_mod.check_and_bump(conn, "homework", hw_id, expected_revision, utc_now(), actor, ConflictError)
        _audit(conn, actor, "homework_updated", f"homework:{hw_id}", f"{class_id} rev={new_rev}")
        out = dict(conn.execute("SELECT * FROM homework WHERE id = ?", (hw_id,)).fetchone())
        out["revision"] = new_rev
        return out


def delete_homework(class_id: str, hw_id: str, actor: str):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM homework WHERE id = ? AND class_id = ?", (hw_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Homework not found")
        _audit(conn, actor, "homework_deleted", f"homework:{hw_id}", class_id)


def create_journal(class_id: str, date_key: str, summary: str, actor: str) -> dict:
    summary = _clean_text(summary, 2000, "Journal summary", required=True)
    date_key = _clean_date(date_key or utc_now()[:10], "Journal date", required=True)
    jid = new_id("jr")
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO journals (id, class_id, date, summary, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (jid, class_id, date_key.strip() or utc_now()[:10], summary.strip(), actor, now),
        )
        _audit(conn, actor, "journal_created", f"journal:{jid}", class_id)
    return {"id": jid, "class_id": class_id, "date": date_key.strip() or utc_now()[:10], "summary": summary.strip(), "created_by": actor, "created_at": now}


def list_journals(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM journals WHERE class_id = ? ORDER BY date DESC, created_at DESC", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def update_journal(class_id: str, journal_id: str, updates: dict, actor: str, expected_revision: int | None = None) -> dict:
    from db_modules import revisions as _rev_mod
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM journals WHERE id = ? AND class_id = ?", (journal_id, class_id)).fetchone()
        if not row:
            raise NotFoundError("Journal entry not found in this class")
        summary = _clean_text(updates["summary"], 2000, "Journal summary", required=True) if "summary" in updates else row["summary"]
        date_k = _clean_date(updates["date"], "Date", required=False) if "date" in updates else row["date"]
        conn.execute("UPDATE journals SET date=?, summary=? WHERE id=?", (date_k, summary, journal_id))
        new_rev = _rev_mod.check_and_bump(conn, "journal", journal_id, expected_revision, utc_now(), actor, ConflictError)
        _audit(conn, actor, "journal_updated", f"journal:{journal_id}", f"{class_id} rev={new_rev}")
        out = dict(conn.execute("SELECT * FROM journals WHERE id = ?", (journal_id,)).fetchone())
        out["revision"] = new_rev
        return out


def delete_journal(class_id: str, journal_id: str, actor: str):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM journals WHERE id = ? AND class_id = ?", (journal_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Journal entry not found in this class")
        _audit(conn, actor, "journal_deleted", f"journal:{journal_id}", class_id)


def create_behaviour_note(class_id: str, student_id: str, date_key: str, kind: str, note: str, actor: str) -> dict:
    if kind not in VALID_BEH_KINDS:
        raise ValueError("Kind must be positive, concern, or info")
    note = _clean_text(note, 2000, "Note text", required=True)
    date_key = _clean_date(date_key or utc_now()[:10], "Behaviour date", required=True)
    bid = new_id("beh")
    now = utc_now()
    with get_conn() as conn:
        if not conn.execute("SELECT 1 FROM students WHERE id = ? AND class_id = ?", (student_id, class_id)).fetchone():
            raise ValueError("Student does not belong to this class")
        conn.execute(
            """INSERT INTO behaviour_notes (id, class_id, student_id, date, kind, note, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (bid, class_id, student_id, date_key.strip() or utc_now()[:10], kind, note.strip(), actor, now),
        )
        _audit(conn, actor, "behaviour_created", f"behaviour:{bid}", f"{class_id}/{student_id} ({kind})")
    return {"id": bid, "class_id": class_id, "student_id": student_id, "date": date_key.strip() or utc_now()[:10], "kind": kind, "note": note.strip(), "created_by": actor, "created_at": now}


def list_behaviour_notes(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT b.*, s.name AS student_name
               FROM behaviour_notes b INNER JOIN students s ON s.id = b.student_id
               WHERE b.class_id = ? ORDER BY b.date DESC, b.created_at DESC""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def update_behaviour_note(class_id: str, note_id: str, updates: dict, actor: str) -> dict:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM behaviour_notes WHERE id = ? AND class_id = ?", (note_id, class_id)).fetchone()
        if not row:
            raise NotFoundError("Behaviour note not found in this class")
        kind = str(updates.get("kind", row["kind"]))
        if kind not in VALID_BEH_KINDS:
            raise ValueError("Kind must be positive, concern, or info")
        note = _clean_text(updates["note"], 2000, "Note", required=True) if "note" in updates else row["note"]
        date_k = _clean_date(updates["date"], "Date", required=False) if "date" in updates else row["date"]
        conn.execute("UPDATE behaviour_notes SET date=?, kind=?, note=? WHERE id=?", (date_k, kind, note, note_id))
        _audit(conn, actor, "behaviour_updated", f"behaviour:{note_id}", class_id)
        return dict(conn.execute("SELECT * FROM behaviour_notes WHERE id = ?", (note_id,)).fetchone())


def delete_behaviour_note(class_id: str, note_id: str, actor: str):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM behaviour_notes WHERE id = ? AND class_id = ?", (note_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Behaviour note not found in this class")
        _audit(conn, actor, "behaviour_deleted", f"behaviour:{note_id}", class_id)


# ---------- School-Wide Read-Only Notices ----------
def create_notice(title: str, body: str, actor: str) -> dict:
    title = _clean_text(title, 160, "Notice title", required=True)
    body = _clean_text(body, 2000, "Notice body", required=True)
    nid = new_id("ntc")
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO notices (id, title, body, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (nid, title.strip(), body.strip(), actor, now),
        )
        _audit(conn, actor, "notice_created", f"notice:{nid}", title.strip())
    return {"id": nid, "title": title.strip(), "body": body.strip(), "created_by": actor, "created_at": now}


def list_notices() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM notices ORDER BY created_at DESC LIMIT 50").fetchall()
    return [dict(r) for r in rows]


def delete_notice(notice_id: str, actor: str):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM notices WHERE id = ?", (notice_id,))
        if cur.rowcount == 0:
            raise NotFoundError("Notice not found")
        _audit(conn, actor, "notice_deleted", f"notice:{notice_id}")


# ---------- Audit & Daily Online Backups ----------
def list_audit(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def create_daily_backup() -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    day_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    dest_path = os.path.join(BACKUP_DIR, f"school_tracker_v2_{day_str}.db")
    src = sqlite3.connect(DB_PATH, timeout=10)
    dst = sqlite3.connect(dest_path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    files = sorted(f for f in os.listdir(BACKUP_DIR) if f.startswith("school_tracker_v2_") and f.endswith(".db"))
    while len(files) > MAX_DAILY_BACKUPS:
        try:
            os.remove(os.path.join(BACKUP_DIR, files.pop(0)))
        except OSError:
            pass
    return os.path.basename(dest_path)


def list_daily_backups() -> list[dict]:
    if not os.path.isdir(BACKUP_DIR):
        return []
    return [
        {"filename": fn, "bytes": os.path.getsize(os.path.join(BACKUP_DIR, fn))}
        for fn in sorted(os.listdir(BACKUP_DIR), reverse=True)
        if fn.startswith("school_tracker_v2_") and fn.endswith(".db")
    ]


def verify_backup_file(path: str) -> tuple[bool, str]:
    if not os.path.isfile(path):
        return False, ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    digest = h.hexdigest()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        res = conn.execute("PRAGMA quick_check").fetchone()
        ok = bool(res and res[0] == "ok")
    except sqlite3.DatabaseError:
        ok = False
    finally:
        conn.close()
    return ok, digest


# =====================================================================
# v2.3 Normalized Domain Modules (Timetable, Points, Seating, Leaves, Duty)
# =====================================================================

import uuid
from datetime import date as _iso_date

def validate_iso_date(val: object) -> bool:
    if not isinstance(val, str) or len(val) != 10:
        return False
    try:
        return _iso_date.fromisoformat(val).isoformat() == val
    except ValueError:
        return False

def _ensure_student_in_class(conn, class_id: str, student_id: str) -> None:
    row = conn.execute(
        "SELECT class_id FROM students WHERE id = ?",
        (student_id,),
    ).fetchone()
    if not row:
        raise NotFoundError(f"Student '{student_id}' not found")
    if row["class_id"] != class_id:
        raise ValueError(f"Student '{student_id}' does not belong to class '{class_id}'")


# --- Timetable ---
def list_timetable(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT id, class_id, day_of_week, period_no, subject, teacher_name, room, updated_at, updated_by
               FROM timetable_slots WHERE class_id = ?
               ORDER BY day_of_week, period_no""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def upsert_timetable_slot(class_id: str, day_of_week: int, period_no: int, subject: str, teacher_name: str, room: str, actor: str) -> dict:
    if not isinstance(day_of_week, int) or not (1 <= day_of_week <= 7):
        raise ValueError("day_of_week must be an integer 1..7")
    if not isinstance(period_no, int) or not (1 <= period_no <= 12):
        raise ValueError("period_no must be an integer 1..12")
    subj = (subject or "").strip()
    if not subj or len(subj) > 100:
        raise ValueError("subject is required (max 100 chars)")
    tname = (teacher_name or "").strip()[:100]
    rm = (room or "").strip()[:40]
    now = utc_now()
    slot_id = f"{class_id}:d{day_of_week}:p{period_no}"
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            """INSERT INTO timetable_slots (id, class_id, day_of_week, period_no, subject, teacher_name, room, updated_at, updated_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(class_id, day_of_week, period_no) DO UPDATE SET
                   subject = excluded.subject,
                   teacher_name = excluded.teacher_name,
                   room = excluded.room,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by""",
            (slot_id, class_id, day_of_week, period_no, subj, tname, rm, now, actor),
        )
        _audit(conn, actor, "timetable.upsert", slot_id, f"{slot_id} {subj}")
        row = conn.execute(
            "SELECT id, class_id, day_of_week, period_no, subject, teacher_name, room, updated_at, updated_by FROM timetable_slots WHERE class_id=? AND day_of_week=? AND period_no=?",
            (class_id, day_of_week, period_no),
        ).fetchone()
    return dict(row)


def delete_timetable_slot(class_id: str, slot_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("DELETE FROM timetable_slots WHERE id = ? AND class_id = ?", (slot_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Timetable slot not found")
        _audit(conn, actor, "timetable.delete", slot_id, "")


# --- Class Points ---
def list_class_points(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT p.id, p.class_id, p.student_id, s.name AS student_name, p.points, p.category, p.reason, p.awarded_date, p.updated_at, p.updated_by
               FROM class_points p
               JOIN students s ON s.id = p.student_id
               WHERE p.class_id = ?
               ORDER BY p.awarded_date DESC, p.updated_at DESC""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def create_class_point(class_id: str, student_id: str, points: int, category: str, reason: str, awarded_date: str, actor: str) -> dict:
    if not isinstance(points, int) or isinstance(points, bool) or not (-100 <= points <= 100) or points == 0:
        raise ValueError("points must be a non-zero integer between -100 and 100")
    if not validate_iso_date(awarded_date):
        raise ValueError("awarded_date must be a valid YYYY-MM-DD date")
    cat = (category or "general").strip()[:40]
    rsn = (reason or "").strip()[:240]
    pid = "pt_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_student_in_class(conn, class_id, student_id)
        conn.execute(
            """INSERT INTO class_points (id, class_id, student_id, points, category, reason, awarded_date, updated_at, updated_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (pid, class_id, student_id, points, cat, rsn, awarded_date, now, actor),
        )
        _audit(conn, actor, "points.create", pid, f"{pid} {student_id} {points:+d}")
        row = conn.execute(
            """SELECT p.id, p.class_id, p.student_id, s.name AS student_name, p.points, p.category, p.reason, p.awarded_date, p.updated_at, p.updated_by
               FROM class_points p JOIN students s ON s.id = p.student_id WHERE p.id = ?""",
            (pid,),
        ).fetchone()
    return dict(row)


def delete_class_point(class_id: str, point_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("DELETE FROM class_points WHERE id = ? AND class_id = ?", (point_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Point record not found")
        _audit(conn, actor, "points.delete", point_id, "")


# --- Seating Assignments (with optimistic concurrency) ---
def get_seating_with_revision(class_id: str) -> dict:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT sa.class_id, sa.student_id, s.name AS student_name, sa.seat_row, sa.seat_col, sa.updated_at, sa.updated_by
               FROM seating_assignments sa
               JOIN students s ON s.id = sa.student_id
               WHERE sa.class_id = ?
               ORDER BY sa.seat_row, sa.seat_col""",
            (class_id,),
        ).fetchall()
        rev_row = conn.execute(
            "SELECT revision FROM seating_revisions WHERE class_id = ?",
            (class_id,),
        ).fetchone()
    return {
        "assignments": [dict(r) for r in rows],
        "revision": int(rev_row["revision"]) if rev_row else 0,
    }


def list_seating(class_id: str) -> list[dict]:
    return get_seating_with_revision(class_id)["assignments"]


def replace_seating(class_id: str, assignments: list[dict], actor: str, expected_revision: int | None = None) -> dict:
    if expected_revision is None or not isinstance(expected_revision, int) or isinstance(expected_revision, bool) or expected_revision < 0:
        raise ValueError("expected_revision (non-negative integer) is required")
    if not isinstance(assignments, list):
        raise ValueError("assignments must be a list")
    seen_students: set[str] = set()
    seen_seats: set[tuple[int, int]] = set()
    cleaned: list[tuple[str, int, int]] = []
    for item in assignments:
        if not isinstance(item, dict):
            raise ValueError("each assignment must be an object")
        sid = str(item.get("student_id") or "").strip()
        r = item.get("seat_row")
        c = item.get("seat_col")
        if not sid:
            raise ValueError("student_id is required")
        if not isinstance(r, int) or isinstance(r, bool) or not (1 <= r <= 30):
            raise ValueError("seat_row must be an integer 1..30")
        if not isinstance(c, int) or isinstance(c, bool) or not (1 <= c <= 30):
            raise ValueError("seat_col must be an integer 1..30")
        if sid in seen_students:
            raise ValueError(f"Duplicate student_id '{sid}' in seating plan")
        if (r, c) in seen_seats:
            raise ValueError(f"Duplicate seat ({r}, {c}) in seating plan")
        seen_students.add(sid)
        seen_seats.add((r, c))
        cleaned.append((sid, r, c))

    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        rev_row = conn.execute(
            "SELECT revision FROM seating_revisions WHERE class_id = ?",
            (class_id,),
        ).fetchone()
        cur_rev = int(rev_row["revision"]) if rev_row else 0
        if expected_revision != cur_rev:
            raise ConflictError(
                f"Seating plan conflict: expected revision {expected_revision}, current is {cur_rev}",
                cur_rev,
            )
        for sid, _, _ in cleaned:
            _ensure_student_in_class(conn, class_id, sid)
        conn.execute("DELETE FROM seating_assignments WHERE class_id = ?", (class_id,))
        for sid, r, c in cleaned:
            conn.execute(
                """INSERT INTO seating_assignments (class_id, student_id, seat_row, seat_col, updated_at, updated_by)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (class_id, sid, r, c, now, actor),
            )
        new_rev = cur_rev + 1
        conn.execute(
            """INSERT INTO seating_revisions (class_id, revision, updated_at, updated_by)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(class_id) DO UPDATE SET
                   revision = excluded.revision,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by""",
            (class_id, new_rev, now, actor),
        )
        _audit(conn, actor, "seating.replace", class_id, f"count={len(cleaned)} rev={new_rev}")
    return get_seating_with_revision(class_id)


# --- Leave Requests ---
def list_leaves(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT l.id, l.class_id, l.student_id, s.name AS student_name, l.start_date, l.end_date, l.reason, l.status, l.updated_at, l.updated_by
               FROM leave_requests l
               JOIN students s ON s.id = l.student_id
               WHERE l.class_id = ?
               ORDER BY l.start_date DESC, l.updated_at DESC""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def create_leave(class_id: str, student_id: str, start_date: str, end_date: str, reason: str, actor: str) -> dict:
    if not validate_iso_date(start_date) or not validate_iso_date(end_date):
        raise ValueError("start_date and end_date must be valid YYYY-MM-DD dates")
    if end_date < start_date:
        raise ValueError("end_date cannot be before start_date")
    rsn = (reason or "").strip()
    if not rsn or len(rsn) > 300:
        raise ValueError("reason is required (max 300 chars)")
    lid = "lv_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_student_in_class(conn, class_id, student_id)
        conn.execute(
            """INSERT INTO leave_requests (id, class_id, student_id, start_date, end_date, reason, status, updated_at, updated_by)
               VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (lid, class_id, student_id, start_date, end_date, rsn, now, actor),
        )
        _audit(conn, actor, "leave.create", lid, f"{lid} {student_id} {start_date}..{end_date}")
        row = conn.execute(
            """SELECT l.id, l.class_id, l.student_id, s.name AS student_name, l.start_date, l.end_date, l.reason, l.status, l.updated_at, l.updated_by
               FROM leave_requests l JOIN students s ON s.id = l.student_id WHERE l.id = ?""",
            (lid,),
        ).fetchone()
    return dict(row)


def update_leave_status(class_id: str, leave_id: str, status: str, actor: str) -> dict:
    if status not in ("pending", "approved", "rejected"):
        raise ValueError("status must be pending, approved, or rejected")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE leave_requests SET status = ?, updated_at = ?, updated_by = ? WHERE id = ? AND class_id = ?",
            (status, now, actor, leave_id, class_id),
        )
        if cur.rowcount == 0:
            raise NotFoundError("Leave request not found")
        _audit(conn, actor, "leave.status", leave_id, f"{leave_id} -> {status}")
        row = conn.execute(
            """SELECT l.id, l.class_id, l.student_id, s.name AS student_name, l.start_date, l.end_date, l.reason, l.status, l.updated_at, l.updated_by
               FROM leave_requests l JOIN students s ON s.id = l.student_id WHERE l.id = ?""",
            (leave_id,),
        ).fetchone()
    return dict(row)


# --- Duty Roster ---
def list_duty_roster() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT id, duty_date, area, assignee, shift, status, updated_at, updated_by
               FROM duty_roster ORDER BY duty_date DESC, shift, area"""
        ).fetchall()
    return [dict(r) for r in rows]


def create_duty(duty_date: str, area: str, assignee: str, shift: str, actor: str) -> dict:
    if not validate_iso_date(duty_date):
        raise ValueError("duty_date must be a valid YYYY-MM-DD date")
    a = (area or "").strip()
    p = (assignee or "").strip()
    sh = (shift or "morning").strip()[:30]
    if not a or len(a) > 100 or not p or len(p) > 100:
        raise ValueError("area and assignee are required (max 100 chars)")
    did = "dt_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """INSERT INTO duty_roster (id, duty_date, area, assignee, shift, status, updated_at, updated_by)
               VALUES (?, ?, ?, ?, ?, 'scheduled', ?, ?)""",
            (did, duty_date, a, p, sh, now, actor),
        )
        _audit(conn, actor, "duty.create", did, f"{did} {duty_date} {a}")
        row = conn.execute(
            "SELECT id, duty_date, area, assignee, shift, status, updated_at, updated_by FROM duty_roster WHERE id = ?",
            (did,),
        ).fetchone()
    return dict(row)


def update_duty_status(duty_id: str, status: str, actor: str) -> dict:
    if status not in ("scheduled", "completed", "missed"):
        raise ValueError("status must be scheduled, completed, or missed")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE duty_roster SET status = ?, updated_at = ?, updated_by = ? WHERE id = ?",
            (status, now, actor, duty_id),
        )
        if cur.rowcount == 0:
            raise NotFoundError("Duty entry not found")
        _audit(conn, actor, "duty.status", duty_id, f"{duty_id} -> {status}")
        row = conn.execute(
            "SELECT id, duty_date, area, assignee, shift, status, updated_at, updated_by FROM duty_roster WHERE id = ?",
            (duty_id,),
        ).fetchone()
    return dict(row)


def delete_duty(duty_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("DELETE FROM duty_roster WHERE id = ?", (duty_id,))
        if cur.rowcount == 0:
            raise NotFoundError("Duty entry not found")
        _audit(conn, actor, "duty.delete", duty_id, "")


# =====================================================================
# v2.5 Timetable User Binding + Clash Detection + Revision Concurrency
# =====================================================================

def get_timetable_with_revision(class_id: str) -> dict:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT t.id, t.class_id, t.day_of_week, t.period_no, t.subject,
                      t.teacher_name, t.teacher_user_id, u.display_name AS teacher_display_name,
                      t.room, t.updated_at, t.updated_by
               FROM timetable_slots t
               LEFT JOIN users u ON u.id = t.teacher_user_id
               WHERE t.class_id = ?
               ORDER BY t.day_of_week, t.period_no""",
            (class_id,),
        ).fetchall()
        rev_row = conn.execute("SELECT revision FROM timetable_revisions WHERE class_id = ?", (class_id,)).fetchone()
    return {
        "slots": [dict(r) for r in rows],
        "revision": int(rev_row["revision"]) if rev_row else 0,
    }


def upsert_timetable_slot_v25(
    class_id: str,
    day_of_week: int,
    period_no: int,
    subject: str,
    teacher_name: str,
    room: str,
    actor: str,
    teacher_user_id: int | None = None,
    expected_revision: int | None = None,
) -> dict:
    if not isinstance(day_of_week, int) or isinstance(day_of_week, bool) or not (1 <= day_of_week <= 7):
        raise ValueError("day_of_week must be an integer 1..7")
    if not isinstance(period_no, int) or isinstance(period_no, bool) or not (1 <= period_no <= 12):
        raise ValueError("period_no must be an integer 1..12")
    subj = (subject or "").strip()
    if not subj or len(subj) > 100:
        raise ValueError("subject is required (max 100 chars)")
    if teacher_user_id is not None and (not isinstance(teacher_user_id, int) or isinstance(teacher_user_id, bool)):
        raise ValueError("teacher_user_id must be an integer or null")
    if expected_revision is not None and (not isinstance(expected_revision, int) or isinstance(expected_revision, bool) or expected_revision < 0):
        raise ValueError("expected_revision must be a non-negative integer")
    tname = (teacher_name or "").strip()[:100]
    rm = (room or "").strip()[:40]
    now = utc_now()
    slot_id = f"{class_id}:d{day_of_week}:p{period_no}"
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        if expected_revision is not None:
            rev_row = conn.execute("SELECT revision FROM timetable_revisions WHERE class_id = ?", (class_id,)).fetchone()
            cur_rev = int(rev_row["revision"]) if rev_row else 0
            if expected_revision != cur_rev:
                raise ConflictError(f"Timetable conflict: expected {expected_revision}, current is {cur_rev}", cur_rev)
        if teacher_user_id is not None:
            u_row = conn.execute("SELECT display_name, username FROM users WHERE id = ?", (teacher_user_id,)).fetchone()
            if not u_row:
                raise NotFoundError(f"Teacher user {teacher_user_id} not found")
            if not tname:
                tname = u_row["display_name"] or u_row["username"]
            clash = conn.execute(
                """SELECT class_id FROM timetable_slots
                   WHERE teacher_user_id = ? AND day_of_week = ? AND period_no = ? AND class_id != ?""",
                (teacher_user_id, day_of_week, period_no, class_id),
            ).fetchone()
            if clash:
                raise ConflictError(
                    f"Teacher clash: user {teacher_user_id} is already assigned to class '{clash['class_id']}' on day {day_of_week} period {period_no}",
                    expected_revision or 0,
                )
        conn.execute(
            """INSERT INTO timetable_slots (id, class_id, day_of_week, period_no, subject, teacher_name, teacher_user_id, room, updated_at, updated_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(class_id, day_of_week, period_no) DO UPDATE SET
                   subject = excluded.subject,
                   teacher_name = excluded.teacher_name,
                   teacher_user_id = excluded.teacher_user_id,
                   room = excluded.room,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by""",
            (slot_id, class_id, day_of_week, period_no, subj, tname, teacher_user_id, rm, now, actor),
        )
        rev_row = conn.execute("SELECT revision FROM timetable_revisions WHERE class_id = ?", (class_id,)).fetchone()
        new_rev = (int(rev_row["revision"]) if rev_row else 0) + 1
        conn.execute(
            """INSERT INTO timetable_revisions (class_id, revision, updated_at, updated_by) VALUES (?, ?, ?, ?)
               ON CONFLICT(class_id) DO UPDATE SET revision=excluded.revision, updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
            (class_id, new_rev, now, actor),
        )
        _audit(conn, actor, "timetable.upsert", slot_id, f"{subj} user={teacher_user_id} rev={new_rev}")
        row = conn.execute(
            "SELECT id, class_id, day_of_week, period_no, subject, teacher_name, teacher_user_id, room, updated_at, updated_by FROM timetable_slots WHERE id = ?",
            (slot_id,),
        ).fetchone()
    return {"slot": dict(row), "revision": new_rev}


# =====================================================================
# v2.5 Phase 2 Modules: Goals, Calendar, Syllabus, Lessons, Exams, Clubs, Reading
# =====================================================================

def list_goals(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM goals WHERE class_id = ? ORDER BY updated_at DESC", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def create_goal(class_id: str, title: str, target_date: str, actor: str) -> dict:
    ttl = (title or "").strip()
    if not ttl or len(ttl) > 160:
        raise ValueError("title is required (max 160 chars)")
    if target_date and not validate_iso_date(target_date):
        raise ValueError("target_date must be YYYY-MM-DD")
    gid = "gl_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            "INSERT INTO goals (id, class_id, title, target_date, status, updated_at, updated_by) VALUES (?, ?, ?, ?, 'active', ?, ?)",
            (gid, class_id, ttl, target_date or "", now, actor),
        )
        _audit(conn, actor, "goal.create", gid, ttl)
        row = conn.execute("SELECT * FROM goals WHERE id = ?", (gid,)).fetchone()
    return dict(row)


def update_goal_status(class_id: str, goal_id: str, status: str, actor: str) -> dict:
    if status not in ("active", "completed", "dropped"):
        raise ValueError("status must be active, completed, or dropped")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("UPDATE goals SET status=?, updated_at=?, updated_by=? WHERE id=? AND class_id=?", (status, now, actor, goal_id, class_id))
        if cur.rowcount == 0:
            raise NotFoundError("Goal not found")
        _audit(conn, actor, "goal.status", goal_id, status)
        row = conn.execute("SELECT * FROM goals WHERE id = ?", (goal_id,)).fetchone()
    return dict(row)


def delete_goal(class_id: str, goal_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM goals WHERE id=? AND class_id=?", (goal_id, class_id)).rowcount == 0:
            raise NotFoundError("Goal not found")
        _audit(conn, actor, "goal.delete", goal_id, "")


def list_calendar_events() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM calendar_events ORDER BY event_date DESC").fetchall()
    return [dict(r) for r in rows]


def create_calendar_event(event_date: str, title: str, category: str, notes: str, actor: str) -> dict:
    if not validate_iso_date(event_date):
        raise ValueError("event_date must be YYYY-MM-DD")
    ttl = (title or "").strip()
    if not ttl or len(ttl) > 160:
        raise ValueError("title is required (max 160 chars)")
    eid = "ev_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO calendar_events (id, event_date, title, category, notes, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (eid, event_date, ttl, (category or "event").strip()[:40], (notes or "").strip()[:400], now, actor),
        )
        _audit(conn, actor, "calendar.create", eid, ttl)
        row = conn.execute("SELECT * FROM calendar_events WHERE id = ?", (eid,)).fetchone()
    return dict(row)


def delete_calendar_event(event_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM calendar_events WHERE id=?", (event_id,)).rowcount == 0:
            raise NotFoundError("Event not found")
        _audit(conn, actor, "calendar.delete", event_id, "")


def list_syllabus(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM syllabus_items WHERE class_id=? ORDER BY subject, unit, topic", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def create_syllabus_item(class_id: str, subject: str, unit: str, topic: str, actor: str) -> dict:
    s, u, t = (subject or "").strip(), (unit or "").strip(), (topic or "").strip()
    if not s or not u or not t:
        raise ValueError("subject, unit, and topic are required")
    sid = "sy_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id=?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            "INSERT INTO syllabus_items (id, class_id, subject, unit, topic, status, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
            (sid, class_id, s[:80], u[:80], t[:160], now, actor),
        )
        _audit(conn, actor, "syllabus.create", sid, f"{s} / {t}")
        row = conn.execute("SELECT * FROM syllabus_items WHERE id=?", (sid,)).fetchone()
    return dict(row)


def update_syllabus_status(class_id: str, item_id: str, status: str, actor: str) -> dict:
    if status not in ("pending", "in_progress", "done"):
        raise ValueError("status must be pending, in_progress, or done")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("UPDATE syllabus_items SET status=?, updated_at=?, updated_by=? WHERE id=? AND class_id=?", (status, now, actor, item_id, class_id)).rowcount == 0:
            raise NotFoundError("Syllabus item not found")
        _audit(conn, actor, "syllabus.status", item_id, status)
        row = conn.execute("SELECT * FROM syllabus_items WHERE id=?", (item_id,)).fetchone()
    return dict(row)


def delete_syllabus_item(class_id: str, item_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM syllabus_items WHERE id=? AND class_id=?", (item_id, class_id)).rowcount == 0:
            raise NotFoundError("Syllabus item not found")
        _audit(conn, actor, "syllabus.delete", item_id, "")


def list_lessons(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM lessons WHERE class_id=? ORDER BY lesson_date DESC", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def create_lesson(class_id: str, lesson_date: str, subject: str, title: str, notes: str, actor: str) -> dict:
    if not validate_iso_date(lesson_date):
        raise ValueError("lesson_date must be YYYY-MM-DD")
    s, t = (subject or "").strip(), (title or "").strip()
    if not s or not t:
        raise ValueError("subject and title are required")
    lid = "ls_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id=?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            "INSERT INTO lessons (id, class_id, lesson_date, subject, title, notes, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (lid, class_id, lesson_date, s[:80], t[:160], (notes or "").strip()[:1000], now, actor),
        )
        _audit(conn, actor, "lesson.create", lid, t)
        row = conn.execute("SELECT * FROM lessons WHERE id=?", (lid,)).fetchone()
    return dict(row)


def delete_lesson(class_id: str, lesson_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM lessons WHERE id=? AND class_id=?", (lesson_id, class_id)).rowcount == 0:
            raise NotFoundError("Lesson not found")
        _audit(conn, actor, "lesson.delete", lesson_id, "")


def list_exams(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM exams WHERE class_id=? ORDER BY exam_date DESC", (class_id,)).fetchall()
    return [dict(r) for r in rows]


def create_exam(class_id: str, exam_date: str, subject: str, title: str, max_marks: float, actor: str) -> dict:
    if not validate_iso_date(exam_date):
        raise ValueError("exam_date must be YYYY-MM-DD")
    if not isinstance(max_marks, (int, float)) or isinstance(max_marks, bool) or max_marks <= 0:
        raise ValueError("max_marks must be a positive number")
    s, t = (subject or "").strip(), (title or "").strip()
    if not s or not t:
        raise ValueError("subject and title are required")
    eid = "ex_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM classes WHERE id=?", (class_id,)).fetchone():
            raise NotFoundError("Class not found")
        conn.execute(
            "INSERT INTO exams (id, class_id, exam_date, subject, title, max_marks, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (eid, class_id, exam_date, s[:80], t[:160], float(max_marks), now, actor),
        )
        _audit(conn, actor, "exam.create", eid, t)
        row = conn.execute("SELECT * FROM exams WHERE id=?", (eid,)).fetchone()
    return dict(row)


def delete_exam(class_id: str, exam_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM exams WHERE id=? AND class_id=?", (exam_id, class_id)).rowcount == 0:
            raise NotFoundError("Exam not found")
        _audit(conn, actor, "exam.delete", exam_id, "")


def list_clubs(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT c.*, s.name AS student_name FROM clubs c
               JOIN students s ON s.id = c.student_id WHERE c.class_id=? ORDER BY c.club_name, s.name""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def create_club_member(class_id: str, student_id: str, club_name: str, role: str, actor: str) -> dict:
    cn = (club_name or "").strip()
    if not cn or len(cn) > 100:
        raise ValueError("club_name is required (max 100 chars)")
    cid = "cl_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_student_in_class(conn, class_id, student_id)
        try:
            conn.execute(
                "INSERT INTO clubs (id, class_id, student_id, club_name, role, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (cid, class_id, student_id, cn, (role or "member").strip()[:40], now, actor),
            )
        except sqlite3.IntegrityError:
            raise ValueError("Student is already a member of this club")
        _audit(conn, actor, "club.create", cid, f"{cn} {student_id}")
        row = conn.execute("SELECT c.*, s.name AS student_name FROM clubs c JOIN students s ON s.id=c.student_id WHERE c.id=?", (cid,)).fetchone()
    return dict(row)


def delete_club_member(class_id: str, club_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM clubs WHERE id=? AND class_id=?", (club_id, class_id)).rowcount == 0:
            raise NotFoundError("Club membership not found")
        _audit(conn, actor, "club.delete", club_id, "")


def list_reading_logs(class_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT r.*, s.name AS student_name FROM reading_logs r
               JOIN students s ON s.id = r.student_id WHERE r.class_id=? ORDER BY r.log_date DESC""",
            (class_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def create_reading_log(class_id: str, student_id: str, book_title: str, log_date: str, pages: int, notes: str, actor: str) -> dict:
    bt = (book_title or "").strip()
    if not bt or len(bt) > 160:
        raise ValueError("book_title is required (max 160 chars)")
    if not validate_iso_date(log_date):
        raise ValueError("log_date must be YYYY-MM-DD")
    if not isinstance(pages, int) or isinstance(pages, bool) or pages < 0:
        raise ValueError("pages must be a non-negative integer")
    rid = "rd_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_student_in_class(conn, class_id, student_id)
        conn.execute(
            "INSERT INTO reading_logs (id, class_id, student_id, book_title, log_date, pages, notes, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, class_id, student_id, bt, log_date, pages, (notes or "").strip()[:300], now, actor),
        )
        _audit(conn, actor, "reading.create", rid, bt)
        row = conn.execute("SELECT r.*, s.name AS student_name FROM reading_logs r JOIN students s ON s.id=r.student_id WHERE r.id=?", (rid,)).fetchone()
    return dict(row)


def delete_reading_log(class_id: str, log_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM reading_logs WHERE id=? AND class_id=?", (log_id, class_id)).rowcount == 0:
            raise NotFoundError("Reading log not found")
        _audit(conn, actor, "reading.delete", log_id, "")


# =====================================================================
# v2.5 Phase 3 Sensitive Principal-Only Modules (Fees, Health, First Aid, Gate Pass)
# =====================================================================

def list_fee_records() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT f.*, s.name AS student_name, s.class_id FROM fee_records f
               JOIN students s ON s.id = f.student_id ORDER BY f.due_date DESC"""
        ).fetchall()
    return [dict(r) for r in rows]


def create_fee_record(student_id: str, term: str, amount_due: float, amount_paid: float, due_date: str, actor: str) -> dict:
    tm = (term or "").strip()
    if not tm:
        raise ValueError("term is required")
    if not validate_iso_date(due_date):
        raise ValueError("due_date must be YYYY-MM-DD")
    if not isinstance(amount_due, (int, float)) or isinstance(amount_due, bool) or amount_due < 0:
        raise ValueError("amount_due must be non-negative")
    if not isinstance(amount_paid, (int, float)) or isinstance(amount_paid, bool) or amount_paid < 0:
        raise ValueError("amount_paid must be non-negative")
    status = "paid" if amount_paid >= amount_due and amount_due > 0 else ("partial" if amount_paid > 0 else "unpaid")
    fid = "fe_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM students WHERE id=?", (student_id,)).fetchone():
            raise NotFoundError("Student not found")
        conn.execute(
            "INSERT INTO fee_records (id, student_id, term, amount_due, amount_paid, due_date, status, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (fid, student_id, tm[:60], float(amount_due), float(amount_paid), due_date, status, now, actor),
        )
        _audit(conn, actor, "fee.create", fid, f"{student_id} {tm} {status}")
        row = conn.execute("SELECT f.*, s.name AS student_name, s.class_id FROM fee_records f JOIN students s ON s.id=f.student_id WHERE f.id=?", (fid,)).fetchone()
    return dict(row)


def delete_fee_record(fee_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM fee_records WHERE id=?", (fee_id,)).rowcount == 0:
            raise NotFoundError("Fee record not found")
        _audit(conn, actor, "fee.delete", fee_id, "")


def list_health_records() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT h.*, s.name AS student_name, s.class_id FROM health_records h
               JOIN students s ON s.id = h.student_id ORDER BY h.recorded_date DESC"""
        ).fetchall()
    return [dict(r) for r in rows]


def create_health_record(student_id: str, category: str, summary: str, recorded_date: str, actor: str) -> dict:
    if category not in ("allergy", "condition", "medication", "checkup"):
        raise ValueError("category must be allergy, condition, medication, or checkup")
    if not validate_iso_date(recorded_date):
        raise ValueError("recorded_date must be YYYY-MM-DD")
    sm = (summary or "").strip()
    if not sm or len(sm) > 500:
        raise ValueError("summary is required (max 500 chars)")
    hid = "hr_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM students WHERE id=?", (student_id,)).fetchone():
            raise NotFoundError("Student not found")
        conn.execute(
            "INSERT INTO health_records (id, student_id, category, summary, recorded_date, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (hid, student_id, category, sm, recorded_date, now, actor),
        )
        _audit(conn, actor, "health.create", hid, f"{student_id} {category}")
        row = conn.execute("SELECT h.*, s.name AS student_name, s.class_id FROM health_records h JOIN students s ON s.id=h.student_id WHERE h.id=?", (hid,)).fetchone()
    return dict(row)


def delete_health_record(record_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM health_records WHERE id=?", (record_id,)).rowcount == 0:
            raise NotFoundError("Health record not found")
        _audit(conn, actor, "health.delete", record_id, "")


def list_first_aid_logs() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT f.*, s.name AS student_name, s.class_id FROM first_aid_logs f
               JOIN students s ON s.id = f.student_id ORDER BY f.incident_date DESC"""
        ).fetchall()
    return [dict(r) for r in rows]


def create_first_aid_log(student_id: str, incident_date: str, description: str, action_taken: str, actor: str) -> dict:
    if not validate_iso_date(incident_date):
        raise ValueError("incident_date must be YYYY-MM-DD")
    d, a = (description or "").strip(), (action_taken or "").strip()
    if not d or not a:
        raise ValueError("description and action_taken are required")
    fid = "fa_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM students WHERE id=?", (student_id,)).fetchone():
            raise NotFoundError("Student not found")
        conn.execute(
            "INSERT INTO first_aid_logs (id, student_id, incident_date, description, action_taken, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (fid, student_id, incident_date, d[:500], a[:500], now, actor),
        )
        _audit(conn, actor, "first_aid.create", fid, student_id)
        row = conn.execute("SELECT f.*, s.name AS student_name, s.class_id FROM first_aid_logs f JOIN students s ON s.id=f.student_id WHERE f.id=?", (fid,)).fetchone()
    return dict(row)


def delete_first_aid_log(log_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM first_aid_logs WHERE id=?", (log_id,)).rowcount == 0:
            raise NotFoundError("First aid log not found")
        _audit(conn, actor, "first_aid.delete", log_id, "")


def list_gate_passes() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT g.*, s.name AS student_name, s.class_id FROM gate_passes g
               JOIN students s ON s.id = g.student_id ORDER BY g.pass_date DESC"""
        ).fetchall()
    return [dict(r) for r in rows]


def create_gate_pass(student_id: str, pass_date: str, out_time: str, reason: str, actor: str) -> dict:
    if not validate_iso_date(pass_date):
        raise ValueError("pass_date must be YYYY-MM-DD")
    ot, rsn = (out_time or "").strip(), (reason or "").strip()
    if not ot or not rsn:
        raise ValueError("out_time and reason are required")
    gid = "gp_" + uuid.uuid4().hex[:12]
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM students WHERE id=?", (student_id,)).fetchone():
            raise NotFoundError("Student not found")
        conn.execute(
            "INSERT INTO gate_passes (id, student_id, pass_date, out_time, reason, status, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, 'issued', ?, ?)",
            (gid, student_id, pass_date, ot[:20], rsn[:300], now, actor),
        )
        _audit(conn, actor, "gate_pass.create", gid, student_id)
        row = conn.execute("SELECT g.*, s.name AS student_name, s.class_id FROM gate_passes g JOIN students s ON s.id=g.student_id WHERE g.id=?", (gid,)).fetchone()
    return dict(row)


def update_gate_pass_status(pass_id: str, status: str, actor: str) -> dict:
    if status not in ("issued", "returned", "cancelled"):
        raise ValueError("status must be issued, returned, or cancelled")
    now = utc_now()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("UPDATE gate_passes SET status=?, updated_at=?, updated_by=? WHERE id=?", (status, now, actor, pass_id)).rowcount == 0:
            raise NotFoundError("Gate pass not found")
        _audit(conn, actor, "gate_pass.status", pass_id, status)
        row = conn.execute("SELECT g.*, s.name AS student_name, s.class_id FROM gate_passes g JOIN students s ON s.id=g.student_id WHERE g.id=?", (pass_id,)).fetchone()
    return dict(row)


def delete_gate_pass(pass_id: str, actor: str) -> None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("DELETE FROM gate_passes WHERE id=?", (pass_id,)).rowcount == 0:
            raise NotFoundError("Gate pass not found")
        _audit(conn, actor, "gate_pass.delete", pass_id, "")
