import os
import random
import hashlib
import hmac
import smtplib
import sqlite3
import time
from datetime import datetime
from email.message import EmailMessage
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "genzs-area-secret-key-change-in-prod"

# OTPs are kept server-side, expire after 10 minutes, and allow five guesses.
_registration_otps = {}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "portal.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}

ADMIN_ID = "admin"
ADMIN_PASS = "1234"


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _ensure_column(conn, table, column, definition):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            gender TEXT NOT NULL,
            mobile TEXT NOT NULL,
            student_id TEXT NOT NULL,
            parent_name TEXT NOT NULL DEFAULT '-',
            parent_mobile TEXT NOT NULL DEFAULT '-',
            password_hash TEXT NOT NULL,
            account_status TEXT NOT NULL DEFAULT 'Approved',
            verification_status TEXT NOT NULL DEFAULT 'Unverified',
            app_status TEXT NOT NULL DEFAULT 'Not Submitted',
            ref_no TEXT NOT NULL DEFAULT '-',
            is_online INTEGER NOT NULL DEFAULT 0,
            last_ip TEXT NOT NULL DEFAULT '-',
            last_login TEXT NOT NULL DEFAULT '-',
            last_logout TEXT NOT NULL DEFAULT '-',
            created_at TEXT NOT NULL DEFAULT ''
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            log_date TEXT NOT NULL,
            log_time TEXT NOT NULL
        )
        """
    )

    extra_cols = [
        ("account_status", "TEXT NOT NULL DEFAULT 'Approved'"),
        ("verification_status", "TEXT NOT NULL DEFAULT 'Unverified'"),
        ("app_status", "TEXT NOT NULL DEFAULT 'Not Submitted'"),
        ("ref_no", "TEXT NOT NULL DEFAULT '-'"),
        ("is_online", "INTEGER NOT NULL DEFAULT 0"),
        ("last_ip", "TEXT NOT NULL DEFAULT '-'"),
        ("last_login", "TEXT NOT NULL DEFAULT '-'"),
        ("last_logout", "TEXT NOT NULL DEFAULT '-'"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        # College Application Form (14 fields) + Document/Result Upload
        ("college_name", "TEXT NOT NULL DEFAULT ''"),
        ("department", "TEXT NOT NULL DEFAULT ''"),
        ("course_program", "TEXT NOT NULL DEFAULT ''"),
        ("current_semester", "TEXT NOT NULL DEFAULT ''"),
        ("university_roll", "TEXT NOT NULL DEFAULT ''"),
        ("registration_no", "TEXT NOT NULL DEFAULT ''"),
        ("admission_year", "TEXT NOT NULL DEFAULT ''"),
        ("dob", "TEXT NOT NULL DEFAULT ''"),
        ("blood_group", "TEXT NOT NULL DEFAULT ''"),
        ("category", "TEXT NOT NULL DEFAULT ''"),
        ("guardian_name", "TEXT NOT NULL DEFAULT ''"),
        ("guardian_phone", "TEXT NOT NULL DEFAULT ''"),
        ("full_address", "TEXT NOT NULL DEFAULT ''"),
        ("prev_cgpa", "TEXT NOT NULL DEFAULT ''"),
        ("id_doc_file", "TEXT NOT NULL DEFAULT ''"),
        ("result_doc_file", "TEXT NOT NULL DEFAULT ''"),
        # Project Submission (Digital / Written + Alone / Group)
        ("project_type", "TEXT NOT NULL DEFAULT ''"),
        ("project_mode", "TEXT NOT NULL DEFAULT ''"),
        ("project_author_name", "TEXT NOT NULL DEFAULT ''"),
        ("project_title", "TEXT NOT NULL DEFAULT ''"),
        ("project_url", "TEXT NOT NULL DEFAULT ''"),
        ("project_tech_or_subject", "TEXT NOT NULL DEFAULT ''"),
        ("project_pages", "TEXT NOT NULL DEFAULT ''"),
        ("project_details", "TEXT NOT NULL DEFAULT ''"),
        ("project_screenshot_file", "TEXT NOT NULL DEFAULT ''"),
        ("written_photo_file", "TEXT NOT NULL DEFAULT ''"),
        ("group_leader_name", "TEXT NOT NULL DEFAULT ''"),
        ("group_coleader_name", "TEXT NOT NULL DEFAULT ''"),
        ("group_members_details", "TEXT NOT NULL DEFAULT ''"),
        ("project_status", "TEXT NOT NULL DEFAULT 'Not Submitted'"),
    ]
    for col_name, col_def in extra_cols:
        _ensure_column(conn, "users", col_name, col_def)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("UPDATE users SET created_at = ? WHERE created_at = ''", (now_str,))
    conn.commit()
    conn.close()


def log_activity(account_id, role, action, ip_address=None):
    now = datetime.now()
    ip_val = ip_address or get_client_ip()
    db = get_db()
    db.execute(
        """
        INSERT INTO activity_logs (account_id, role, action, ip_address, log_date, log_time)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            account_id,
            role.upper(),
            action.upper(),
            ip_val,
            now.strftime("%Y-%m-%d"),
            now.strftime("%H:%M:%S"),
        ),
    )
    db.commit()


def generate_captcha():
    a = random.randint(2, 12)
    b = random.randint(1, 9)
    question = f"{a} + {b} = ?"
    answer = str(a + b)
    return question, answer


def is_valid_mobile(num):
    digits = "".join(ch for ch in num if ch.isdigit())
    return len(digits) == 10


def _build_login_page(template_name, session_key, error=None, success=None):
    question, answer = generate_captcha()
    session[session_key] = answer
    return render_template(
        template_name,
        error=error,
        success=success,
        captcha_question=question,
    )


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/refresh-captcha")
def refresh_captcha():
    target = request.args.get("target", "user")
    if target not in ("user", "admin", "pass"):
        target = "user"
    question, answer = generate_captcha()
    session[f"captcha_{target}"] = answer
    return jsonify({"question": question})


@app.route("/user-login", methods=["GET", "POST"])
def user_login():
    error = None
    success = None

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()
        captcha_ans = request.form.get("captcha", "").strip()
        expected_ans = session.get("captcha_user")
        ip = get_client_ip()

        if not expected_ans or captcha_ans != expected_ans:
            error = "Invalid CAPTCHA answer. Please try again."
        else:
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                if user["account_status"] == "Suspended":
                    log_activity(user["student_id"], "USER", "LOGIN_BLOCKED_SUSPENDED", ip)
                    error = "Your account is currently suspended by Admin."
                else:
                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    db.execute(
                        """
                        UPDATE users
                        SET is_online = 1, last_ip = ?, last_login = ?
                        WHERE id = ?
                        """,
                        (ip, now_str, user["id"]),
                    )
                    db.commit()
                    log_activity(user["student_id"], "USER", "LOGIN", ip)

                    session.clear()
                    session["role"] = "USER"
                    session["account_id"] = user["student_id"]
                    session["user_id"] = user["id"]
                    session["user_email"] = user["email"]
                    return redirect(url_for("user_dashboard"))
            else:
                log_activity(email or "UNKNOWN", "USER", "FAILED_LOGIN", ip)
                error = "Invalid email or password. Register first if you don't have an account."

    return _build_login_page("user-login.html", "captcha_user", error=error, success=success)


@app.route("/user-dashboard")
def user_dashboard():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("user_login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("user_login"))

    pass_q, pass_ans = generate_captcha()
    session["captcha_pass"] = pass_ans

    app_msg = session.pop("app_msg", None)
    app_err = session.pop("app_err", None)
    pass_msg = session.pop("pass_msg", None)
    pass_err = session.pop("pass_err", None)

    return render_template(
        "user-dashboard.html",
        user=user,
        pass_captcha_question=pass_q,
        app_msg=app_msg,
        app_err=app_err,
        pass_msg=pass_msg,
        pass_err=pass_err,
    )


@app.route("/user/submit-application", methods=["POST"])
def submit_application():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("user_login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return redirect(url_for("user_login"))

    college_name = request.form.get("college_name", "").strip()
    department = request.form.get("department", "").strip()
    course_program = request.form.get("course_program", "").strip()
    current_semester = request.form.get("current_semester", "").strip()
    university_roll = request.form.get("university_roll", "").strip()
    registration_no = request.form.get("registration_no", "").strip()
    admission_year = request.form.get("admission_year", "").strip()
    dob = request.form.get("dob", "").strip()
    blood_group = request.form.get("blood_group", "").strip()
    category = request.form.get("category", "").strip()
    guardian_name = request.form.get("guardian_name", "").strip()
    guardian_phone = request.form.get("guardian_phone", "").strip()
    full_address = request.form.get("full_address", "").strip()
    prev_cgpa = request.form.get("prev_cgpa", "").strip()

    required_vals = [
        college_name,
        department,
        course_program,
        current_semester,
        university_roll,
        registration_no,
        admission_year,
        dob,
        blood_group,
        category,
        guardian_name,
        guardian_phone,
        full_address,
        prev_cgpa,
    ]
    if not all(required_vals):
        session["app_err"] = "Please fill up all 14 college application fields before submitting."
        return redirect(url_for("user_dashboard"))

    id_doc_filename = user["id_doc_file"]
    result_doc_filename = user["result_doc_file"]

    id_file = request.files.get("id_doc")
    if id_file and id_file.filename:
        if not allowed_file(id_file.filename):
            session["app_err"] = "Invalid ID/Document format. Only PDF, JPG, JPEG, PNG allowed."
            return redirect(url_for("user_dashboard"))
        safe_name = secure_filename(id_file.filename)
        id_doc_filename = f"id_{user['id']}_{int(datetime.now().timestamp())}_{safe_name}"
        id_file.save(os.path.join(UPLOAD_FOLDER, id_doc_filename))

    result_file = request.files.get("result_doc")
    if result_file and result_file.filename:
        if not allowed_file(result_file.filename):
            session["app_err"] = "Invalid Result format. Only PDF, JPG, JPEG, PNG allowed."
            return redirect(url_for("user_dashboard"))
        safe_name = secure_filename(result_file.filename)
        result_doc_filename = f"res_{user['id']}_{int(datetime.now().timestamp())}_{safe_name}"
        result_file.save(os.path.join(UPLOAD_FOLDER, result_doc_filename))

    if not id_doc_filename or not result_doc_filename:
        session["app_err"] = "Please upload both Student Document/ID and Semester Result/Marksheet."
        return redirect(url_for("user_dashboard"))

    ref_no = (
        user["ref_no"]
        if user["ref_no"] != "-"
        else f"GZA-{user['id']}-{random.randint(1000, 9999)}"
    )

    db.execute(
        """
        UPDATE users
        SET college_name = ?, department = ?, course_program = ?, current_semester = ?,
            university_roll = ?, registration_no = ?, admission_year = ?, dob = ?,
            blood_group = ?, category = ?, guardian_name = ?, guardian_phone = ?,
            full_address = ?, prev_cgpa = ?, id_doc_file = ?, result_doc_file = ?,
            app_status = 'Pending Verification', ref_no = ?
        WHERE id = ?
        """,
        (
            college_name,
            department,
            course_program,
            current_semester,
            university_roll,
            registration_no,
            admission_year,
            dob,
            blood_group,
            category,
            guardian_name,
            guardian_phone,
            full_address,
            prev_cgpa,
            id_doc_filename,
            result_doc_filename,
            ref_no,
            user_id,
        ),
    )
    db.commit()
    log_activity(user["student_id"], "USER", "APPLICATION_AND_DOCS_SUBMITTED")
    session["app_msg"] = f"Application & Documents submitted! Reference No: {ref_no}"
    return redirect(url_for("user_dashboard"))


@app.route("/user/submit-project", methods=["POST"])
def submit_project():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("user_login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return redirect(url_for("user_login"))

    project_type = request.form.get("project_type", "").strip()
    project_mode = request.form.get("project_mode", "").strip()
    project_author_name = request.form.get("project_author_name", "").strip()
    project_title = request.form.get("project_title", "").strip()
    project_url = request.form.get("project_url", "").strip()
    project_tech_or_subject = request.form.get("project_tech_or_subject", "").strip()
    project_pages = request.form.get("project_pages", "").strip()
    project_details = request.form.get("project_details", "").strip()

    group_leader_name = request.form.get("group_leader_name", "").strip()
    group_coleader_name = request.form.get("group_coleader_name", "").strip()
    group_members_details = request.form.get("group_members_details", "").strip()

    if project_type not in ("Digital Project", "Written Project"):
        session["app_err"] = "Please choose either Digital Project or Written Project."
        return redirect(url_for("user_dashboard"))

    if project_mode not in ("Alone Project", "Group Project"):
        session["app_err"] = "Please choose either Alone Project or Group Project."
        return redirect(url_for("user_dashboard"))

    if not project_author_name or not project_title or not project_details:
        session["app_err"] = "Please fill in your Name, Project Title, and Project Details."
        return redirect(url_for("user_dashboard"))

    screenshot_filename = user["project_screenshot_file"] if "project_screenshot_file" in user.keys() else ""
    written_filename = user["written_photo_file"] if "written_photo_file" in user.keys() else ""

    if project_type == "Digital Project":
        ss_file = request.files.get("digital_screenshot")
        if ss_file and ss_file.filename:
            if not allowed_file(ss_file.filename):
                session["app_err"] = "Invalid screenshot file format. Use PNG, JPG, JPEG, or PDF."
                return redirect(url_for("user_dashboard"))
            safe_name = secure_filename(ss_file.filename)
            screenshot_filename = f"proj_ss_{user['id']}_{int(datetime.now().timestamp())}_{safe_name}"
            ss_file.save(os.path.join(UPLOAD_FOLDER, screenshot_filename))

        if not project_url or not screenshot_filename:
            session["app_err"] = "For Digital Project, please provide both Project URL and Screenshot."
            return redirect(url_for("user_dashboard"))
    else:
        wr_file = request.files.get("written_image")
        if wr_file and wr_file.filename:
            if not allowed_file(wr_file.filename):
                session["app_err"] = "Invalid written project image format. Use PNG, JPG, JPEG, or PDF."
                return redirect(url_for("user_dashboard"))
            safe_name = secure_filename(wr_file.filename)
            written_filename = f"proj_wr_{user['id']}_{int(datetime.now().timestamp())}_{safe_name}"
            wr_file.save(os.path.join(UPLOAD_FOLDER, written_filename))

        if not written_filename:
            session["app_err"] = "For Written Project, please upload a photo/image of your written work."
            return redirect(url_for("user_dashboard"))

    if project_mode == "Group Project":
        if not group_leader_name or not group_coleader_name or not group_members_details:
            session["app_err"] = "For Group Project, enter Group Leader Name, Co-Leader Name, and Members' details."
            return redirect(url_for("user_dashboard"))
    else:
        group_leader_name = ""
        group_coleader_name = ""
        group_members_details = ""

    db.execute(
        """
        UPDATE users
        SET project_type = ?, project_mode = ?, project_author_name = ?,
            project_title = ?, project_url = ?, project_tech_or_subject = ?,
            project_pages = ?, project_details = ?,
            project_screenshot_file = ?, written_photo_file = ?,
            group_leader_name = ?, group_coleader_name = ?,
            group_members_details = ?, project_status = 'Submitted'
        WHERE id = ?
        """,
        (
            project_type,
            project_mode,
            project_author_name,
            project_title,
            project_url,
            project_tech_or_subject,
            project_pages,
            project_details,
            screenshot_filename,
            written_filename,
            group_leader_name,
            group_coleader_name,
            group_members_details,
            user_id,
        ),
    )
    db.commit()
    log_activity(user["student_id"], "USER", f"PROJECT_SUBMITTED_{project_type.upper().replace(' ', '_')}")
    session["app_msg"] = f"{project_type} ({project_mode}) '{project_title}' submitted successfully!"
    return redirect(url_for("user_dashboard"))


@app.route("/user/change-password", methods=["POST"])
def change_password():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("user_login"))

    old_password = request.form.get("old_password", "").strip()
    new_password = request.form.get("new_password", "").strip()
    confirm_password = request.form.get("confirm_password", "").strip()
    captcha_ans = request.form.get("captcha", "").strip()
    expected_ans = session.get("captcha_pass")

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return redirect(url_for("user_login"))

    if not expected_ans or captcha_ans != expected_ans:
        session["pass_err"] = "Invalid CAPTCHA answer. Please try again."
    elif not check_password_hash(user["password_hash"], old_password):
        session["pass_err"] = "Old password is incorrect."
    elif len(new_password) < 4:
        session["pass_err"] = "New password must be at least 4 characters long."
    elif new_password != confirm_password:
        session["pass_err"] = "New password and Confirm password do not match."
    elif old_password == new_password:
        session["pass_err"] = "New password must be different from old password."
    else:
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user_id),
        )
        db.commit()
        log_activity(user["student_id"], "USER", "PASSWORD_CHANGED")
        session["pass_msg"] = "Password updated successfully!"

    return redirect(url_for("user_dashboard"))


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    error = None
    success = None

    if request.method == "POST":
        admin_id = request.form.get("admin_id", "").strip()
        password = request.form.get("password", "").strip()
        captcha_ans = request.form.get("captcha", "").strip()
        expected_ans = session.get("captcha_admin")
        ip = get_client_ip()

        if not expected_ans or captcha_ans != expected_ans:
            error = "Invalid CAPTCHA answer. Please try again."
        elif admin_id.lower() == ADMIN_ID and password == ADMIN_PASS:
            session.clear()
            session["role"] = "ADMIN"
            session["account_id"] = "SUPERADMIN"
            session["admin_logged_in"] = True
            log_activity("SUPERADMIN", "ADMIN", "LOGIN", ip)
            return redirect(url_for("admin_dashboard"))
        else:
            log_activity(admin_id or "ADMIN", "ADMIN", "FAILED_LOGIN", ip)
            error = "Invalid Admin ID or Password."

    return _build_login_page("admin-login.html", "captcha_admin", error=error, success=success)


@app.route("/admin/review-project/<int:user_id>", methods=["POST"])
def review_project(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    decision = request.form.get("decision", "Verified")
    if decision not in ("Verified", "Rejected"):
        decision = "Verified"

    db = get_db()
    user = db.execute("SELECT student_id FROM users WHERE id = ?", (user_id,)).fetchone()
    db.execute(
        "UPDATE users SET project_status = ? WHERE id = ?",
        (decision, user_id),
    )
    db.commit()
    if user:
        log_activity("SUPERADMIN", "ADMIN", f"PROJECT_{decision.upper()}_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/end-session/<int:user_id>", methods=["POST"])
def end_session(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db = get_db()
    user = db.execute("SELECT student_id FROM users WHERE id = ?", (user_id,)).fetchone()
    db.execute(
        "UPDATE users SET is_online = 0, last_logout = ? WHERE id = ?",
        (now_str, user_id),
    )
    db.commit()
    if user:
        log_activity("SUPERADMIN", "ADMIN", f"FORCE_LOGOUT_SESSION_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin-dashboard")
@app.route("/admin-portal")
def admin_dashboard():
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    query = request.args.get("q", "").strip()
    tab = request.args.get("tab", "all").strip().lower()
    db = get_db()

    sql = "SELECT * FROM users WHERE 1=1"
    params = []

    if tab == "pending":
        sql += " AND (verification_status = 'Unverified' OR app_status = 'Pending Verification')"
    elif tab == "approved":
        sql += " AND app_status = 'Approved'"
    elif tab == "rejected":
        sql += " AND app_status = 'Rejected'"
    elif tab == "not_submitted":
        sql += " AND app_status = 'Not Submitted'"

    if query:
        like_q = f"%{query}%"
        sql += (
            " AND (name LIKE ? OR email LIKE ? OR student_id LIKE ?"
            " OR mobile LIKE ? OR ref_no LIKE ?)"
        )
        params.extend([like_q, like_q, like_q, like_q, like_q])

    sql += " ORDER BY id DESC"
    users = db.execute(sql, params).fetchall()
    total_count = db.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    logs = db.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 40").fetchall()

    return render_template(
        "admin-dashboard.html",
        users=users,
        total_count=total_count,
        query=query,
        active_tab=tab,
        logs=logs,
    )


@app.route("/admin/review-app/<int:user_id>", methods=["POST"])
def review_app(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    decision = request.form.get("decision", "Approved")
    if decision not in ("Approved", "Rejected", "Pending Verification"):
        decision = "Approved"

    ver_status = "Verified" if decision == "Approved" else "Unverified"
    db = get_db()
    user = db.execute("SELECT student_id FROM users WHERE id = ?", (user_id,)).fetchone()
    db.execute(
        "UPDATE users SET app_status = ?, verification_status = ? WHERE id = ?",
        (decision, ver_status, user_id),
    )
    db.commit()
    if user:
        log_activity("SUPERADMIN", "ADMIN", f"APP_{decision.upper().replace(' ', '_')}_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/toggle-suspend/<int:user_id>", methods=["POST"])
def toggle_suspend(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    db = get_db()
    user = db.execute("SELECT student_id, account_status FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        new_status = "Suspended" if user["account_status"] != "Suspended" else "Approved"
        db.execute("UPDATE users SET account_status = ? WHERE id = ?", (new_status, user_id))
        db.commit()
        action_name = "SUSPEND_USER" if new_status == "Suspended" else "UNSUSPEND_USER"
        log_activity("SUPERADMIN", "ADMIN", f"{action_name}_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/reset-password/<int:user_id>", methods=["POST"])
def reset_password(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    new_pass = request.form.get("new_password", "").strip()
    if len(new_pass) >= 4:
        db = get_db()
        user = db.execute("SELECT student_id FROM users WHERE id = ?", (user_id,)).fetchone()
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_pass), user_id),
        )
        db.commit()
        if user:
            log_activity("SUPERADMIN", "ADMIN", f"RESET_PASS_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/delete-user/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    db = get_db()
    user = db.execute("SELECT student_id FROM users WHERE id = ?", (user_id,)).fetchone()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    if user:
        log_activity("SUPERADMIN", "ADMIN", f"DELETE_USER_{user['student_id']}")
    return redirect(url_for("admin_dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    success = None

    if request.method == "POST":
        full_name = (request.form.get("full_name") or request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        gender = (request.form.get("gender") or "").strip()
        mobile = (request.form.get("mobile") or "").strip()
        student_id = (request.form.get("student_id") or "").strip()
        parent_name = (request.form.get("parent_name") or "").strip()
        parent_mobile = (request.form.get("parent_mobile") or "").strip()
        password = (request.form.get("password") or "").strip()
        confirm_password = (request.form.get("confirm_password") or "").strip()
        otp = (request.form.get("otp") or "").strip()

        missing_fields = []
        if not full_name:
            missing_fields.append("Full Name")
        if not email:
            missing_fields.append("Email")
        if not gender:
            missing_fields.append("Gender")
        if not mobile:
            missing_fields.append("Mobile Number")
        if not student_id:
            missing_fields.append("Student ID")
        if not password:
            missing_fields.append("Create Password")
        if not confirm_password:
            missing_fields.append("Confirm Password")

        if missing_fields:
            error = "Missing required fields: " + ", ".join(missing_fields)
        elif gender not in ["Male", "Female", "Other"]:
            error = "Please select a valid gender option."
        elif not is_valid_mobile(mobile):
            error = "Please enter a valid 10-digit mobile number."
        elif parent_mobile and not is_valid_mobile(parent_mobile):
            error = "Please enter a valid 10-digit parent mobile number."
        elif len(password) < 4:
            error = "Password must be at least 4 characters long."
        elif password != confirm_password:
            error = "Create Password and Confirm Password must match."
        elif not _consume_registration_otp(email, otp):
            error = "Email OTP is missing, incorrect, or expired. Please request a new code."
        else:
            db = get_db()
            existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                error = "This email is already registered."
            else:
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                db.execute(
                    """
                    INSERT INTO users (
                        name, email, gender, mobile, student_id,
                        parent_name, parent_mobile, password_hash, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        full_name,
                        email,
                        gender,
                        mobile,
                        student_id,
                        parent_name or "-",
                        parent_mobile or "-",
                        generate_password_hash(password),
                        now_str,
                    ),
                )
                db.commit()
                log_activity(student_id, "USER", "REGISTER")
                success = "Account created successfully! Now you can go to User Login."

    return render_template("register.html", error=error, success=success)


def _consume_registration_otp(email, submitted_code):
    record = _registration_otps.get(email)
    if not record or time.time() > record["expires"] or record["attempts"] >= 5:
        _registration_otps.pop(email, None)
        return False
    record["attempts"] += 1
    expected = hashlib.sha256(record["code"].encode()).hexdigest()
    actual = hashlib.sha256(submitted_code.encode()).hexdigest()
    if hmac.compare_digest(expected, actual):
        _registration_otps.pop(email, None)
        return True
    return False


@app.route("/send-registration-otp", methods=["POST"])
def send_registration_otp():
    email = (request.json or {}).get("email", "").strip().lower()
    if not email or "@" not in email:
        return jsonify({"error": "Enter a valid email address first."}), 400

    mail_user = os.environ.get("GMAIL_ADDRESS")
    mail_password = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "")
    if not mail_user or not mail_password:
        return jsonify({"error": "Email OTP is not configured yet. Set GMAIL_ADDRESS and GMAIL_APP_PASSWORD on the server."}), 503

    code = f"{random.SystemRandom().randint(0, 999999):06d}"
    message = EmailMessage()
    message["Subject"] = "Your GenZ AREA verification code"
    message["From"] = mail_user
    message["To"] = email
    message.set_content(f"Your GenZ AREA verification code is {code}. It expires in 10 minutes. If you did not request this, ignore this email.")
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as smtp:
            smtp.login(mail_user, mail_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        app.logger.exception("Could not send registration OTP")
        return jsonify({"error": "Could not send the verification email. Check Gmail settings and try again."}), 502

    _registration_otps[email] = {"code": code, "expires": time.time() + 600, "attempts": 0}
    return jsonify({"message": "Verification code sent. Check your inbox and spam folder."})


@app.route("/auto-logout-tab-closed", methods=["POST"])
def auto_logout_tab_closed():
    role = session.get("role")
    acc_id = session.get("account_id")
    user_id = session.get("user_id")
    ip = get_client_ip()

    if role and acc_id:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if role == "USER" and user_id:
            db = get_db()
            db.execute(
                "UPDATE users SET is_online = 0, last_logout = ? WHERE id = ?",
                (now_str, user_id),
            )
            db.commit()
        log_activity(acc_id, role, "AUTO_LOGOUT_TAB_CLOSED", ip)
        session.clear()

    return ("", 204)


@app.route("/logout")
def logout():
    role = session.get("role")
    acc_id = session.get("account_id")
    user_id = session.get("user_id")
    ip = get_client_ip()

    if role and acc_id:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if role == "USER" and user_id:
            db = get_db()
            db.execute(
                "UPDATE users SET is_online = 0, last_logout = ? WHERE id = ?",
                (now_str, user_id),
            )
            db.commit()
        log_activity(acc_id, role, "LOGOUT", ip)

    session.clear()
    return redirect(url_for("index"))


init_db()

if __name__ == "__main__":
    app.run(debug=True)
