from flask import Flask, render_template, request, redirect, session, url_for, flash
import sqlite3
import os
import math
from functools import wraps
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

# ============================================================
# RADHA CARE HOSPITAL MANAGEMENT SYSTEM
# Main Flask Application
# ============================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "HOSPITAL_SECRET_KEY",
    "radha-care-hospital-secret-key-change-this"
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "hospital.db")


# ============================================================
# COMMON HELPERS
# ============================================================

def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def table_exists(conn, table_name):
    return conn.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table' AND name = ?
        """,
        (table_name,)
    ).fetchone() is not None


def column_exists(conn, table_name, column_name):
    if not table_exists(conn, table_name):
        return False

    columns = conn.execute(
        f"PRAGMA table_info({table_name})"
    ).fetchall()

    return any(column["name"] == column_name for column in columns)


def add_column_if_missing(conn, table_name, column_name, column_type):
    if not column_exists(conn, table_name, column_name):
        conn.execute(
            f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}"
        )


def safe_float(value, default=0.0):
    try:
        number = float(value if value not in (None, "") else default)
        if not math.isfinite(number):
            return None
        return number
    except (TypeError, ValueError):
        return None


def password_is_hashed(password):
    if not isinstance(password, str):
        return False

    return password.startswith((
        "scrypt:",
        "pbkdf2:",
        "argon2:"
    ))


def verify_password(stored_password, entered_password):
    if not stored_password:
        return False

    if password_is_hashed(stored_password):
        try:
            return check_password_hash(
                stored_password,
                entered_password
            )
        except Exception:
            return False

    # Backward compatibility for the existing database.
    return stored_password == entered_password


# ============================================================
# DATABASE CREATION / MIGRATION
# IMPORTANT: Existing hospital.db data is preserved.
# ============================================================

def create_tables():
    conn = get_db()

    # USERS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'receptionist',
            full_name TEXT,
            active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    add_column_if_missing(
        conn, "users", "role",
        "TEXT DEFAULT 'receptionist'"
    )
    add_column_if_missing(
        conn, "users", "full_name", "TEXT"
    )
    add_column_if_missing(
        conn, "users", "active",
        "INTEGER DEFAULT 1"
    )
    add_column_if_missing(
        conn, "users", "created_at", "TEXT"
    )

    # DEPARTMENTS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS departments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'Active',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # PATIENTS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            room TEXT NOT NULL DEFAULT '',
            floor TEXT NOT NULL DEFAULT '',
            doctor TEXT NOT NULL DEFAULT '',
            nurse TEXT NOT NULL DEFAULT '',
            checkup TEXT NOT NULL DEFAULT '',
            medicine TEXT NOT NULL DEFAULT '',
            phone TEXT DEFAULT '',
            email TEXT DEFAULT '',
            gender TEXT DEFAULT '',
            age INTEGER,
            address TEXT DEFAULT '',
            blood_group TEXT DEFAULT '',
            guardian TEXT DEFAULT '',
            medical_history TEXT DEFAULT '',
            status TEXT DEFAULT 'Active',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Add missing columns to an existing patients table.
    # Existing patient records are preserved.
    add_column_if_missing(conn, "patients", "phone", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "email", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "gender", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "age", "INTEGER")
    add_column_if_missing(conn, "patients", "address", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "blood_group", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "guardian", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "medical_history", "TEXT DEFAULT ''")
    add_column_if_missing(conn, "patients", "status", "TEXT DEFAULT 'Active'")
    add_column_if_missing(conn, "patients", "created_at", "TEXT")



    # DOCTORS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS doctors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            specialization TEXT NOT NULL,
            chamber TEXT NOT NULL,
            timing TEXT NOT NULL
        )
    """)

    add_column_if_missing(conn, "doctors", "phone", "TEXT")
    add_column_if_missing(conn, "doctors", "email", "TEXT")
    add_column_if_missing(conn, "doctors", "department", "TEXT")
    add_column_if_missing(
        conn, "doctors", "fee",
        "REAL DEFAULT 0"
    )
    add_column_if_missing(
        conn, "doctors", "status",
        "TEXT DEFAULT 'Active'"
    )

    # APPOINTMENTS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient TEXT NOT NULL,
            doctor TEXT NOT NULL,
            date TEXT NOT NULL,
            time TEXT NOT NULL,
            type TEXT NOT NULL
        )
    """)    
    add_column_if_missing(
        conn, "appointments", "status",
        "TEXT DEFAULT 'Scheduled'"
    )
    add_column_if_missing(
        conn, "appointments", "created_at", "TEXT"
    )
    add_column_if_missing(
        conn, "appointments", "updated_at", "TEXT"
    )

    # BILLING
    conn.execute("""
        CREATE TABLE IF NOT EXISTS billing (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient TEXT NOT NULL,
            amount REAL NOT NULL DEFAULT 0,
            date TEXT NOT NULL
        )
    """)

    add_column_if_missing(conn, "billing", "doctor", "TEXT")
    add_column_if_missing(conn, "billing", "bill_number", "TEXT")
    add_column_if_missing(conn, "billing", "description", "TEXT")
    add_column_if_missing(
        conn, "billing", "discount",
        "REAL DEFAULT 0"
    )
    add_column_if_missing(
        conn, "billing", "tax",
        "REAL DEFAULT 0"
    )
    add_column_if_missing(
        conn, "billing", "total",
        "REAL DEFAULT 0"
    )
    add_column_if_missing(
        conn, "billing", "paid",
        "REAL DEFAULT 0"
    )
    add_column_if_missing(
        conn, "billing", "payment_method",
        "TEXT DEFAULT 'Cash'"
    )
    add_column_if_missing(
        conn, "billing", "status",
        "TEXT DEFAULT 'Unpaid'"
    )
    add_column_if_missing(conn, "billing", "created_at", "TEXT")

    # EMERGENCY
    conn.execute("""
        CREATE TABLE IF NOT EXISTS emergency (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient TEXT NOT NULL,
            condition TEXT NOT NULL,
            doctor TEXT NOT NULL,
            date TEXT NOT NULL,
            status TEXT DEFAULT 'Active'
        )
    """)

    add_column_if_missing(conn, "emergency", "phone", "TEXT")
    add_column_if_missing(conn, "emergency", "age", "INTEGER")
    add_column_if_missing(conn, "emergency", "gender", "TEXT")
    add_column_if_missing(conn, "emergency", "priority", "TEXT")
    add_column_if_missing(conn, "emergency", "notes", "TEXT")
    add_column_if_missing(conn, "emergency", "emergency_time", "TEXT")
    add_column_if_missing(
        conn, "emergency", "created_at", "TEXT"
    )

    # ACTIVITY LOG
    conn.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            module TEXT NOT NULL,
            record_id INTEGER,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Database indexes
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_appointments_date
        ON appointments(date)
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_appointments_doctor_date
        ON appointments(doctor, date, time)
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_billing_date
        ON billing(date)
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_emergency_date
        ON emergency(date)
    """)

    conn.commit()
    conn.close()


# ============================================================
# DEFAULT USERS
# ============================================================

def add_default_users():
    conn = get_db()

    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        ("admin",)
    ).fetchone()

    if not user:
        conn.execute(
            """
            INSERT INTO users
                (username, password, role, full_name, active)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "admin",
                generate_password_hash("admin123"),
                "admin",
                "Hospital Administrator",
                1
            )
        )

    conn.commit()
    conn.close()


# ============================================================
# DEFAULT DEPARTMENTS
# ============================================================

def add_default_departments():
    departments = [
        ("Cardiology", "Heart and cardiovascular care"),
        ("Neurology", "Brain and nervous system"),
        ("Orthopedic", "Bone and joint care"),
        ("Gynecology", "Women's healthcare"),
        ("Pediatrics", "Healthcare for children"),
        ("General Medicine", "General medical services"),
        ("ENT", "Ear, nose and throat"),
        ("Dermatology", "Skin and hair care"),
        ("Radiology", "Medical imaging"),
        ("Emergency", "Emergency medical services")
    ]

    conn = get_db()

    for name, description in departments:
        conn.execute(
            """
            INSERT OR IGNORE INTO departments
                (name, description, status)
            VALUES (?, ?, 'Active')
            """,
            (name, description)
        )

    conn.commit()
    conn.close()


# ============================================================
# DEFAULT DOCTORS
# ============================================================

def add_default_doctors():
    doctors = [
        (
            "Dr. Amit Sharma",
            "Cardiologist",
            "101",
            "9 AM - 12 PM"
        ),
        (
            "Dr. Priya Verma",
            "Neurologist",
            "102",
            "10 AM - 1 PM"
        ),
        (
            "Dr. Rajesh Gupta",
            "Orthopedic",
            "103",
            "2 PM - 5 PM"
        ),
        (
            "Dr. Neha Singh",
            "Gynecologist",
            "104",
            "11 AM - 2 PM"
        ),
        (
            "Dr. Anil Kumar",
            "General Physician",
            "105",
            "9 AM - 1 PM"
        )
    ]

    conn = get_db()

    count = conn.execute(
        "SELECT COUNT(*) AS total FROM doctors"
    ).fetchone()["total"]

    if count == 0:
        for name, specialization, chamber, timing in doctors:
            conn.execute(
                """
                INSERT INTO doctors
                    (name, specialization, chamber, timing)
                VALUES (?, ?, ?, ?)
                """,
                (name, specialization, chamber, timing)
            )

    conn.commit()
    conn.close()


# ============================================================
# INITIALIZE APPLICATION
# ============================================================

def initialize_application():
    create_tables()
    add_default_users()
    add_default_departments()
    add_default_doctors()

# ============================================================
# LOGIN REQUIRED DECORATOR
# ============================================================

def login_required(function):
    @wraps(function)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated_function


# ============================================================
# ADMIN REQUIRED DECORATOR
# ============================================================

def admin_required(function):
    @wraps(function)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("You do not have permission to access this page.", "danger")
            return redirect(url_for("index"))

        return function(*args, **kwargs)

    return decorated_function


# ============================================================
# ACTIVITY LOG
# ============================================================

def log_action(action, module, record_id=None, details=""):
    conn = get_db()

    user_id = session.get("user_id")
    username = session.get("username", "system")

    conn.execute(
        """
        INSERT INTO activity_logs
            (user_id, username, action, module, record_id, details)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            username,
            action,
            module,
            record_id,
            details
        )
    )

    conn.commit()
    conn.close()


# ============================================================
# LOGIN ROUTE
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter username and password.", "warning")
            return render_template("login.html")

        conn = get_db()

        user = conn.execute(
            """
            SELECT *
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

        conn.close()

        if user and verify_password(user["password"], password):
            if "active" in user.keys() and user["active"] == 0:
                flash("Your account is inactive. Contact administrator.", "danger")
                return render_template("login.html")

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"] or "receptionist"
            session["full_name"] = (
                user["full_name"] or user["username"]
            )

            log_action(
                "LOGIN",
                "Authentication",
                user["id"],
                f"User {username} logged in"
            )

            flash("Login successful.", "success")
            return redirect(url_for("index"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


# ============================================================
# LOGOUT ROUTE
# ============================================================

@app.route("/logout")
def logout():
    if "user_id" in session:
        try:
            log_action(
                "LOGOUT",
                "Authentication",
                session.get("user_id"),
                "User logged out"
            )
        except sqlite3.Error:
            pass

    session.clear()
    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/health")
def health_check():
    return {
        "status": "ok",
        "application": "Radha Care Hospital Management System"
    }

# ============================================================
# DASHBOARD
# ============================================================

@app.route("/")
@login_required
def index():
    conn = get_db()

    patient_count = conn.execute(
        "SELECT COUNT(*) FROM patients"
    ).fetchone()[0]

    doctor_count = conn.execute(
        "SELECT COUNT(*) FROM doctors"
    ).fetchone()[0]

    appointment_count = conn.execute(
        "SELECT COUNT(*) FROM appointments"
    ).fetchone()[0]

    billing_count = conn.execute(
        "SELECT COUNT(*) FROM billing"
    ).fetchone()[0]

    emergency_count = conn.execute(
        """
        SELECT COUNT(*)
        FROM emergency
        WHERE status IN ('Active', 'Under Treatment', 'Open', 'In Progress')
        """
    ).fetchone()[0]

    recent_appointments = conn.execute(
        """
        SELECT *
        FROM appointments
        ORDER BY id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_patients = conn.execute(
        """
        SELECT *
        FROM patients
        ORDER BY id DESC
        LIMIT 5
        """
    ).fetchall()

    conn.close()

    return render_template(
        "index.html",
        patient_count=patient_count,
        doctor_count=doctor_count,
        appointment_count=appointment_count,
        billing_count=billing_count,
        emergency_count=emergency_count,
        recent_appointments=recent_appointments,
        recent_patients=recent_patients
    )


# ============================================================
# PATIENT MANAGEMENT
# ============================================================

@app.route("/patients", methods=["GET", "POST"])
@login_required
def patients():
    conn = get_db()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        age_value = request.form.get("age", "").strip()
        gender = request.form.get("gender", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        address = request.form.get("address", "").strip()
        medical_history = request.form.get("medical_history", "").strip()

        # Validate required fields
        if not name or not age_value or not gender or not phone:
            conn.close()
            flash("Please fill all required patient details.", "warning")
            return redirect(url_for("patients"))

        # Validate age
        try:
            age = int(age_value)

            if age < 0 or age > 125:
                raise ValueError

        except ValueError:
            conn.close()
            flash("Please enter a valid age between 0 and 125.", "danger")
            return redirect(url_for("patients"))

        # Validate gender
        if gender not in ("Male", "Female", "Other"):
            conn.close()
            flash("Please select a valid gender.", "warning")
            return redirect(url_for("patients"))

        try:
            cursor = conn.execute(
                """
                INSERT INTO patients (
                    name,
                    room,
                    floor,
                    doctor,
                    nurse,
                    checkup,
                    medicine,
                    age,
                    gender,
                    phone,
                    email,
                    address,
                    medical_history,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?)
                """,
                (
                    name,
                    "",              # room
                    "",              # floor
                    "",              # doctor
                    "",              # nurse
                    "",              # checkup
                    "",              # medicine
                    age,
                    gender,
                    phone,
                    email,
                    address,
                    medical_history,
                    now_string()
                )
            )

            patient_id = cursor.lastrowid
            conn.commit()

        except Exception as e:
            conn.rollback()
            conn.close()

            print("PATIENT ADD ERROR:", repr(e))
            flash(f"Patient could not be added: {e}", "danger")
            return redirect(url_for("patients"))

        conn.close()

        try:
            log_action(
                "CREATE",
                "Patient",
                patient_id,
                f"Patient added: {name}"
            )
        except Exception as e:
            print("PATIENT LOG ERROR:", repr(e))

        flash("Patient added successfully.", "success")
        return redirect(url_for("patients"))



    # Search patients
    search = request.args.get("search", "").strip()

    try:
        if search:
            pattern = f"%{search}%"

            patient_list = conn.execute(
                """
                SELECT *
                FROM patients
                WHERE name LIKE ?
                   OR phone LIKE ?
                   OR email LIKE ?
                ORDER BY id DESC
                """,
                (pattern, pattern, pattern)
            ).fetchall()

        else:
            patient_list = conn.execute(
                """
                SELECT *
                FROM patients
                ORDER BY id DESC
                """
            ).fetchall()

    except Exception as e:
        print("PATIENT LIST ERROR:", repr(e))
        conn.close()
        flash("Unable to load patient records.", "danger")
        return redirect(url_for("patients"))

    conn.close()

    return render_template(
        "patients.html",
        patients=patient_list,
        search=search
    )


# ============================================================
# EDIT PATIENT
# ============================================================

@app.route("/edit_patient/<int:patient_id>", methods=["GET", "POST"])
@login_required
def edit_patient(patient_id):
    conn = get_db()

    patient = conn.execute(
        "SELECT * FROM patients WHERE id = ?",
        (patient_id,)
    ).fetchone()

    if patient is None:
        conn.close()
        flash("Patient not found.", "danger")
        return redirect(url_for("patients"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        age_value = request.form.get("age", "").strip()
        gender = request.form.get("gender", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        address = request.form.get("address", "").strip()
        medical_history = request.form.get(
            "medical_history", ""
        ).strip()

        if not name or not age_value or not gender or not phone:
            conn.close()
            flash("Please fill all required patient details.", "warning")
            return redirect(
                url_for("edit_patient", patient_id=patient_id)
            )

        # Validate age
        try:
            age = int(age_value)

            if age < 0 or age > 125:
                raise ValueError

        except ValueError:
            conn.close()
            flash("Please enter a valid age between 0 and 125.", "danger")
            return redirect(
                url_for("edit_patient", patient_id=patient_id)
            )

        # Validate gender
        if gender not in ("Male", "Female", "Other"):
            conn.close()
            flash("Please select a valid gender.", "warning")
            return redirect(
                url_for("edit_patient", patient_id=patient_id)
            )

        try:
            conn.execute(
                """
                UPDATE patients
                SET name = ?,
                    age = ?,
                    gender = ?,
                    phone = ?,
                    email = ?,
                    address = ?,
                    medical_history = ?
                WHERE id = ?
                """,
                (
                    name,
                    age,
                    gender,
                    phone,
                    email,
                    address,
                    medical_history,
                    patient_id
                )
            )

            conn.commit()

        except Exception as e:
            conn.rollback()
            conn.close()

            print("PATIENT UPDATE ERROR:", repr(e))
            flash(f"Patient could not be updated: {e}", "danger")

            return redirect(
                url_for("edit_patient", patient_id=patient_id)
            )

        conn.close()

        try:
            log_action(
                "UPDATE",
                "Patient",
                patient_id,
                f"Patient updated: {name}"
            )
        except Exception as e:
            print("PATIENT LOG ERROR:", repr(e))

        flash("Patient updated successfully.", "success")
        return redirect(url_for("patients"))

    conn.close()

    return render_template(
        "edit_patient.html",
        patient=patient
    )


# ============================================================
# DELETE / DEACTIVATE PATIENT
# ============================================================

@app.route("/delete_patient/<int:patient_id>", methods=["POST"])
@login_required
def delete_patient(patient_id):
    conn = get_db()

    try:
        patient = conn.execute(
            "SELECT id, name, status FROM patients WHERE id = ?",
            (patient_id,)
        ).fetchone()

        if patient is None:
            conn.close()
            flash("Patient not found.", "danger")
            return redirect(url_for("patients"))

        patient_name = patient["name"]
        linked_records = []

        # Check appointments
        if table_exists(conn, "appointments"):
            appointment = conn.execute(
                """
                SELECT id
                FROM appointments
                WHERE patient = ?
                LIMIT 1
                """,
                (patient_name,)
            ).fetchone()

            if appointment:
                linked_records.append("appointment")

        # Check billing
        if table_exists(conn, "billing"):
            bill = conn.execute(
                """
                SELECT id
                FROM billing
                WHERE patient = ?
                LIMIT 1
                """,
                (patient_name,)
            ).fetchone()

            if bill:
                linked_records.append("billing")

        # Check emergency records
        if table_exists(conn, "emergency"):
            emergency_record = conn.execute(
                """
                SELECT id
                FROM emergency
                WHERE patient = ?
                LIMIT 1
                """,
                (patient_name,)
            ).fetchone()

            if emergency_record:
                linked_records.append("emergency")

        if linked_records:
            # Preserve linked hospital history.
            conn.execute(
                """
                UPDATE patients
                SET status = 'Inactive'
                WHERE id = ?
                """,
                (patient_id,)
            )

            conn.commit()
            conn.close()

            try:
                log_action(
                    "UPDATE",
                    "Patient",
                    patient_id,
                    f"Patient deactivated because linked records exist: {patient_name}"
                )
            except Exception as log_error:
                print("PATIENT LOG ERROR:", repr(log_error))

            flash(
                "Patient has linked hospital records. "
                "The patient has been marked Inactive, and "
                "the hospital history has been preserved.",
                "warning"
            )

            return redirect(url_for("patients"))

        # No linked records: permanent deletion is allowed.
        conn.execute(
            "DELETE FROM patients WHERE id = ?",
            (patient_id,)
        )

        conn.commit()
        conn.close()

        try:
            log_action(
                "DELETE",
                "Patient",
                patient_id,
                f"Patient deleted: {patient_name}"
            )
        except Exception as log_error:
            print("PATIENT LOG ERROR:", repr(log_error))

        flash("Patient deleted successfully.", "success")
        return redirect(url_for("patients"))

    except Exception as e:
        conn.rollback()
        conn.close()

        print("PATIENT DELETE ERROR:", repr(e))
        flash(
            "Patient could not be deleted. Please check the Flask terminal.",
            "danger"
        )
        return redirect(url_for("patients"))



# ============================================================
# DOCTOR MANAGEMENT
# ============================================================

@app.route("/doctors", methods=["GET", "POST"])
@login_required
def doctors():
    conn = get_db()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        specialization = request.form.get("specialization", "").strip()
        chamber = request.form.get("chamber", "").strip()
        timing = request.form.get("timing", "").strip()

        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        department = request.form.get("department", "").strip()
        fee_value = request.form.get("fee", "0").strip()

        if not all([name, specialization, chamber, timing]):
            conn.close()
            flash("Please fill all required doctor details.", "warning")
            return redirect(url_for("doctors"))

        fee = safe_float(fee_value, 0)

        if fee is None or fee < 0:
            conn.close()
            flash("Please enter a valid consultation fee.", "danger")
            return redirect(url_for("doctors"))

        cursor = conn.execute(
            """
            INSERT INTO doctors (
                name, specialization, chamber, timing,
                phone, email, department, fee, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name, specialization, chamber, timing,
                phone, email, department, fee, "Active"
            )
        )

        doctor_id = cursor.lastrowid

        conn.commit()
        conn.close()

        log_action(
            "CREATE",
            "Doctor",
            doctor_id,
            f"Doctor added: {name}"
        )

        flash("Doctor added successfully.", "success")
        return redirect(url_for("doctors"))

    search = request.args.get("search", "").strip()

    if search:
        pattern = f"%{search}%"

        doctor_list = conn.execute(
            """
            SELECT *
            FROM doctors
            WHERE name LIKE ?
               OR specialization LIKE ?
               OR department LIKE ?
            ORDER BY id DESC
            """,
            (pattern, pattern, pattern)
        ).fetchall()
    else:
        doctor_list = conn.execute(
            """
            SELECT *
            FROM doctors
            ORDER BY id DESC
            """
        ).fetchall()

    department_list = conn.execute(
        """
        SELECT *
        FROM departments
        WHERE status = 'Active'
        ORDER BY name
        """
    ).fetchall()

    conn.close()

    return render_template(
        "doctors.html",
        doctors=doctor_list,
        departments=department_list,
        search=search
    )


# ============================================================
# EDIT DOCTOR
# ============================================================

@app.route("/edit_doctor/<int:doctor_id>", methods=["GET", "POST"])
@login_required
def edit_doctor(doctor_id):
    conn = get_db()

    doctor = conn.execute(
        "SELECT * FROM doctors WHERE id = ?",
        (doctor_id,)
    ).fetchone()

    if doctor is None:
        conn.close()
        flash("Doctor not found.", "danger")
        return redirect(url_for("doctors"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        specialization = request.form.get(
            "specialization", ""
        ).strip()
        chamber = request.form.get("chamber", "").strip()
        timing = request.form.get("timing", "").strip()

        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        department = request.form.get("department", "").strip()
        fee_value = request.form.get("fee", "0").strip()
        status = request.form.get("status", "Active").strip()

        if not all([name, specialization, chamber, timing]):
            conn.close()
            flash("Please fill all required doctor details.", "warning")
            return redirect(
                url_for("edit_doctor", doctor_id=doctor_id)
            )

        if status not in ("Active", "Inactive"):
            conn.close()
            flash("Invalid doctor status.", "danger")
            return redirect(
                url_for("edit_doctor", doctor_id=doctor_id)
            )

        fee = safe_float(fee_value, 0)

        if fee is None or fee < 0:
            conn.close()
            flash("Please enter a valid consultation fee.", "danger")
            return redirect(
                url_for("edit_doctor", doctor_id=doctor_id)
            )

        conn.execute(
            """
            UPDATE doctors
            SET name = ?,
                specialization = ?,
                chamber = ?,
                timing = ?,
                phone = ?,
                email = ?,
                department = ?,
                fee = ?,
                status = ?
            WHERE id = ?
            """,
            (
                name, specialization, chamber, timing,
                phone, email, department, fee, status,
                doctor_id
            )
        )

        conn.commit()
        conn.close()

        log_action(
            "UPDATE",
            "Doctor",
            doctor_id,
            f"Doctor updated: {name}"
        )

        flash("Doctor updated successfully.", "success")
        return redirect(url_for("doctors"))

    department_list = conn.execute(
        """
        SELECT *
        FROM departments
        ORDER BY name
        """
    ).fetchall()

    conn.close()

    return render_template(
        "edit_doctor.html",
        doctor=doctor,
        departments=department_list
    )


# ============================================================
# DELETE DOCTOR
# ============================================================

@app.route("/delete_doctor/<int:doctor_id>", methods=["POST"])
@login_required
def delete_doctor(doctor_id):
    conn = get_db()

    doctor = conn.execute(
        "SELECT * FROM doctors WHERE id = ?",
        (doctor_id,)
    ).fetchone()

    if doctor is None:
        conn.close()
        flash("Doctor not found.", "danger")
        return redirect(url_for("doctors"))

    doctor_name = doctor["name"]

    # Preserve history if the doctor has related records.
    appointment = conn.execute(
        """
        SELECT id
        FROM appointments
        WHERE doctor = ?
        LIMIT 1
        """,
        (doctor_name,)
    ).fetchone()

    emergency_record = conn.execute(
        """
        SELECT id
        FROM emergency
        WHERE doctor = ?
        LIMIT 1
        """,
        (doctor_name,)
    ).fetchone()

    if appointment or emergency_record:
        conn.execute(
            """
            UPDATE doctors
            SET status = 'Inactive'
            WHERE id = ?
            """,
            (doctor_id,)
        )

        conn.commit()
        conn.close()

        log_action(
            "UPDATE",
            "Doctor",
            doctor_id,
            f"Doctor deactivated because linked records exist: {doctor_name}"
        )

        flash(
            "Doctor has existing records and has been marked Inactive.",
            "warning"
        )
        return redirect(url_for("doctors"))

    conn.execute(
        "DELETE FROM doctors WHERE id = ?",
        (doctor_id,)
    )

    conn.commit()
    conn.close()

    log_action(
        "DELETE",
        "Doctor",
        doctor_id,
        f"Doctor deleted: {doctor_name}"
    )

    flash("Doctor deleted successfully.", "success")
    return redirect(url_for("doctors"))

# ============================================================
# DEPARTMENT MANAGEMENT
# ============================================================

@app.route("/departments", methods=["GET", "POST"])
@login_required
def departments():
    conn = get_db()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()

        if not name:
            conn.close()
            flash("Please enter department name.", "warning")
            return redirect(url_for("departments"))

        existing = conn.execute(
            "SELECT id FROM departments WHERE name = ?",
            (name,)
        ).fetchone()

        if existing:
            conn.close()
            flash("Department already exists.", "warning")
            return redirect(url_for("departments"))

        cursor = conn.execute(
            """
            INSERT INTO departments (name, description, status)
            VALUES (?, ?, 'Active')
            """,
            (name, description)
        )

        department_id = cursor.lastrowid

        conn.commit()
        conn.close()

        log_action(
            "CREATE",
            "Department",
            department_id,
            f"Department added: {name}"
        )

        flash("Department added successfully.", "success")
        return redirect(url_for("departments"))

    search = request.args.get("search", "").strip()

    if search:
        pattern = f"%{search}%"

        department_list = conn.execute(
            """
            SELECT *
            FROM departments
            WHERE name LIKE ? OR description LIKE ?
            ORDER BY id DESC
            """,
            (pattern, pattern)
        ).fetchall()
    else:
        department_list = conn.execute(
            """
            SELECT *
            FROM departments
            ORDER BY id DESC
            """
        ).fetchall()

    conn.close()

    return render_template(
        "departments.html",
        departments=department_list,
        search=search
    )


# ============================================================
# EDIT DEPARTMENT
# ============================================================

@app.route(
    "/edit_department/<int:department_id>",
    methods=["GET", "POST"]
)
@login_required
def edit_department(department_id):
    conn = get_db()

    department = conn.execute(
        "SELECT * FROM departments WHERE id = ?",
        (department_id,)
    ).fetchone()

    if department is None:
        conn.close()
        flash("Department not found.", "danger")
        return redirect(url_for("departments"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        status = request.form.get("status", "Active").strip()

        if not name:
            conn.close()
            flash("Department name is required.", "warning")
            return redirect(
                url_for(
                    "edit_department",
                    department_id=department_id
                )
            )

        if status not in ("Active", "Inactive"):
            conn.close()
            flash("Invalid department status.", "danger")
            return redirect(
                url_for(
                    "edit_department",
                    department_id=department_id
                )
            )

        duplicate = conn.execute(
            """
            SELECT id
            FROM departments
            WHERE name = ? AND id != ?
            """,
            (name, department_id)
        ).fetchone()

        if duplicate:
            conn.close()
            flash("Another department already uses this name.", "warning")
            return redirect(
                url_for(
                    "edit_department",
                    department_id=department_id
                )
            )

        conn.execute(
            """
            UPDATE departments
            SET name = ?, description = ?, status = ?
            WHERE id = ?
            """,
            (name, description, status, department_id)
        )

        conn.commit()
        conn.close()

        log_action(
            "UPDATE",
            "Department",
            department_id,
            f"Department updated: {name}"
        )

        flash("Department updated successfully.", "success")
        return redirect(url_for("departments"))

    conn.close()

    return render_template(
        "edit_department.html",
        department=department
    )


# ============================================================
# DELETE DEPARTMENT
# ============================================================

@app.route(
    "/delete_department/<int:department_id>",
    methods=["POST"]
)
@login_required
def delete_department(department_id):
    conn = get_db()

    department = conn.execute(
        "SELECT * FROM departments WHERE id = ?",
        (department_id,)
    ).fetchone()

    if department is None:
        conn.close()
        flash("Department not found.", "danger")
        return redirect(url_for("departments"))

    department_name = department["name"]

    # Check whether any doctor belongs to this department.
    linked_doctor = conn.execute(
        """
        SELECT id
        FROM doctors
        WHERE department = ?
        LIMIT 1
        """,
        (department_name,)
    ).fetchone()

    if linked_doctor:
        conn.execute(
            """
            UPDATE departments
            SET status = 'Inactive'
            WHERE id = ?
            """,
            (department_id,)
        )

        conn.commit()
        conn.close()

        log_action(
            "UPDATE",
            "Department",
            department_id,
            f"Department deactivated because doctors are linked: "
            f"{department_name}"
        )

        flash(
            "Doctors are linked to this department. "
            "The department has been marked Inactive instead.",
            "warning"
        )

        return redirect(url_for("departments"))

    conn.execute(
        "DELETE FROM departments WHERE id = ?",
        (department_id,)
    )

    conn.commit()
    conn.close()

    log_action(
        "DELETE",
        "Department",
        department_id,
        f"Department deleted: {department_name}"
    )

    flash("Department deleted successfully.", "success")
    return redirect(url_for("departments"))

# ============================================================
# APPOINTMENT MANAGEMENT
# ============================================================

def appointment_conflict(conn, doctor, date, time, exclude_id=None):
    """
    Check whether the doctor already has an appointment
    at the requested date and time.
    Cancelled appointments do not block a time slot.
    """

    query = """
        SELECT id
        FROM appointments
        WHERE doctor = ?
          AND date = ?
          AND time = ?
          AND (status IS NULL OR status != 'Cancelled')
    """

    params = [doctor, date, time]

    if exclude_id is not None:
        query += " AND id != ?"
        params.append(exclude_id)

    query += " LIMIT 1"

    return conn.execute(query, params).fetchone() is not None

@app.route("/appointments", methods=["GET", "POST"])
@login_required
def appointments():
    conn = get_db()

    if request.method == "POST":
        patient = request.form.get("patient", "").strip()
        doctor = request.form.get("doctor", "").strip()
        date = request.form.get("date", "").strip()
        time = request.form.get("time", "").strip()
        appointment_type = request.form.get("type", "").strip()

        # Validate required fields
        if not all([patient, doctor, date, time, appointment_type]):
            conn.close()
            flash("Please fill all appointment details.", "warning")
            return redirect(url_for("appointments"))

        # Accept any patient name entered in the appointment form
        if not patient:
            conn.close()
            flash("Please enter the patient's name.", "danger")
            return redirect(url_for("appointments"))

        # Confirm that the doctor exists and is active
        doctor_record = conn.execute(
            """
            SELECT id, name
            FROM doctors
            WHERE LOWER(TRIM(name)) = LOWER(TRIM(?))
              AND (status IS NULL OR status = 'Active')
            LIMIT 1
            """,
            (doctor,)
        ).fetchone()

        if doctor_record is None:
            conn.close()
            flash("Please select a valid active doctor.", "danger")
            return redirect(url_for("appointments"))

        doctor = doctor_record["name"]

        # Validate date and time
        from datetime import datetime, date as date_class

        try:
            appointment_date = datetime.strptime(date, "%Y-%m-%d").date()
            datetime.strptime(time, "%H:%M")
        except ValueError:
            conn.close()
            flash("Please enter a valid date and time.", "danger")
            return redirect(url_for("appointments"))

        if appointment_date < date_class.today():
            conn.close()
            flash("Appointment date cannot be in the past.", "danger")
            return redirect(url_for("appointments"))

        # Check whether the doctor already has an appointment
        if appointment_conflict(conn, doctor, date, time):
            conn.close()
            flash(
                "This doctor already has an appointment at the selected date and time.",
                "danger"
            )
            return redirect(url_for("appointments"))

        # Save appointment without requiring patient registration
        now = now_string()

        cursor = conn.execute(
            """
            INSERT INTO appointments
                (patient, doctor, date, time, type, status,
                 created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                patient,
                doctor,
                date,
                time,
                appointment_type,
                "Scheduled",
                now,
                now
            )
        )

        appointment_id = cursor.lastrowid
        conn.commit()
        conn.close()

        # Record the action
        log_action(
            "CREATE",
            "Appointment",
            appointment_id,
            f"Appointment booked for {patient} with {doctor}"
        )

        flash("Appointment booked successfully.", "success")
        return redirect(url_for("appointments"))

    # GET: Display appointments, patients, and active doctors
    search = request.args.get("search", "").strip()

    if search:
        appointments_list = conn.execute(
            """
            SELECT *
            FROM appointments
            WHERE patient LIKE ?
               OR doctor LIKE ?
               OR date LIKE ?
            ORDER BY id DESC
            """,
            (f"%{search}%", f"%{search}%", f"%{search}%")
        ).fetchall()
    else:
        appointments_list = conn.execute(
            """
            SELECT *
            FROM appointments
            ORDER BY id DESC
            """
        ).fetchall()

    patients = conn.execute(
        """
        SELECT *
        FROM patients
        ORDER BY name ASC
        """
    ).fetchall()

    doctors = conn.execute(
        """
        SELECT *
        FROM doctors
        WHERE status IS NULL OR status = 'Active'
        ORDER BY name ASC
        """
    ).fetchall()

    conn.close()

    return render_template(
        "appointments.html",
        appointments=appointments_list,
        patients=patients,
        doctors=doctors,
        search=search
    )
# ============================================================
# EDIT APPOINTMENT
# ============================================================

@app.route(
    "/edit_appointment/<int:appointment_id>",
    methods=["GET", "POST"]
)
@login_required
def edit_appointment(appointment_id):
    conn = get_db()

    try:
        appointment = conn.execute(
            "SELECT * FROM appointments WHERE id = ?",
            (appointment_id,)
        ).fetchone()

        if appointment is None:
            flash("Appointment not found.", "danger")
            return redirect(url_for("appointments"))

        if request.method == "POST":
            patient = request.form.get("patient", "").strip()
            doctor = request.form.get("doctor", "").strip()
            date = request.form.get("date", "").strip()
            time = request.form.get("time", "").strip()
            appointment_type = request.form.get("type", "").strip()
            status = request.form.get("status", "Scheduled").strip() or "Scheduled"

            valid_statuses = (
                "Scheduled",
                "Confirmed",
                "Completed",
                "Cancelled",
                "No Show"
            )

            if not all([patient, doctor, date, time, appointment_type]):
                flash("Please fill all appointment details.", "warning")
            elif status not in valid_statuses:
                flash("Invalid appointment status.", "danger")
            else:
                # Appointment booking accepts a patient name typed by the user;
                # therefore editing must not require a separate patient record.
                # If a registered patient has the same name, keep its canonical spelling.
                registered_patient = conn.execute(
                    """
                    SELECT name
                    FROM patients
                    WHERE LOWER(TRIM(name)) = LOWER(TRIM(?))
                    ORDER BY id
                    LIMIT 1
                    """,
                    (patient,)
                ).fetchone()
                if registered_patient is not None:
                    patient = registered_patient["name"]

                # The selected doctor must be active, except that this appointment's
                # currently assigned doctor may remain selected if now inactive.
                doctor_record = conn.execute(
                    """
                    SELECT name
                    FROM doctors
                    WHERE LOWER(TRIM(name)) = LOWER(TRIM(?))
                      AND (
                          status IS NULL
                          OR TRIM(status) = ''
                          OR LOWER(TRIM(status)) = 'active'
                          OR LOWER(TRIM(name)) = LOWER(TRIM(?))
                      )
                    LIMIT 1
                    """,
                    (doctor, appointment["doctor"] or "")
                ).fetchone()

                if doctor_record is None:
                    flash("Please select a valid active doctor.", "danger")
                else:
                    doctor = doctor_record["name"]
                    try:
                        appointment_date = datetime.strptime(date, "%Y-%m-%d").date()
                        datetime.strptime(time, "%H:%M")
                    except ValueError:
                        flash("Please enter a valid date and time.", "danger")
                    else:
                        if status != "Cancelled" and appointment_date < datetime.now().date():
                            flash("Appointment date cannot be in the past.", "warning")
                        elif status != "Cancelled" and appointment_conflict(
                            conn,
                            doctor,
                            date,
                            time,
                            exclude_id=appointment_id
                        ):
                            flash(
                                "This doctor already has an appointment at the selected date and time.",
                                "warning"
                            )
                        else:
                            conn.execute(
                                """
                                UPDATE appointments
                                SET patient = ?,
                                    doctor = ?,
                                    date = ?,
                                    time = ?,
                                    type = ?,
                                    status = ?,
                                    updated_at = ?
                                WHERE id = ?
                                """,
                                (
                                    patient,
                                    doctor,
                                    date,
                                    time,
                                    appointment_type,
                                    status,
                                    now_string(),
                                    appointment_id
                                )
                            )
                            conn.commit()
                            conn.close()

                            try:
                                log_action(
                                    "UPDATE",
                                    "Appointment",
                                    appointment_id,
                                    f"Appointment updated for {patient} with {doctor}"
                                )
                            except Exception as log_error:
                                print("APPOINTMENT LOG ERROR:", repr(log_error))

                            flash("Appointment updated successfully.", "success")
                            return redirect(url_for("appointments"))

            # Keep the edit page and its current values visible after validation errors.
            appointment = conn.execute(
                "SELECT * FROM appointments WHERE id = ?",
                (appointment_id,)
            ).fetchone()

        patient_list = conn.execute(
            """
            SELECT id, name
            FROM patients
            ORDER BY name COLLATE NOCASE
            """
        ).fetchall()

        doctor_list = conn.execute(
            """
            SELECT id, name, specialization, status
            FROM doctors
            WHERE status IS NULL
               OR TRIM(status) = ''
               OR LOWER(TRIM(status)) = 'active'
               OR LOWER(TRIM(name)) = LOWER(TRIM(?))
            ORDER BY name COLLATE NOCASE
            """,
            (appointment["doctor"] or "",)
        ).fetchall()

        return render_template(
            "edit_appointment.html",
            appointment=appointment,
            patients=patient_list,
            doctors=doctor_list
        )

    except sqlite3.Error as error:
        conn.rollback()
        print("EDIT APPOINTMENT DATABASE ERROR:", repr(error))
        flash("Unable to update this appointment. Please check the details and try again.", "danger")
        return redirect(url_for("appointments"))
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ============================================================
# DELETE APPOINTMENT
# ============================================================

@app.route(
    "/delete_appointment/<int:appointment_id>",
    methods=["POST"]
)
@login_required
def delete_appointment(appointment_id):
    conn = get_db()

    try:
        appointment = conn.execute(
            """
            SELECT id, patient, doctor
            FROM appointments
            WHERE id = ?
            """,
            (appointment_id,)
        ).fetchone()

        if appointment is None:
            flash("Appointment not found.", "danger")
            return redirect(url_for("appointments"))

        conn.execute(
            """
            DELETE FROM appointments
            WHERE id = ?
            """,
            (appointment_id,)
        )

        conn.commit()

        log_action(
            "DELETE",
            "Appointment",
            appointment_id,
            (
                f"Appointment deleted for {appointment['patient']} "
                f"with {appointment['doctor']}"
            )
        )

        flash("Appointment deleted successfully.", "success")

    except Exception:
        conn.rollback()
        flash(
            "Appointment could not be deleted. Please check the application error log.",
            "danger"
        )

    finally:
        conn.close()

    return redirect(url_for("appointments"))



# ============================================================
# BILLING MANAGEMENT
# Replace your existing BILLING MANAGEMENT section with this code.
# This is the billing section, not your entire app.py file.
# ============================================================


def ensure_billing_items_table(conn):
    """Create a table for the individual services on each bill."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS billing_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bill_id INTEGER NOT NULL,
            description TEXT NOT NULL,
            amount REAL NOT NULL DEFAULT 0,
            FOREIGN KEY (bill_id) REFERENCES billing(id)
        )
    """)


@app.route("/billing", methods=["GET", "POST"])
@login_required
def billing():
    conn = get_db()

    try:
        ensure_billing_items_table(conn)
        conn.commit()

        if request.method == "POST":
            patient = request.form.get("patient", "").strip()
            bill_date = request.form.get(
                "date", datetime.now().strftime("%Y-%m-%d")
            ).strip()
            payment_method = request.form.get(
                "payment_method",
                request.form.get("payment_mode", "Cash")
            ).strip()

            # New form: multiple service descriptions and amounts.
            item_descriptions = request.form.getlist("item_description[]")
            item_amounts = request.form.getlist("item_amount[]")

            # Compatibility with the previous single-description form.
            if not item_descriptions:
                old_description = request.form.get("description", "").strip()
                old_amount = request.form.get(
                    "amount", request.form.get("total_amount", "0")
                ).strip()
                if old_description:
                    item_descriptions = [old_description]
                    item_amounts = [old_amount]

            # The new HTML uses name="paid"; accept paid_amount as well.
            paid_value = request.form.get(
                "paid", request.form.get("paid_amount", "0")
            ).strip()

            if not patient:
                flash("Please enter the patient name.", "warning")
                return redirect(url_for("billing"))

            if not bill_date:
                bill_date = datetime.now().strftime("%Y-%m-%d")

            try:
                datetime.strptime(bill_date, "%Y-%m-%d")
            except ValueError:
                flash("Please enter a valid billing date.", "danger")
                return redirect(url_for("billing"))

            if not item_descriptions or len(item_descriptions) != len(item_amounts):
                flash("Please add at least one complete service.", "warning")
                return redirect(url_for("billing"))

            items = []
            total = 0.0

            for item_description, item_amount_value in zip(
                item_descriptions, item_amounts
            ):
                item_description = item_description.strip()
                item_amount = safe_float(item_amount_value)

                if not item_description:
                    flash("Please enter a description for every service.", "warning")
                    return redirect(url_for("billing"))

                if item_amount is None or item_amount <= 0:
                    flash("Every service amount must be greater than zero.", "danger")
                    return redirect(url_for("billing"))

                item_amount = round(item_amount, 2)
                items.append({
                    "description": item_description,
                    "amount": item_amount
                })
                total += item_amount

            total = round(total, 2)
            paid = safe_float(paid_value)

            if paid is None or paid < 0:
                flash("Please enter a valid paid amount.", "danger")
                return redirect(url_for("billing"))

            paid = round(paid, 2)
            if paid > total:
                flash("Paid amount cannot exceed the total amount.", "danger")
                return redirect(url_for("billing"))

            if payment_method not in (
                "Cash", "UPI", "Card", "Net Banking", "Bank Transfer", "Other"
            ):
                flash("Please select a valid payment method.", "danger")
                return redirect(url_for("billing"))

            if paid >= total:
                status = "Paid"
            elif paid > 0:
                status = "Partial"
            else:
                status = "Pending"

            # Preserve a readable combined description in the existing billing table.
            description = ", ".join(item["description"] for item in items)
            bill_number = (
                "RCB-" + datetime.now().strftime("%Y%m%d%H%M%S")
                + "-" + str(datetime.now().microsecond // 1000)
            )

            try:
                cursor = conn.execute("""
                    INSERT INTO billing (
                        patient, amount, date, doctor, bill_number, description,
                        discount, tax, total, paid, payment_method, status, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    patient, total, bill_date, "", bill_number, description,
                    0, 0, total, paid, payment_method, status, now_string()
                ))

                bill_id = cursor.lastrowid

                for item in items:
                    conn.execute("""
                        INSERT INTO billing_items (bill_id, description, amount)
                        VALUES (?, ?, ?)
                    """, (bill_id, item["description"], item["amount"]))

                conn.commit()

            except Exception as e:
                conn.rollback()
                print("BILL CREATION ERROR:", repr(e))
                flash(
                    "Bill could not be created. Check the VS Code terminal for the error.",
                    "danger"
                )
                return redirect(url_for("billing"))

            try:
                log_action(
                    "CREATE", "Billing", bill_id,
                    f"Bill created for {patient}: {bill_number}"
                )
            except Exception as e:
                print("BILL LOG ERROR:", repr(e))

            flash("Bill created successfully.", "success")
            return redirect(url_for("billing"))

        # GET: Search and show billing records.
        search = request.args.get("search", "").strip()
        if search:
            pattern = f"%{search}%"
            bills = conn.execute("""
                SELECT * FROM billing
                WHERE patient LIKE ?
                   OR bill_number LIKE ?
                   OR CAST(id AS TEXT) LIKE ?
                   OR status LIKE ?
                   OR description LIKE ?
                ORDER BY id DESC
            """, (pattern, pattern, pattern, pattern, pattern)).fetchall()
        else:
            bills = conn.execute(
                "SELECT * FROM billing ORDER BY id DESC"
            ).fetchall()

        patients = conn.execute(
            "SELECT id, name FROM patients ORDER BY name"
        ).fetchall()
        total_bills = conn.execute(
            "SELECT COUNT(*) FROM billing"
        ).fetchone()[0]

        return render_template(
            "billing.html",
            bills=bills,
            patients=patients,
            total_bills=total_bills,
            search=search,
            today=datetime.now().strftime("%Y-%m-%d")
        )

    except Exception as e:
        print("BILLING PAGE ERROR:", repr(e))
        flash("An error occurred in Billing Management.", "danger")
        return redirect(url_for("index"))

    finally:
        conn.close()


# ============================================================
# EDIT BILL
# Supports old edit form and saves line items if item fields are submitted.
# ============================================================

@app.route("/edit_bill/<int:bill_id>", methods=["GET", "POST"])
@login_required
def edit_bill(bill_id):
    conn = get_db()

    try:
        ensure_billing_items_table(conn)
        bill = conn.execute(
            "SELECT * FROM billing WHERE id = ?", (bill_id,)
        ).fetchone()

        if bill is None:
            flash("Bill not found.", "danger")
            return redirect(url_for("billing"))

        if request.method == "POST":
            patient = request.form.get("patient", "").strip()
            doctor = request.form.get("doctor", "").strip()
            bill_date = request.form.get("date", "").strip()
            payment_method = request.form.get("payment_method", "Cash").strip()

            item_descriptions = request.form.getlist("item_description[]")
            item_amounts = request.form.getlist("item_amount[]")

            # Existing edit_bill.html may still submit a single description/amount.
            if not item_descriptions:
                description = request.form.get("description", "").strip()
                amount_value = request.form.get("amount", "0").strip()
                if not description:
                    description = bill["description"] or "Existing bill"
                item_descriptions = [description]
                item_amounts = [amount_value]

            discount = safe_float(request.form.get("discount", "0"))
            tax = safe_float(request.form.get("tax", "0"))
            paid = safe_float(request.form.get(
                "paid", request.form.get("paid_amount", "0")
            ))

            if not patient or not bill_date:
                flash("Patient name and billing date are required.", "warning")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            try:
                datetime.strptime(bill_date, "%Y-%m-%d")
            except ValueError:
                flash("Please enter a valid billing date.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            if any(value is None for value in (discount, tax, paid)):
                flash("Please enter valid billing amounts.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            if discount < 0 or tax < 0 or paid < 0:
                flash("Discount, tax, and paid amount cannot be negative.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            items = []
            items_total = 0.0
            for item_description, item_amount_value in zip(
                item_descriptions, item_amounts
            ):
                item_description = item_description.strip()
                item_amount = safe_float(item_amount_value)
                if not item_description or item_amount is None or item_amount <= 0:
                    flash("Please check every service description and amount.", "danger")
                    return redirect(url_for("edit_bill", bill_id=bill_id))
                item_amount = round(item_amount, 2)
                items.append({"description": item_description, "amount": item_amount})
                items_total += item_amount

            amount = round(items_total, 2)
            if discount > amount:
                flash("Discount cannot exceed the services total.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            if tax > amount - discount:
                flash("Tax cannot exceed the amount after discount.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            total = round(amount - discount + tax, 2)
            if paid > total:
                flash("Paid amount cannot exceed the bill total.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            if payment_method not in (
                "Cash", "UPI", "Card", "Net Banking", "Bank Transfer", "Other"
            ):
                flash("Invalid payment method.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            if paid >= total and total > 0:
                status = "Paid"
            elif paid > 0:
                status = "Partial"
            else:
                status = "Pending"

            description = ", ".join(item["description"] for item in items)

            try:
                conn.execute("""
                    UPDATE billing
                    SET patient = ?, amount = ?, date = ?, doctor = ?,
                        description = ?, discount = ?, tax = ?, total = ?,
                        paid = ?, payment_method = ?, status = ?
                    WHERE id = ?
                """, (
                    patient, amount, bill_date, doctor, description,
                    discount, tax, total, paid, payment_method, status, bill_id
                ))

                conn.execute(
                    "DELETE FROM billing_items WHERE bill_id = ?", (bill_id,)
                )
                for item in items:
                    conn.execute("""
                        INSERT INTO billing_items (bill_id, description, amount)
                        VALUES (?, ?, ?)
                    """, (bill_id, item["description"], item["amount"]))

                conn.commit()

            except Exception as e:
                conn.rollback()
                print("BILL UPDATE ERROR:", repr(e))
                flash("Bill could not be updated. Check the VS Code terminal.", "danger")
                return redirect(url_for("edit_bill", bill_id=bill_id))

            try:
                log_action("UPDATE", "Billing", bill_id, f"Bill updated for {patient}")
            except Exception as e:
                print("BILL UPDATE LOG ERROR:", repr(e))

            flash("Bill updated successfully.", "success")
            return redirect(url_for("billing"))

        patient_list = conn.execute(
            "SELECT id, name FROM patients ORDER BY name"
        ).fetchall()
        doctor_list = conn.execute(
            "SELECT name FROM doctors ORDER BY name"
        ).fetchall()
        bill_items = conn.execute(
            "SELECT * FROM billing_items WHERE bill_id = ? ORDER BY id",
            (bill_id,)
        ).fetchall()

        # Older bills may not have separate item rows yet. Show their saved
        # description and amount as one editable item instead of a blank form.
        if not bill_items:
            bill_items = [{
                "description": bill["description"] or "Existing bill",
                "amount": bill["total"] or bill["amount"] or 0
            }]

        return render_template(
            "edit_bill.html",
            bill=bill,
            bill_items=bill_items,
            items=bill_items,
            patients=patient_list,
            doctors=doctor_list
        )

    finally:
        conn.close()


# ============================================================
# PRINT BILL
# ============================================================

@app.route("/print_bill/<int:bill_id>")
@login_required
def print_bill(bill_id):
    conn = get_db()

    try:
        ensure_billing_items_table(conn)
        bill = conn.execute(
            "SELECT * FROM billing WHERE id = ?", (bill_id,)
        ).fetchone()

        if bill is None:
            flash("Bill not found.", "danger")
            return redirect(url_for("billing"))

        bill_items = conn.execute(
            "SELECT * FROM billing_items WHERE bill_id = ? ORDER BY id",
            (bill_id,)
        ).fetchall()

        return render_template(
            "print_bill.html",
            bill=bill,
            bill_items=bill_items
        )

    finally:
        conn.close()


# ============================================================
# DELETE BILL - PERMANENT DELETE
# ============================================================

@app.route("/delete_bill/<int:bill_id>", methods=["POST"])
@login_required
def delete_bill(bill_id):
    conn = get_db()

    try:
        ensure_billing_items_table(conn)
        bill = conn.execute(
            "SELECT * FROM billing WHERE id = ?", (bill_id,)
        ).fetchone()

        if bill is None:
            flash("Bill not found.", "danger")
            return redirect(url_for("billing"))

        conn.execute(
            "DELETE FROM billing_items WHERE bill_id = ?", (bill_id,)
        )
        conn.execute(
            "DELETE FROM billing WHERE id = ?", (bill_id,)
        )
        conn.commit()

        try:
            log_action(
                "DELETE", "Billing", bill_id,
                f"Bill deleted for {bill['patient']}"
            )
        except Exception as e:
            print("BILL DELETE LOG ERROR:", repr(e))

        flash("Bill deleted successfully.", "success")

    except Exception as e:
        conn.rollback()
        print("BILL DELETE ERROR:", repr(e))
        flash("Bill could not be deleted.", "danger")

# ============================================================
# EMERGENCY MANAGEMENT
# ============================================================

def emergency_form_value(*names, default=""):
    """Read a form field using the new name first, with legacy-name support."""
    for name in names:
        value = request.form.get(name)
        if value is not None:
            return value.strip()
    return default


def emergency_row_for_template(row):
    """Provide new and legacy field names to existing templates."""
    if row is None:
        return None
    record = dict(row)
    record["emergency_type"] = record.get("condition", "")
    record["emergency_date"] = record.get("date", "")
    record["description"] = record.get("notes", "")
    record["emergency_time"] = record.get("emergency_time", "") or ""
    return record


@app.route("/emergency", methods=["GET", "POST"])
@login_required
def emergency():
    conn = get_db()

    if request.method == "POST":
        # New template names are supported; old names continue to work too.
        patient = emergency_form_value("patient")
        condition = emergency_form_value("emergency_type", "condition")
        doctor = emergency_form_value("doctor")
        emergency_date = emergency_form_value("emergency_date", "date")
        emergency_time = emergency_form_value("emergency_time", "time")
        priority = emergency_form_value("priority", default="Medium")
        notes = emergency_form_value("description", "notes")
        phone = emergency_form_value("phone")
        age_value = emergency_form_value("age")
        gender = emergency_form_value("gender")
        status = emergency_form_value("status", default="Open") or "Open"

        if not all([patient, condition, doctor, emergency_date]):
            conn.close()
            flash("Please fill all required emergency details.", "warning")
            return redirect(url_for("emergency"))

        try:
            datetime.strptime(emergency_date, "%Y-%m-%d")
        except ValueError:
            conn.close()
            flash("Please enter a valid emergency date.", "danger")
            return redirect(url_for("emergency"))

        if emergency_time:
            try:
                datetime.strptime(emergency_time, "%H:%M")
            except ValueError:
                conn.close()
                flash("Please enter a valid emergency time.", "danger")
                return redirect(url_for("emergency"))

        age = None
        if age_value:
            try:
                age = int(age_value)
                if age < 0 or age > 125:
                    raise ValueError
            except ValueError:
                conn.close()
                flash("Please enter a valid patient age.", "danger")
                return redirect(url_for("emergency"))

        valid_priorities = ("Critical", "High", "Medium", "Low", "Normal")
        valid_statuses = (
            "Open", "In Progress", "Closed",
            "Active", "Under Treatment", "Resolved"
        )

        if priority not in valid_priorities:
            conn.close()
            flash("Please select a valid emergency priority.", "danger")
            return redirect(url_for("emergency"))

        if status not in valid_statuses:
            conn.close()
            flash("Please select a valid emergency status.", "danger")
            return redirect(url_for("emergency"))

        # Store the selected doctor using the exact spelling in the database.
        doctor_record = conn.execute(
            """
            SELECT name
            FROM doctors
            WHERE LOWER(TRIM(name)) = LOWER(TRIM(?))
              AND (
                    status IS NULL OR TRIM(status) = ''
                    OR LOWER(TRIM(status)) = 'active'
                  )
            LIMIT 1
            """,
            (doctor,)
        ).fetchone()

        if doctor_record is None:
            conn.close()
            flash("Please select a valid active doctor.", "danger")
            return redirect(url_for("emergency"))

        doctor = doctor_record["name"]

        try:
            cursor = conn.execute(
                """
                INSERT INTO emergency (
                    patient, condition, doctor, date, status,
                    phone, age, gender, priority, notes,
                    emergency_time, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    patient, condition, doctor, emergency_date, status,
                    phone, age, gender, priority, notes,
                    emergency_time, now_string()
                )
            )
            emergency_id = cursor.lastrowid
            conn.commit()
        except sqlite3.Error as error:
            conn.rollback()
            print("EMERGENCY ADD ERROR:", repr(error))
            conn.close()
            flash("Emergency case could not be saved. Please check the application log.", "danger")
            return redirect(url_for("emergency"))

        conn.close()
        try:
            log_action(
                "CREATE", "Emergency", emergency_id,
                f"Emergency record created for {patient}"
            )
        except Exception as error:
            print("EMERGENCY LOG ERROR:", repr(error))

        flash("Emergency case added successfully.", "success")
        return redirect(url_for("emergency"))

    search = request.args.get("search", "").strip()
    if search:
        pattern = f"%{search}%"
        emergency_rows = conn.execute(
            """
            SELECT *
            FROM emergency
            WHERE patient LIKE ?
               OR condition LIKE ?
               OR doctor LIKE ?
               OR phone LIKE ?
               OR notes LIKE ?
            ORDER BY id DESC
            """,
            (pattern, pattern, pattern, pattern, pattern)
        ).fetchall()
    else:
        emergency_rows = conn.execute(
            "SELECT * FROM emergency ORDER BY id DESC"
        ).fetchall()

    # Convert SQLite rows to dictionaries with aliases used by both template versions.
    emergency_list = [
        emergency_row_for_template(row) for row in emergency_rows
    ]

    doctor_list = conn.execute(
        """
        SELECT name
        FROM doctors
        WHERE status IS NULL
           OR TRIM(status) = ''
           OR LOWER(TRIM(status)) = 'active'
        ORDER BY name COLLATE NOCASE
        """
    ).fetchall()

    conn.close()
    return render_template(
        "emergency.html",
        emergencies=emergency_list,
        doctors=doctor_list,
        # Patient names are typed manually in the emergency form.
        patients=[],
        search=search
    )


# ============================================================
# EDIT EMERGENCY RECORD
# ============================================================

@app.route(
    "/edit_emergency/<int:emergency_id>",
    methods=["GET", "POST"]
)
@login_required
def edit_emergency(emergency_id):
    conn = get_db()

    try:
        emergency_record = conn.execute(
            "SELECT * FROM emergency WHERE id = ?",
            (emergency_id,)
        ).fetchone()

        if emergency_record is None:
            flash("Emergency record not found.", "danger")
            return redirect(url_for("emergency"))

        if request.method == "POST":
            patient = emergency_form_value("patient")
            condition = emergency_form_value("emergency_type", "condition")
            doctor = emergency_form_value("doctor")
            emergency_date = emergency_form_value("emergency_date", "date")
            emergency_time = emergency_form_value("emergency_time", "time")
            priority = emergency_form_value("priority", default="Medium")
            notes = emergency_form_value("description", "notes")
            phone = emergency_form_value("phone")
            age_value = emergency_form_value("age")
            gender = emergency_form_value("gender")
            status = emergency_form_value("status", default="Open") or "Open"

            if not all([patient, condition, doctor, emergency_date]):
                flash("Please fill all required emergency details.", "warning")
            else:
                try:
                    datetime.strptime(emergency_date, "%Y-%m-%d")
                    if emergency_time:
                        datetime.strptime(emergency_time, "%H:%M")
                except ValueError:
                    flash("Please enter a valid emergency date and time.", "danger")
                else:
                    age = None
                    age_valid = True
                    if age_value:
                        try:
                            age = int(age_value)
                            if age < 0 or age > 125:
                                raise ValueError
                        except ValueError:
                            age_valid = False
                            flash("Please enter a valid patient age.", "danger")

                    valid_priorities = ("Critical", "High", "Medium", "Low", "Normal")
                    valid_statuses = (
                        "Open", "In Progress", "Closed",
                        "Active", "Under Treatment", "Resolved"
                    )

                    if age_valid:
                        if priority not in valid_priorities:
                            flash("Please select a valid emergency priority.", "danger")
                        elif status not in valid_statuses:
                            flash("Please select a valid emergency status.", "danger")
                        else:
                            doctor_record = conn.execute(
                                """
                                SELECT name
                                FROM doctors
                                WHERE LOWER(TRIM(name)) = LOWER(TRIM(?))
                                  AND (
                                        status IS NULL OR TRIM(status) = ''
                                        OR LOWER(TRIM(status)) = 'active'
                                        OR LOWER(TRIM(name)) = LOWER(TRIM(?))
                                      )
                                LIMIT 1
                                """,
                                (doctor, emergency_record["doctor"] or "")
                            ).fetchone()

                            if doctor_record is None:
                                flash("Please select a valid active doctor.", "danger")
                            else:
                                doctor = doctor_record["name"]
                                conn.execute(
                                    """
                                    UPDATE emergency
                                    SET patient = ?,
                                        condition = ?,
                                        doctor = ?,
                                        date = ?,
                                        status = ?,
                                        phone = ?,
                                        age = ?,
                                        gender = ?,
                                        priority = ?,
                                        notes = ?,
                                        emergency_time = ?
                                    WHERE id = ?
                                    """,
                                    (
                                        patient, condition, doctor, emergency_date,
                                        status, phone, age, gender, priority, notes,
                                        emergency_time, emergency_id
                                    )
                                )
                                conn.commit()
                                conn.close()

                                try:
                                    log_action(
                                        "UPDATE", "Emergency", emergency_id,
                                        f"Emergency record updated for {patient}"
                                    )
                                except Exception as error:
                                    print("EMERGENCY LOG ERROR:", repr(error))

                                flash("Emergency record updated successfully.", "success")
                                return redirect(url_for("emergency"))

        # Refresh after validation errors, and expose both old/new template keys.
        emergency_record = conn.execute(
            "SELECT * FROM emergency WHERE id = ?",
            (emergency_id,)
        ).fetchone()

        doctor_rows = conn.execute(
            """
            SELECT name
            FROM doctors
            WHERE status IS NULL
               OR TRIM(status) = ''
               OR LOWER(TRIM(status)) = 'active'
               OR LOWER(TRIM(name)) = LOWER(TRIM(?))
            ORDER BY name COLLATE NOCASE
            """,
            (emergency_record["doctor"] or "",)
        ).fetchall()

        return render_template(
            "edit_emergency.html",
            emergency=emergency_row_for_template(emergency_record),
            doctors=doctor_rows,
            patients=[]
        )

    except sqlite3.Error as error:
        conn.rollback()
        app.logger.exception("Emergency update failed: %s", error)
        flash("Emergency case could not be updated. Please try again.", "danger")
        return redirect(url_for("emergency"))
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ============================================================
# DELETE EMERGENCY RECORD - PERMANENT DELETE
# Existing URL retained so existing links continue to work.
# ============================================================

@app.route(
    "/delete_emergency/<int:emergency_id>",
    methods=["POST"]
)
@login_required
def delete_emergency(emergency_id):
    conn = get_db()
    try:
        emergency_record = conn.execute(
            "SELECT id, patient FROM emergency WHERE id = ?",
            (emergency_id,)
        ).fetchone()

        if emergency_record is None:
            flash("Emergency record not found.", "danger")
            return redirect(url_for("emergency"))

        conn.execute(
            "DELETE FROM emergency WHERE id = ?",
            (emergency_id,)
        )
        conn.commit()

        try:
            log_action(
                "DELETE", "Emergency", emergency_id,
                f"Emergency record deleted for {emergency_record['patient']}"
            )
        except Exception as error:
            print("EMERGENCY LOG ERROR:", repr(error))

        flash("Emergency record deleted successfully.", "success")
    except sqlite3.Error as error:
        conn.rollback()
        app.logger.exception("Emergency delete failed: %s", error)
        flash("Emergency record could not be deleted.", "danger")
    finally:
        conn.close()

    return redirect(url_for("emergency"))

# ============================================================
# REPORTS MANAGEMENT
# ============================================================

@app.route("/reports")
@login_required
def reports():
    conn = get_db()

    # --------------------------------------------------------
    # Total records
    # --------------------------------------------------------

    patient_count = conn.execute(
        "SELECT COUNT(*) FROM patients"
    ).fetchone()[0]

    doctor_count = conn.execute(
        "SELECT COUNT(*) FROM doctors"
    ).fetchone()[0]

    appointment_count = conn.execute(
        "SELECT COUNT(*) FROM appointments"
    ).fetchone()[0]

    bill_count = conn.execute(
        "SELECT COUNT(*) FROM billing"
    ).fetchone()[0]

    emergency_count = conn.execute(
        "SELECT COUNT(*) FROM emergency"
    ).fetchone()[0]

    # --------------------------------------------------------
    # Appointment status summary
    # --------------------------------------------------------

    appointment_summary = conn.execute(
        """
        SELECT
            COALESCE(status, 'Scheduled') AS status,
            COUNT(*) AS total
        FROM appointments
        GROUP BY COALESCE(status, 'Scheduled')
        ORDER BY total DESC
        """
    ).fetchall()

    # --------------------------------------------------------
    # Billing summary
    # --------------------------------------------------------

    billing_summary = conn.execute(
        """
        SELECT
            COUNT(*) AS bill_count,
            COALESCE(SUM(total), SUM(amount), 0) AS total_amount,
            COALESCE(SUM(paid), 0) AS total_paid
        FROM billing
        WHERE status IS NULL OR status != 'Cancelled'
        """
    ).fetchone()

    total_amount = billing_summary["total_amount"] or 0
    total_paid = billing_summary["total_paid"] or 0
    pending_amount = round(total_amount - total_paid, 2)

    # --------------------------------------------------------
    # Emergency status summary
    # --------------------------------------------------------

    emergency_summary = conn.execute(
        """
        SELECT
            COALESCE(status, 'Active') AS status,
            COUNT(*) AS total
        FROM emergency
        GROUP BY COALESCE(status, 'Active')
        ORDER BY total DESC
        """
    ).fetchall()

    # --------------------------------------------------------
    # Recent appointments
    # --------------------------------------------------------

    recent_appointments = conn.execute(
        """
        SELECT *
        FROM appointments
        ORDER BY date DESC, time DESC, id DESC
        LIMIT 10
        """
    ).fetchall()

    # --------------------------------------------------------
    # Recent bills
    # --------------------------------------------------------

    recent_bills = conn.execute(
        """
        SELECT *
        FROM billing
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

        # --------------------------------------------------------
    # Department-wise doctor count and status
    # --------------------------------------------------------

    department_summary = conn.execute(
        """
        SELECT
            COALESCE(NULLIF(TRIM(d.department), ''), 'Not Assigned')
                AS department_name,
            COALESCE(dep.status, '-') AS status,
            COUNT(d.id) AS total_doctors
        FROM doctors d
        LEFT JOIN departments dep
            ON LOWER(TRIM(dep.name)) = LOWER(TRIM(d.department))
        GROUP BY
            COALESCE(NULLIF(TRIM(d.department), ''), 'Not Assigned'),
            dep.status
        ORDER BY total_doctors DESC, department_name ASC
        """
    ).fetchall()


        # --------------------------------------------------------
    # Monthly billing summary
    # --------------------------------------------------------

    monthly_billing = conn.execute(
        """
        SELECT
            strftime('%Y-%m', date) AS month,
            COUNT(*) AS bill_count,
            SUM(
                CASE
                    WHEN total IS NOT NULL AND total > 0 THEN total
                    WHEN amount IS NOT NULL THEN amount
                    ELSE 0
                END
            ) AS total_amount,
            SUM(COALESCE(paid, 0)) AS total_paid
        FROM billing
        WHERE (status IS NULL OR status != 'Cancelled')
          AND strftime('%Y-%m', date) IS NOT NULL
        GROUP BY strftime('%Y-%m', date)
        ORDER BY month DESC
        LIMIT 12
        """
    ).fetchall()

    conn.close()

    return render_template(
        "reports.html",
        patient_count=patient_count,
        doctor_count=doctor_count,
        appointment_count=appointment_count,
        bill_count=bill_count,
        emergency_count=emergency_count,
        appointment_summary=appointment_summary,
        billing_summary=billing_summary,
        total_amount=total_amount,
        total_paid=total_paid,
        pending_amount=pending_amount,
        emergency_summary=emergency_summary,
        recent_appointments=recent_appointments,
        recent_bills=recent_bills,
        department_summary=department_summary,
        monthly_billing=monthly_billing
    )


# ============================================================
# ACTIVITY LOG REPORT
# ============================================================

@app.route("/activity_logs")
@admin_required
def activity_logs():
    conn = get_db()

    search = request.args.get("search", "").strip()

    if search:
        pattern = f"%{search}%"

        logs = conn.execute(
            """
            SELECT *
            FROM activity_logs
            WHERE username LIKE ?
               OR action LIKE ?
               OR module LIKE ?
               OR details LIKE ?
            ORDER BY id DESC
            LIMIT 500
            """,
            (pattern, pattern, pattern, pattern)
        ).fetchall()
    else:
        logs = conn.execute(
            """
            SELECT *
            FROM activity_logs
            ORDER BY id DESC
            LIMIT 500
            """
        ).fetchall()

    conn.close()

    return render_template(
        "reports.html",
        logs=logs,
        search=search
    )
# ============================================================
# DATABASE BACKUP
# ============================================================

@app.route("/backup_database")
@admin_required
def backup_database():
    import shutil

    from flask import send_file, flash, redirect, url_for

    try:
        if not os.path.exists(DATABASE):
            flash("Database file does not exist.", "danger")
            return redirect(url_for("index"))

        backup_folder = os.path.join(BASE_DIR, "backups")
        os.makedirs(backup_folder, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        backup_filename = f"hospital_backup_{timestamp}.db"
        backup_path = os.path.join(
            backup_folder,
            backup_filename
        )

        # SQLite-safe backup
        source_conn = sqlite3.connect(DATABASE)
        backup_conn = sqlite3.connect(backup_path)

        try:
            source_conn.backup(backup_conn)
        finally:
            backup_conn.close()
            source_conn.close()

        return send_file(
            backup_path,
            as_attachment=True,
            download_name=backup_filename
        )

    except Exception:
        app.logger.exception("Database backup failed")
        flash(
            "Database backup failed. Please check the application logs.",
            "danger"
        )
        return redirect(url_for("index"))

# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def page_not_found(error):
    return (
        render_template(
            "error.html",
            error_code=404,
            error_message="The requested page was not found."
        ),
        404
    )


@app.errorhandler(500)
def internal_server_error(error):
    app.logger.exception("Internal server error")

    return (
        render_template(
            "error.html",
            error_code=500,
            error_message="An internal server error occurred."
        ),
        500
    )


# ============================================================
# TEMPORARY PATIENT LINK CHECK
# ============================================================

@app.route("/check_patient_links/<int:patient_id>")
@login_required
def check_patient_links(patient_id):
    conn = get_db()

    try:
        patient = conn.execute(
            "SELECT id, name FROM patients WHERE id = ?",
            (patient_id,)
        ).fetchone()

        if patient is None:
            return "Patient not found."

        patient_name = patient["name"]
        results = []

        for table in ("appointments", "billing", "emergency"):
            exists = conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table' AND name = ?
                """,
                (table,)
            ).fetchone()

            if not exists:
                results.append(f"{table}: table does not exist")
                continue

            columns = conn.execute(
                f"PRAGMA table_info({table})"
            ).fetchall()

            column_names = [column["name"] for column in columns]

            if "patient" not in column_names:
                results.append(
                    f"{table}: no patient column; columns: {column_names}"
                )
                continue

            count = conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE patient = ?",
                (patient_name,)
            ).fetchone()[0]

            results.append(f"{table}: {count} linked record(s)")

        return "<br>".join(results)

    except Exception as e:
        print("PATIENT LINK CHECK ERROR:", repr(e))
        return "Link check failed. Check the Flask terminal."

    finally:
        conn.close()


@app.route("/check_all_patients")
@login_required
def check_all_patients():
    conn = get_db()

    try:
        patients = conn.execute(
            "SELECT id, name, phone FROM patients ORDER BY id DESC"
        ).fetchall()

        if not patients:
            return "Patients table is empty. No patient records found."

        result = ["<h2>Patient Records</h2><ul>"]

        for patient in patients:
            result.append(
                f"<li>ID: {patient['id']} | "
                f"Name: {patient['name']} | "
                f"Phone: {patient['phone']}</li>"
            )

        result.append("</ul>")
        return "".join(result)

    except Exception as e:
        print("PATIENT LIST CHECK ERROR:", repr(e))
        return "Unable to read patient records. Check the Flask terminal."

    finally:
        conn.close()




# ============================================================
# START APPLICATION
# ============================================================

if __name__ == "__main__":
    initialize_application()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )

