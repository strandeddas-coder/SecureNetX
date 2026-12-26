import os
import io
import time
import tempfile
from functools import wraps
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, jsonify, send_file, Response
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

from database import init_db, get_db, log_audit, get_setting, set_setting, IS_SERVERLESS
from scoring.health_score import calculate_health_score
from scanner.scan_manager import start_scan_async, active_scans_status
from scheduler.scan_scheduler import (
    init_scheduler, add_schedule_to_engine, remove_schedule_from_engine
)
from reports.report_generator import generate_pdf_report, generate_html_report, generate_csv_report
from notifications.email_service import send_email_notification

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static')
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
app.secret_key = os.environ.get("SECRET_KEY", "securenetx-super-secret-key-2026")

if IS_SERVERLESS or not os.access(BASE_DIR, os.W_OK):
    REPORTS_DIR = os.path.join(tempfile.gettempdir(), 'generated_reports')
else:
    REPORTS_DIR = os.path.join(BASE_DIR, 'generated_reports')
os.makedirs(REPORTS_DIR, exist_ok=True)

# --- Authentication Helpers ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please sign in to access SecureNetX.", "info")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if session.get('role') != role and session.get('role') != 'admin':
                flash("Insufficient permissions for this operation.", "danger")
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# --- Auth Routes ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session['full_name'] = user['full_name']

            log_audit(username, "User Login", f"Successful login from {request.remote_addr}", request.remote_addr)
            flash(f"Welcome back, {user['full_name'] or username}!", "success")
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid credentials. Please verify your username and password.", "danger")

    return render_template('login.html')

@app.route('/logout')
def logout():
    user = session.get('username', 'Unknown')
    log_audit(user, "User Logout", f"User logged out from {request.remote_addr}", request.remote_addr)
    session.clear()
    flash("You have been signed out successfully.", "info")
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        full_name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        confirm_password = request.form.get('confirm_password', '').strip()

        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template('register.html', username=username, full_name=full_name, email=email)

        if len(username) < 3:
            flash("Username must be at least 3 characters long.", "danger")
            return render_template('register.html', username=username, full_name=full_name, email=email)

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "danger")
            return render_template('register.html', username=username, full_name=full_name, email=email)

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template('register.html', username=username, full_name=full_name, email=email)

        conn = get_db()
        cursor = conn.cursor()
        existing = cursor.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            conn.close()
            flash(f"Username '{username}' is already taken. Please pick another.", "danger")
            return render_template('register.html', username=username, full_name=full_name, email=email)

        if email:
            existing_email = cursor.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing_email:
                conn.close()
                flash(f"An account with email '{email}' already exists.", "danger")
                return render_template('register.html', username=username, full_name=full_name, email=email)

        pwd_hash = generate_password_hash(password)
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, 'analyst', ?, ?)",
            (username, pwd_hash, full_name or username, email)
        )
        conn.commit()
        conn.close()

        log_audit(username, "Account Registered", f"New user self-registered ({username})", request.remote_addr)
        flash("Account created successfully! Please sign in with your credentials.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile_page():
    user_id = session.get('user_id')
    conn = get_db()
    cursor = conn.cursor()

    if request.method == 'POST':
        action = request.form.get('action', 'update_info')

        if action == 'update_info':
            full_name = request.form.get('full_name', '').strip()
            email = request.form.get('email', '').strip()

            cursor.execute("UPDATE users SET full_name = ?, email = ? WHERE id = ?", (full_name, email, user_id))
            conn.commit()
            session['full_name'] = full_name
            log_audit(session.get('username'), "Profile Updated", "User updated personal profile details", request.remote_addr)
            flash("Profile details updated successfully.", "success")

        elif action == 'change_password':
            curr_pass = request.form.get('current_password', '').strip()
            new_pass = request.form.get('new_password', '').strip()
            conf_pass = request.form.get('confirm_password', '').strip()

            user_row = cursor.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
            if not check_password_hash(user_row['password_hash'], curr_pass):
                flash("Current password is incorrect.", "danger")
            elif len(new_pass) < 6:
                flash("New password must be at least 6 characters.", "danger")
            elif new_pass != conf_pass:
                flash("New passwords do not match.", "danger")
            else:
                new_hash = generate_password_hash(new_pass)
                cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
                conn.commit()
                log_audit(session.get('username'), "Password Changed", "User successfully changed account password", request.remote_addr)
                flash("Password changed successfully.", "success")

    user = cursor.execute("SELECT id, username, role, full_name, email, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return render_template('profile.html', user=user)

# --- User Management & Administration ---
@app.route('/users')
@login_required
def users_page():
    conn = get_db()
    cursor = conn.cursor()
    users = cursor.execute("SELECT id, username, role, full_name, email, created_at FROM users ORDER BY id ASC").fetchall()
    total_users = len(users)
    admin_count = sum(1 for u in users if u['role'] == 'admin')
    analyst_count = sum(1 for u in users if u['role'] == 'analyst')
    conn.close()
    return render_template('users.html', users=users, total_users=total_users, admin_count=admin_count, analyst_count=analyst_count)

@app.route('/users/create', methods=['POST'])
@login_required
@role_required('admin')
def create_user_route():
    username = request.form.get('username', '').strip()
    full_name = request.form.get('full_name', '').strip()
    email = request.form.get('email', '').strip()
    role = request.form.get('role', 'analyst').strip().lower()
    password = request.form.get('password', '').strip()

    if not username or not password:
        flash("Username and password are required.", "danger")
        return redirect(url_for('users_page'))

    if len(password) < 6:
        flash("Password must be at least 6 characters.", "danger")
        return redirect(url_for('users_page'))

    if role not in ('admin', 'analyst'):
        role = 'analyst'

    conn = get_db()
    cursor = conn.cursor()
    if cursor.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
        conn.close()
        flash(f"Username '{username}' already exists.", "danger")
        return redirect(url_for('users_page'))

    pwd_hash = generate_password_hash(password)
    cursor.execute(
        "INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)",
        (username, pwd_hash, role, full_name or username, email)
    )
    conn.commit()
    conn.close()

    log_audit(session.get('username'), "User Created", f"Admin created user '{username}' with role '{role}'", request.remote_addr)
    flash(f"User account '{username}' created successfully.", "success")
    return redirect(url_for('users_page'))

@app.route('/users/<int:user_id>/edit', methods=['POST'])
@login_required
@role_required('admin')
def edit_user_route(user_id):
    full_name = request.form.get('full_name', '').strip()
    email = request.form.get('email', '').strip()
    role = request.form.get('role', '').strip().lower()
    new_password = request.form.get('new_password', '').strip()

    conn = get_db()
    cursor = conn.cursor()
    target_user = cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target_user:
        conn.close()
        flash("User not found.", "danger")
        return redirect(url_for('users_page'))

    if target_user['role'] == 'admin' and role != 'admin':
        admin_count = cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
        if admin_count <= 1:
            conn.close()
            flash("Cannot demote the only remaining administrator.", "danger")
            return redirect(url_for('users_page'))

    if role not in ('admin', 'analyst'):
        role = target_user['role']

    if new_password:
        if len(new_password) < 6:
            conn.close()
            flash("Password must be at least 6 characters.", "danger")
            return redirect(url_for('users_page'))
        pwd_hash = generate_password_hash(new_password)
        cursor.execute(
            "UPDATE users SET full_name = ?, email = ?, role = ?, password_hash = ? WHERE id = ?",
            (full_name or target_user['username'], email, role, pwd_hash, user_id)
        )
    else:
        cursor.execute(
            "UPDATE users SET full_name = ?, email = ?, role = ? WHERE id = ?",
            (full_name or target_user['username'], email, role, user_id)
        )
    conn.commit()
    conn.close()

    log_audit(session.get('username'), "User Updated", f"Admin updated user '{target_user['username']}' (Role: {role})", request.remote_addr)
    flash(f"User account '{target_user['username']}' updated successfully.", "success")
    return redirect(url_for('users_page'))

@app.route('/users/<int:user_id>/delete', methods=['POST'])
@login_required
@role_required('admin')
def delete_user_route(user_id):
    if session.get('user_id') == user_id:
        flash("You cannot delete your own logged-in account.", "danger")
        return redirect(url_for('users_page'))

    conn = get_db()
    cursor = conn.cursor()
    target_user = cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target_user:
        conn.close()
        flash("User not found.", "danger")
        return redirect(url_for('users_page'))

    if target_user['role'] == 'admin':
        admin_count = cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
        if admin_count <= 1:
            conn.close()
            flash("Cannot delete the only remaining administrator.", "danger")
            return redirect(url_for('users_page'))

    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    log_audit(session.get('username'), "User Deleted", f"Admin deleted user '{target_user['username']}'", request.remote_addr)
    flash(f"User account '{target_user['username']}' has been deleted.", "success")
    return redirect(url_for('users_page'))

# --- Dashboard Route ---
@app.route('/')
@login_required
def dashboard():
    conn = get_db()
    cursor = conn.cursor()

    total_assets = cursor.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    total_scans = cursor.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    fixed_count = cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'Fixed'").fetchone()[0]

    # Get the latest completed scan to display the current audit health
    latest_scan = cursor.execute(
        "SELECT * FROM scans WHERE LOWER(status) = 'completed' ORDER BY id DESC LIMIT 1"
    ).fetchone()

    # Active exposed ports from asset inventory (or latest scan if assets empty)
    total_ports = cursor.execute("SELECT COALESCE(SUM(open_ports_count), 0) FROM assets WHERE status = 'Active'").fetchone()[0]
    if total_ports == 0 and latest_scan:
        total_ports = latest_scan['total_open_ports']

    if latest_scan:
        # Severity counts for open findings belonging to the latest audit
        critical_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ? AND severity = 'Critical' AND status = 'Open'",
            (latest_scan['id'],)
        ).fetchone()[0]
        high_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ? AND severity = 'High' AND status = 'Open'",
            (latest_scan['id'],)
        ).fetchone()[0]
        medium_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ? AND severity = 'Medium' AND status = 'Open'",
            (latest_scan['id'],)
        ).fetchone()[0]
        low_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ? AND severity = 'Low' AND status = 'Open'",
            (latest_scan['id'],)
        ).fetchone()[0]
        info_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ? AND severity = 'Info' AND status = 'Open'",
            (latest_scan['id'],)
        ).fetchone()[0]

        total_vulns = critical_count + high_count + medium_count + low_count + info_count

        health_info = calculate_health_score(
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            info_count=info_count,
            total_open_ports=latest_scan['total_open_ports']
        )
    else:
        critical_count = high_count = medium_count = low_count = info_count = 0
        total_vulns = 0
        health_info = calculate_health_score(0, 0, 0, 0, 0, 0)

    # Recent Scans
    recent_scans = cursor.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()

    # Top recommendations
    top_recommendations = cursor.execute("""
        SELECT * FROM vulnerabilities 
        WHERE status = 'Open' 
        ORDER BY 
            CASE severity 
                WHEN 'Critical' THEN 1 
                WHEN 'High' THEN 2 
                WHEN 'Medium' THEN 3 
                WHEN 'Low' THEN 4 
                ELSE 5 
            END, id DESC 
        LIMIT 5
    """).fetchall()

    # Trend history data (last 8 completed scans)
    trend_rows = cursor.execute("""
        SELECT id, target, health_score, end_time 
        FROM scans 
        WHERE status = 'completed' 
        ORDER BY id ASC LIMIT 8
    """).fetchall()

    trend_labels = [f"#{r['id']} ({r['target'][:12]})" for r in trend_rows]
    trend_scores = [r['health_score'] for r in trend_rows]

    conn.close()

    return render_template(
        'index.html',
        total_assets=total_assets,
        total_ports=total_ports,
        total_vulns=total_vulns,
        fixed_count=fixed_count,
        total_scans=total_scans,
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        info_count=info_count,
        health_info=health_info,
        recent_scans=recent_scans,
        top_recommendations=top_recommendations,
        trend_labels=trend_labels,
        trend_scores=trend_scores,
        latest_scan=latest_scan
    )

# --- Scans Management ---
@app.route('/scans')
@login_required
def scans_page():
    conn = get_db()
    scans = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return render_template('scans.html', scans=scans)

@app.route('/scans/launch', methods=['POST'])
@login_required
def launch_scan_route():
    target = request.form.get('target', '127.0.0.1').strip()
    profile = request.form.get('profile', 'standard')
    notify_email = request.form.get('notify_email', '').strip()

    if not target:
        flash("Target network or IP address cannot be empty.", "danger")
        return redirect(request.referrer or url_for('scans_page'))

    scan_id = start_scan_async(
        target=target,
        profile=profile,
        user=session.get('username', 'admin'),
        scan_type="manual",
        notify_email=notify_email
    )

    flash(f"Security scan #{scan_id} initiated successfully against '{target}'.", "success")
    return redirect(url_for('scan_detail_page', scan_id=scan_id))

@app.route('/scans/<int:scan_id>')
@login_required
def scan_detail_page(scan_id):
    conn = get_db()
    cursor = conn.cursor()

    scan = cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        conn.close()
        flash(f"Scan #{scan_id} not found.", "danger")
        return redirect(url_for('scans_page'))

    hosts = cursor.execute("SELECT * FROM discovered_hosts WHERE scan_id = ?", (scan_id,)).fetchall()
    services = cursor.execute("SELECT * FROM discovered_services WHERE scan_id = ? ORDER BY port ASC", (scan_id,)).fetchall()
    vulnerabilities = cursor.execute("""
        SELECT * FROM vulnerabilities 
        WHERE scan_id = ? 
        ORDER BY 
            CASE severity 
                WHEN 'Critical' THEN 1 
                WHEN 'High' THEN 2 
                WHEN 'Medium' THEN 3 
                WHEN 'Low' THEN 4 
                ELSE 5 
            END, port ASC
    """, (scan_id,)).fetchall()

    conn.close()

    health_info = calculate_health_score(
        critical_count=scan['critical_count'],
        high_count=scan['high_count'],
        medium_count=scan['medium_count'],
        low_count=scan['low_count'],
        info_count=scan['info_count'],
        total_open_ports=scan['total_open_ports']
    )

    return render_template(
        'scan_detail.html',
        scan=scan,
        hosts=hosts,
        services=services,
        vulnerabilities=vulnerabilities,
        health_info=health_info
    )

@app.route('/scans/<int:scan_id>/delete', methods=['POST'])
@login_required
def delete_scan_route(scan_id):
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()

    log_audit(session.get('username'), "Scan Deleted", f"Deleted scan #{scan_id}", request.remote_addr)
    flash(f"Scan #{scan_id} has been permanently removed.", "success")
    return redirect(url_for('scans_page'))

# --- Report Downloads ---
@app.route('/scans/<int:scan_id>/report/<fmt>')
@login_required
def download_report_route(scan_id, fmt):
    conn = get_db()
    cursor = conn.cursor()
    scan = cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        conn.close()
        flash("Scan record not found.", "danger")
        return redirect(url_for('scans_page'))

    hosts = [dict(h) for h in cursor.execute("SELECT * FROM discovered_hosts WHERE scan_id = ?", (scan_id,)).fetchall()]
    services = [dict(s) for s in cursor.execute("SELECT * FROM discovered_services WHERE scan_id = ?", (scan_id,)).fetchall()]
    vulnerabilities = [dict(v) for v in cursor.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchall()]
    conn.close()

    scan_dict = dict(scan)

    if fmt == 'pdf':
        pdf_filename = f"SecureNetX_Report_Scan_{scan_id}.pdf"
        pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
        generate_pdf_report(scan_dict, hosts, services, vulnerabilities, pdf_path)
        log_audit(session.get('username'), "Report Downloaded", f"Downloaded PDF report for scan #{scan_id}", request.remote_addr)
        return send_file(pdf_path, as_attachment=True, download_name=pdf_filename)

    elif fmt == 'csv':
        csv_filename = f"SecureNetX_Findings_Scan_{scan_id}.csv"
        csv_path = os.path.join(REPORTS_DIR, csv_filename)
        generate_csv_report(scan_dict, vulnerabilities, csv_path)
        log_audit(session.get('username'), "Report Downloaded", f"Downloaded CSV report for scan #{scan_id}", request.remote_addr)
        return send_file(csv_path, as_attachment=True, download_name=csv_filename)

    elif fmt == 'html':
        html_filename = f"SecureNetX_Report_Scan_{scan_id}.html"
        html_path = os.path.join(REPORTS_DIR, html_filename)
        generate_html_report(scan_dict, hosts, services, vulnerabilities, html_path)
        log_audit(session.get('username'), "Report Viewed", f"Viewed HTML report for scan #{scan_id}", request.remote_addr)
        return send_file(html_path, as_attachment=False)

    flash("Unsupported report format.", "danger")
    return redirect(url_for('scan_detail_page', scan_id=scan_id))

@app.route('/reports/dispatch')
@login_required
def download_report_dispatcher():
    scan_id = request.args.get('scan_id')
    fmt = request.args.get('fmt', 'pdf')
    if not scan_id:
        flash("Please select a valid scan.", "danger")
        return redirect(url_for('reports_page'))
    return redirect(url_for('download_report_route', scan_id=scan_id, fmt=fmt))

# --- Assets Page ---
@app.route('/assets')
@login_required
def assets_page():
    conn = get_db()
    cursor = conn.cursor()
    assets = cursor.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
    active_assets_count = cursor.execute("SELECT COUNT(*) FROM assets WHERE status = 'Active'").fetchone()[0]
    total_asset_ports = sum(a['open_ports_count'] for a in assets)
    high_exposure_count = sum(1 for a in assets if a['open_ports_count'] > 5)
    conn.close()

    return render_template(
        'assets.html',
        assets=assets,
        active_assets_count=active_assets_count,
        total_asset_ports=total_asset_ports,
        high_exposure_count=high_exposure_count
    )

# --- Vulnerability Remediation Board ---
@app.route('/vulnerabilities')
@login_required
def vulnerabilities_page():
    sev_filter = request.args.get('severity', '').strip()
    status_filter = request.args.get('status', '').strip()

    conn = get_db()
    cursor = conn.cursor()

    query = "SELECT * FROM vulnerabilities WHERE 1=1"
    params = []

    if sev_filter:
        query += " AND severity = ?"
        params.append(sev_filter)
    if status_filter:
        query += " AND status = ?"
        params.append(status_filter)

    query += """
        ORDER BY 
            CASE severity 
                WHEN 'Critical' THEN 1 
                WHEN 'High' THEN 2 
                WHEN 'Medium' THEN 3 
                WHEN 'Low' THEN 4 
                ELSE 5 
            END, id DESC
    """

    vulns = cursor.execute(query, params).fetchall()

    open_count = cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'Open'").fetchone()[0]
    in_progress_count = cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'In Progress'").fetchone()[0]
    fixed_count = cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'Fixed'").fetchone()[0]

    conn.close()

    return render_template(
        'vulnerabilities.html',
        vulns=vulns,
        open_count=open_count,
        in_progress_count=in_progress_count,
        fixed_count=fixed_count,
        selected_severity=sev_filter,
        selected_status=status_filter
    )

@app.route('/vulnerabilities/<int:vuln_id>/status', methods=['POST'])
@login_required
def update_vuln_status_route(vuln_id):
    new_status = request.form.get('status', 'Open')
    return_url = request.form.get('return_url', url_for('vulnerabilities_page'))

    conn = get_db()
    conn.execute("UPDATE vulnerabilities SET status = ? WHERE id = ?", (new_status, vuln_id))
    conn.commit()
    conn.close()

    log_audit(session.get('username'), "Remediation Status Updated", f"Vulnerability #{vuln_id} status set to '{new_status}'", request.remote_addr)
    flash(f"Vulnerability #{vuln_id} status updated to {new_status}.", "success")
    return redirect(return_url)

@app.route('/vulnerabilities/<int:vuln_id>/delete', methods=['POST'])
@login_required
def delete_vuln_route(vuln_id):
    return_url = request.form.get('return_url', url_for('vulnerabilities_page'))
    conn = get_db()
    cursor = conn.cursor()
    vuln = cursor.execute("SELECT title, ip_address, port FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()
    
    if vuln:
        cursor.execute("DELETE FROM vulnerabilities WHERE id = ?", (vuln_id,))
        conn.commit()
        log_audit(session.get('username'), "Vulnerability Deleted", f"Deleted finding #{vuln_id} ({vuln['title']} on {vuln['ip_address']}:{vuln['port']})", request.remote_addr)
        flash(f"Vulnerability finding #{vuln_id} deleted successfully.", "success")
    else:
        flash("Vulnerability finding not found.", "danger")
        
    conn.close()
    return redirect(return_url)

@app.route('/vulnerabilities/cleanup_old', methods=['POST'])
@login_required
def cleanup_old_vulns_route():
    from datetime import timedelta
    return_url = request.form.get('return_url', url_for('vulnerabilities_page'))
    days = int(request.form.get('days', 7))
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM vulnerabilities WHERE last_detected < ? OR first_detected < ?", (cutoff, cutoff))
    deleted_count = cursor.rowcount
    conn.commit()
    conn.close()
    
    log_audit(session.get('username'), "Vulnerabilities Retention Purge", f"Purged {deleted_count} findings older than {days} days", request.remote_addr)
    flash(f"Cleaned up {deleted_count} vulnerability findings older than {days} days (1 week).", "info")
    return redirect(return_url)

# --- Recurring Schedules ---
@app.route('/schedules')
@login_required
def schedules_page():
    conn = get_db()
    schedules = conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
    conn.close()
    return render_template('schedules.html', schedules=schedules)

@app.route('/schedules/add', methods=['POST'])
@login_required
def add_schedule_route():
    name = request.form.get('name', 'Scheduled Scan').strip()
    target = request.form.get('target', '127.0.0.1').strip()
    profile = request.form.get('profile', 'standard')
    sched_type = request.form.get('schedule_type', 'daily')
    interval_hours = int(request.form.get('interval_hours', 24))
    notify_email = request.form.get('notify_email', '').strip()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO schedules (name, target, profile, schedule_type, interval_hours, is_active, notify_email, created_by)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?)
    """, (name, target, profile, sched_type, interval_hours, notify_email, session.get('username', 'admin')))
    conn.commit()
    sched_id = cursor.lastrowid
    conn.close()

    add_schedule_to_engine(sched_id, sched_type, interval_hours)
    log_audit(session.get('username'), "Schedule Created", f"Recurring job #{sched_id} created for target {target}", request.remote_addr)
    flash(f"Scheduled scan '{name}' registered successfully.", "success")
    return redirect(url_for('schedules_page'))

@app.route('/schedules/<int:schedule_id>/toggle', methods=['POST'])
@login_required
def toggle_schedule_route(schedule_id):
    conn = get_db()
    cursor = conn.cursor()
    sched = cursor.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
    if sched:
        new_active = 0 if sched['is_active'] else 1
        cursor.execute("UPDATE schedules SET is_active = ? WHERE id = ?", (new_active, schedule_id))
        conn.commit()
        if new_active:
            add_schedule_to_engine(schedule_id, sched['schedule_type'], sched['interval_hours'])
            flash("Schedule resumed.", "success")
        else:
            remove_schedule_from_engine(schedule_id)
            flash("Schedule paused.", "info")
    conn.close()
    return redirect(url_for('schedules_page'))

@app.route('/schedules/<int:schedule_id>/run_now', methods=['POST'])
@login_required
def run_schedule_now_route(schedule_id):
    conn = get_db()
    sched = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
    conn.close()

    if sched:
        scan_id = start_scan_async(
            target=sched['target'],
            profile=sched['profile'],
            user=session.get('username', 'admin'),
            scan_type="scheduled_adhoc",
            notify_email=sched['notify_email']
        )
        flash(f"Ad-hoc execution of scheduled scan #{schedule_id} launched (Scan #{scan_id}).", "success")
        return redirect(url_for('scan_detail_page', scan_id=scan_id))

    flash("Schedule not found.", "danger")
    return redirect(url_for('schedules_page'))

@app.route('/schedules/<int:schedule_id>/delete', methods=['POST'])
@login_required
def delete_schedule_route(schedule_id):
    remove_schedule_from_engine(schedule_id)
    conn = get_db()
    conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    conn.commit()
    conn.close()
    flash(f"Schedule #{schedule_id} deleted.", "success")
    return redirect(url_for('schedules_page'))

# --- Reports Hub ---
@app.route('/reports')
@login_required
def reports_page():
    conn = get_db()
    scans = conn.execute("SELECT * FROM scans WHERE status = 'completed' ORDER BY id DESC").fetchall()
    conn.close()
    return render_template('reports.html', scans=scans)

# --- Settings & Audit Logs ---
@app.route('/settings')
@login_required
def settings_page():
    conn = get_db()
    settings_rows = conn.execute("SELECT key, value FROM settings").fetchall()
    settings_dict = {row['key']: row['value'] for row in settings_rows}
    audit_logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    return render_template('settings.html', settings=settings_dict, audit_logs=audit_logs)

@app.route('/settings/smtp', methods=['POST'])
@login_required
def save_smtp_settings_route():
    set_setting("smtp_server", request.form.get("smtp_server", "").strip())
    set_setting("smtp_port", request.form.get("smtp_port", "587").strip())
    set_setting("smtp_username", request.form.get("smtp_username", "").strip())
    if request.form.get("smtp_password"):
        set_setting("smtp_password", request.form.get("smtp_password").strip())
    set_setting("smtp_sender", request.form.get("smtp_sender", "").strip())
    set_setting("alert_on_critical", "true" if request.form.get("alert_on_critical") else "false")
    set_setting("alert_on_completion", "true" if request.form.get("alert_on_completion") else "false")

    log_audit(session.get('username'), "Settings Modified", "Updated SMTP notification configuration", request.remote_addr)
    flash("SMTP settings updated successfully.", "success")
    return redirect(url_for('settings_page'))

@app.route('/settings/smtp/test', methods=['POST'])
@login_required
def send_test_email_route():
    recipient = request.form.get('test_recipient', '').strip()
    if not recipient:
        flash("Please specify a test recipient email.", "danger")
        return redirect(url_for('settings_page'))

    html = "<h3>🔐 SecureNetX Test Notification</h3><p>Your SMTP configuration is functioning properly!</p>"
    success, msg = send_email_notification(recipient, "SMTP Configuration Test", html, "SecureNetX Test Email")
    if success:
        flash(f"Test email successfully dispatched to {recipient}.", "success")
    else:
        flash(f"Failed to send test email: {msg}", "danger")
    return redirect(url_for('settings_page'))

@app.route('/settings/scanner', methods=['POST'])
@login_required
def save_scanner_settings_route():
    set_setting("safe_scan_mode", request.form.get("safe_scan_mode", "true"))
    set_setting("max_threads", request.form.get("max_threads", "50"))
    set_setting("socket_timeout", request.form.get("socket_timeout", "1.5"))

    log_audit(session.get('username'), "Settings Modified", "Updated network scanner parameters", request.remote_addr)
    flash("Scanner engine settings updated.", "success")
    return redirect(url_for('settings_page'))

# --- API Endpoints ---
@app.route('/api/scan/<int:scan_id>/status')
@login_required
def get_scan_status_api(scan_id):
    if scan_id in active_scans_status:
        return jsonify(active_scans_status[scan_id])
    conn = get_db()
    scan = conn.execute("SELECT status, health_score, score_category FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if scan:
        return jsonify({
            "status": scan['status'],
            "progress_message": f"Scan is {scan['status']}",
            "progress_pct": 100 if scan['status'] == 'completed' else 0,
            "health_score": scan['health_score'],
            "score_category": scan['score_category']
        })
    return jsonify({"error": "Scan not found"}), 404

# --- Startup Initialization ---
init_db()
if IS_SERVERLESS:
    from seed_demo_data import seed_demo_data
    seed_demo_data()
else:
    init_scheduler()

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    print("\n========================================================")
    print("[*] SecureNetX Network Vulnerability & Posture Monitor")
    print(f"    Running locally on: http://127.0.0.1:{port}")
    print("    Default Credentials: admin / admin123 | analyst / analyst123")
    print("========================================================\n")
    app.run(host='0.0.0.0', port=port, debug=debug_mode)
