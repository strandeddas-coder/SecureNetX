import sqlite3
import os
import json
import tempfile
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
IS_SERVERLESS = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))

def get_db_path():
    """Return a writable SQLite database path for both local and serverless environments."""
    custom_path = os.environ.get("DATABASE_PATH")
    if custom_path:
        return custom_path
    if IS_SERVERLESS or not os.access(BASE_DIR, os.W_OK):
        return os.path.join(tempfile.gettempdir(), 'securenetx.db')
    return os.path.join(BASE_DIR, 'securenetx.db')

DB_PATH = get_db_path()

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # Users
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'analyst',
        full_name TEXT,
        email TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Scans
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        target TEXT NOT NULL,
        profile TEXT NOT NULL DEFAULT 'standard',
        status TEXT NOT NULL DEFAULT 'pending',
        start_time TIMESTAMP,
        end_time TIMESTAMP,
        duration_seconds REAL,
        health_score INTEGER DEFAULT 100,
        score_category TEXT DEFAULT 'Excellent',
        total_hosts INTEGER DEFAULT 0,
        total_open_ports INTEGER DEFAULT 0,
        total_vulns INTEGER DEFAULT 0,
        critical_count INTEGER DEFAULT 0,
        high_count INTEGER DEFAULT 0,
        medium_count INTEGER DEFAULT 0,
        low_count INTEGER DEFAULT 0,
        info_count INTEGER DEFAULT 0,
        triggered_by TEXT DEFAULT 'admin',
        scan_type TEXT DEFAULT 'manual',
        comparison_notes TEXT
    )
    """)

    # Discovered Hosts
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS discovered_hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        ip_address TEXT NOT NULL,
        hostname TEXT,
        os_guess TEXT,
        status TEXT DEFAULT 'up',
        latency_ms REAL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
    )
    """)

    # Discovered Services / Ports
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS discovered_services (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        host_id INTEGER,
        ip_address TEXT NOT NULL,
        port INTEGER NOT NULL,
        protocol TEXT DEFAULT 'tcp',
        service_name TEXT,
        banner TEXT,
        version TEXT,
        is_risky INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE,
        FOREIGN KEY (host_id) REFERENCES discovered_hosts (id) ON DELETE SET NULL
    )
    """)

    # Vulnerabilities
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        host_id INTEGER,
        ip_address TEXT NOT NULL,
        port INTEGER,
        service_name TEXT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        cvss_score REAL DEFAULT 0.0,
        cve_id TEXT,
        recommendation TEXT NOT NULL,
        remediation_steps TEXT,
        status TEXT DEFAULT 'Open',
        first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE,
        FOREIGN KEY (host_id) REFERENCES discovered_hosts (id) ON DELETE SET NULL
    )
    """)

    # Asset Inventory
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE NOT NULL,
        hostname TEXT,
        mac_address TEXT,
        os_fingerprint TEXT,
        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        open_ports_count INTEGER DEFAULT 0,
        risk_score INTEGER DEFAULT 100,
        baseline_ports TEXT,
        status TEXT DEFAULT 'Active',
        notes TEXT
    )
    """)

    # Scheduled Scans
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS schedules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        target TEXT NOT NULL,
        profile TEXT NOT NULL DEFAULT 'standard',
        schedule_type TEXT NOT NULL DEFAULT 'daily',
        interval_hours INTEGER DEFAULT 24,
        next_run TIMESTAMP,
        last_run TIMESTAMP,
        is_active INTEGER DEFAULT 1,
        notify_email TEXT,
        created_by TEXT DEFAULT 'admin',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Audit Logs
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        user TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT,
        ip_address TEXT
    )
    """)

    # Settings Key-Value Store
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """)

    conn.commit()

    # Seed Default Admin if not exists
    cursor.execute("SELECT id FROM users WHERE username = 'admin'")
    if not cursor.fetchone():
        admin_pass = generate_password_hash("admin123")
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)",
            ("admin", admin_pass, "admin", "System Administrator", "admin@securenetx.local")
        )

        analyst_pass = generate_password_hash("analyst123")
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)",
            ("analyst", analyst_pass, "analyst", "Cybersecurity Analyst", "analyst@securenetx.local")
        )
        conn.commit()

    # Seed Default Settings
    default_settings = {
        "smtp_server": "smtp.gmail.com",
        "smtp_port": "587",
        "smtp_username": "",
        "smtp_password": "",
        "smtp_use_tls": "true",
        "smtp_sender": "alerts@securenetx.local",
        "alert_on_critical": "true",
        "alert_on_completion": "true",
        "safe_scan_mode": "true",
        "max_threads": "50",
        "socket_timeout": "1.5"
    }

    for k, v in default_settings.items():
        cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
    conn.commit()

    conn.close()

def log_audit(user, action, details="", ip="127.0.0.1"):
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO audit_logs (user, action, details, ip_address) VALUES (?, ?, ?, ?)",
            (user or 'system', action, details, ip)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error logging audit: {e}")

def get_setting(key, default=""):
    try:
        conn = get_db()
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        conn.close()
        return row['value'] if row else default
    except Exception:
        return default

def set_setting(key, value):
    try:
        conn = get_db()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Error saving setting {key}: {e}")
        return False

if __name__ == '__main__':
    init_db()
    print("Database initialized successfully at:", DB_PATH)
