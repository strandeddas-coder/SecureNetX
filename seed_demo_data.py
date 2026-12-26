import sqlite3
import os
from datetime import datetime, timedelta
from database import get_db, DB_PATH
from scoring.health_score import calculate_health_score
from scanner.scan_manager import update_asset_inventory

def seed_demo_data():
    conn = get_db()
    cursor = conn.cursor()

    # Check if scans already exist
    existing = cursor.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    if existing > 0:
        conn.close()
        print("Scans already exist in database. Skipping seed.")
        return

    print("Seeding realistic sample network scans and vulnerability data...")

    now = datetime.now()
    t_minus_2 = (now - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
    t_minus_1 = (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    t_today = now.strftime("%Y-%m-%d %H:%M:%S")

    # Scan 1 (2 days ago - Baseline): Score 64 (Moderate)
    cursor.execute("""
        INSERT INTO scans (name, target, profile, status, start_time, end_time, duration_seconds,
                           health_score, score_category, total_hosts, total_open_ports, total_vulns,
                           critical_count, high_count, medium_count, low_count, info_count,
                           triggered_by, scan_type, comparison_notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "Scan_192.168.1.0/28_Baseline", "192.168.1.0/28", "standard", "completed",
        t_minus_2, t_minus_2, 4.3, 64, "Moderate", 3, 7, 5,
        1, 2, 1, 1, 0, "admin", "manual", "Initial baseline network audit."
    ))
    scan1_id = cursor.lastrowid

    # Scan 2 (Yesterday): Score 72 (Moderate)
    cursor.execute("""
        INSERT INTO scans (name, target, profile, status, start_time, end_time, duration_seconds,
                           health_score, score_category, total_hosts, total_open_ports, total_vulns,
                           critical_count, high_count, medium_count, low_count, info_count,
                           triggered_by, scan_type, comparison_notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "Scan_192.168.1.0/28_Daily", "192.168.1.0/28", "standard", "completed",
        t_minus_1, t_minus_1, 3.8, 72, "Moderate", 3, 6, 4,
        0, 2, 1, 1, 0, "admin", "scheduled", "Comparison with Scan #1: 0 new, 1 fixed (Telnet disabled), 4 unresolved."
    ))
    scan2_id = cursor.lastrowid

    # Scan 3 (Today): Score 85 (Good)
    cursor.execute("""
        INSERT INTO scans (name, target, profile, status, start_time, end_time, duration_seconds,
                           health_score, score_category, total_hosts, total_open_ports, total_vulns,
                           critical_count, high_count, medium_count, low_count, info_count,
                           triggered_by, scan_type, comparison_notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "Scan_192.168.1.0/28_PostRemediation", "192.168.1.0/28", "standard", "completed",
        t_today, t_today, 3.2, 85, "Good", 3, 5, 2,
        0, 1, 0, 1, 0, "analyst", "manual", "Comparison with Scan #2: 0 new, 2 fixed (SMB port blocked, HTTP upgraded), 2 unresolved."
    ))
    scan3_id = cursor.lastrowid

    # Discovered Hosts for Scan 3
    hosts_data = [
        (scan3_id, "192.168.1.1", "gateway.corp.local", "Network Gateway / Router", "up", 1.2),
        (scan3_id, "192.168.1.15", "db-prod.corp.local", "Linux (Ubuntu Server 22.04)", "up", 2.1),
        (scan3_id, "192.168.1.20", "dev-workstation.corp.local", "Microsoft Windows 11", "up", 0.8)
    ]
    cursor.executemany("""
        INSERT INTO discovered_hosts (scan_id, ip_address, hostname, os_guess, status, latency_ms)
        VALUES (?, ?, ?, ?, ?, ?)
    """, hosts_data)

    # Discovered Services for Scan 3
    services_data = [
        (scan3_id, "192.168.1.1", 53, "tcp", "DNS (Domain Name System)", "dnsmasq 2.86", 0),
        (scan3_id, "192.168.1.1", 443, "tcp", "HTTPS (HTTP over TLS)", "nginx/1.22.0 TLSv1.3", 0),
        (scan3_id, "192.168.1.15", 22, "tcp", "SSH (Secure Shell)", "OpenSSH 8.9p1 Ubuntu-3ubuntu0.6", 0),
        (scan3_id, "192.168.1.15", 3306, "tcp", "MySQL Database", "MySQL 8.0.35 community", 1),
        (scan3_id, "192.168.1.20", 3389, "tcp", "Microsoft RDP (Remote Desktop)", "Windows Terminal Services NLA", 1)
    ]
    cursor.executemany("""
        INSERT INTO discovered_services (scan_id, ip_address, port, protocol, service_name, banner, is_risky)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, services_data)

    # Vulnerabilities for Scan 3
    vulns_data = [
        (
            scan3_id, "192.168.1.15", 3306, "MySQL Database",
            "Directly Accessible MySQL Database Port",
            "Port 3306 is listening for MySQL connections across the local subnet. Raw database exposure risks credential guessing and brute-force attacks.",
            "High", 8.5, "N/A",
            "Bind MySQL to 127.0.0.1 and restrict firewall access to application servers.",
            "1. Edit `/etc/mysql/mysql.conf.d/mysqld.cnf` and set `bind-address = 127.0.0.1`.\n2. Restart daemon: `systemctl restart mysql`.\n3. Verify listener with `ss -tulpn | grep 3306`.",
            "Open"
        ),
        (
            scan3_id, "192.168.1.20", 3389, "Microsoft RDP",
            "Exposed Microsoft Remote Desktop Protocol (RDP)",
            "TCP port 3389 provides RDP administrative access. RDP services are frequently targeted by ransomware actors and automated dictionary bots.",
            "High", 8.1, "CVE-2019-0708",
            "Place RDP behind a Remote Desktop Gateway or VPN. Enforce Network Level Authentication (NLA) and account lockouts.",
            "1. Enable NLA in System Properties -> Remote Desktop.\n2. Restrict inbound port 3389 to VPN subnet via Windows Defender Firewall.\n3. Set account lockout threshold to 5 attempts.",
            "In Progress"
        ),
        (
            scan3_id, "192.168.1.1", 443, "HTTPS Web Server",
            "Missing HTTP Strict Transport Security (HSTS) Header",
            "The HTTPS web management interface does not send a Strict-Transport-Security header, allowing potential SSL-stripping downgrades.",
            "Medium", 5.4, "CWE-319",
            "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to response headers.",
            "In Nginx configuration block:\n`add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`\nReload Nginx: `nginx -s reload`.",
            "Open"
        ),
        (
            scan3_id, "192.168.1.15", 22, "SSH",
            "SSH Remote Administration Service Active",
            "SSH port 22 is reachable. While encrypted, administrative services should enforce public key authentication.",
            "Info", 2.0, "N/A",
            "Disable root password login and enforce SSH key-based authentication (ed25519).",
            "In `/etc/ssh/sshd_config`:\n`PermitRootLogin no`\n`PasswordAuthentication no`\n`systemctl reload sshd`",
            "Fixed"
        )
    ]
    cursor.executemany("""
        INSERT INTO vulnerabilities (scan_id, ip_address, port, service_name, title, description, severity,
                                    cvss_score, cve_id, recommendation, remediation_steps, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, vulns_data)

    # Populate Asset Inventory
    assets_data = [
        ("192.168.1.1", "gateway.corp.local", "Network Gateway / Router", t_minus_2, t_today, 2, 92, "53,443", "Active"),
        ("192.168.1.15", "db-prod.corp.local", "Linux (Ubuntu Server 22.04)", t_minus_2, t_today, 2, 70, "22,3306", "Active"),
        ("192.168.1.20", "dev-workstation.corp.local", "Microsoft Windows 11", t_minus_2, t_today, 1, 75, "3389", "Active")
    ]
    cursor.executemany("""
        INSERT INTO assets (ip_address, hostname, os_fingerprint, first_seen, last_seen, open_ports_count, risk_score, baseline_ports, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, assets_data)

    # Add a recurring schedule
    cursor.execute("""
        INSERT INTO schedules (name, target, profile, schedule_type, interval_hours, last_run, is_active, notify_email, created_by)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, 'admin')
    """, ("Daily Subnet Audit", "192.168.1.0/28", "standard", "daily", 24, t_minus_1, "soc-alerts@securenetx.local"))

    # Add initial audit logs
    cursor.execute("INSERT INTO audit_logs (user, action, details, ip_address) VALUES (?, ?, ?, ?)",
                   ("admin", "System Initialized", "SecureNetX database and security rules established", "127.0.0.1"))
    cursor.execute("INSERT INTO audit_logs (user, action, details, ip_address) VALUES (?, ?, ?, ?)",
                   ("admin", "Baseline Scan", "Executed initial baseline audit for 192.168.1.0/28", "127.0.0.1"))
    cursor.execute("INSERT INTO audit_logs (user, action, details, ip_address) VALUES (?, ?, ?, ?)",
                   ("analyst", "Remediation", "Marked Telnet vulnerability as Fixed on host 192.168.1.1", "127.0.0.1"))

    conn.commit()
    conn.close()
    print("Demo data seeded successfully into securenetx.db!")

if __name__ == '__main__':
    seed_demo_data()
