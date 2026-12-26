import threading
import time
import json
from datetime import datetime
from database import get_db, log_audit, get_setting, IS_SERVERLESS
from scoring.health_score import calculate_health_score
from .network_scanner import execute_scan
from notifications.email_service import notify_scan_completion

# Dictionary for tracking live scan status in memory
active_scans_status = {}

def perform_baseline_comparison(conn, target, current_vulns):
    """
    Compares current scan findings with the previous completed scan for the target.
    Returns comparison summary and list of new/fixed/unresolved titles.
    """
    cursor = conn.cursor()
    prev_scan = cursor.execute(
        "SELECT id FROM scans WHERE target = ? AND status = 'completed' ORDER BY id DESC LIMIT 1",
        (target,)
    ).fetchone()

    if not prev_scan:
        return "Initial baseline scan established for target.", len(current_vulns), 0, 0

    prev_scan_id = prev_scan['id']
    prev_vulns_rows = cursor.execute(
        "SELECT title, ip_address, port FROM vulnerabilities WHERE scan_id = ?",
        (prev_scan_id,)
    ).fetchall()

    prev_vuln_keys = {(v['ip_address'], v['port'], v['title']) for v in prev_vulns_rows}
    curr_vuln_keys = {(v['ip_address'], v['port'], v['title']) for v in current_vulns}

    new_vulns = curr_vuln_keys - prev_vuln_keys
    fixed_vulns = prev_vuln_keys - curr_vuln_keys
    unresolved_vulns = curr_vuln_keys.intersection(prev_vuln_keys)

    # Automatically mark previous findings that are no longer detected as Fixed
    for ip, port, title in fixed_vulns:
        cursor.execute("""
            UPDATE vulnerabilities
            SET status = 'Fixed'
            WHERE ip_address = ? AND port = ? AND title = ? AND status = 'Open'
        """, (ip, port, title))

    # If target has 0 current vulnerabilities, ensure all previous open findings for target are closed
    if len(current_vulns) == 0:
        cursor.execute("""
            UPDATE vulnerabilities
            SET status = 'Fixed'
            WHERE scan_id = ? AND status = 'Open'
        """, (prev_scan_id,))

    conn.commit()

    notes = f"Comparison with Scan #{prev_scan_id}: {len(new_vulns)} new, {len(fixed_vulns)} fixed, {len(unresolved_vulns)} unresolved."
    return notes, len(new_vulns), len(fixed_vulns), len(unresolved_vulns)

def update_asset_inventory(conn, hosts, services, health_score):
    """
    Updates or creates asset inventory records for discovered hosts.
    """
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for host in hosts:
        ip = host['ip_address']
        hostname = host.get('hostname', ip)
        os_guess = host.get('os_guess', 'Generic OS')
        
        # Get ports for this specific host
        host_ports = [s['port'] for s in services if s['ip_address'] == ip]
        ports_str = ",".join(map(str, sorted(host_ports)))

        existing = cursor.execute("SELECT id, baseline_ports FROM assets WHERE ip_address = ?", (ip,)).fetchone()
        if existing:
            cursor.execute("""
                UPDATE assets 
                SET last_seen = ?, hostname = ?, os_fingerprint = ?, open_ports_count = ?, 
                    risk_score = ?, baseline_ports = ?, status = 'Active'
                WHERE ip_address = ?
            """, (now_str, hostname, os_guess, len(host_ports), health_score, ports_str, ip))
        else:
            cursor.execute("""
                INSERT INTO assets (ip_address, hostname, os_fingerprint, first_seen, last_seen, open_ports_count, risk_score, baseline_ports, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active')
            """, (ip, hostname, os_guess, now_str, now_str, len(host_ports), health_score, ports_str))
    conn.commit()

def _run_scan_thread(scan_id, target, profile, triggered_by, notify_email=None):
    """
    Background worker thread function.
    """
    t_start = time.time()
    conn = get_db()
    cursor = conn.cursor()

    active_scans_status[scan_id] = {
        "status": "running",
        "progress_message": "Initializing network discovery...",
        "progress_pct": 10
    }

    try:
        cursor.execute(
            "UPDATE scans SET status = 'running', start_time = ? WHERE id = ?",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), scan_id)
        )
        conn.commit()

        def scan_progress(msg):
            active_scans_status[scan_id]["progress_message"] = msg
            active_scans_status[scan_id]["progress_pct"] = min(85, active_scans_status[scan_id].get("progress_pct", 10) + 15)

        # Execute scan
        results = execute_scan(target, profile_name=profile, scan_id=scan_id, progress_callback=scan_progress)

        active_scans_status[scan_id]["progress_message"] = "Calculating security health score & baseline..."
        active_scans_status[scan_id]["progress_pct"] = 90

        # Calculate Health Score
        health = calculate_health_score(
            critical_count=results["critical_count"],
            high_count=results["high_count"],
            medium_count=results["medium_count"],
            low_count=results["low_count"],
            info_count=results["info_count"],
            total_open_ports=results["total_open_ports"],
            risky_service_count=results["risky_services_count"]
        )

        # Baseline Comparison
        comparison_notes, new_count, fixed_count, unres_count = perform_baseline_comparison(conn, target, results["vulnerabilities"])

        # Insert Hosts
        host_id_map = {}
        for h in results["hosts"]:
            cursor.execute("""
                INSERT INTO discovered_hosts (scan_id, ip_address, hostname, os_guess, status, latency_ms)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (scan_id, h['ip_address'], h.get('hostname', ''), h.get('os_guess', ''), h.get('status', 'up'), h.get('latency_ms', 0)))
            host_id_map[h['ip_address']] = cursor.lastrowid

        # Insert Services
        for s in results["open_services"]:
            hid = host_id_map.get(s['ip_address'])
            cursor.execute("""
                INSERT INTO discovered_services (scan_id, host_id, ip_address, port, protocol, service_name, banner, version, is_risky)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (scan_id, hid, s['ip_address'], s['port'], s['protocol'], s['service_name'], s.get('banner', ''), s.get('version', ''), s['is_risky']))

        # Insert Vulnerabilities
        for v in results["vulnerabilities"]:
            hid = host_id_map.get(v['ip_address'])
            cursor.execute("""
                INSERT INTO vulnerabilities (scan_id, host_id, ip_address, port, service_name, title, description, severity, cvss_score, cve_id, recommendation, remediation_steps, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id, hid, v['ip_address'], v['port'], v['service_name'], v['title'],
                v['description'], v['severity'], v['cvss_score'], v.get('cve_id', 'N/A'),
                v['recommendation'], v.get('remediation_steps', ''), 'Open'
            ))

        # Update Asset Inventory
        update_asset_inventory(conn, results["hosts"], results["open_services"], health["score"])

        # Finalize scan record
        t_duration = round(time.time() - t_start, 2)
        end_time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            UPDATE scans
            SET status = 'completed', end_time = ?, duration_seconds = ?,
                health_score = ?, score_category = ?, total_hosts = ?,
                total_open_ports = ?, total_vulns = ?, critical_count = ?,
                high_count = ?, medium_count = ?, low_count = ?, info_count = ?,
                comparison_notes = ?
            WHERE id = ?
        """, (
            end_time_str, t_duration, health["score"], health["category"],
            results["total_hosts"], results["total_open_ports"], results["total_vulns"],
            results["critical_count"], results["high_count"], results["medium_count"],
            results["low_count"], results["info_count"], comparison_notes, scan_id
        ))
        conn.commit()

        active_scans_status[scan_id] = {
            "status": "completed",
            "progress_message": "Scan completed successfully.",
            "progress_pct": 100,
            "health_score": health["score"],
            "score_category": health["category"]
        }

        log_audit(triggered_by, "Scan Completed", f"Scan #{scan_id} for target {target} finished with Health Score {health['score']}/100.")

        # Notification Trigger
        alert_on_completion = get_setting("alert_on_completion", "true").lower() == "true"
        alert_on_critical = get_setting("alert_on_critical", "true").lower() == "true"
        has_critical = (results["critical_count"] > 0 or results["high_count"] > 0)

        if alert_on_completion or (alert_on_critical and has_critical):
            recipient = notify_email or get_setting("smtp_sender")
            scan_summary = {
                "target": target,
                "health_score": health["score"],
                "score_category": health["category"],
                "total_vulns": results["total_vulns"],
                "critical_count": results["critical_count"],
                "high_count": results["high_count"],
                "medium_count": results["medium_count"],
                "low_count": results["low_count"]
            }
            notify_scan_completion(scan_summary, recipient_email=recipient)

    except Exception as e:
        error_msg = f"Scan failed: {str(e)}"
        print(f"[Scan Manager Error] {error_msg}")
        cursor.execute("UPDATE scans SET status = 'failed', comparison_notes = ? WHERE id = ?", (error_msg, scan_id))
        conn.commit()
        active_scans_status[scan_id] = {
            "status": "failed",
            "progress_message": error_msg,
            "progress_pct": 100
        }
        log_audit(triggered_by, "Scan Failed", f"Scan #{scan_id} failed: {error_msg}")
    finally:
        conn.close()

def start_scan_async(target, profile="standard", user="admin", scan_type="manual", notify_email=None):
    """
    Initiates an asynchronous scan and returns the new scan ID.
    """
    conn = get_db()
    cursor = conn.cursor()
    scan_name = f"Scan_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    cursor.execute("""
        INSERT INTO scans (name, target, profile, status, triggered_by, scan_type)
        VALUES (?, ?, ?, 'pending', ?, ?)
    """, (scan_name, target, profile, user, scan_type))
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()

    active_scans_status[scan_id] = {
        "status": "pending",
        "progress_message": "Scan queued...",
        "progress_pct": 5
    }

    log_audit(user, "Scan Started", f"Scan #{scan_id} launched against target: {target} (Profile: {profile})")

    if IS_SERVERLESS:
        # Serverless platforms freeze background threads after returning a response,
        # so execute the scan inline before returning to ensure results are persisted.
        _run_scan_thread(scan_id, target, profile, user, notify_email)
    else:
        thread = threading.Thread(
            target=_run_scan_thread,
            args=(scan_id, target, profile, user, notify_email),
            daemon=True
        )
        thread.start()

    return scan_id
