import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, REPORTS_DIR
from database import init_db, get_db
from reports.report_generator import generate_pdf_report, generate_html_report, generate_csv_report

class IntegrationTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def setUp(self):
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = False
        self.client = app.test_client()

    def test_login_flow(self):
        # GET login page
        resp = self.client.get('/login')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'SecureNetX', resp.data)

        # POST invalid login
        resp_fail = self.client.post('/login', data={'username': 'wrong', 'password': 'bad'}, follow_redirects=True)
        self.assertIn(b'Invalid credentials', resp_fail.data)

        # POST valid admin login
        resp_succ = self.client.post('/login', data={'username': 'admin', 'password': 'admin123'}, follow_redirects=True)
        self.assertEqual(resp_succ.status_code, 200)
        self.assertIn(b'Security Posture', resp_succ.data)

    def test_authenticated_dashboard(self):
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'
            sess['role'] = 'admin'
            sess['full_name'] = 'System Administrator'

        resp = self.client.get('/')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'Network Health', resp.data)

        # Assets page
        resp_assets = self.client.get('/assets')
        self.assertEqual(resp_assets.status_code, 200)

        # Vulnerabilities board
        resp_vulns = self.client.get('/vulnerabilities')
        self.assertEqual(resp_vulns.status_code, 200)

        # Schedules page
        resp_sched = self.client.get('/schedules')
        self.assertEqual(resp_sched.status_code, 200)

        # Settings page
        resp_sett = self.client.get('/settings')
        self.assertEqual(resp_sett.status_code, 200)

    def test_report_generation(self):
        scan_data = {
            "id": 999,
            "target": "127.0.0.1",
            "profile": "quick",
            "health_score": 75,
            "score_category": "Good",
            "duration_seconds": 1.45,
            "start_time": "2026-10-05 12:00:00",
            "end_time": "2026-10-05 12:00:02",
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 1,
            "low_count": 0,
            "info_count": 1,
            "total_vulns": 3
        }
        hosts = [{"ip_address": "127.0.0.1", "hostname": "localhost", "os_guess": "Microsoft Windows", "latency_ms": 0.5, "status": "up"}]
        services = [{"ip_address": "127.0.0.1", "port": 445, "protocol": "tcp", "service_name": "Microsoft SMB", "banner": "Windows SMB"}]
        vulnerabilities = [{
            "ip_address": "127.0.0.1",
            "port": 445,
            "service_name": "Microsoft SMB",
            "title": "Exposed Microsoft SMB Service",
            "severity": "High",
            "cvss_score": 8.5,
            "cve_id": "CVE-2017-0144",
            "description": "SMB port 445 is exposed.",
            "recommendation": "Block port 445 at firewall.",
            "remediation_steps": "Disable SMBv1 and enforce SMB signing.",
            "status": "Open"
        }]

        pdf_path = os.path.join(REPORTS_DIR, "test_report.pdf")
        html_path = os.path.join(REPORTS_DIR, "test_report.html")
        csv_path = os.path.join(REPORTS_DIR, "test_report.csv")

        # Test PDF
        generate_pdf_report(scan_data, hosts, services, vulnerabilities, pdf_path)
        self.assertTrue(os.path.exists(pdf_path))
        self.assertGreater(os.path.getsize(pdf_path), 1000)

        # Test HTML
        generate_html_report(scan_data, hosts, services, vulnerabilities, html_path)
        self.assertTrue(os.path.exists(html_path))
        self.assertGreater(os.path.getsize(html_path), 500)

        # Test CSV
        generate_csv_report(scan_data, vulnerabilities, csv_path)
        self.assertTrue(os.path.exists(csv_path))
        self.assertGreater(os.path.getsize(csv_path), 100)

    def test_delete_vulnerability_and_cleanup(self):
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'
            sess['role'] = 'admin'

        conn = get_db()
        cursor = conn.cursor()
        # Insert a scan
        cursor.execute("INSERT INTO scans (name, target, profile, status) VALUES ('Test Scan', '127.0.0.1', 'quick', 'Completed')")
        scan_id = cursor.lastrowid
        # Insert a recent vulnerability
        cursor.execute("""
            INSERT INTO vulnerabilities (scan_id, ip_address, port, service_name, title, description, recommendation, severity, cvss_score, status, first_detected, last_detected)
            VALUES (?, '127.0.0.1', 80, 'HTTP', 'Test Finding 1', 'Test Description 1', 'Test Rec 1', 'Medium', 5.0, 'Open', datetime('now'), datetime('now'))
        """, (scan_id,))
        vuln1_id = cursor.lastrowid

        # Insert an old vulnerability (> 7 days old)
        cursor.execute("""
            INSERT INTO vulnerabilities (scan_id, ip_address, port, service_name, title, description, recommendation, severity, cvss_score, status, first_detected, last_detected)
            VALUES (?, '127.0.0.1', 443, 'HTTPS', 'Old Finding 2', 'Old Description 2', 'Old Rec 2', 'Low', 2.0, 'Open', datetime('now', '-10 days'), datetime('now', '-10 days'))
        """, (scan_id,))
        vuln2_id = cursor.lastrowid
        conn.commit()
        conn.close()

        # Test single delete
        resp = self.client.post(f'/vulnerabilities/{vuln1_id}/delete', follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        conn = get_db()
        check1 = conn.execute("SELECT id FROM vulnerabilities WHERE id = ?", (vuln1_id,)).fetchone()
        self.assertIsNone(check1)

        # Test 1-week cleanup route
        resp_clean = self.client.post('/vulnerabilities/cleanup_old', data={'days': 7}, follow_redirects=True)
        self.assertEqual(resp_clean.status_code, 200)

        check2 = conn.execute("SELECT id FROM vulnerabilities WHERE id = ?", (vuln2_id,)).fetchone()
        self.assertIsNone(check2)
        conn.close()

    def test_account_creation_and_maintenance(self):
        # 1. Register new account
        resp_reg_page = self.client.get('/register')
        self.assertEqual(resp_reg_page.status_code, 200)
        self.assertIn(b'Create Account', resp_reg_page.data)

        # Mismatched password should fail
        resp_fail = self.client.post('/register', data={
            'username': 'newuser1',
            'full_name': 'New User One',
            'email': 'newuser1@test.local',
            'password': 'password123',
            'confirm_password': 'mismatch_password'
        }, follow_redirects=True)
        self.assertIn(b'Passwords do not match', resp_fail.data)

        # Successful registration
        resp_succ = self.client.post('/register', data={
            'username': 'newuser1',
            'full_name': 'New User One',
            'email': 'newuser1@test.local',
            'password': 'password123',
            'confirm_password': 'password123'
        }, follow_redirects=True)
        self.assertIn(b'Account created successfully', resp_succ.data)

        # 2. Login with newly registered user
        resp_login = self.client.post('/login', data={'username': 'newuser1', 'password': 'password123'}, follow_redirects=True)
        self.assertEqual(resp_login.status_code, 200)

        # 3. Maintain personal profile
        resp_prof = self.client.get('/profile')
        self.assertEqual(resp_prof.status_code, 200)
        self.assertIn(b'Account Profile', resp_prof.data)

        # Update personal name
        resp_update = self.client.post('/profile', data={
            'action': 'update_info',
            'full_name': 'New User Updated',
            'email': 'updated@test.local'
        }, follow_redirects=True)
        self.assertIn(b'Profile details updated successfully', resp_update.data)

        # Change personal password
        resp_pw = self.client.post('/profile', data={
            'action': 'change_password',
            'current_password': 'password123',
            'new_password': 'newpassword456',
            'confirm_password': 'newpassword456'
        }, follow_redirects=True)
        self.assertIn(b'Password changed successfully', resp_pw.data)

        # 4. Admin User Management
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'
            sess['role'] = 'admin'

        resp_users = self.client.get('/users')
        self.assertEqual(resp_users.status_code, 200)
        self.assertIn(b'Active User Directory', resp_users.data)

        # Admin creates another account
        resp_admin_create = self.client.post('/users/create', data={
            'username': 'team_member',
            'full_name': 'Team Member',
            'email': 'member@test.local',
            'role': 'analyst',
            'password': 'member123'
        }, follow_redirects=True)
        self.assertIn(b'created successfully', resp_admin_create.data)

        conn = get_db()
        created_user = conn.execute("SELECT id FROM users WHERE username = 'team_member'").fetchone()
        self.assertIsNotNone(created_user)
        created_id = created_user['id']

        # Admin edits the account
        resp_edit = self.client.post(f'/users/{created_id}/edit', data={
            'full_name': 'Team Member Senior',
            'email': 'senior@test.local',
            'role': 'analyst',
            'new_password': ''
        }, follow_redirects=True)
        self.assertIn(b'updated successfully', resp_edit.data)

        # Admin deletes the account
        resp_del = self.client.post(f'/users/{created_id}/delete', follow_redirects=True)
        self.assertIn(b'has been deleted', resp_del.data)

        check_del = conn.execute("SELECT id FROM users WHERE id = ?", (created_id,)).fetchone()
        self.assertIsNone(check_del)

        # Cleanup test user
        conn.execute("DELETE FROM users WHERE username = 'newuser1'")
        conn.commit()
        conn.close()

if __name__ == '__main__':
    unittest.main()


