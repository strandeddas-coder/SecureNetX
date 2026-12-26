import sys
import os
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scanner.network_scanner import parse_target_ips, execute_scan
from scoring.health_score import calculate_health_score
from scanner.service_detector import identify_service
from scanner.vulnerability_engine import analyze_service_vulnerabilities

class TestSecureNetX(unittest.TestCase):
    def test_target_parsing(self):
        ips = parse_target_ips("127.0.0.1, 192.168.1.100")
        self.assertIn("127.0.0.1", ips)
        self.assertIn("192.168.1.100", ips)

    def test_service_lookup(self):
        self.assertIn("SSH", identify_service(22))
        self.assertIn("Telnet", identify_service(23))
        self.assertIn("HTTP", identify_service(80))
        self.assertIn("SMB", identify_service(445))

    def test_vulnerability_detection(self):
        # Telnet test
        vulns = analyze_service_vulnerabilities("192.168.1.50", 23, "Telnet")
        self.assertTrue(any(v["severity"] == "Critical" for v in vulns))
        self.assertTrue(any("Telnet" in v["title"] for v in vulns))

    def test_health_scoring(self):
        # Perfect network
        perfect = calculate_health_score(0, 0, 0, 0, 0, 1)
        self.assertEqual(perfect["score"], 100)
        self.assertEqual(perfect["category"], "Excellent")

        # Network with Critical Telnet and open DB
        compromised = calculate_health_score(2, 3, 2, 1, 1, 12, risky_service_count=2)
        self.assertTrue(compromised["score"] < 50)
        self.assertIn(compromised["category"], ["Poor", "Critical Risk"])

    def test_quick_scan_localhost(self):
        results = execute_scan("127.0.0.1", profile_name="quick")
        self.assertIsInstance(results, dict)
        self.assertIn("hosts", results)
        self.assertIn("open_services", results)

if __name__ == '__main__':
    unittest.main()
