import socket
import ipaddress
import time
import subprocess
import platform
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from .service_detector import identify_service, grab_banner
from .vulnerability_engine import analyze_service_vulnerabilities, RISKY_SERVICES_RULES

PROFILES = {
    "quick": {
        "ports": [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3306, 3389, 5432, 8080],
        "timeout": 0.8,
        "threads": 40,
        "description": "Scans 15 highest-risk ports for rapid surface inspection."
    },
    "standard": {
        "ports": [
            20, 21, 22, 23, 25, 53, 69, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143, 
            161, 389, 443, 445, 465, 500, 587, 636, 993, 995, 1433, 1521, 2049, 2181, 
            3306, 3389, 4443, 5000, 5432, 5900, 6379, 7001, 8000, 8021, 8023, 8080, 8088, 8443, 8888, 
            9000, 9092, 9200, 9418, 16379, 27017, 28017
        ],
        "timeout": 1.2,
        "threads": 50,
        "description": "Scans 50+ common, lab, and administrative ports with service banner grabbing."
    },
    "deep": {
        "ports": [
            20, 21, 22, 23, 25, 53, 67, 68, 69, 79, 80, 88, 102, 110, 111, 119, 123, 135, 
            137, 138, 139, 143, 161, 162, 179, 389, 427, 443, 445, 465, 500, 514, 515, 
            520, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1080, 1194, 1433, 
            1434, 1521, 1723, 1812, 1883, 1900, 2049, 2082, 2083, 2086, 2087, 2181, 2375, 
            2376, 2379, 2380, 3000, 3128, 3306, 3389, 3690, 4369, 4443, 5000, 5432, 5672, 
            5900, 5984, 6000, 6379, 6443, 6667, 7000, 7001, 8000, 8008, 8021, 8023, 8080, 8081, 8088, 8443, 
            8500, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9418, 10000, 11211, 
            15672, 16379, 27017, 27018, 28017, 50000
        ],
        "timeout": 1.5,
        "threads": 60,
        "description": "Comprehensive scan of 100+ services, web proxies, databases, and microservices."
    }
}

def parse_target_ips(target_str):
    """
    Parses IPs, CIDR blocks, ranges, and hostnames safely.
    Limits to 256 hosts maximum to ensure network stability and avoid abuse.
    """
    ips = []
    target_str = target_str.strip()

    # Comma-separated targets
    parts = [p.strip() for p in target_str.split(',') if p.strip()]

    for part in parts:
        # Range e.g. 192.168.1.1-192.168.1.10
        if '-' in part and not '/' in part:
            try:
                start_ip, end_ip = part.split('-')
                start_ip = start_ip.strip()
                end_ip = end_ip.strip()
                # If end_ip is just last octet (e.g. 192.168.1.1-10)
                if '.' not in end_ip:
                    prefix = ".".join(start_ip.split('.')[:3])
                    end_ip = f"{prefix}.{end_ip}"
                
                start_int = int(ipaddress.IPv4Address(start_ip))
                end_int = int(ipaddress.IPv4Address(end_ip))
                for ip_int in range(start_int, min(end_int + 1, start_int + 256)):
                    ips.append(str(ipaddress.IPv4Address(ip_int)))
            except Exception:
                pass
        elif '/' in part:
            # CIDR notation
            try:
                net = ipaddress.ip_network(part, strict=False)
                count = 0
                for host in net.hosts():
                    ips.append(str(host))
                    count += 1
                    if count >= 256: # Limit for safety
                        break
            except Exception:
                pass
        else:
            # Single IP or Hostname
            try:
                # Validate if IP
                ipaddress.ip_address(part)
                ips.append(part)
            except ValueError:
                # Resolve hostname
                try:
                    resolved = socket.gethostbyname(part)
                    ips.append(resolved)
                except Exception:
                    pass

    # Deduplicate while preserving order
    seen = set()
    unique_ips = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)

    return unique_ips if unique_ips else ["127.0.0.1"]

def ping_host(ip, timeout=1.0):
    """
    Checks if a host is reachable using lightweight TCP probe or system ping.
    Returns (is_up, latency_ms)
    """
    # 1. Quick TCP probe to common ports (works across Windows/Linux without ICMP admin privileges)
    common_probe_ports = [80, 443, 22, 135, 445, 53, 8080, 3389]
    t0 = time.time()
    for port in common_probe_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.4)
            result = s.connect_ex((ip, port))
            s.close()
            if result == 0:
                latency = round((time.time() - t0) * 1000, 2)
                return True, max(0.5, latency)
        except Exception:
            pass

    # 2. Localhost / Loopback is always up
    if ip in ["127.0.0.1", "::1", "localhost"]:
        return True, 0.2

    # 3. System ping fallback
    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        t0 = time.time()
        output = subprocess.run(
            ["ping", param, "1", "-w", str(int(timeout * 1000)), ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        if output.returncode == 0:
            latency = round((time.time() - t0) * 1000, 2)
            return True, max(1.0, latency)
    except Exception:
        pass

    # If all fail, we will still test ports in scanning phase
    return False, 0.0

def scan_port(ip, port, timeout=1.0):
    """
    Safely tests an individual TCP port.
    Returns (is_open, banner)
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()

        if result == 0:
            banner = grab_banner(ip, port, timeout=timeout)
            return True, banner
    except Exception:
        pass
    return False, ""

def guess_os(open_ports, banners=""):
    """
    Heuristic passive OS detection based on open ports and service fingerprints.
    """
    windows_indicators = {135, 139, 445, 3389}
    linux_indicators = {22, 111, 2049, 9092}

    p_set = set(open_ports)
    b_lower = banners.lower()

    if "ubuntu" in b_lower or "debian" in b_lower:
        return "Linux (Debian/Ubuntu)"
    if "centos" in b_lower or "redhat" in b_lower or "fedora" in b_lower:
        return "Linux (RHEL/CentOS)"
    if "windows" in b_lower or "microsoft" in b_lower:
        return "Microsoft Windows"
    
    if len(p_set.intersection(windows_indicators)) >= 2:
        return "Microsoft Windows"
    if 22 in p_set and len(p_set.intersection(windows_indicators)) == 0:
        return "Linux / Unix"
    if 53 in p_set and 80 in p_set:
        return "Network Device / Gateway"

    return "Generic OS / Embedded"

def execute_scan(target_string, profile_name="standard", scan_id=None, progress_callback=None):
    """
    Main scan execution pipeline:
    1. Parse targets
    2. Host reachability check
    3. Port scanning & service banner detection
    4. Vulnerability & risk assessment
    5. Returns structured scan report
    """
    profile = PROFILES.get(profile_name, PROFILES["standard"])
    ports_to_scan = profile["ports"]
    timeout = profile["timeout"]
    max_threads = profile["threads"]

    target_ips = parse_target_ips(target_string)
    results = {
        "hosts": [],
        "open_services": [],
        "vulnerabilities": [],
        "total_hosts": 0,
        "total_open_ports": 0,
        "total_vulns": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "risky_services_count": 0
    }

    total_targets = len(target_ips)

    for host_idx, ip in enumerate(target_ips):
        if progress_callback:
            progress_callback(f"Scanning target {ip} ({host_idx+1}/{total_targets})...")

        # Reverse DNS hostname lookup
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ip

        # Port scanning for this host
        host_open_ports = []
        host_banners = []

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_port = {
                executor.submit(scan_port, ip, port, timeout): port 
                for port in ports_to_scan
            }

            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open, banner = future.result()
                    if is_open:
                        host_open_ports.append((port, banner))
                        if banner:
                            host_banners.append(banner)
                except Exception:
                    pass

        # Sort ports numerically
        host_open_ports.sort(key=lambda x: x[0])

        is_up = len(host_open_ports) > 0
        latency = 1.0
        if not is_up:
            # Check if ping is up even if scanned ports were closed
            ping_ok, ping_lat = ping_host(ip, timeout=timeout)
            if ping_ok:
                is_up = True
                latency = ping_lat
        else:
            latency = 1.2

        if is_up:
            os_guess = guess_os([p[0] for p in host_open_ports], " ".join(host_banners))
            host_info = {
                "ip_address": ip,
                "hostname": hostname,
                "os_guess": os_guess,
                "status": "up",
                "latency_ms": latency,
                "open_ports_count": len(host_open_ports)
            }
            results["hosts"].append(host_info)

            # Analyze services and vulnerabilities
            for port, banner in host_open_ports:
                service_name = identify_service(port)
                is_risky = 1 if port in RISKY_SERVICES_RULES else 0
                if is_risky:
                    results["risky_services_count"] += 1

                service_entry = {
                    "ip_address": ip,
                    "port": port,
                    "protocol": "tcp",
                    "service_name": service_name,
                    "banner": banner,
                    "version": banner[:100] if banner else "",
                    "is_risky": is_risky
                }
                results["open_services"].append(service_entry)

                # Assess vulnerabilities
                detected_vulns = analyze_service_vulnerabilities(ip, port, service_name, banner)
                for v in detected_vulns:
                    results["vulnerabilities"].append(v)
                    sev = v["severity"].capitalize()
                    if sev == "Critical":
                        results["critical_count"] += 1
                    elif sev == "High":
                        results["high_count"] += 1
                    elif sev == "Medium":
                        results["medium_count"] += 1
                    elif sev == "Low":
                        results["low_count"] += 1
                    else:
                        results["info_count"] += 1

    results["total_hosts"] = len(results["hosts"])
    results["total_open_ports"] = len(results["open_services"])
    results["total_vulns"] = len(results["vulnerabilities"])

    return results
