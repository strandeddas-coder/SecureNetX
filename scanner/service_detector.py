import socket
import ssl
import urllib.request
import urllib.parse
import re

PORT_SERVICE_MAP = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Insecure Terminal)",
    25: "SMTP (Simple Mail Transfer)",
    53: "DNS (Domain Name System)",
    69: "TFTP (Trivial File Transfer)",
    80: "HTTP (World Wide Web)",
    110: "POP3 (Post Office Protocol)",
    111: "rpcbind / Portmapper",
    123: "NTP (Network Time Protocol)",
    135: "Microsoft RPC Endpoint Mapper",
    139: "NetBIOS Session Service",
    143: "IMAP (Internet Message Access)",
    161: "SNMP (Simple Network Management)",
    389: "LDAP (Lightweight Directory Access)",
    443: "HTTPS (HTTP over TLS/SSL)",
    445: "Microsoft SMB (File Sharing)",
    465: "SMTPS (SMTP over SSL)",
    587: "SMTP Submission (STARTTLS)",
    993: "IMAPS (IMAP over SSL)",
    995: "POP3S (POP3 over SSL)",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    2049: "NFS (Network File System)",
    3306: "MySQL Database",
    3389: "Microsoft RDP (Remote Desktop)",
    5000: "UPnP / Python Web App",
    5432: "PostgreSQL Database",
    5900: "VNC (Virtual Network Computing)",
    6379: "Redis In-Memory Database",
    8000: "HTTP Dev / Alt Server",
    8080: "HTTP Proxy / Apache Tomcat",
    8443: "HTTPS Alternate",
    8888: "HTTP Alt / Jupyter / Proxy",
    9000: "PHP-FPM / SonarQube",
    9200: "Elasticsearch REST API",
    27017: "MongoDB NoSQL Database"
}

def identify_service(port):
    return PORT_SERVICE_MAP.get(port, f"Unknown Service (Port {port})")

def grab_banner(ip, port, timeout=1.5):
    """
    Safely probes an open TCP port to read application banners or service identification.
    Non-destructive read-only operation with strict timeout.
    """
    banner = ""
    s = None
    try:
        if port in [443, 8443]:
            # Handled separately via TLS probe
            return inspect_tls_service(ip, port, timeout)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))

        # Specialized lightweight probes based on known port categories
        if port in [80, 8080, 8000, 8888]:
            probe = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: SecureNetX-Auditor/1.0\r\n\r\n".encode()
            s.sendall(probe)
        elif port in [21, 22, 25, 110, 143]:
            # Services that announce banners upon connection
            pass
        elif port == 6379:
            s.sendall(b"INFO\r\n")
        else:
            s.sendall(b"\r\n")

        raw_data = s.recv(1024)
        banner = raw_data.decode('utf-8', errors='ignore').strip()
        # Truncate and clean banner for safe storage
        if banner:
            lines = [line.strip() for line in banner.split('\n') if line.strip()]
            banner = " | ".join(lines[:3])[:255]
    except Exception:
        banner = ""
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass

    return banner

def inspect_tls_service(ip, port, timeout=2.0):
    """
    Safely inspects SSL/TLS certificate details (issuer, expiration, subject).
    """
    info = ""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                version = ssock.version()
                info = f"TLS {version} [{cipher[0] if cipher else 'Unknown'}]"
    except Exception:
        info = "HTTPS / TLS Enabled"
    return info

def inspect_http_headers(ip, port, use_https=False, timeout=2.0):
    """
    Inspects HTTP security headers for web services.
    Returns detected headers and missing security header flags.
    """
    protocol = "https" if use_https else "http"
    url = f"{protocol}://{ip}:{port}/"
    headers_info = {
        "server": None,
        "missing_hsts": False,
        "missing_x_frame_options": False,
        "missing_x_content_type": False,
        "missing_csp": False,
        "cors_wildcard": False
    }

    try:
        req = urllib.request.Request(
            url,
            headers={'User-Agent': 'SecureNetX-Security-Scanner/1.0'}
        )
        # Disable SSL verification for audit purposes
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            headers_info["server"] = headers.get("server", None)
            
            if use_https and "strict-transport-security" not in headers:
                headers_info["missing_hsts"] = True
            
            if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
                headers_info["missing_x_frame_options"] = True

            if headers.get("x-content-type-options", "").lower() != "nosniff":
                headers_info["missing_x_content_type"] = True

            if "content-security-policy" not in headers:
                headers_info["missing_csp"] = True

            if headers.get("access-control-allow-origin") == "*":
                headers_info["cors_wildcard"] = True
    except Exception:
        pass

    return headers_info
