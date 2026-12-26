"""
SecureNetX - Mock Vulnerable Lab Simulator
------------------------------------------
PURPOSE:
Simulates harmless listening services on localhost (127.0.0.1) for demonstrating
SecureNetX vulnerability detection, banner grabbing, and health score calculations.
Safe, non-destructive, and strictly for local defensive auditing demonstration.
"""

import socket
import threading
import time

SIMULATED_SERVICES = [
    {
        "port": 23,
        "fallback_port": 8023,
        "name": "Simulated Telnet Protocol",
        "service_type": "telnet",
        "banner": b"\r\n--- Cisco / Linux Management Switch (Telnet Insecure) ---\r\nUser Access Verification\r\nUsername: "
    },
    {
        "port": 21,
        "fallback_port": 8021,
        "name": "Simulated Plaintext FTP",
        "service_type": "ftp",
        "banner": b"220 (vsFTPd 2.3.4 - Service Ready)\r\n"
    },
    {
        "port": 6379,
        "fallback_port": 16379,
        "name": "Simulated Unprotected Redis",
        "service_type": "redis",
        "banner": b"+PONG\r\n$12\r\nredis_version:5.0.7\r\n"
    },
    {
        "port": 8080,
        "fallback_port": 8888,
        "name": "Simulated Unhardened Web Server",
        "service_type": "http",
        "response": (
            b"HTTP/1.1 200 OK\r\n"
            b"Server: Apache/2.2.15 (CentOS)\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: 104\r\n\r\n"
            b"<html><body><h1>Admin Portal</h1><p>Vulnerable to missing HSTS &amp; clickjacking</p></body></html>"
        )
    }
]

running = True

def handle_client(sock, svc):
    try:
        sock.settimeout(2.0)
        if "banner" in svc:
            sock.sendall(svc["banner"])
        elif "response" in svc:
            try:
                sock.recv(1024)
            except Exception:
                pass
            sock.sendall(svc["response"])
        time.sleep(0.3)
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass

def start_mock_port(svc):
    port_to_use = svc["port"]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server.bind(("127.0.0.1", port_to_use))
    except Exception:
        # Fallback to high unprivileged port if port < 1024 requires Administrator rights
        port_to_use = svc["fallback_port"]
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", port_to_use))
        except Exception as e:
            print(f"[!] Could not bind {svc['name']}: {e}")
            return

    try:
        server.listen(5)
        server.settimeout(1.0)
        print(f"[+] Listening: {svc['name']} on 127.0.0.1:{port_to_use}")

        while running:
            try:
                client_sock, _ = server.accept()
                threading.Thread(target=handle_client, args=(client_sock, svc), daemon=True).start()
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception as e:
        print(f"[!] Error on {port_to_use}: {e}")
    finally:
        try:
            server.close()
        except Exception:
            pass

def main():
    global running
    print("\n" + "=" * 65)
    print("  SecureNetX Mock Vulnerable Target Simulator (Localhost Lab)  ")
    print("=" * 65)
    print("Simulating listening services on 127.0.0.1 for defensive testing.")
    print("TIP: If running without Admin rights, ports 21/23 fallback to 8021/8023.")
    print("Press Ctrl+C to stop the simulator anytime.\n")

    threads = []
    for svc in SIMULATED_SERVICES:
        t = threading.Thread(target=start_mock_port, args=(svc,), daemon=True)
        t.start()
        threads.append(t)

    time.sleep(1)
    print("\n[*] Lab simulator is active! Now launch a scan in SecureNetX against 127.0.0.1.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping simulated test environment...")
        running = False

if __name__ == '__main__':
    main()
