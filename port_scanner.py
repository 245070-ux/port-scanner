#!/usr/bin/env python3
"""
Localhost Port Scanner
-------------------------------------------
Scans a range of ports on localhost (127.0.0.1) or another IP you
own/control, and reports which ports are open along with the
commonly-known service name for that port.

⚠️ Only scan machines you own or have explicit permission to test.
Scanning systems without authorization is illegal in most countries.

Usage:
    python port_scanner.py <start_port> <end_port> [target_ip]

Examples:
    python port_scanner.py 1 1024
    python port_scanner.py 1 65535 127.0.0.1
"""

import socket
import sys
from datetime import datetime

# A small lookup table of well-known ports -> service names
COMMON_PORTS = {
    20: "FTP (data)", 21: "FTP (control)", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def scan_port(target_ip, port, timeout=0.5):
    """Return True if the port is open (accepting connections)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((target_ip, port))
        return result == 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    start_port = int(sys.argv[1])
    end_port = int(sys.argv[2])
    target_ip = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"

    # Safety check: only allow scanning local/private addresses
    allowed_prefixes = ("127.", "192.168.", "10.", "172.16.", "localhost")
    if not (target_ip.startswith(allowed_prefixes) or target_ip == "localhost"):
        print("❌ For safety, this tool only scans localhost or private "
              "network addresses (127.x, 192.168.x, 10.x, 172.16.x).")
        print("   Only scan machines you own or have permission to test.")
        sys.exit(1)

    print(f"\n🔍 Scanning {target_ip} — ports {start_port} to {end_port}")
    print(f"⏰ Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    open_ports = []
    try:
        for port in range(start_port, end_port + 1):
            if scan_port(target_ip, port):
                service = COMMON_PORTS.get(port, "Unknown service")
                open_ports.append((port, service))
                print(f"✅ Port {port:<6} OPEN   -> {service}")
    except KeyboardInterrupt:
        print("\n⏹️  Scan interrupted by user.")
        sys.exit(0)

    print(f"\n📊 Scan complete. {len(open_ports)} open port(s) found.\n")


if __name__ == "__main__":
    main()
