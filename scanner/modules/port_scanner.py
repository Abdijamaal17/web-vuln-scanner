"""
TCP Port Scanner
Scans for open ports and identifies running services.
"""

import socket
from typing import List, Tuple

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab service banner from an open port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner.split("\n")[0][:60]
    except Exception:
        return ""


def scan_ports(
    target: str, start: int = 1, end: int = 1024
) -> List[Tuple[int, str, str]]:
    """
    Scan TCP ports on target host.

    Args:
        target: IP address or hostname
        start: Start port (default: 1)
        end: End port (default: 1024)

    Returns:
        List of (port, service, banner) tuples
    """
    print(f"[+] Port Scan — {target} (ports {start}-{end})\n")

    open_ports = []

    try:
        ip = socket.gethostbyname(target.replace("https://", "").replace("http://", "").split("/")[0])
    except socket.gaierror:
        print(f"    \033[91m[!] Could not resolve hostname: {target}\033[0m")
        return open_ports

    for port in range(start, end + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            sock.close()

            if result == 0:
                service = COMMON_SERVICES.get(port, "unknown")
                banner = grab_banner(ip, port)
                open_ports.append((port, service, banner))
                print(f"    \033[92m●\033[0m {port}/tcp\t{service}\t{banner}")

        except Exception:
            continue

    if not open_ports:
        print("    No open ports found in range.")

    print(f"\n    {len(open_ports)} open ports found")
    return open_ports
