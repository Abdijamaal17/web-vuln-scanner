"""
SSL/TLS Certificate Checker
Validates certificate configuration and security.
"""

import ssl
import socket
from datetime import datetime
from typing import Dict, Any


def check_ssl(target: str) -> Dict[str, Any]:
    """
    Check SSL/TLS certificate and configuration.

    Args:
        target: Hostname to check

    Returns:
        Dictionary with certificate details
    """
    hostname = target.replace("https://", "").replace("http://", "").split("/")[0]
    print(f"[+] SSL/TLS Check — {hostname}\n")

    results = {}

    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET), server_hostname=hostname
        )
        conn.settimeout(10)
        conn.connect((hostname, 443))

        cert = conn.getpeercert()

        # Certificate details
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.utcnow()).days

        results["subject"] = subject.get("commonName", "N/A")
        results["issuer"] = issuer.get("organizationName", "N/A")
        results["expires"] = not_after.strftime("%Y-%m-%d")
        results["days_left"] = days_left
        results["version"] = conn.version()

        # Display results
        status = "\033[92m✓\033[0m" if days_left > 30 else "\033[91m✗\033[0m"
        print(f"    {status} Subject: {results['subject']}")
        print(f"    {status} Issuer: {results['issuer']}")
        print(f"    {status} Expires: {results['expires']} ({days_left} days)")
        print(f"    {status} Protocol: {results['version']}")

        if days_left <= 30:
            print(f"\n    \033[91m[!] Certificate expires in {days_left} days!\033[0m")

        conn.close()

    except ssl.SSLCertVerificationError as e:
        print(f"    \033[91m✗ Certificate verification failed: {e}\033[0m")
        results["error"] = str(e)

    except Exception as e:
        print(f"    \033[91m✗ SSL check failed: {e}\033[0m")
        results["error"] = str(e)

    return results
