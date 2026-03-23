"""
Security Header Analyzer
Checks for presence and configuration of security-related HTTP headers.
"""

import requests
from typing import Dict, Tuple

# Expected security headers and their descriptions
SECURITY_HEADERS = {
    "Content-Security-Policy": ("HIGH", "Prevents XSS and data injection attacks"),
    "Strict-Transport-Security": ("HIGH", "Enforces HTTPS connections"),
    "X-Frame-Options": ("MEDIUM", "Prevents clickjacking attacks"),
    "X-Content-Type-Options": ("MEDIUM", "Prevents MIME-type sniffing"),
    "X-XSS-Protection": ("LOW", "Legacy XSS filter (deprecated but still useful)"),
    "Referrer-Policy": ("LOW", "Controls referrer information leakage"),
    "Permissions-Policy": ("MEDIUM", "Controls browser feature access"),
}


def check_headers(target: str) -> Dict[str, Tuple[bool, str]]:
    """
    Analyze security headers of a target URL.

    Args:
        target: URL or hostname to check

    Returns:
        Dictionary of header results
    """
    if not target.startswith("http"):
        target = f"https://{target}"

    print(f"[+] Security Headers Analysis — {target}\n")

    results = {}

    try:
        response = requests.get(target, timeout=10, verify=False)
        headers = response.headers

        for header, (severity, description) in SECURITY_HEADERS.items():
            value = headers.get(header)
            present = value is not None

            if present:
                print(f"    \033[92m✓\033[0m {header}: {value}")
            else:
                print(f"    \033[91m✗\033[0m {header}: MISSING [{severity}]")

            results[header] = (present, value or "MISSING")

        # Summary
        found = sum(1 for v in results.values() if v[0])
        total = len(SECURITY_HEADERS)
        print(f"\n    Score: {found}/{total} headers present")

    except requests.RequestException as e:
        print(f"    \033[91m[!] Connection error: {e}\033[0m")

    return results
