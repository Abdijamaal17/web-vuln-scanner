#!/usr/bin/env python3
"""
Web Vulnerability Scanner — CLI Entry Point
"""

import argparse
import sys
from modules.header_check import check_headers
from modules.port_scanner import scan_ports
from modules.ssl_check import check_ssl
from modules.sqli_detector import detect_sqli

BANNER = """
 __        __   _    __     __      _         ____
 \\ \\      / /__| |__ \\ \\   / /   _ | |_ __   / ___|  ___ __ _ _ __
  \\ \\ /\\ / / _ \\ '_ \\ \\ \\ / / | | | | '_ \\  \\___ \\ / __/ _` | '_ \\
   \\ V  V /  __/ |_) | \\ V /| |_| | | | | |  ___) | (_| (_| | | | |
    \\_/\\_/ \\___|_.__/   \\_/  \\__,_|_|_| |_| |____/ \\___\\__,_|_| |_|

    Web Vulnerability Scanner v1.0
"""


def main():
    parser = argparse.ArgumentParser(
        description="Web Vulnerability Scanner — Automated security testing tool"
    )
    subparsers = parser.add_subparsers(dest="command", help="Scan modules")

    # Full scan
    scan_parser = subparsers.add_parser("scan", help="Run full security scan")
    scan_parser.add_argument("--target", "-t", required=True, help="Target URL or IP")

    # Header check
    header_parser = subparsers.add_parser("headers", help="Check security headers")
    header_parser.add_argument("--target", "-t", required=True, help="Target URL")

    # Port scan
    port_parser = subparsers.add_parser("ports", help="Scan open ports")
    port_parser.add_argument("--target", "-t", required=True, help="Target IP")
    port_parser.add_argument("--range", "-r", default="1-1024", help="Port range")

    # SSL check
    ssl_parser = subparsers.add_parser("ssl", help="Check SSL/TLS configuration")
    ssl_parser.add_argument("--target", "-t", required=True, help="Target hostname")

    # SQLi detection
    sqli_parser = subparsers.add_parser("sqli", help="Test for SQL injection")
    sqli_parser.add_argument("--url", "-u", required=True, help="URL with parameters")

    args = parser.parse_args()

    if not args.command:
        print(BANNER)
        parser.print_help()
        sys.exit(0)

    print(BANNER)

    if args.command == "scan":
        print(f"[*] Starting full scan on {args.target}\n")
        check_headers(args.target)
        check_ssl(args.target)
        scan_ports(args.target)

    elif args.command == "headers":
        check_headers(args.target)

    elif args.command == "ports":
        start, end = map(int, args.range.split("-"))
        scan_ports(args.target, start, end)

    elif args.command == "ssl":
        check_ssl(args.target)

    elif args.command == "sqli":
        detect_sqli(args.url)

    print("\n[*] Scan complete.")


if __name__ == "__main__":
    main()
