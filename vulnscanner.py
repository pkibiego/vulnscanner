#!/usr/bin/env python3
"""VulnScanner - Web Application Security Scanner"""
import argparse, sys, json, time, os
from datetime import datetime
from scanner.report import generate_report
from scanner.checks.headers import check_headers
from scanner.checks.ssl import check_ssl
from scanner.checks.common_paths import check_common_paths
from scanner.checks.sqli import check_sqli
from scanner.checks.xss import check_xss
from scanner.checks.cors import check_cors
from scanner.checks.cookies import check_cookies
from scanner.checks.info_disclosure import check_info_disclosure
from scanner.checks.forms import check_forms
from colorama import Fore, Style, init
from tqdm import tqdm

init(autoreset=True)

def print_banner():
    banner = r"""
  _    _ _  _____ ____   ___   ___ __ _ _ __   ___ _ __
 | |  | | ||_   _/ ___| / __| / __/ _` | '_ \ / _ \ '__|
 | |  | | | |_| |\___ \ \__ \| (_| (_| | | | |  __/ |
  \___/ \___/|_| |___/ |___(_)___\__,_|_| |_|\___|_|
          Web Security Scanner
"""
    print(Fore.CYAN + banner + Style.RESET_ALL)

def main():
    parser = argparse.ArgumentParser(description='VulnScanner - Web Security Scanner')
    parser.add_argument('url', help='Target URL (e.g. https://example.com)')
    parser.add_argument('-o', '--output', help='Output HTML report file')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--timeout', type=int, default=15, help='Request timeout in seconds')
    parser.add_argument('--skip-ssl', action='store_true', help='Skip SSL checks')
    parser.add_argument('--skip-paths', action='store_true', help='Skip path discovery')
    parser.add_argument('--base-path', choices=['root', 'target'], default='target',
        help='Where to probe common paths: "target" = relative to given URL (default), "root" = domain root')
    args = parser.parse_args()

    print_banner()
    print(f"{Fore.YELLOW}Target:{Style.RESET_ALL} {args.url}")
    print(f"{Fore.YELLOW}Started:{Style.RESET_ALL} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    all_findings = []

    checks = [
        ("HTTP Headers", check_headers),
        ("SSL/TLS", check_ssl),
        ("Common Paths", check_common_paths),
        ("CORS", check_cors),
        ("Cookies", check_cookies),
        ("Info Disclosure", check_info_disclosure),
        ("Forms", check_forms),
        ("SQL Injection", check_sqli),
        ("XSS", check_xss),
    ]

    check_names = [c[0] for c in checks]
    for name, check_func in tqdm(checks, desc="Running checks", unit="check"):
        try:
            if args.verbose:
                print(f"\n  {Fore.CYAN}[*] Running {name}...{Style.RESET_ALL}")
            if name == "Common Paths":
                findings = check_common_paths(args.url, timeout=args.timeout, base=args.base_path)
            else:
                findings = check_func(args.url, timeout=args.timeout)
            all_findings.extend(findings)
            if args.verbose and findings:
                for f in findings:
                    sev_color = {'CRITICAL': Fore.RED, 'HIGH': Fore.LIGHTRED_EX, 'MEDIUM': Fore.YELLOW, 'LOW': Fore.LIGHTYELLOW_EX, 'INFO': Fore.BLUE}
                    color = sev_color.get(f.severity, Fore.WHITE)
                    print(f"    {color}[{f.severity}]{Style.RESET_ALL} {f.title}")
        except Exception as e:
            print(f"{Fore.RED}  [!] Error in {name}: {e}{Style.RESET_ALL}")

    # Summary
    sev_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    for f in all_findings:
        sev_count[f.severity] = sev_count.get(f.severity, 0) + 1

    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Scan Complete{Style.RESET_ALL}")
    print(f"  Total Findings: {len(all_findings)}")
    print(f"  {Fore.RED}Critical: {sev_count.get('CRITICAL', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.LIGHTRED_EX}High: {sev_count.get('HIGH', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}Medium: {sev_count.get('MEDIUM', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.LIGHTYELLOW_EX}Low: {sev_count.get('LOW', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.BLUE}Info: {sev_count.get('INFO', 0)}{Style.RESET_ALL}")

    if args.output:
        generate_report(args.url, all_findings, args.output)
        print(f"\n{Fore.GREEN}Report saved to: {args.output}{Style.RESET_ALL}")
    
    # Return exit code based on findings
    if sev_count.get('CRITICAL', 0) > 0:
        sys.exit(2)
    elif sev_count.get('HIGH', 0) > 0:
        sys.exit(1)
    sys.exit(0)

if __name__ == '__main__':
    main()
