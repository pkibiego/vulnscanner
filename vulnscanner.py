#!/usr/bin/env python3
"""VulnScanner - Web Application Security Scanner"""
import argparse, sys, json, time, os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from scanner.report import generate_report
from scanner.models import Finding, create_session
from scanner.checks import (headers, ssl, common_paths, sqli, xss, cors, cookies,
                             info_disclosure, forms, open_redirect, lfi_rfi,
                             command_injection, method_tampering, graphql, jwt,
                             ssrf, xxe, ssti, cache_poisoning, rate_limiting)
from colorama import Fore, Style, init
from tqdm import tqdm

init(autoreset=True)

# Severity color map for verbose output
SEV_COLOR = {
    'CRITICAL': Fore.RED, 'HIGH': Fore.LIGHTRED_EX,
    'MEDIUM': Fore.YELLOW, 'LOW': Fore.LIGHTYELLOW_EX, 'INFO': Fore.BLUE,
}


def print_banner():
    banner = r"""
  _    _ _  _____ ____   ___   ___ __ _ _ __   ___ _ __
 | |  | | ||_   _/ ___| / __| / __/ _` | '_ \ / _ \ '__|
 | |  | | | |_| |\___ \ \__ \| (_| (_| | | | |  __/ |
  \___/ \___/|_| |___/ |___(_)___\__,_|_| |_|\___|_|
          Web Security Scanner
"""
    print(Fore.CYAN + banner + Style.RESET_ALL)


def run_check(args, name, check_func):
    """Run a single check, handling the Common Paths special case."""
    if name == "Common Paths":
        return common_paths.run(args.url, create_session(), base=args.base_path)
    return check_func(args.url, create_session())


def output_json(target_url, findings, output_file):
    """Write findings as JSON."""
    data = {
        'target': target_url,
        'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_findings': len(findings),
        'findings': [
            {
                'severity': f.severity,
                'title': f.title,
                'description': f.description,
                'evidence': f.evidence,
                'recommendation': f.recommendation,
            }
            for f in findings
        ],
    }
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)


def main():
    parser = argparse.ArgumentParser(description='VulnScanner - Web Security Scanner')
    parser.add_argument('url', help='Target URL (e.g. https://example.com)')
    parser.add_argument('-o', '--output', help='Output report file')
    parser.add_argument('--format', choices=['html', 'json'], default='html',
                        help='Output format (default: html). Only used with -o.')
    parser.add_argument('--delay', type=float, default=0,
                        help='Delay in seconds between individual check modules')
    parser.add_argument('--workers', type=int, default=4,
                        help='Number of concurrent check workers (default: 4, set to 1 for sequential)')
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
        ("HTTP Headers", headers.run),
        ("SSL/TLS", ssl.run),
        ("Common Paths", common_paths.run),
        ("CORS", cors.run),
        ("Cookies", cookies.run),
        ("Info Disclosure", info_disclosure.run),
        ("Forms", forms.run),
        ("SQL Injection", sqli.run),
        ("XSS", xss.run),
        ("Open Redirect", open_redirect.run),
        ("LFI/RFI", lfi_rfi.run),
        ("Command Injection", command_injection.run),
        ("HTTP Method Tampering", method_tampering.run),
        ("GraphQL Introspection", graphql.run),
        ("JWT Analysis", jwt.run),
        ("SSRF", ssrf.run),
        ("XXE", xxe.run),
        ("SSTI", ssti.run),
        ("Cache Poisoning", cache_poisoning.run),
        ("Rate Limiting", rate_limiting.run),
    ]

    # Apply skip flags
    if args.skip_ssl:
        checks = [(n, f) for n, f in checks if n != "SSL/TLS"]
    if args.skip_paths:
        checks = [(n, f) for n, f in checks if n != "Common Paths"]

    check_names = [c[0] for c in checks]

    if args.workers > 1:
        # Concurrent execution
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {
                executor.submit(run_check, args, name, func): name
                for name, func in checks
            }
            with tqdm(total=len(futures), desc="Running checks", unit="check") as pbar:
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        findings = future.result()
                        all_findings.extend(findings)
                        if args.verbose and findings:
                            for f in findings:
                                color = SEV_COLOR.get(f.severity, Fore.WHITE)
                                print(f"  {color}[{f.severity}]{Style.RESET_ALL} {f.title}")
                    except Exception as e:
                        print(f"{Fore.RED}  [!] Error in {name}: {e}{Style.RESET_ALL}")
                    pbar.update(1)
    else:
        # Sequential execution
        for name, func in tqdm(checks, desc="Running checks", unit="check"):
            try:
                if args.verbose:
                    print(f"\n  {Fore.CYAN}[*] Running {name}...{Style.RESET_ALL}")
                findings = run_check(args, name, func)
                all_findings.extend(findings)
                if args.verbose and findings:
                    for f in findings:
                        color = SEV_COLOR.get(f.severity, Fore.WHITE)
                        print(f"    {color}[{f.severity}]{Style.RESET_ALL} {f.title}")
            except Exception as e:
                print(f"{Fore.RED}  [!] Error in {name}: {e}{Style.RESET_ALL}")
            if args.delay > 0:
                time.sleep(args.delay)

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
        if args.format == 'json':
            output_json(args.url, all_findings, args.output)
        else:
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
