"""HTML Report Generator - produces a dark-themed HTML security report."""

from datetime import datetime

# Category classification based on finding title keywords
CATEGORY_RULES = [
    ('Server Configuration', ['HSTS', 'CSP', 'X-Frame-Options', 'X-Content-Type-Options',
                               'X-XSS-Protection', 'Referrer-Policy', 'Permissions-Policy',
                               'Cache-Control', 'Server header', 'Non-HTTPS', 'TLS',
                               'SSL', 'Certificate', 'HSTS Preload']),
    ('Access Control', ['CORS', 'Directory Listing', 'Admin Interface', 'Admin path',
                         'Restricted Path', 'HTTP method', 'Method Tampering',
                         'Rate Limiting']),
    ('Authentication & Session Mgmt', ['Cookie', 'JWT', 'CSRF', 'Login', 'autocomplete',
                                        'SameSite', 'HttpOnly', 'Secure flag']),
    ('Information Disclosure', ['Server version', 'Technology disclosure', 'Email address',
                                 'HTML comment', 'IP address', 'Error message', 'Stack trace',
                                 'Proxy information', 'JSON response', 'robots.txt',
                                 '.htaccess', 'Cross-Domain Policy', 'phpinfo']),
    ('Input Validation', ['SQL Injection', 'XSS', 'Open Redirect', 'LFI', 'RFI',
                           'Command Injection', 'SSRF', 'XXE', 'SSTI', 'File Inclusion',
                           'Template Injection', 'path traversal']),
    ('File & Path Exposure', ['.env', 'Git Repository', 'Backup File', 'Accessible Path',
                               '.git', 'wp-config', '.svn', '.DS_Store']),
    ('Other', []),  # catch-all
]


def _classify_finding(title):
    """Assign a category to a finding based on its title."""
    title_lower = title.lower()
    for category, keywords in CATEGORY_RULES:
        if category == 'Other':
            continue
        if any(kw.lower() in title_lower for kw in keywords):
            return category
    return 'Other'


def _build_category_summary(findings):
    """Build HTML for the category breakdown."""
    from collections import Counter
    categories = Counter()
    for f in findings:
        categories[_classify_finding(f.title)] += 1

    rows = ''
    for cat, _ in CATEGORY_RULES:
        count = categories.get(cat, 0)
        if count == 0 and cat == 'Other':
            continue
        rows += f'''
        <div class="stat-row">
            <span class="stat-label">{cat}</span>
            <div class="stat-bar-bg">
                <div class="stat-bar-fill" style="width: {max(5, count / max(categories.values() or [1]) * 100)}%; background: #58a6ff;"></div>
            </div>
            <span class="stat-count">{count}</span>
        </div>'''

    if not rows:
        return ''

    return f'''
    <div style="background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 30px;">
        <h3 style="color: #8b949e; margin-bottom: 10px;">Findings by Category</h3>
        {rows}
    </div>'''


def generate_report(target_url, findings, output_file):
    """Generate a professional dark-themed HTML report."""
    sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
    sev_colors = {
        'CRITICAL': '#ff1744',
        'HIGH': '#ff6d00',
        'MEDIUM': '#ffd600',
        'LOW': '#76ff03',
        'INFO': '#00b0ff',
    }
    sev_bg = {
        'CRITICAL': '#ff174422',
        'HIGH': '#ff6d0022',
        'MEDIUM': '#ffd60022',
        'LOW': '#76ff0322',
        'INFO': '#00b0ff22',
    }
    sev_icons = {
        'CRITICAL': '&#9888;&#65039;',
        'HIGH': '&#9888;',
        'MEDIUM': '&#9888;&#65039;',
        'LOW': '&#9432;',
        'INFO': '&#8505;&#65039;',
    }

    # Sort findings by severity
    sorted_findings = sorted(findings, key=lambda f: sev_order.get(f.severity, 99))

    # Count severity
    sev_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    for f in sorted_findings:
        sev_count[f.severity] = sev_count.get(f.severity, 0) + 1

    # Risk score calculation
    total = len(sorted_findings) or 1
    risk_score = min(100, round(
        (sev_count.get('CRITICAL', 0) * 40 +
         sev_count.get('HIGH', 0) * 20 +
         sev_count.get('MEDIUM', 0) * 10 +
         sev_count.get('LOW', 0) * 3 +
         sev_count.get('INFO', 0)) / total * 10
    ))

    if risk_score >= 70:
        risk_label = 'Critical'
        risk_color = '#ff1744'
    elif risk_score >= 40:
        risk_label = 'High'
        risk_color = '#ff6d00'
    elif risk_score >= 20:
        risk_label = 'Medium'
        risk_color = '#ffd600'
    elif risk_score >= 10:
        risk_label = 'Low'
        risk_color = '#76ff03'
    else:
        risk_label = 'Info'
        risk_color = '#00b0ff'

    scan_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # Build findings HTML
    findings_html = ''
    for f in sorted_findings:
        badge_color = sev_colors.get(f.severity, '#ffffff')
        badge_bg = sev_bg.get(f.severity, '#ffffff22')
        icon = sev_icons.get(f.severity, '')
        evidence_html = f'<pre><code>{escape_html(f.evidence)}</code></pre>' if f.evidence else ''
        findings_html += f'''
        <div class="finding" style="border-left: 4px solid {badge_color}; background: {badge_bg};">
            <div class="finding-header">
                <span class="severity-badge" style="background: {badge_color}; color: #000;">
                    {icon} {f.severity}
                </span>
                <h3>{escape_html(f.title)}</h3>
            </div>
            <div class="finding-body">
                <p>{escape_html(f.description)}</p>
                {evidence_html}
                <div class="recommendation">
                    <strong>Recommendation:</strong> {escape_html(f.recommendation)}
                </div>
            </div>
        </div>
        '''

    # Build summary chart bar
    max_count = max(sev_count.values()) or 1
    severity_bars = ''
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        count = sev_count.get(sev, 0)
        pct = max(5, round(count / max_count * 100))
        color = sev_colors[sev]
        severity_bars += f'''
        <div class="stat-row">
            <span class="stat-label">{sev}</span>
            <div class="stat-bar-bg">
                <div class="stat-bar-fill" style="width: {pct}%; background: {color};"></div>
            </div>
            <span class="stat-count">{count}</span>
        </div>
        '''

    # Build table of contents
    toc_items = ''
    seen_titles = set()
    for f in sorted_findings:
        title_slug = f.title.lower().replace(' ', '-').replace('"', '').replace("'", '')
        if title_slug not in seen_titles:
            seen_titles.add(title_slug)
            badge_color = sev_colors.get(f.severity, '#ffffff')
            toc_items += f'''
            <li>
                <span class="toc-badge" style="background: {badge_color}; color: #000;">{f.severity}</span>
                <a href="#{title_slug}">{escape_html(f.title)}</a>
            </li>
            '''

    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnScanner Report - {escape_html(target_url)}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #0d1117;
            color: #c9d1d9;
            line-height: 1.6;
            padding: 0;
        }}
        .container {{ max-width: 1100px; margin: 0 auto; padding: 20px; }}
        header {{
            background: linear-gradient(135deg, #161b22 0%, #0d1117 100%);
            border-bottom: 1px solid #30363d;
            padding: 40px 0;
            text-align: center;
        }}
        header h1 {{ font-size: 2.2em; color: #58a6ff; margin-bottom: 8px; }}
        header .subtitle {{ color: #8b949e; font-size: 1.1em; }}
        .meta {{
            display: flex; justify-content: center; gap: 30px; flex-wrap: wrap;
            margin-top: 20px; font-size: 0.9em; color: #8b949e;
        }}
        .meta-item {{ text-align: center; }}
        .meta-item strong {{ display: block; color: #c9d1d9; font-size: 1.1em; margin-bottom: 2px; }}
        .risk-score {{
            display: inline-flex; align-items: center; gap: 10px;
            margin-top: 20px; padding: 12px 24px;
            border-radius: 8px; background: #161b22; border: 1px solid #30363d;
        }}
        .risk-score .score {{ font-size: 2.5em; font-weight: 700; }}
        .risk-score .label {{ font-size: 1.2em; font-weight: 600; }}
        .summary-stats {{
            display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 15px; margin: 30px 0;
        }}
        .stat-card {{
            background: #161b22; border: 1px solid #30363d; border-radius: 8px;
            padding: 16px; text-align: center;
        }}
        .stat-card .count {{ font-size: 2em; font-weight: 700; }}
        .stat-card .label {{ color: #8b949e; font-size: 0.85em; text-transform: uppercase; }}
        .stat-bar-bg {{ flex: 1; height: 20px; background: #21262d; border-radius: 10px; overflow: hidden; }}
        .stat-bar-fill {{ height: 100%; border-radius: 10px; min-width: 5%; transition: width 0.5s; }}
        .stat-row {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
        .stat-label {{ width: 80px; font-weight: 600; font-size: 0.85em; text-transform: uppercase; color: #8b949e; }}
        .stat-count {{ width: 40px; text-align: right; font-weight: 700; }}
        .toc {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 30px; }}
        .toc h2 {{ margin-bottom: 15px; color: #58a6ff; font-size: 1.3em; }}
        .toc ul {{ list-style: none; columns: 2; column-gap: 30px; }}
        .toc li {{ break-inside: avoid; margin-bottom: 6px; }}
        .toc a {{ color: #c9d1d9; text-decoration: none; font-size: 0.9em; }}
        .toc a:hover {{ color: #58a6ff; }}
        .toc-badge {{
            display: inline-block; padding: 1px 6px; border-radius: 4px;
            font-size: 0.7em; font-weight: 700; margin-right: 6px;
        }}
        .finding {{
            background: #161b22; border: 1px solid #30363d; border-radius: 8px;
            margin-bottom: 16px; overflow: hidden;
        }}
        .finding-header {{
            padding: 14px 18px; display: flex; align-items: center; gap: 12px;
            border-bottom: 1px solid #30363d; cursor: pointer;
        }}
        .finding-header h3 {{ font-size: 1em; flex: 1; }}
        .severity-badge {{
            display: inline-block; padding: 3px 10px; border-radius: 4px;
            font-size: 0.75em; font-weight: 700; white-space: nowrap;
        }}
        .finding-body {{ padding: 14px 18px; }}
        .finding-body p {{ margin-bottom: 10px; color: #b1bac4; }}
        .finding-body pre {{
            background: #0d1117; border: 1px solid #21262d; border-radius: 6px;
            padding: 12px; overflow-x: auto; margin: 10px 0; font-size: 0.85em;
        }}
        .finding-body code {{ font-family: 'SF Mono', 'Fira Code', monospace; color: #7ee787; }}
        .recommendation {{
            background: #0d1117; border-left: 3px solid #58a6ff; padding: 10px 14px;
            margin-top: 10px; border-radius: 4px; font-size: 0.92em;
        }}
        footer {{
            text-align: center; padding: 30px 0; color: #484f58;
            border-top: 1px solid #30363d; margin-top: 40px;
            font-size: 0.85em;
        }}
        @media (max-width: 768px) {{
            .toc ul {{ columns: 1; }}
            .meta {{ flex-direction: column; gap: 10px; }}
            .summary-stats {{ grid-template-columns: repeat(2, 1fr); }}
        }}
    </style>
</head>
<body>
    <header>
        <div class="container">
            <h1>VulnScanner Security Report</h1>
            <div class="subtitle">Web Application Security Assessment</div>
            <div class="meta">
                <div class="meta-item">
                    <strong>{escape_html(target_url)}</strong>
                    Target URL
                </div>
                <div class="meta-item">
                    <strong>{scan_time}</strong>
                    Scan Time
                </div>
                <div class="meta-item">
                    <strong>{total}</strong>
                    Total Findings
                </div>
            </div>
            <div class="risk-score">
                <span class="score" style="color: {risk_color};">{risk_score}</span>
                <span class="label" style="color: {risk_color};">/ 100 - {risk_label} Risk</span>
            </div>
        </div>
    </header>

    <div class="container">
        <!-- Summary -->
        <section>
            <h2 style="color: #58a6ff; margin-bottom: 15px;">Executive Summary</h2>
            <div class="summary-stats">
                <div class="stat-card">
                    <div class="count" style="color: {sev_colors['CRITICAL']};">{sev_count['CRITICAL']}</div>
                    <div class="label">Critical</div>
                </div>
                <div class="stat-card">
                    <div class="count" style="color: {sev_colors['HIGH']};">{sev_count['HIGH']}</div>
                    <div class="label">High</div>
                </div>
                <div class="stat-card">
                    <div class="count" style="color: {sev_colors['MEDIUM']};">{sev_count['MEDIUM']}</div>
                    <div class="label">Medium</div>
                </div>
                <div class="stat-card">
                    <div class="count" style="color: {sev_colors['LOW']};">{sev_count['LOW']}</div>
                    <div class="label">Low</div>
                </div>
                <div class="stat-card">
                    <div class="count" style="color: {sev_colors['INFO']};">{sev_count['INFO']}</div>
                    <div class="label">Info</div>
                </div>
            </div>

            <h3 style="color: #8b949e; margin-bottom: 10px;">Severity Distribution</h3>
            <div style="background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 30px;">
                {severity_bars}
            </div>

            {_build_category_summary(sorted_findings)}
        </section>

        <!-- Table of Contents -->
        <div class="toc">
            <h2>Table of Contents</h2>
            <ul>
                {toc_items}
            </ul>
        </div>

        <!-- Findings -->
        <section>
            <h2 style="color: #58a6ff; margin-bottom: 15px;">Findings</h2>
            {findings_html}
        </section>
    </div>

    <footer>
        <div class="container">
            Generated by VulnScanner on {scan_time}
        </div>
    </footer>
</body>
</html>'''

    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html)


def escape_html(text):
    """Escape HTML special characters."""
    if not text:
        return ''
    text = str(text)
    return (text.replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&#x27;'))
