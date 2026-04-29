"""Form Analysis - analyze forms for security issues."""

from collections import namedtuple

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def check_forms(url, timeout=15):
    """Analyze forms on the page for security issues."""
    findings = []
    import requests
    from bs4 import BeautifulSoup

    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})

    try:
        r = session.get(url, timeout=timeout)

        # Try lxml first, fall back to html.parser
        try:
            soup = BeautifulSoup(r.text, 'lxml')
        except Exception:
            soup = BeautifulSoup(r.text, 'html.parser')

        forms = soup.find_all('form')

        if not forms:
            findings.append(Finding(
                'INFO',
                'No forms found on the page',
                'The page does not contain any HTML forms.',
                'No <form> elements detected',
                'No action needed.'
            ))
            return findings

        findings.append(Finding(
            'INFO',
            f'{len(forms)} form(s) found on the page',
            f'The page contains {len(forms)} form(s) that should be reviewed for security issues.',
            f'Number of forms: {len(forms)}',
            'Review each form for proper input validation and CSRF protection.'
        ))

        for i, form in enumerate(forms):
            action = form.get('action', '')
            method = form.get('method', 'get').upper()
            form_id = form.get('id', '')
            form_name = form.get('name', '')

            # Resolve action URL
            if action and not action.startswith('http'):
                from urllib.parse import urljoin
                action = urljoin(url.rstrip('/') + '/', action.lstrip('/'))

            has_password = False
            has_file = False
            has_csrf = False
            input_count = 0
            hidden_inputs = 0

            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', 'text').lower()
                input_count += 1

                if input_type == 'hidden':
                    hidden_inputs += 1

                if input_type == 'password':
                    has_password = True
                    autocomplete = input_tag.get('autocomplete', '')
                    input_name = input_tag.get('name', '')
                    if not autocomplete or autocomplete == 'on':
                        findings.append(Finding(
                            'LOW',
                            f'Form #{i+1}: Password field has autocomplete enabled',
                            'Browser may autofill password field, a potential security '
                            'risk on shared devices.',
                            f'Form action: {action}\nField name: {input_name}\nautocomplete: {autocomplete}',
                            'Set autocomplete="off" or autocomplete="new-password" on password fields.'
                        ))

                if input_type == 'file':
                    has_file = True

                # Check for CSRF token
                name = (input_tag.get('name', '') + input_tag.get('id', '')).lower()
                csrf_patterns = ['csrf', 'token', '_token', 'authenticity_token',
                                 'xsrf', 'csrf_token', 'csrfmiddlewaretoken']
                if any(p in name for p in csrf_patterns):
                    has_csrf = True

            # Check form method
            if method == 'GET' and has_password:
                findings.append(Finding(
                    'HIGH',
                    f'Form #{i+1}: Login form uses GET method',
                    'Login forms using GET method expose credentials in the URL, '
                    'which may be logged by proxies and servers.',
                    f'Form action: {action}\nMethod: {method}',
                    'Use POST method for forms that transmit sensitive data.'
                ))

            # Check for password form without CSRF
            if has_password and not has_csrf:
                findings.append(Finding(
                    'MEDIUM',
                    f'Form #{i+1} (login) may lack CSRF protection',
                    'Login forms without CSRF tokens can be vulnerable to cross-site request forgery, '
                    'allowing attackers to authenticate as a victim.',
                    f'Form action: {action}',
                    'Include a CSRF token in all forms, including login forms.'
                ))

            # Check file upload
            if has_file:
                findings.append(Finding(
                    'MEDIUM',
                    f'Form #{i+1} has file upload field',
                    'File upload functionality should have strict validation to prevent '
                    'arbitrary file uploads that could lead to remote code execution.',
                    f'Form action: {action}',
                    'Validate file type, size, and content. Store uploads outside web root. '
                    'Use random filenames.'
                ))

            # Check if form submits over http
            if action.startswith('http://'):
                findings.append(Finding(
                    'HIGH',
                    f'Form #{i+1} submits over unencrypted HTTP',
                    'Sensitive data submitted via HTTP can be intercepted by attackers '
                    'on the same network (MITM attack).',
                    f'Form action: {action}',
                    'Ensure all forms submit over HTTPS.'
                ))

            # Check for non-SSL action on HTTPS page
            if url.startswith('https://') and action.startswith('http://'):
                findings.append(Finding(
                    'HIGH',
                    f'Form #{i+1} submits from HTTPS to HTTP',
                    'Form submits from a secure page to an insecure URL, '
                    'invalidating transport security.',
                    f'Page: {url}\nForm action: {action}',
                    'Ensure the form action URL also uses HTTPS.'
                ))

            # Missing action attribute
            if not action:
                findings.append(Finding(
                    'INFO',
                    f'Form #{i+1} has no action attribute',
                    'Form submits to the current URL, which may or may not be intended.',
                    'Form action: (empty/missing)',
                    'Explicitly set the action attribute for clarity.'
                ))

            # Report form details
            identifier = form_id or form_name or f'Form #{i+1}'
            field_summary = f'{input_count} input(s)'
            if has_password:
                field_summary += ', 1+ password field(s)'
            if has_file:
                field_summary += ', 1+ file upload(s)'
            if hidden_inputs:
                field_summary += f', {hidden_inputs} hidden field(s)'

            findings.append(Finding(
                'INFO',
                f'{identifier}: {method} to {action or "self"}',
                f'Form {identifier} has {field_summary} and {"has" if has_csrf else "lacks"} CSRF protection.',
                f'Method: {method}\nAction: {action or "self"}\nInputs: {field_summary}',
                'Ensure CSRF protection, input validation, and HTTPS submission.'
            ))

    except Exception as e:
        findings.append(Finding(
            'INFO',
            'Form analysis error',
            f'Could not complete form analysis: {str(e)}',
            str(e),
            'Ensure the target is reachable and contains valid HTML.'
        ))

    return findings
