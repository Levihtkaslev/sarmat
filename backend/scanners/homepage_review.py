import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


class _PageResources(HTMLParser):
    def __init__(self, page_url):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.base_url = page_url
        self.base_set = False
        self.resources = []
        self.forms = []
        self.current_form = None
        self.comments = []

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if tag == 'base' and attributes.get('href') and not self.base_set:
            self.base_url = urljoin(self.page_url, attributes['href'])
            self.base_set = True
        if tag == 'form':
            self.current_form = {
                'action': attributes.get('action'),
                'method': (attributes.get('method') or 'GET').strip().upper(),
                'password': False,
                'csrf_token': False,
                'field_hints': set(),
                'captcha_marker': False,
                'honeypot_marker': False,
            }
            self.forms.append(self.current_form)
        if tag == 'input' and self.current_form is not None:
            input_type = (attributes.get('type') or '').lower()
            input_name = (attributes.get('name') or '').lower()
            field_attributes = ' '.join(
                str(attributes.get(key) or '')
                for key in ('name', 'id', 'class', 'placeholder', 'type')
            ).lower()
            if input_type == 'password':
                self.current_form['password'] = True
            if input_type == 'hidden' and re.search(
                r'csrf|xsrf|authenticity|requestverification',
                input_name,
            ):
                self.current_form['csrf_token'] = True
            if input_type == 'email' or re.search(r'\b(e-?mail)\b', field_attributes):
                self.current_form['field_hints'].add('email')
            if input_type == 'tel' or re.search(r'\b(phone|mobile|telephone|tel)\b', field_attributes):
                self.current_form['field_hints'].add('phone')
            if re.search(r'\b(full[-_ ]?name|your[-_ ]?name|first[-_ ]?name|last[-_ ]?name)\b', field_attributes):
                self.current_form['field_hints'].add('name')
            if re.search(r'\b(message|comment|enquiry|inquiry)\b', field_attributes):
                self.current_form['field_hints'].add('message')
            if re.search(r'captcha|recaptcha|hcaptcha|turnstile', field_attributes):
                self.current_form['captcha_marker'] = True
            if input_type == 'hidden' and re.search(r'\b(website|web[-_ ]?site|fax|company[-_ ]?url)\b', field_attributes):
                self.current_form['honeypot_marker'] = True
        if tag == 'textarea' and self.current_form is not None:
            field_attributes = ' '.join(
                str(attributes.get(key) or '')
                for key in ('name', 'id', 'class', 'placeholder')
            ).lower()
            if re.search(r'\b(message|comment|enquiry|inquiry)\b', field_attributes):
                self.current_form['field_hints'].add('message')
            if re.search(r'captcha|recaptcha|hcaptcha|turnstile', field_attributes):
                self.current_form['captcha_marker'] = True
        if tag in ('script', 'iframe', 'img', 'audio', 'video', 'source'):
            address = attributes.get('src')
        elif tag == 'link' and 'stylesheet' in (attributes.get('rel') or '').lower().split():
            address = attributes.get('href')
        else:
            return
        if address:
            self.resources.append((tag, address, bool((attributes.get('integrity') or '').strip())))

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current_form = None

    def handle_comment(self, data):
        self.comments.append(data)


def _header_values(headers, name):
    if hasattr(headers, 'get_all'):
        values = headers.get_all(name) or []
        if values:
            return values
    value = headers.get(name) if headers is not None else None
    return [value] if value else []


def review_requested_zap_alerts(html, page_url, headers, *, unavailable_reason='No HTML body was available.'):
    has_html = html is not None
    html = html or ''
    page = _PageResources(page_url)
    try:
        page.feed(html)
        page.close()
    except (AssertionError, ValueError):
        return []

    origin = urlsplit(page_url)
    external_scripts = []
    unsigned_external_scripts = 0
    for tag, address, has_integrity in page.resources:
        if tag != 'script':
            continue
        try:
            resource = urlsplit(urljoin(page.base_url, address))
            external = (
                resource.scheme,
                resource.hostname,
                resource.port or (443 if resource.scheme == 'https' else 80),
            ) != (
                origin.scheme,
                origin.hostname,
                origin.port or (443 if origin.scheme == 'https' else 80),
            )
        except ValueError:
            continue
        if external and resource.scheme in ('http', 'https'):
            external_scripts.append(address)
            if not has_integrity:
                unsigned_external_scripts += 1

    comment_categories = set()
    for comment in page.comments:
        for keyword in ('TODO', 'FIXME', 'DEBUG', 'PASSWORD', 'SECRET', 'API KEY', 'TOKEN'):
            if re.search(r'\b' + re.escape(keyword).replace(r'\ ', r'[\s_-]+') + r'\b', comment, re.IGNORECASE):
                comment_categories.add(keyword.lower())
    timestamp_count = len(re.findall(
        r'(?i)\b(?:unix[_ -]?timestamp|timestamp|created[_ -]?at|updated[_ -]?at)\D{0,16}(?:1\d{9}|\d{13})(?!\d)',
        html,
    ))
    cache_control = (headers.get('cache-control') or '').strip() if headers is not None else ''
    x_frame_headers = _header_values(headers, 'x-frame-options')
    post_forms = [form for form in page.forms if form['method'] == 'POST']
    post_forms_without_token = sum(not form['csrf_token'] for form in post_forms)
    has_csp = bool(headers is not None and (headers.get('content-security-policy') or '').strip())
    modern_markers = any(tag == 'script' for tag, _, _ in page.resources) or bool(re.search(
        r'(?i)(?:__next_data__|data-reactroot|ng-version|react-dom|angular|vue(?:\.js)?)',
        html,
    ))

    checks = [
        {
            'name': 'User Agent Fuzzer',
            'status': 'Not tested',
            'evidence': 'Only one request with the configured User-Agent was made. Comparing varied User-Agent responses would require additional requests and was not done.',
        },
        {
            'name': 'Re-examine Cache-control Directives',
            'status': 'Review recommended' if not cache_control else 'Header observed',
            'evidence': (
                'The HTTP response did not include Cache-Control. This public response cannot establish whether sensitive content is improperly cached.'
                if not cache_control else
                f'Cache-Control was present ({cache_control[:200]}). Directive suitability for authenticated or sensitive pages was not tested.'
            ),
        },
        {
            'name': 'Modern Web Application',
            'status': 'Observed' if modern_markers else 'Not observed',
            'evidence': (
                'Scripts or modern application markers were present. This is an application-type observation, not a vulnerability.'
                if modern_markers else
                'No common modern-application markers were visible in the reviewed homepage.'
            ),
        },
        {
            'name': 'Information Disclosure - Suspicious Comments',
            'status': 'Review recommended' if comment_categories else 'Not observed',
            'evidence': (
                f'HTML comments contained review keywords: {", ".join(sorted(comment_categories))}. Comment contents were not copied into the report; verify manually.'
                if comment_categories else
                'No TODO/FIXME/debug/credential-like keywords were found in reviewed HTML comments.'
            ),
        },
        {
            'name': 'Timestamp Disclosure - Unix',
            'status': 'Review recommended' if timestamp_count else 'Not observed',
            'evidence': (
                f'{timestamp_count} timestamp-like value(s) appeared beside timestamp-related labels. This heuristic may include ordinary application data.'
                if timestamp_count else
                'No Unix timestamp-like values beside common time labels were found in the reviewed HTML.'
            ),
        },
        {
            'name': 'Cross-Domain JavaScript Source File Inclusion',
            'status': 'Observed' if external_scripts else 'Not observed',
            'evidence': (
                f'The homepage referenced {len(external_scripts)} external script(s). Their contents and provider security were not inspected.'
                if external_scripts else
                'No external JavaScript source reference was found in the reviewed HTML.'
            ),
        },
        {
            'name': 'Sub Resource Integrity Attribute Missing',
            'status': 'Review recommended' if unsigned_external_scripts else 'Not observed',
            'evidence': (
                f'{unsigned_external_scripts} external script(s) lacked an integrity attribute in the reviewed HTML. This does not establish that the provider or script is compromised.'
                if unsigned_external_scripts else
                'No external script without an integrity attribute was observed in the reviewed HTML.'
            ),
        },
        {
            'name': 'Multiple X-Frame-Options Header Entries',
            'status': 'Review recommended' if len(x_frame_headers) > 1 else 'Not observed',
            'evidence': (
                f'The response exposed {len(x_frame_headers)} X-Frame-Options header entries.'
                if len(x_frame_headers) > 1 else
                f'The response exposed {len(x_frame_headers)} X-Frame-Options header entry/entries.'
            ),
        },
        {
            'name': 'Content Security Policy (CSP) Header Not Set',
            'status': 'Not observed' if has_csp else 'Review recommended',
            'evidence': (
                'A Content-Security-Policy header was present on this response.'
                if has_csp else
                'The homepage response did not include Content-Security-Policy.'
            ),
        },
        {
            'name': 'Absence of Anti-CSRF Tokens',
            'status': 'Review recommended' if post_forms_without_token else 'Not observed',
            'evidence': (
                f'{post_forms_without_token} HTML POST form(s) had no commonly named hidden CSRF token field. This does not verify whether server-side CSRF defenses, SameSite cookies, or custom headers are used.'
                if post_forms_without_token else
                'No HTML POST form lacking a commonly named hidden CSRF token was observed. Client-side or server-side CSRF defenses were not verified.'
            ),
        },
    ]
    if not has_html:
        header_checks = {
            'Re-examine Cache-control Directives',
            'Multiple X-Frame-Options Header Entries',
            'Content Security Policy (CSP) Header Not Set',
            'User Agent Fuzzer',
        }
        for check in checks:
            if check['name'] not in header_checks:
                check.update(status='Not tested', evidence=unavailable_reason)
    return checks


def review_contact_form_abuse(html, page_url):
    page = _PageResources(page_url)
    try:
        page.feed(html)
        page.close()
    except (AssertionError, ValueError):
        return None

    contact_forms = [
        form for form in page.forms
        if 'email' in form['field_hints']
        and form['field_hints'].intersection({'name', 'phone', 'message'})
    ]
    captcha_count = sum(form['captcha_marker'] for form in contact_forms)
    honeypot_count = sum(form['honeypot_marker'] for form in contact_forms)
    if contact_forms:
        captcha_status = 'Marker observed' if captcha_count else 'Not observed in markup'
        captcha_evidence = (
            f'A CAPTCHA-related marker appeared in {captcha_count} detected contact form(s); the challenge and server-side validation were not tested.'
            if captcha_count else
            'No common CAPTCHA marker was found in the detected contact forms. JavaScript-loaded or externally managed controls may not appear in this HTML.'
        )
        honeypot_status = 'Possible marker observed' if honeypot_count else 'Not observed in markup'
        honeypot_evidence = (
            f'A hidden field with a common honeypot-like name appeared in {honeypot_count} detected contact form(s); its behavior was not tested.'
            if honeypot_count else
            'No common hidden honeypot-like field was found in the detected contact forms.'
        )
        contact_status = 'Observed'
        contact_evidence = (
            f'{len(contact_forms)} likely contact form(s) were identified from email plus name, phone, or message fields. Static HTML inspection can miss JavaScript-rendered forms.'
        )
    else:
        contact_status = 'Not observed'
        contact_evidence = 'No likely contact form was identified in the static HTML; JavaScript-rendered forms may be missed.'
        captcha_status = 'Not applicable'
        captcha_evidence = 'No likely contact form was identified for this passive check.'
        honeypot_status = 'Not applicable'
        honeypot_evidence = 'No likely contact form was identified for this passive check.'

    return {
        'contact_forms_detected': len(contact_forms),
        'checks': [
            {'name': 'Contact form', 'status': contact_status, 'evidence': contact_evidence},
            {'name': 'CAPTCHA / anti-bot marker', 'status': captcha_status, 'evidence': captcha_evidence},
            {'name': 'Honeypot-like field', 'status': honeypot_status, 'evidence': honeypot_evidence},
            {
                'name': 'Per-IP rate limiting',
                'status': 'Not tested',
                'evidence': 'A single page GET cannot verify server-side per-IP throttling. No form submissions or repeated requests were sent.',
            },
            {
                'name': 'Repeated-submission resistance',
                'status': 'Not tested',
                'evidence': 'This requires controlled form submissions and observing server-side behavior. No submission was sent, to avoid triggering real messages or records.',
            },
            {
                'name': 'Server-side validation and spam handling',
                'status': 'Not tested',
                'evidence': 'Static form markup cannot verify server-side validation, duplicate detection, email queue limits, or spam filtering.',
            },
        ],
        'disclaimer': 'Passive markup review only; visible controls do not prove protection is enforced.',
    }


def review_homepage_html(html, page_url, headers):
    page = _PageResources(page_url)
    try:
        page.feed(html)
        page.close()
    except (AssertionError, ValueError):
        return None
    origin = urlsplit(page_url)
    insecure_count = 0
    unsigned_script_count = 0
    insecure_forms = 0
    password_get_forms = 0
    development_client = False
    for tag, address, has_integrity in page.resources:
        try:
            resource = urlsplit(urljoin(page.base_url, address))
            external = (resource.scheme, resource.hostname, resource.port or (443 if resource.scheme == 'https' else 80)) != (
                origin.scheme, origin.hostname, origin.port or (443 if origin.scheme == 'https' else 80),
            )
        except ValueError:
            continue
        if tag == 'script' and not external and resource.path in ('/@vite/client', '/@react-refresh'):
            development_client = True
        if origin.scheme == 'https' and resource.scheme == 'http':
            insecure_count += 1
        if tag == 'script' and resource.scheme in ('http', 'https') and external and not has_integrity:
            unsigned_script_count += 1
    for form in page.forms:
        if str(form['action'] or '').strip().lower().startswith('http://') and origin.scheme == 'https':
            insecure_forms += 1
        if form['password'] and form['method'] not in ('POST', 'DIALOG'):
            password_get_forms += 1

    checks = (
        (
            headers is not None and not (headers.get('content-security-policy') or '').strip(),
            'Missing Content-Security-Policy header',
            'The HTML page did not receive an enforced Content-Security-Policy header.',
            'Define and test a Content-Security-Policy for the scripts, styles, and other resources the page needs.',
            'content-security-policy',
        ),
        (
            insecure_count,
            'Insecure resource URLs on HTTPS page',
            f'The HTML references {insecure_count} resource(s) using HTTP.',
            'Serve page resources over HTTPS and verify that every resource loads after the change.',
            'HTML resource URLs',
        ),
        (
            unsigned_script_count,
            'External scripts without subresource integrity',
            f'The HTML references {unsigned_script_count} external script(s) without an integrity attribute.',
            'Review externally hosted scripts. Pin versions and use subresource integrity where the provider supports it.',
            'HTML script attributes',
        ),
        (
            headers is None and insecure_forms,
            'Forms submit to an HTTP URL',
            f'The HTML declares {insecure_forms} form(s) that submit to HTTP from an HTTPS page.',
            'Use an HTTPS form action so the submitted data is encrypted in transit.',
            'HTML form action',
        ),
        (
            headers is None and password_get_forms,
            'Password form uses GET',
            f'The HTML declares {password_get_forms} password form(s) using GET or the default GET method.',
            'Use POST over HTTPS for password submission, and confirm the application keeps credentials out of URLs and logs.',
            'HTML form method',
        ),
        (
            development_client,
            'Vite development frontend exposed',
            'The HTML references same-origin Vite development or React refresh tooling.',
            'Serve the production build from a static server or reverse proxy.',
            'HTML script references',
        ),
    )
    return [
        {'title': title, 'description': description, 'evidence': description, 'solution': solution, 'response_header': evidence_type}
        for triggered, title, description, solution, evidence_type in checks if triggered
    ]
