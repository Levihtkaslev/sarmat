import json
import os
import re
import shutil
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


MAX_DOCUMENT_BYTES = 1024 * 1024
MAX_SCRIPT_DOCUMENTS = 8
MAX_SPEC_DOCUMENTS = 4
MAX_DISCOVERY_SECONDS = 15
REQUEST_TIMEOUT_SECONDS = 2
MAX_BROWSER_CAPTURE_SECONDS = 8
MAX_BROWSER_REQUESTS = 100
SUPPORTED_METHODS = {'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'}

_API_CALL = re.compile(
    r"""(?P<client>\bfetch|axios\.(?P<axios_method>get|head|options|post|put|patch|delete))"""
    r"""\s*\(\s*(?P<quote>['"`])(?P<url>[^'"`\r\n]{1,2048})(?P=quote)(?P<args>[^)]{0,1024})""",
    re.IGNORECASE,
)
_METHOD_OPTION = re.compile(r"""(?:\bmethod\s*:\s*)(['"`])\s*(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s*\1""", re.IGNORECASE)
_DYNAMIC_PART = re.compile(r"""\$\{[^}]{1,256}\}""")
_SPEC_REFERENCE = re.compile(
    r"""(['"`])([^'"`\r\n]{1,2048}(?:openapi|swagger|api-docs)[^'"`\r\n]{0,2048})\1""",
    re.IGNORECASE,
)
_ROUTE_LINK_LABEL = re.compile(
    r"""^(?:(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+)?(/[^\s?#]+)$""",
    re.IGNORECASE,
)


class APIEndpointDiscoveryError(ValueError):
    pass


class _SameOriginRedirects(HTTPRedirectHandler):
    def __init__(self, origin):
        super().__init__()
        self.origin = origin
        self.blocked_cross_origin = False
        self.redirect_destination = ''

    def redirect_request(self, request, response, code, message, headers, new_url):
        if not _same_origin_url(new_url, request.full_url, self.origin):
            self.blocked_cross_origin = True
            try:
                self.redirect_destination = urlsplit(urljoin(request.full_url, new_url)).hostname or ''
            except ValueError:
                self.redirect_destination = ''
            return None
        return super().redirect_request(request, response, code, message, headers, new_url)


class _PageReferences(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.script_urls = []
        self.spec_urls = []
        self.route_links = []
        self.code_blocks = []
        self._current_anchor = None
        self._code_depth = 0
        self._current_code = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        tag = tag.lower()
        if tag == 'script' and attributes.get('src') and len(self.script_urls) < MAX_SCRIPT_DOCUMENTS:
            self.script_urls.append(attributes['src'])
        if tag == 'a' and attributes.get('href') and self._current_anchor is None:
            self._current_anchor = {'href': attributes['href'], 'text': []}
        if (
            tag in ('a', 'link')
            and attributes.get('href')
            and _looks_like_spec(attributes['href'])
            and len(self.spec_urls) < MAX_SPEC_DOCUMENTS
        ):
            self.spec_urls.append(attributes['href'])
        if tag in ('pre', 'code'):
            if self._code_depth == 0:
                self._current_code = []
            self._code_depth += 1

    def handle_data(self, data):
        if self._current_anchor is not None:
            self._current_anchor['text'].append(data)
        if self._code_depth:
            self._current_code.append(data)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == 'a' and self._current_anchor is not None:
            reference = self._current_anchor['href']
            label = ''.join(self._current_anchor['text']).strip()
            match = _ROUTE_LINK_LABEL.fullmatch(label)
            if match and len(self.route_links) < 200:
                try:
                    href_path = urlsplit(reference).path.rstrip('/')
                except ValueError:
                    href_path = ''
                label_path = match.group(2).rstrip('/')
                if href_path and href_path == label_path and not href_path.startswith('//'):
                    method = (match.group(1) or 'UNKNOWN').upper()
                    self.route_links.append((reference, method))
            self._current_anchor = None
        if tag in ('pre', 'code') and self._code_depth:
            self._code_depth -= 1
            if self._code_depth == 0:
                self.code_blocks.append(''.join(self._current_code))
                self._current_code = []


def _looks_like_spec(value):
    try:
        path = urlsplit(value).path.lower()
    except ValueError:
        return False
    name = path.rstrip('/').rsplit('/', 1)[-1]
    has_spec_name = any(marker in name for marker in ('openapi', 'swagger', 'api-docs'))
    is_spec_file = name.endswith(('.json', '.yaml', '.yml'))
    is_api_docs_route = name in ('api-docs', 'openapi', 'swagger')
    return has_spec_name and (is_spec_file or is_api_docs_route)


def _same_origin_url(reference, page_url, origin):
    if not isinstance(reference, str) or not reference.strip() or len(reference) > 2048:
        return None
    try:
        absolute = urljoin(page_url, reference.strip())
        parsed = urlsplit(absolute)
    except ValueError:
        return None
    if (
        parsed.scheme not in ('http', 'https')
        or parsed.scheme.lower() != origin.scheme.lower()
        or parsed.netloc.lower() != origin.netloc.lower()
        or parsed.username
        or parsed.password
        or not parsed.path.startswith('/')
        or parsed.path.startswith('//')
        or '\\' in parsed.path
        or any(ord(character) < 32 for character in parsed.path)
    ):
        return None
    decoded_segments = unquote(parsed.path).split('/')
    if any(segment in ('.', '..') for segment in decoded_segments):
        return None
    return absolute


def _fetch_document(url, deadline, origin):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise APIEndpointDiscoveryError('The discovery time limit was reached.')
    request = Request(
        url,
        headers={
            'Accept': 'text/html, application/javascript, application/json, */*;q=0.1',
            'User-Agent': 'Sarmat-Public-API-Inventory/1.0',
        },
    )
    redirects = _SameOriginRedirects(origin)
    try:
        with build_opener(redirects).open(
            request,
            timeout=min(REQUEST_TIMEOUT_SECONDS, remaining),
        ) as response:
            content_type = response.headers.get('Content-Type', '').split(';', 1)[0].strip().lower()
            body = response.read(MAX_DOCUMENT_BYTES + 1)
            final_url = response.geturl()
    except HTTPError as error:
        if 300 <= error.code < 400:
            if redirects.blocked_cross_origin:
                destination = (
                    f' to {redirects.redirect_destination}'
                    if redirects.redirect_destination
                    else ''
                )
                raise APIEndpointDiscoveryError(
                    f'The target redirected{destination}, outside its configured origin. Update the target URL '
                    'only if that destination is authorized and in scope.'
                ) from error
            raise APIEndpointDiscoveryError(
                'The target or a linked public document returned a redirect that could not be followed.'
            ) from error
        raise APIEndpointDiscoveryError(
            f'The target or a linked public document returned HTTP {error.code}.'
        ) from error
    except (URLError, TimeoutError, OSError) as error:
        reason = error.reason if isinstance(error, URLError) else error
        raise APIEndpointDiscoveryError(
            f'The target or a linked public document could not be read: {str(reason)[:240]}'
        ) from error
    if len(body) > MAX_DOCUMENT_BYTES:
        raise APIEndpointDiscoveryError('The public document exceeded the 1 MB discovery limit.')
    return final_url, content_type, body


def _route_operation(reference, page_url, origin, method, source_url):
    normalized_reference = _DYNAMIC_PART.sub('{parameter}', reference.strip())
    if any(character in normalized_reference for character in ('$', '`', '\\')):
        return None
    absolute = _same_origin_url(normalized_reference, page_url, origin)
    if not absolute:
        return None
    parsed = urlsplit(absolute)
    path = parsed.path
    if not path or len(path) > 2048:
        return None
    normalized_method = method.upper()
    if normalized_method not in SUPPORTED_METHODS:
        normalized_method = 'UNKNOWN'
    source_path = urlsplit(source_url).path or '/'
    return {
        'method': normalized_method,
        'path': path,
        'requires_authentication': False,
        'description': (
            f'Discovery candidate; route and authentication are unverified. '
            f'Source: {source_path}'
        ),
    }


def _javascript_operations(source, page_url, origin, source_url=None):
    operations = []
    for match in _API_CALL.finditer(source):
        if len(operations) >= 500:
            break
        client = match.group('client').lower()
        method = match.group('axios_method') or ''
        if client == 'fetch':
            method_option = _METHOD_OPTION.search(match.group('args') or '')
            method = method_option.group(2) if method_option else 'GET'
        operations.append(_route_operation(
            match.group('url'),
            page_url,
            origin,
            method,
            source_url or page_url,
        ))
    return [operation for operation in operations if operation]


def _page_document_operations(source, page_url, origin):
    references = _PageReferences()
    references.feed(source)
    operations = _javascript_operations(source, page_url, origin)
    for code_block in references.code_blocks:
        operations.extend(_javascript_operations(code_block, page_url, origin))
    for reference, method in references.route_links:
        operation = _route_operation(reference, page_url, origin, method, page_url)
        if operation:
            operations.append(operation)
    return references, operations


def _classify_browser_request(request_url, method, resource_type, page_url, origin):
    normalized_method = method.upper()
    if not _same_origin_url(request_url, page_url, origin):
        return False, None, True

    read_only = normalized_method in ('GET', 'HEAD', 'OPTIONS')
    should_record = resource_type in ('fetch', 'xhr') or not read_only
    operation = _route_operation(
        request_url,
        page_url,
        origin,
        normalized_method,
        page_url,
    ) if should_record else None
    if operation:
        operation['description'] = (
            'Discovery candidate; observed during a browser page load and not response-verified. '
            f'Source: {urlsplit(page_url).path or "/"}'
        )
    return read_only, operation, False


def _browser_executable_path():
    configured = os.environ.get('API_DISCOVERY_BROWSER_PATH', '').strip()
    if configured:
        return configured if os.path.isfile(configured) else None

    candidates = [
        shutil.which('chrome'),
        shutil.which('chrome.exe'),
        shutil.which('msedge'),
        shutil.which('msedge.exe'),
    ]
    if os.name == 'nt':
        program_files = os.environ.get('PROGRAMFILES', '')
        program_files_x86 = os.environ.get('PROGRAMFILES(X86)', '')
        candidates.extend((
            os.path.join(program_files, 'Google', 'Chrome', 'Application', 'chrome.exe'),
            os.path.join(program_files_x86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
            os.path.join(program_files, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
            os.path.join(program_files_x86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        ))
    return next((candidate for candidate in candidates if candidate and os.path.isfile(candidate)), None)


def _capture_browser_api_requests(page_url, origin):
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {
            'operations': [],
            'warnings': ['Browser capture is unavailable; install the backend dependencies.'],
            'page_loaded': False,
        }

    operations = []
    warnings = []
    state = {
        'requests': 0,
        'cross_origin_blocked': False,
        'mutations_blocked': False,
        'request_limit_reached': False,
    }
    page_loaded = False

    def route_request(route):
        if state['requests'] >= MAX_BROWSER_REQUESTS:
            state['request_limit_reached'] = True
            route.abort()
            return
        state['requests'] += 1

        request = route.request
        read_only, operation, cross_origin = _classify_browser_request(
            request.url,
            request.method,
            request.resource_type,
            page_url,
            origin,
        )
        if cross_origin:
            state['cross_origin_blocked'] = True
            route.abort()
            return
        if operation and len(operations) < MAX_BROWSER_REQUESTS:
            operations.append(operation)
        if not read_only:
            state['mutations_blocked'] = True
            route.abort()
            return
        route.continue_()

    try:
        with sync_playwright() as playwright:
            launch_options = {
                'headless': True,
                'args': [
                    '--disable-background-networking',
                    '--disable-sync',
                    '--no-first-run',
                    '--disable-default-apps',
                ],
            }
            executable_path = _browser_executable_path()
            if executable_path:
                launch_options['executable_path'] = executable_path
            browser = playwright.chromium.launch(**launch_options)
            try:
                context = browser.new_context(service_workers='block')
                try:
                    page = context.new_page()
                    page.route('**/*', route_request)
                    try:
                        navigation_response = page.goto(
                            page_url,
                            wait_until='domcontentloaded',
                            timeout=MAX_BROWSER_CAPTURE_SECONDS * 1000,
                        )
                        page_loaded = navigation_response is not None
                    except PlaywrightTimeoutError:
                        warnings.append('Browser capture reached its page-load time limit; partial requests were kept.')
                    except PlaywrightError as error:
                        warnings.append(f'Browser navigation failed: {str(error)[:200]}')
                    if page_loaded and _same_origin_url(page.url, page_url, origin):
                        page.wait_for_timeout(750)
                        rendered_html = page.content()[:MAX_DOCUMENT_BYTES]
                        _, page_operations = _page_document_operations(rendered_html, page.url, origin)
                        operations.extend(page_operations[:MAX_BROWSER_REQUESTS - len(operations)])
                finally:
                    context.close()
            finally:
                browser.close()
    except PlaywrightError as error:
        warnings.append(f'Browser capture could not run: {str(error)[:200]}')

    if state['cross_origin_blocked']:
        warnings.append('Cross-origin browser requests were blocked; only same-origin routes were inventoried.')
    if state['mutations_blocked']:
        warnings.append('Non-read-only browser requests were recorded as candidates and blocked before sending.')
    if state['request_limit_reached']:
        warnings.append(f'Browser capture stopped after {MAX_BROWSER_REQUESTS} page requests.')
    return {
        'operations': operations,
        'warnings': warnings,
        'page_loaded': page_loaded,
    }


def _deduplicate_operations(operations, warnings):
    documented_paths = {
        operation['path']
        for operation in operations
        if operation['method'] != 'UNKNOWN'
    }
    deduplicated = {}
    for operation in operations:
        if operation['method'] == 'UNKNOWN' and operation['path'] in documented_paths:
            continue
        deduplicated[(operation['method'], operation['path'])] = operation

    if len(deduplicated) > 500:
        warnings.append('The final API candidate list was capped at 500 routes.')
    return list(deduplicated.values())[:500]


def _is_openapi_document(document):
    return (
        isinstance(document, dict)
        and bool(document.get('openapi') or document.get('swagger'))
        and isinstance(document.get('paths'), dict)
    )


def _openapi_operations(document, source_url):
    if not _is_openapi_document(document):
        return []
    paths = document.get('paths')
    if not isinstance(paths, dict):
        return []
    global_security = document.get('security', [])
    source_path = urlsplit(source_url).path or '/'
    operations = []
    for path, path_item in paths.items():
        if (
            not isinstance(path, str)
            or not path.startswith('/')
            or path.startswith('//')
            or len(path) > 2048
            or not isinstance(path_item, dict)
        ):
            continue
        for method, operation in path_item.items():
            normalized_method = method.upper() if isinstance(method, str) else ''
            if normalized_method not in SUPPORTED_METHODS or not isinstance(operation, dict):
                continue
            summary = str(operation.get('summary') or operation.get('operationId') or '').strip()
            description = f'Discovery candidate; documented in public OpenAPI source {source_path}.'
            if summary:
                description = f'Discovery candidate; {summary[:350]} · documented in public OpenAPI source {source_path}.'
            operations.append({
                'method': normalized_method,
                'path': path,
                'requires_authentication': bool(operation.get('security', global_security)),
                'description': description[:500],
            })
            if len(operations) >= 500:
                return operations
    return operations


def discover_public_api_routes(base_url):
    try:
        base = urlsplit(base_url.strip())
        _ = base.port
    except ValueError as error:
        raise APIEndpointDiscoveryError('A valid HTTP(S) target URL is required.') from error
    if (
        base.scheme not in ('http', 'https')
        or not base.hostname
        or base.username
        or base.password
        or base.fragment
    ):
        raise APIEndpointDiscoveryError('A valid HTTP(S) target URL is required.')

    origin = urlsplit(f'{base.scheme}://{base.netloc}')
    page_url = base_url.strip()
    deadline = time.monotonic() + MAX_DISCOVERY_SECONDS
    warnings = []
    operations = []
    checked_sources = []

    try:
        root_url, root_content_type, root_body = _fetch_document(page_url, deadline, origin)
    except APIEndpointDiscoveryError as static_error:
        browser_capture = _capture_browser_api_requests(page_url, origin)
        browser_operations = browser_capture['operations']
        browser_warnings = browser_capture['warnings']
        if not browser_capture['page_loaded'] and not browser_operations:
            if browser_warnings:
                details = ' '.join(browser_warnings)
                raise APIEndpointDiscoveryError(f'{static_error} Browser capture: {details}') from static_error
            raise
        fallback_warnings = [f'Static page fetch failed: {static_error}', *browser_warnings]
        if not browser_operations:
            fallback_warnings.append(
                'The browser loaded the page but exposed no API route links or same-origin API calls on initial load.'
            )
        return {
            'operations': _deduplicate_operations(browser_operations, fallback_warnings),
            'sources_checked': [page_url],
            'warnings': fallback_warnings,
        }
    if not _same_origin_url(root_url, page_url, origin):
        raise APIEndpointDiscoveryError('The target redirected outside its configured origin.')
    checked_sources.append(root_url)

    root_text = root_body.decode('utf-8', errors='replace')
    if 'html' in root_content_type or root_text.lstrip().lower().startswith(('<!doctype html', '<html')):
        references, page_operations = _page_document_operations(root_text, root_url, origin)
    else:
        references = _PageReferences()
        page_operations = _javascript_operations(root_text, root_url, origin)
    operations.extend(page_operations)
    if 'json' in root_content_type:
        try:
            root_document = json.loads(root_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            warnings.append('The target returned JSON that could not be parsed.')
        else:
            if _is_openapi_document(root_document):
                root_operations = _openapi_operations(root_document, root_url)
                operations.extend(root_operations)
                if len(root_operations) >= 500:
                    warnings.append('The root API specification reached the 500-operation discovery limit.')
            else:
                warnings.append('The target returned JSON, but it was not a recognizable OpenAPI/Swagger document.')

    script_urls = []
    for reference in references.script_urls[:MAX_SCRIPT_DOCUMENTS]:
        script_url = _same_origin_url(reference, root_url, origin)
        if script_url and script_url not in script_urls:
            script_urls.append(script_url)

    spec_urls = []
    for reference in references.spec_urls:
        spec_url = _same_origin_url(reference, root_url, origin)
        if spec_url and spec_url not in spec_urls:
            spec_urls.append(spec_url)
        if len(spec_urls) >= MAX_SPEC_DOCUMENTS:
            break
    for match in _SPEC_REFERENCE.finditer(root_text):
        if len(spec_urls) >= MAX_SPEC_DOCUMENTS:
            break
        reference = match.group(2)
        if not reference.startswith(('/', './', '../', 'http://', 'https://')) and not reference.lower().endswith(('.json', '.yaml', '.yml')):
            continue
        spec_url = _same_origin_url(reference, root_url, origin)
        if spec_url and _looks_like_spec(spec_url) and spec_url not in spec_urls:
            spec_urls.append(spec_url)

    for script_url in script_urls:
        try:
            final_url, content_type, body = _fetch_document(script_url, deadline, origin)
        except APIEndpointDiscoveryError as error:
            warnings.append(f'Skipped linked script {urlsplit(script_url).path}: {error}')
            continue
        if not _same_origin_url(final_url, script_url, origin):
            warnings.append(f'Skipped redirected script {urlsplit(script_url).path}.')
            continue
        checked_sources.append(final_url)
        source = body.decode('utf-8', errors='replace')
        if 'javascript' not in content_type and 'ecmascript' not in content_type and not script_url.endswith('.js'):
            warnings.append(f'Skipped non-JavaScript source {urlsplit(script_url).path}.')
            continue
        script_operations = _javascript_operations(source, root_url, origin, final_url)
        operations.extend(script_operations)
        if len(script_operations) >= 500:
            warnings.append(f'Linked script {urlsplit(script_url).path} reached the 500-candidate discovery limit.')
        for match in _SPEC_REFERENCE.finditer(source):
            if len(spec_urls) >= MAX_SPEC_DOCUMENTS:
                break
            reference = match.group(2)
            if not reference.startswith(('/', './', '../', 'http://', 'https://')) and not reference.lower().endswith(('.json', '.yaml', '.yml')):
                continue
            spec_url = _same_origin_url(reference, final_url, origin)
            if spec_url and _looks_like_spec(spec_url) and spec_url not in spec_urls:
                spec_urls.append(spec_url)

    for spec_url in spec_urls[:MAX_SPEC_DOCUMENTS]:
        try:
            final_url, _, body = _fetch_document(spec_url, deadline, origin)
        except APIEndpointDiscoveryError as error:
            warnings.append(f'Skipped linked API specification {urlsplit(spec_url).path}: {error}')
            continue
        if not _same_origin_url(final_url, spec_url, origin):
            warnings.append(f'Skipped redirected API specification {urlsplit(spec_url).path}.')
            continue
        checked_sources.append(final_url)
        try:
            specification = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            warnings.append(f'Skipped non-JSON API specification {urlsplit(spec_url).path}.')
            continue
        if not _is_openapi_document(specification):
            warnings.append(f'Skipped invalid OpenAPI/Swagger document {urlsplit(spec_url).path}.')
            continue
        spec_operations = _openapi_operations(specification, final_url)
        operations.extend(spec_operations)
        if len(spec_operations) >= 500:
            warnings.append(f'API specification {urlsplit(spec_url).path} reached the 500-operation discovery limit.')

    browser_capture = _capture_browser_api_requests(page_url, origin)
    warnings.extend(browser_capture['warnings'])
    return {
        'operations': _deduplicate_operations(browser_capture['operations'] + operations, warnings),
        'sources_checked': checked_sources,
        'warnings': warnings,
    }
