"""Non-intrusive black-box checks: response headers, cookies, HTTPS, and a few GET probes.
No payloads are sent and no input is injected."""
import re
import time
import uuid
from urllib.parse import urljoin, urlparse

import requests

from cipher.models import Finding

SECURITY_HEADERS = {
    "strict-transport-security": ("BB-001", "Missing HSTS header", "Medium",
        "Without HSTS, browsers may first connect over plain HTTP.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    "content-security-policy": ("BB-002", "Missing Content-Security-Policy", "Medium",
        "Without a CSP, injected scripts face fewer browser-side barriers.",
        "Define a restrictive Content-Security-Policy."),
    "x-content-type-options": ("BB-003", "Missing X-Content-Type-Options", "Low",
        "Browsers may MIME-sniff responses into executable types.",
        "Send X-Content-Type-Options: nosniff."),
    "x-frame-options": ("BB-004", "Missing clickjacking protection", "Low",
        "The page can be embedded in another site's frame.",
        "Send X-Frame-Options: DENY, or use CSP frame-ancestors."),
    "referrer-policy": ("BB-005", "Missing Referrer-Policy", "Low",
        "Full URLs may leak to third-party sites.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
}

PROBE_PATHS = [
    "/.git/config", "/.env", "/robots.txt", "/admin", "/ftp", "/backup.zip",
    "/server-status", "/phpinfo.php", "/.well-known/security.txt", "/api-docs",
    "/swagger.json", "/config.json",
]
SENSITIVE_PATHS = {"/.git/config", "/.env", "/backup.zip", "/phpinfo.php", "/server-status"}


def analyse_headers(headers: dict, is_https: bool) -> list:
    """headers must use lower-case keys."""
    findings = []
    for header, (rid, title, sev, desc, fix) in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and not is_https:
            continue
        if header not in headers:
            findings.append(Finding(rid, title, sev, "HTTP response headers", header, desc, fix))
    server = headers.get("server", "")
    if re.search(r"\d", server):
        findings.append(Finding("BB-006", "Server version disclosed", "Low", "HTTP response headers",
                                f"Server: {server}",
                                "Version banners help an attacker match known vulnerabilities.",
                                "Hide or minimise the Server header at the web server or proxy."))
    if "x-powered-by" in headers:
        findings.append(Finding("BB-007", "Technology disclosed via X-Powered-By", "Low",
                                "HTTP response headers", f"X-Powered-By: {headers['x-powered-by']}",
                                "The framework name narrows down attack options.",
                                "Remove the X-Powered-By header."))
    return findings


def analyse_cookies(set_cookie_values: list) -> list:
    findings = []
    for raw in set_cookie_values:
        name = raw.split("=", 1)[0].strip()
        flags = raw.lower()
        if "secure" not in [part.strip() for part in flags.split(";")]:
            findings.append(Finding("BB-010", f"Cookie '{name}' without Secure flag", "Medium",
                                    "Set-Cookie", raw[:200],
                                    "Cookies without Secure can be sent over plain HTTP.",
                                    "Add the Secure attribute."))
        if "httponly" not in flags:
            findings.append(Finding("BB-011", f"Cookie '{name}' without HttpOnly flag", "Medium",
                                    "Set-Cookie", raw[:200],
                                    "Scripts can read cookies that lack HttpOnly.",
                                    "Add the HttpOnly attribute to session cookies."))
        if "samesite" not in flags:
            findings.append(Finding("BB-012", f"Cookie '{name}' without SameSite", "Low",
                                    "Set-Cookie", raw[:200],
                                    "Without SameSite, cookies may be sent on cross-site requests.",
                                    "Set SameSite=Lax or SameSite=Strict."))
    return findings


def _cookies_from(response) -> list:
    try:
        return response.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        value = response.headers.get("Set-Cookie")
        return [value] if value else []


def check_http_redirect(url: str, settings) -> list:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return [Finding("BB-020", "Site served over plain HTTP", "High", url, "scheme=http",
                        "Traffic can be read or altered in transit.",
                        "Serve the site over HTTPS only and redirect HTTP to HTTPS.")]
    http_url = f"http://{parsed.netloc}/"
    try:
        r = requests.get(http_url, allow_redirects=False, timeout=settings.request_timeout,
                         headers={"User-Agent": settings.user_agent})
    except requests.RequestException:
        return []
    location = r.headers.get("Location", "")
    if r.status_code in (301, 302, 307, 308) and location.startswith("https://"):
        return []
    return [Finding("BB-021", "HTTP does not redirect to HTTPS", "Medium", http_url,
                    f"status={r.status_code}",
                    "Users who type the address without https may never be upgraded.",
                    "Permanently redirect all HTTP requests to HTTPS.")]


def probe_paths(base_url: str, settings, paths=None, log=print) -> list:
    """Compare each probe with a random non-existent path, so SPA catch-all pages are not reported."""
    paths = (paths or PROBE_PATHS)[: settings.max_path_probes]
    headers = {"User-Agent": settings.user_agent}
    baseline = requests.get(urljoin(base_url, f"/{uuid.uuid4().hex}"), allow_redirects=False,
                            timeout=settings.request_timeout, headers=headers)
    baseline_len = len(baseline.content)
    findings = []
    for path in paths:
        time.sleep(settings.probe_delay)
        try:
            r = requests.get(urljoin(base_url, path), allow_redirects=False,
                             timeout=settings.request_timeout, headers=headers)
        except requests.RequestException:
            continue
        log(f"    probe {path:<28} -> {r.status_code}")
        differs = baseline.status_code != 200 or abs(len(r.content) - baseline_len) > 50
        if r.status_code == 200 and len(r.content) > 0 and differs:
            severity = "High" if path in SENSITIVE_PATHS else "Low"
            findings.append(Finding("BB-030", f"Potentially exposed resource {path}", severity,
                                    urljoin(base_url, path), f"HTTP 200, {len(r.content)} bytes",
                                    "A file or page that is not meant for public access is reachable.",
                                    "Remove the resource from the public web root or restrict access."))
    return findings


def run_blackbox(url: str, settings, log=print):
    headers = {"User-Agent": settings.user_agent}
    response = requests.get(url, timeout=settings.request_timeout, headers=headers, allow_redirects=True)
    lower = {k.lower(): v for k, v in response.headers.items()}
    is_https = urlparse(response.url).scheme == "https"
    log(f"    final URL {response.url} status {response.status_code}")
    findings = []
    findings += analyse_headers(lower, is_https)
    findings += analyse_cookies(_cookies_from(response))
    findings += check_http_redirect(url, settings)
    findings += probe_paths(response.url, settings, log=log)
    meta = {"final_url": response.url, "status": response.status_code,
            "server": lower.get("server", "not disclosed"), "https": is_https}
    return findings, meta
