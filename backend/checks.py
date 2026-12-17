from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlparse

import httpx

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HSTS",
        "why": "Forces browsers to always use HTTPS, which blocks downgrade attacks.",
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "content-security-policy": {
        "name": "Content Security Policy",
        "why": "Controls which scripts can run on the page, which helps stop XSS attacks.",
        "fix": "Add a Content-Security-Policy header, e.g. default-src 'self'",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "why": "Stops browsers from guessing file types, which can be abused.",
        "fix": "Add: X-Content-Type-Options: nosniff",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "why": "Stops other sites from putting this page in a frame (clickjacking).",
        "fix": "Add: X-Frame-Options: DENY",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "why": "Limits how much URL information is leaked to other sites.",
        "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "why": "Restrict which browser features (camera, microphone, location) the page and its scripts can use.",
        "fix": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
}

CHECK_WEIGHTS = {
    "HTTPS": 3,
    "SSL/TLS Certificate": 3,
    "HSTS": 2,
    "Content Security Policy": 2,
    "Cookie Flags": 2,
    "Exposed Files": 2,
    "X-Content-Type-Options": 1,
    "X-Frame-Options": 1,
    "Referrer-Policy": 1,
    "Permissions-Policy": 1,
    "Information Leaks": 1,
}


def _extract_hostname(url_or_host) -> str | None:
    """Extract the hostname from a URL or bare domain string."""
    text = str(url_or_host).strip()
    if not text:
        return None
    if "://" not in text:
        text = f"https://{text}"
    return urlparse(text).hostname


def check_security_headers(headers) -> list[dict]:
    """Check for recommended HTTP security response headers."""
    findings = []
    lowered = {key.lower(): value for key, value in headers.items()}

    for header, info in SECURITY_HEADERS.items():
        if header in lowered:
            findings.append({
                "check": info["name"],
                "status": "pass",
                "detail": "Header is present.",
            })
        elif header == "content-security-policy" and "content-security-policy-report-only" in lowered:
            findings.append({
                "check": info["name"],
                "status": "fail",
                "detail": "Only Content-Security-Policy-Report-Only is present; violations are reported rather than blocked.",
                "fix": "Enforce a Content-Security-Policy header rather than relying solely on Report-Only mode.",
            })
        else:
            findings.append({
                "check": info["name"],
                "status": "fail",
                "detail": info["why"],
                "fix": info["fix"],
            })

    return findings


def check_https(request_url) -> dict:
    """Check whether the final resolved URL uses HTTPS."""
    if str(request_url).startswith("https://"):
        return {
            "check": "HTTPS",
            "status": "pass",
            "detail": "Site uses HTTPS encryption.",
        }

    return {
        "check": "HTTPS",
        "status": "fail",
        "detail": "Site does not use HTTPS encryption.",
        "fix": "Enable HTTPS with a valid TLS/SSL certificate and redirect HTTP traffic to HTTPS.",
    }


def check_cookies(headers) -> dict:
    """Inspect Set-Cookie headers for Secure, HttpOnly, and SameSite flags."""
    cookies = headers.get_list("set-cookie")
    if not cookies:
        return {
            "check": "Cookie Flags",
            "status": "pass",
            "detail": "No cookies were set in the response.",
        }

    missing_flags = []
    for cookie in cookies:
        lower_cookie = cookie.lower()
        if "secure" not in lower_cookie and "Secure" not in missing_flags:
            missing_flags.append("Secure")
        if "httponly" not in lower_cookie and "HttpOnly" not in missing_flags:
            missing_flags.append("HttpOnly")
        if "samesite" not in lower_cookie and "SameSite" not in missing_flags:
            missing_flags.append("SameSite")

    if not missing_flags:
        return {
            "check": "Cookie Flags",
            "status": "pass",
            "detail": "All set cookies include Secure, HttpOnly, and SameSite flags.",
        }

    return {
        "check": "Cookie Flags",
        "status": "fail",
        "detail": f"One or more cookies are missing flags: {', '.join(missing_flags)}.",
        "fix": "Set Secure, HttpOnly, and SameSite (Lax or Strict) attributes on sensitive cookies.",
    }


def check_info_leaks(headers) -> dict:
    """Detect Server or X-Powered-By headers that disclose software details."""
    lowered = {key.lower(): value for key, value in headers.items()}
    leaked = []

    if "server" in lowered:
        leaked.append(f"Server: {lowered['server']}")
    if "x-powered-by" in lowered:
        leaked.append(f"X-Powered-By: {lowered['x-powered-by']}")

    if not leaked:
        return {
            "check": "Information Leaks",
            "status": "pass",
            "detail": "No Server or X-Powered-By headers were exposed.",
        }

    return {
        "check": "Information Leaks",
        "status": "fail",
        "detail": f"Exposed headers found: {', '.join(leaked)}.",
        "fix": "Disable server version banners and remove X-Powered-By headers in your web server or framework configuration.",
    }


async def check_exposed_files(client: httpx.AsyncClient, base_url) -> dict:
    """Passively check common public paths without following redirects."""
    clean_base = str(base_url).rstrip("/")
    paths = ["/.git/config", "/.env", "/robots.txt"]
    exposed = []

    for path in paths:
        target_url = f"{clean_base}{path}"
        try:
            # Avoid follow_redirects=True here so redirects to home/login pages do not look like exposed files.
            resp = await client.get(target_url, follow_redirects=False)
            if resp.status_code == 200:
                content_type = resp.headers.get("content-type", "").lower()
                if path == "/robots.txt" or "text/html" not in content_type:
                    exposed.append(path)
        except httpx.RequestError:
            continue

    if not exposed:
        return {
            "check": "Exposed Files",
            "status": "pass",
            "detail": "No exposed sensitive files (/.git/config, /.env, /robots.txt) returned HTTP 200.",
        }

    return {
        "check": "Exposed Files",
        "status": "fail",
        "detail": f"Accessible paths found: {', '.join(exposed)}.",
        "fix": "Restrict public access to sensitive files like .git and .env on your web server, and review what /robots.txt exposes.",
    }


def check_ssl_certificate(target_url) -> dict:
    """Verify TLS certificate validity and check whether expiration is imminent."""
    hostname = _extract_hostname(target_url)
    if not hostname:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": "Could not determine a valid hostname for SSL/TLS inspection.",
            "fix": "Provide a valid domain name or HTTPS URL.",
        }

    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": f"SSL/TLS certificate verification failed for {hostname}: {exc.reason or exc}.",
            "fix": "Install a valid TLS/SSL certificate signed by a trusted Certificate Authority matching the domain name.",
        }
    except (socket.timeout, socket.gaierror, OSError) as exc:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": f"Could not complete TLS handshake on port 443 for {hostname}: {exc}.",
            "fix": "Ensure port 443 is reachable over HTTPS and a valid TLS/SSL certificate is configured.",
        }

    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": f"Certificate for {hostname} did not report an expiration date.",
            "fix": "Configure a standard X.509 TLS certificate with a valid expiration date.",
        }

    expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (expires_at - datetime.now(timezone.utc)).days

    if days_left < 0:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": f"SSL/TLS certificate for {hostname} expired {abs(days_left)} day(s) ago ({not_after}).",
            "fix": "Renew and deploy the expired TLS/SSL certificate immediately.",
        }

    if days_left <= 14:
        return {
            "check": "SSL/TLS Certificate",
            "status": "fail",
            "detail": f"SSL/TLS certificate for {hostname} expires soon in {days_left} day(s) ({not_after}).",
            "fix": "Renew the TLS/SSL certificate promptly before it expires.",
        }

    return {
        "check": "SSL/TLS Certificate",
        "status": "pass",
        "detail": f"Valid SSL/TLS certificate for {hostname}, expires in {days_left} day(s) ({not_after}).",
    }


def scores(findings: list[dict]) -> dict:
    """Compute a weighted percentage score and letter grade from scan findings."""
    earned_weight = 0
    total_weight = 0

    for finding in findings:
        weight = CHECK_WEIGHTS.get(finding["check"], finding.get("weight", 1))
        total_weight += weight
        if finding["status"] == "pass":
            earned_weight += weight

    if total_weight == 0:
        return {"score": 0, "grade": "F"}

    percentage = (earned_weight / total_weight) * 100

    if percentage >= 85:
        grade = "A"
    elif percentage >= 70:
        grade = "B"
    elif percentage >= 55:
        grade = "C"
    elif percentage >= 40:
        grade = "D"
    else:
        grade = "F"

    return {"score": round(percentage), "grade": grade}






#     from datetime import datetime, timezone
# import socket
# import ssl
# from urllib.parse import urlparse

# import httpx

# SECURITY_HEADERS = {
#     "strict-transport-security": {
#         "name": "HSTS",
#         "why": "Forces browsers to always use HTTPS, which blocks downgrade attacks.",
#         "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
#     },
#     "content-security-policy": {
#         "name": "Content Security Policy",
#         "why": "Controls which scripts can run on the page, which helps stop XSS attacks.",
#         "fix": "Add a Content-Security-Policy header, e.g. default-src 'self'",
#     },
#     "x-content-type-options": {
#         "name": "X-Content-Type-Options",
#         "why": "Stops browsers from guessing file types, which can be abused.",
#         "fix": "Add: X-Content-Type-Options: nosniff",
#     },
#     "x-frame-options": {
#         "name": "X-Frame-Options",
#         "why": "Stops other sites from putting this page in a frame (clickjacking).",
#         "fix": "Add: X-Frame-Options: DENY",
#     },
#     "referrer-policy": {
#         "name": "Referrer-Policy",
#         "why": "Limits how much URL information is leaked to other sites.",
#         "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin",
#     },
#     "permissions-policy": {
#         "name": "Permissions-Policy",
#         "why": "Restrict which browser features (camera, microphone, location) the page and its scripts can use.",
#         "fix": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
#     },
# }

# CHECK_WEIGHTS = {
#     "HTTPS": 3,
#     "SSL/TLS Certificate": 3,
#     "HSTS": 2,
#     "Content Security Policy": 2,
#     "Cookie Flags": 2,
#     "Exposed Files": 2,
#     "X-Content-Type-Options": 1,
#     "X-Frame-Options": 1,
#     "Referrer-Policy": 1,
#     "Permissions-Policy": 1,
#     "Information Leaks": 1,
# }


# def _extract_hostname(url_or_host) -> str | None:
#     """Extract the hostname from a URL or bare domain string."""
#     text = str(url_or_host).strip()
#     if not text:
#         return None
#     if "://" not in text:
#         text = f"https://{text}"
#     return urlparse(text).hostname


# def check_security_headers(headers) -> list[dict]:
#     """Check for recommended HTTP security response headers."""
#     findings = []
#     lowered = {key.lower(): value for key, value in headers.items()}

#     for header, info in SECURITY_HEADERS.items():
#         if header in lowered:
#             findings.append({
#                 "check": info["name"],
#                 "status": "pass",
#                 "detail": "Header is present.",
#             })
#         elif header == "content-security-policy" and "content-security-policy-report-only" in lowered:
#             findings.append({
#                 "check": info["name"],
#                 "status": "fail",
#                 "detail": "Only Content-Security-Policy-Report-Only is present; violations are reported rather than blocked.",
#                 "fix": "Add an enforced Content-Security-Policy header (for example: Content-Security-Policy: default-src 'self') rather than relying solely on Report-Only mode.",
#             })
#         else:
#             findings.append({
#                 "check": info["name"],
#                 "status": "fail",
#                 "detail": info["why"],
#                 "fix": info["fix"],
#             })

#     return findings


# def check_https(request_url) -> dict:
#     """Check whether the final resolved URL uses HTTPS."""
#     if str(request_url).startswith("https://"):
#         return {
#             "check": "HTTPS",
#             "status": "pass",
#             "detail": "Site uses HTTPS encryption.",
#         }

#     return {
#         "check": "HTTPS",
#         "status": "fail",
#         "detail": "Site does not use HTTPS encryption.",
#         "fix": "Enable HTTPS with a valid TLS/SSL certificate and redirect HTTP traffic to HTTPS.",
#     }


# def check_cookies(headers) -> dict:
#     """Inspect Set-Cookie headers for Secure, HttpOnly, and SameSite flags."""
#     cookies = headers.get_list("set-cookie")
#     if not cookies:
#         return {
#             "check": "Cookie Flags",
#             "status": "pass",
#             "detail": "No cookies were set in the response.",
#         }

#     missing_flags = []
#     for cookie in cookies:
#         lower_cookie = cookie.lower()
#         if "secure" not in lower_cookie and "Secure" not in missing_flags:
#             missing_flags.append("Secure")
#         if "httponly" not in lower_cookie and "HttpOnly" not in missing_flags:
#             missing_flags.append("HttpOnly")
#         if "samesite" not in lower_cookie and "SameSite" not in missing_flags:
#             missing_flags.append("SameSite")

#     if not missing_flags:
#         return {
#             "check": "Cookie Flags",
#             "status": "pass",
#             "detail": "All set cookies include Secure, HttpOnly, and SameSite flags.",
#         }

#     return {
#         "check": "Cookie Flags",
#         "status": "fail",
#         "detail": f"One or more cookies are missing flags: {', '.join(missing_flags)}.",
#         "fix": "Set Secure, HttpOnly, and SameSite (Lax or Strict) attributes on sensitive cookies.",
#     }


# def check_info_leaks(headers) -> dict:
#     """Detect Server or X-Powered-By headers that disclose software details."""
#     lowered = {key.lower(): value for key, value in headers.items()}
#     leaked = []

#     if "server" in lowered:
#         leaked.append(f"Server: {lowered['server']}")
#     if "x-powered-by" in lowered:
#         leaked.append(f"X-Powered-By: {lowered['x-powered-by']}")

#     if not leaked:
#         return {
#             "check": "Information Leaks",
#             "status": "pass",
#             "detail": "No Server or X-Powered-By headers were exposed.",
#         }

#     return {
#         "check": "Information Leaks",
#         "status": "fail",
#         "detail": f"Exposed headers found: {', '.join(leaked)}.",
#         "fix": "Disable server version banners and remove X-Powered-By headers in your web server or framework configuration.",
#     }


# async def check_exposed_files(client: httpx.AsyncClient, base_url) -> dict:
#     """Passively check common public paths without following redirects."""
#     clean_base = str(base_url).rstrip("/")
#     paths = ["/.git/config", "/.env", "/robots.txt"]
#     exposed = []

#     for path in paths:
#         target_url = f"{clean_base}{path}"
#         try:
#             # Avoid follow_redirects=True here so redirects to home/login pages do not look like exposed files.
#             resp = await client.get(target_url, follow_redirects=False)
#             if resp.status_code == 200:
#                 content_type = resp.headers.get("content-type", "").lower()
#                 if path == "/robots.txt" or "text/html" not in content_type:
#                     exposed.append(path)
#         except httpx.RequestError:
#             continue

#     if not exposed:
#         return {
#             "check": "Exposed Files",
#             "status": "pass",
#             "detail": "No exposed sensitive files (/.git/config, /.env, /robots.txt) returned HTTP 200.",
#         }

#     return {
#         "check": "Exposed Files",
#         "status": "fail",
#         "detail": f"Accessible paths found: {', '.join(exposed)}.",
#         "fix": "Restrict public access to sensitive files like .git and .env on your web server, and review what /robots.txt exposes.",
#     }


# def check_ssl_certificate(target_url) -> dict:
#     """Verify TLS certificate validity and check whether expiration is imminent."""
#     hostname = _extract_hostname(target_url)
#     if not hostname:
#         return {
#             "check": "SSL/TLS Certificate