import ipaddress
import socket
from urllib.parse import urlparse


def is_safe_url(url):
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        return False

    hostname = parsed.hostname
    if not hostname:
        return False

    try:
        results = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False

    for result in results:
        ip = ipaddress.ip_address(result[4][0].split("%")[0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False

    return True