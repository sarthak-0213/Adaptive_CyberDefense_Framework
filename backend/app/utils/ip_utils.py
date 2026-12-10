import ipaddress
import socket
from functools import lru_cache
from fastapi import Request


_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "0.0.0.0", "unknown", ""}
_PROXY_HEADERS = (
    "cf-connecting-ip",
    "true-client-ip",
    "x-real-ip",
    "x-forwarded-for",
)


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=1)
def get_system_ip() -> str:
    """Resolve the genuine local/LAN IP address of this system."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and ip not in _LOOPBACK_HOSTS:
                return ip
    except OSError:
        pass

    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and ip not in _LOOPBACK_HOSTS:
            return ip
    except OSError:
        pass

    return "127.0.0.1"


def get_client_ip(request: Request) -> str:
    """Resolve the genuine client IP from proxy headers, socket, or system IP."""
    for header in _PROXY_HEADERS:
        raw = request.headers.get(header)
        if raw:
            candidate = raw.split(",")[0].strip()
            if _is_valid_ip(candidate) and candidate not in _LOOPBACK_HOSTS:
                return candidate

    client_host = request.client.host if request.client else ""
    if client_host and client_host not in _LOOPBACK_HOSTS:
        return client_host

    return get_system_ip()
