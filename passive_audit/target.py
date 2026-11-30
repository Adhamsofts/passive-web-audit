"""Validate and normalise the user's input (a URL, hostname or IP address)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """The input could not be turned into a safe, well-formed target."""


@dataclass(frozen=True)
class Target:
    raw: str
    host: str              # lower-case hostname, IDNA (ascii) form, or IP literal
    is_ip: bool
    https_port: Optional[int]
    http_port: Optional[int]

    @property
    def label(self) -> str:
        return self.host


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def origin(scheme: str, host: str, port: int) -> str:
    default = 443 if scheme == "https" else 80
    suffix = "" if port == default else f":{port}"
    return f"{scheme}://{_host_for_url(host)}{suffix}"


def _valid_hostname(host: str) -> str:
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise TargetError(f"invalid hostname: {exc}") from exc
    host = host.rstrip(".")
    if not host or len(host) > 253:
        raise TargetError("hostname is empty or too long")
    labels = host.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise TargetError(f"invalid hostname: {host!r}")
    if len(labels) < 2 and host != "localhost":
        raise TargetError("hostname must be a fully qualified domain name (or an IP address)")
    return host


def parse_target(raw: str) -> Target:
    """Turn user input into a Target.

    Accepted: ``example.com``, ``https://example.com/any/path``, ``203.0.113.7``,
    ``http://127.0.0.1:8080``, ``[2001:db8::1]``. Paths and queries are discarded:
    only the site root is ever assessed. URLs that carry credentials are rejected.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise TargetError("empty input")
    text = raw.strip()
    if re.search(r"\s", text):
        raise TargetError("input must not contain whitespace")
    scheme = None
    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise TargetError(f"unsupported scheme {scheme!r} (only http and https)")
    else:
        text = "//" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"malformed URL: {exc}") from exc
    if parts.username is not None or parts.password is not None:
        raise TargetError("URLs containing credentials are not accepted")
    host = parts.hostname
    if not host:
        raise TargetError("no host found in input")
    if port is not None and not (1 <= port <= 65535):
        raise TargetError("port out of range")

    is_ip = False
    try:
        host = str(ipaddress.ip_address(host))
        is_ip = True
    except ValueError:
        host = _valid_hostname(host)

    if scheme is None:
        https_port = http_port = port if port else None
        https_port = https_port or 443
        http_port = http_port or 80
    elif scheme == "https":
        https_port = port or 443
        http_port = None if port else 80
    else:
        http_port = port or 80
        https_port = None if port else 443
    return Target(raw=raw.strip(), host=host, is_ip=is_ip, https_port=https_port, http_port=http_port)
