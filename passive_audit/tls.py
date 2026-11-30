"""TLS inspection using ordinary client handshakes (no data is sent after them)."""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

_LEGACY = (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1))


@dataclass
class TlsInfo:
    reachable: bool = False
    error: Optional[str] = None
    verified: Optional[bool] = None
    verify_error: Optional[str] = None
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    cipher_bits: Optional[int] = None
    subject: Optional[str] = None
    issuer: Optional[str] = None
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    san: List[str] = field(default_factory=list)
    days_left: Optional[int] = None
    legacy_accepted: List[str] = field(default_factory=list)
    legacy_untested: Optional[str] = None


def _name(rdns) -> str:
    return ", ".join("=".join(kv) for rdn in rdns for kv in rdn)


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert()


def inspect_tls(host: str, port: int, timeout: float = 10.0, now: Optional[datetime] = None) -> TlsInfo:
    info = TlsInfo()
    ctx = ssl.create_default_context()
    try:
        version, cipher, cert = _handshake(host, port, timeout, ctx)
        info.verified = True
    except ssl.SSLCertVerificationError as exc:
        info.verified, info.verify_error = False, exc.verify_message or str(exc)
        cert = {}
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        try:
            version, cipher, _ = _handshake(host, port, timeout, loose)
        except (OSError, ssl.SSLError) as exc2:
            info.error = f"{type(exc2).__name__}: {exc2}"
            return info
    except (OSError, ssl.SSLError) as exc:
        info.error = f"{type(exc).__name__}: {exc}"
        return info

    info.reachable = True
    info.protocol = version
    if cipher:
        info.cipher, info.cipher_bits = cipher[0], cipher[2]
    if cert:
        info.subject = _name(cert.get("subject", ()))
        info.issuer = _name(cert.get("issuer", ()))
        info.san = [v for _, v in cert.get("subjectAltName", ())]
        nb, na = cert.get("notBefore"), cert.get("notAfter")
        if nb:
            info.not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(nb), timezone.utc)
        if na:
            info.not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(na), timezone.utc)
            current = now or datetime.now(timezone.utc)
            info.days_left = (info.not_after - current).days
    _probe_legacy(host, port, timeout, info)
    return info


def _probe_legacy(host: str, port: int, timeout: float, info: TlsInfo) -> None:
    """Does the server still accept a TLS 1.0 / 1.1 handshake? (Just a handshake.)"""
    for label, ver in _LEGACY:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ctx.maximum_version = ver
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            info.legacy_untested = "local OpenSSL build cannot offer legacy protocols"
            return
        try:
            _handshake(host, port, timeout, ctx)
            info.legacy_accepted.append(label)
        except (OSError, ssl.SSLError):
            pass
