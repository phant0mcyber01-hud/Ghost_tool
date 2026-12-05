"""Deep non-intrusive service inspector: TLS certificates, HTTP security headers, and Auto-LAN detection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl

from nsm.core.models import Severity

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

TLS_PORTS = frozenset({443, 636, 853, 993, 995, 2376, 6443, 8443, 9443})
HTTP_PORTS = frozenset({80, 443, 3000, 4000, 4200, 5000, 5001, 5601, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443})

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass(slots=True)
class EndpointInspection:
    banner_summary: str = ""
    tls_info: str = ""
    http_title: str = ""
    missing_sec_headers: tuple[str, ...] = ()
    risk_override: Severity | None = None
    extra_hint: str = ""


def detect_local_lan_target() -> tuple[str, str]:
    """Detect active local IPv4 and its /24 subnet without sending network traffic."""
    # 1. Try psutil active non-loopback IPv4 interfaces
    if psutil is not None:
        try:
            stats = psutil.net_if_stats()
            for iface, addrs in psutil.net_if_addrs().items():
                st = stats.get(iface)
                if st and not st.isup:
                    continue
                for a in addrs:
                    if a.family == socket.AF_INET:
                        ip_obj = ipaddress.ip_address(a.address)
                        if ip_obj.is_private and not ip_obj.is_loopback and not str(ip_obj).startswith("169.254."):
                            net = ipaddress.ip_network(f"{a.address}/24", strict=False)
                            return a.address, str(net)
        except Exception:
            pass

    # 2. Fallback: routing table lookup via UDP connect (sends 0 packets)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            local_ip = s.getsockname()[0]
            ip_obj = ipaddress.ip_address(local_ip)
            if ip_obj.is_private and not ip_obj.is_loopback:
                net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
                return local_ip, str(net)
    except OSError:
        pass

    return "127.0.0.1", "127.0.0.1"


def inspect_tls_socket(ip: str, port: int, timeout_sec: float = 0.8) -> tuple[str, Severity | None, str]:
    """Perform TLS handshake and inspect protocol version, cipher, and certificate validity."""
    # First try verified context to check if cert is trusted & get parsed cert dict
    verified_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout_sec) as raw:
            with verified_ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                proto = ssock.version() or "TLS"
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else ""
                cert = ssock.getpeercert() or {}
                days_left_note = ""
                risk: Severity | None = None
                hint = ""

                not_after = cert.get("notAfter")
                if isinstance(not_after, str):
                    try:
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days = (exp - datetime.now(timezone.utc)).days
                        days_left_note = f", valid {days}d"
                        if days < 0:
                            risk = Severity.HIGH
                            hint = "TLS certificate is EXPIRED. Renew immediately."
                        elif days < 14:
                            risk = Severity.MEDIUM
                            hint = f"TLS certificate expires in {days} days."
                    except ValueError:
                        pass

                if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                    risk = Severity.HIGH
                    hint = f"Deprecated {proto} enabled. Enforce TLSv1.2 / TLSv1.3."

                return f"{proto} ({cipher_name}{days_left_note})", risk, hint
    except ssl.SSLCertVerificationError:
        # Self-signed or hostname mismatch — still inspect protocol/cipher with unverified context
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=timeout_sec) as raw:
                with unverified_ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                    proto = ssock.version() or "TLS"
                    cipher_info = ssock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else ""
                    risk = Severity.LOW
                    hint = "Self-signed or untrusted TLS certificate on this endpoint."
                    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                        risk = Severity.HIGH
                        hint = f"Deprecated {proto} + untrusted certificate."
                    return f"{proto} ({cipher_name}, self-signed)", risk, hint
        except OSError:
            return "", None, ""
    except OSError:
        return "", None, ""


def inspect_http_endpoint(ip: str, port: int, use_tls: bool = False, timeout_sec: float = 0.8) -> EndpointInspection:
    """Fetch HTTP headers and HTML <title>, checking defensive security headers."""
    result = EndpointInspection()
    if use_tls:
        tls_str, tls_risk, tls_hint = inspect_tls_socket(ip, port, timeout_sec=timeout_sec)
        result.tls_info = tls_str
        result.risk_override = tls_risk
        result.extra_hint = tls_hint

    req = (
        f"GET / HTTP/1.0\r\n"
        f"Host: {ip}\r\n"
        f"User-Agent: GhostTool-DefensiveAudit/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")

    raw_bytes = b""
    try:
        with socket.create_connection((ip, port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            if use_tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    ssock.sendall(req)
                    raw_bytes = ssock.recv(4096)
            else:
                sock.sendall(req)
                raw_bytes = sock.recv(4096)
    except OSError:
        if result.tls_info:
            result.banner_summary = result.tls_info
        return result

    if not raw_bytes:
        result.banner_summary = result.tls_info
        return result

    text = raw_bytes.decode("utf-8", errors="replace")
    head_part, _, body_part = text.partition("\r\n\r\n")
    lines = head_part.splitlines()
    status_line = lines[0].strip() if lines else ""

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    server_hdr = headers.get("server", "")
    m = _TITLE_RE.search(body_part)
    if m:
        title = " ".join(m.group(1).split())[:42]
        result.http_title = title

    sec_checks = [
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
        ("content-security-policy", "CSP"),
    ]
    if use_tls:
        sec_checks.insert(0, ("strict-transport-security", "HSTS"))

    missing = tuple(label for key, label in sec_checks if key not in headers)
    result.missing_sec_headers = missing

    parts = [p for p in (server_hdr or status_line, f"\"{result.http_title}\"" if result.http_title else "", result.tls_info) if p]
    result.banner_summary = " · ".join(parts)[:90]
    if missing and not result.extra_hint:
        result.extra_hint = f"Missing HTTP headers: {', '.join(missing)}."
    return result
