import base64
import ctypes
import html
import ipaddress
import re
import socket
import ssl
import sys
import threading
import time
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import dns.message
import dns.rdatatype
import requests
import urllib3
from PySide6.QtCore import (
    QByteArray,
    QEasingCurve,
    QObject,
    QPropertyAnimation,
    QSize,
    Qt,
    QTimer,
    Property,
    Signal,
)
from PySide6.QtCore import QEvent
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

APP_DIR = Path(__file__).resolve().parent
DNS_FILE = APP_DIR / "dns.txt"
SITES_FILE = APP_DIR / "sites.txt"
CHROME_POLICY_PATH = r"SOFTWARE\Policies\Google\Chrome"
SYSTEM_DNS_KEY = "__system_dns__"

_CIDR_TIMEOUT = 5


def _cidr_from_cloudflare() -> tuple:
    try:
        text = requests.get(
            "https://www.cloudflare.com/ips-v4", timeout=_CIDR_TIMEOUT
        ).text
        return tuple(
            ipaddress.ip_network(line.strip(), strict=False)
            for line in text.splitlines()
            if line.strip()
        )
    except Exception:
        return ()


def _cidr_from_google() -> tuple:
    try:
        data = requests.get(
            "https://www.gstatic.com/ipranges/goog.json", timeout=_CIDR_TIMEOUT
        ).json()
        return tuple(
            ipaddress.ip_network(p["ipv4Prefix"], strict=False)
            for p in data.get("prefixes", [])
            if "ipv4Prefix" in p
        )
    except Exception:
        return ()


_cloudflare_cache = None
_google_cache = None


def get_cloudflare_cidrs() -> tuple:
    global _cloudflare_cache
    if _cloudflare_cache is None:
        _cloudflare_cache = _cidr_from_cloudflare()
    return _cloudflare_cache


def get_google_cidrs() -> tuple:
    global _google_cache
    if _google_cache is None:
        _google_cache = _cidr_from_google()
    return _google_cache


def _cidr_from_microsoft() -> tuple:
    try:
        data = requests.get(
            "https://download.microsoft.com/download/7/1/D/"
            "71D86715-5596-4529-9B13-DA13A5DE5B63/"
            "ServiceTags_Public_latest.json",
            timeout=_CIDR_TIMEOUT,
        ).json()
        nets = [
            ipaddress.ip_network(prefix, strict=False)
            for tag in data.get("values", [])
            for prefix in tag.get("properties", {}).get("addressPrefixes", [])
            if ":" not in prefix
        ]
        return tuple(ipaddress.collapse_addresses(nets))
    except Exception:
        return ()


_microsoft_cache = None


def get_microsoft_cidrs() -> tuple:
    global _microsoft_cache
    if _microsoft_cache is None:
        _microsoft_cache = _cidr_from_microsoft()
    return _microsoft_cache

AI_SERVICES = []

SINKHOLE_IPS = {"0.0.0.0", "127.0.0.1", "::1", "::"}

THEME = {
    "bg_window": "#0E1116",
    "surface_low": "#151921",
    "surface": "#1A1F29",
    "surface_high": "#222834",
    "surface_highest": "#2A3241",
    "outline": "#424B5E",
    "outline_subtle": "#272E3D",
    "text_primary": "#E9EDF5",
    "text_secondary": "#9BA5B8",
    "text_muted": "#677288",
    "primary": "#8AB4F8",
    "primary_hover": "#A8C7FA",
    "on_primary": "#072654",
    "primary_container": "#1D375E",
    "on_primary_container": "#D3E3FD",
    "smart_bg": "#113224",
    "smart_border": "#1F5C41",
    "smart_fg": "#7CEEA4",
    "direct_bg": "#152C3E",
    "direct_border": "#254E6E",
    "direct_fg": "#8AD1FF",
    "warn_bg": "#332610",
    "warn_border": "#61481D",
    "warn_fg": "#FFD479",
    "err_bg": "#3B171D",
    "err_border": "#6E2B35",
    "err_fg": "#FF9E99",
    "neutral_bg": "#202633",
    "neutral_border": "#2E3647",
    "neutral_fg": "#8792A8",
    "close_hover": "#C93B3B",
}

SVGS = {
    "logo": '<svg viewBox="0 0 24 24" fill="none"><path d="M12 2.5L4.5 5.8V11.4C4.5 16.4 7.7 21 12 22.4C16.3 21 19.5 16.4 19.5 11.4V5.8L12 2.5Z" stroke="{color}" stroke-width="1.8" stroke-linejoin="round"/><circle cx="12" cy="11.5" r="2.6" stroke="{color}" stroke-width="1.8"/></svg>',
    "minimize": '<svg viewBox="0 0 24 24" fill="none"><path d="M6.5 12H17.5" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/></svg>',
    "maximize": '<svg viewBox="0 0 24 24" fill="none"><rect x="6.5" y="6.5" width="11" height="11" rx="1.8" stroke="{color}" stroke-width="1.7"/></svg>',
    "restore": '<svg viewBox="0 0 24 24" fill="none"><rect x="5.5" y="8.5" width="9.5" height="9.5" rx="1.5" stroke="{color}" stroke-width="1.7"/><path d="M9 8.5V7C9 6.17 9.67 5.5 10.5 5.5H17C17.83 5.5 18.5 6.17 18.5 7V13.5C18.5 14.33 17.83 15 17 15H15" stroke="{color}" stroke-width="1.7"/></svg>',
    "close": '<svg viewBox="0 0 24 24" fill="none"><path d="M7.5 7.5L16.5 16.5M16.5 7.5L7.5 16.5" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/></svg>',
    "play": '<svg viewBox="0 0 24 24" fill="none"><path d="M8 5.8L18.2 12L8 18.2V5.8Z" fill="{color}" stroke="{color}" stroke-width="1.4" stroke-linejoin="round"/></svg>',
    "stop": '<svg viewBox="0 0 24 24" fill="none"><rect x="7" y="7" width="10" height="10" rx="1.8" fill="{color}"/></svg>',
    "copy": '<svg viewBox="0 0 24 24" fill="none"><rect x="9" y="9" width="10" height="10" rx="2" stroke="{color}" stroke-width="1.8"/><path d="M5 15V6.8C5 5.8 5.8 5 6.8 5H15" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/></svg>',
    "refresh": '<svg viewBox="0 0 24 24" fill="none"><path d="M19 8.2C17.4 5.7 14.9 4.2 12 4.2C7.7 4.2 4.2 7.7 4.2 12C4.2 16.3 7.7 19.8 12 19.8C15.6 19.8 18.7 17.4 19.6 14" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/><path d="M19.5 4.2V8.6H15.1" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "send": '<svg viewBox="0 0 64 64" fill="none"><circle cx="32" cy="32" r="27" stroke="{color}" stroke-width="2"/><circle cx="32" cy="32" r="18" stroke="{color}" stroke-width="4"/><circle cx="32" cy="32" r="8" fill="{color}"/></svg>',
    "filter": '<svg viewBox="0 0 24 24" fill="none"><path d="M4.5 6.5H19.5L14 13V18.5L10 16.5V13L4.5 6.5Z" stroke="{color}" stroke-width="1.8" stroke-linejoin="round"/></svg>',
    "details": '<svg viewBox="0 0 24 24" fill="none"><rect x="3.5" y="5" width="17" height="14" rx="2.5" stroke="{color}" stroke-width="1.8"/><path d="M9.5 5V19M14.5 5V19" stroke="{color}" stroke-width="1.6"/></svg>',
    "smart": '<svg viewBox="0 0 24 24" fill="none"><path d="M12 3.2L5 6.2V11.5C5 16 8 20 12 21.2C16 20 19 16 19 11.5V6.2L12 3.2Z" stroke="{color}" stroke-width="1.9" stroke-linejoin="round"/><path d="M9 12L11.2 14.2L15.5 9.8" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "check": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="{color}" stroke-width="1.8"/><path d="M8.5 12.2L10.8 14.5L15.8 9.5" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "warn": '<svg viewBox="0 0 24 24" fill="none"><path d="M12 4.2L3.8 18.8H20.2L12 4.2Z" stroke="{color}" stroke-width="1.8" stroke-linejoin="round"/><path d="M12 10V13.6" stroke="{color}" stroke-width="1.9" stroke-linecap="round"/><circle cx="12" cy="16.3" r="1" fill="{color}"/></svg>',
    "ban": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="{color}" stroke-width="1.8"/><path d="M6.5 6.5L17.5 17.5" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/></svg>',
    "clock": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="{color}" stroke-width="1.8"/><path d="M12 7.5V12L15 14" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "error": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="{color}" stroke-width="1.8"/><path d="M9.2 9.2L14.8 14.8M14.8 9.2L9.2 14.8" stroke="{color}" stroke-width="1.9" stroke-linecap="round"/></svg>',
    "pending": '<svg viewBox="0 0 24 24" fill="none"><circle cx="7" cy="12" r="1.5" fill="{color}"/><circle cx="12" cy="12" r="1.5" fill="{color}"/><circle cx="17" cy="12" r="1.5" fill="{color}"/></svg>',
    "spinner": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="7.5" stroke="{color}" stroke-width="2.3" stroke-linecap="round" stroke-dasharray="35 13"/></svg>',
    "info": '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="{color}" stroke-width="1.8"/><path d="M12 11V16" stroke="{color}" stroke-width="1.9" stroke-linecap="round"/><circle cx="12" cy="8" r="1" fill="{color}"/></svg>',
    "reset_policy": '<svg viewBox="0 0 24 24" fill="none"><path d="M8.6 4.3L12 2.8L19.2 5.9V11.3C19.2 13.0 18.7 14.6 17.8 15.9M4.8 7.5V11.3C4.8 16.0 7.9 20.1 12 21.4C13.5 20.9 14.8 20.0 16.0 18.8" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><path d="M4 4L20 20" stroke="{color}" stroke-width="1.8" stroke-linecap="round"/></svg>',
}

_SVG_CACHE: dict[tuple[str, int, str, float], QPixmap] = {}


def render_svg_pixmap(key: str, size: int, color: str, dpr: float = 2.0) -> QPixmap:
    """Renders a custom SVG icon string into a crisp high-DPI QPixmap."""
    cache_key = (key, size, color, dpr)
    cached = _SVG_CACHE.get(cache_key)
    if cached is not None:
        return cached
    raw_svg = SVGS.get(key, SVGS["info"]).replace("{color}", color)
    renderer = QSvgRenderer(QByteArray(raw_svg.encode("utf-8")))
    px_size = max(1, int(round(size * dpr)))
    pixmap = QPixmap(px_size, px_size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    _SVG_CACHE[cache_key] = pixmap
    return pixmap


def svg_icon(key: str, size: int, color: str) -> QIcon:
    """Creates a QIcon from an SVG definition."""
    return QIcon(render_svg_pixmap(key, size, color))
_SPINNER_CACHE: dict[tuple[int, str, int, float], QPixmap] = {}


def render_spinner_pixmap(size: int, color: str, angle: int, dpr: float = 2.0) -> QPixmap:
    """Renders a centered arc spinner frame for active loading animations."""
    norm_angle = angle % 360
    cache_key = (size, color, norm_angle, dpr)
    cached = _SPINNER_CACHE.get(cache_key)
    if cached is not None:
        return cached
    px_size = max(1, int(round(size * dpr)))
    out = QPixmap(px_size, px_size)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen_w = max(1.6, 1.6 * dpr)
    pen = QPen(QColor(color), pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    painter.setPen(pen)
    margin = pen_w / 2.0 + 2.5 * dpr
    rect = out.rect().toRectF().adjusted(margin, margin, -margin, -margin)
    painter.drawArc(rect, int(-norm_angle * 16), int(270 * 16))
    painter.end()
    out.setDevicePixelRatio(dpr)
    _SPINNER_CACHE[cache_key] = out
    return out


class SpinnerManager(QObject):
    """Drives a shared rotation angle for all active loading indicators."""
    tick = Signal(int)

    def __init__(self, parent: Optional[QObject] = None):
        super().__init__(parent)
        self._angle = 0
        self._subscribers = 0
        self._timer = QTimer(self)
        self._timer.setInterval(25)
        self._timer.timeout.connect(self._on_timeout)

    @property
    def angle(self) -> int:
        return self._angle

    def acquire(self) -> None:
        """Starts the shared animation timer when at least one spinner is active."""
        self._subscribers += 1
        if not self._timer.isActive():
            self._timer.start()

    def release(self) -> None:
        """Stops the shared animation timer when no spinners remain active."""
        self._subscribers = max(0, self._subscribers - 1)
        if self._subscribers == 0 and self._timer.isActive():
            self._timer.stop()

    def _on_timeout(self) -> None:
        self._angle = (self._angle + 10) % 360
        self.tick.emit(self._angle)


_SPINNER_MANAGER: Optional[SpinnerManager] = None


def get_spinner_manager() -> SpinnerManager:
    """Returns the singleton SpinnerManager instance."""
    global _SPINNER_MANAGER
    if _SPINNER_MANAGER is None:
        _SPINNER_MANAGER = SpinnerManager()
    return _SPINNER_MANAGER


@dataclass
class ProbeResult:
    """Stores the full diagnostic outcome of checking one AI service via one DoH server."""
    status: str
    code: str
    detail: str
    icon_key: str = "pending"
    tone: str = "neutral"
    resolved_ip: Optional[str] = None
    doh_ms: Optional[int] = None
    tls_ms: Optional[int] = None
    exit_country: Optional[str] = None
    is_proxied: bool = False
    ok: bool = False
    clean_ok: bool = False


def is_windows_admin() -> bool:
    """Checks whether the current process has administrator privileges on Windows."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(pending_doh_url: Optional[str] = None, clear_doh: bool = False) -> bool:
    """Restarts the current script with UAC elevation on Windows."""
    if sys.platform != "win32":
        return False
    try:
        script_path = str(Path(__file__).resolve())
        params = f'"{script_path}"'
        if clear_doh:
            params = f'{params} --clear-doh'
        elif pending_doh_url:
            params = f'{params} --apply-doh "{pending_doh_url}"'
        res = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, str(APP_DIR), 1
        )
        return int(res) > 32
    except Exception:
        return False


def get_active_chrome_doh_policy() -> Optional[str]:
    """Reads the currently active Chrome DoH policy mode or template from HKLM."""
    if sys.platform != "win32":
        return None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, CHROME_POLICY_PATH, 0, winreg.KEY_READ
        ) as key:
            mode, _ = winreg.QueryValueEx(key, "DnsOverHttpsMode")
            mode_low = str(mode).strip().lower()
            if mode_low == "off":
                return SYSTEM_DNS_KEY
            if mode_low != "secure":
                return None
            templates, _ = winreg.QueryValueEx(key, "DnsOverHttpsTemplates")
            val = str(templates).strip()
            return val or None
    except OSError:
        return None


def has_any_chrome_doh_policy() -> bool:
    """Checks whether any Chrome DoH policy value exists under HKLM."""
    if sys.platform != "win32":
        return False
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, CHROME_POLICY_PATH, 0, winreg.KEY_READ
        ) as key:
            for name in ("DnsOverHttpsMode", "DnsOverHttpsTemplates"):
                try:
                    winreg.QueryValueEx(key, name)
                    return True
                except FileNotFoundError:
                    pass
    except OSError:
        return False
    return False


def apply_chrome_doh_policy(doh_url: Optional[str]) -> tuple[bool, str]:
    """Applies or clears Google Chrome DoH policy keys under HKLM."""
    if sys.platform != "win32":
        return False, "Политика реестра Chrome поддерживается только в Windows"
    try:
        if doh_url is None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, CHROME_POLICY_PATH, 0, winreg.KEY_SET_VALUE
                ) as key:
                    for name in ("DnsOverHttpsMode", "DnsOverHttpsTemplates"):
                        try:
                            winreg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
            except FileNotFoundError:
                pass
            return True, "Политика DoH Chrome сброшена"

        if doh_url == SYSTEM_DNS_KEY:
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE, CHROME_POLICY_PATH, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
                try:
                    winreg.DeleteValue(key, "DnsOverHttpsTemplates")
                except FileNotFoundError:
                    pass
            return True, "Применено в Chrome: системный DNS (DoH отключён)"

        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, CHROME_POLICY_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "secure")
            winreg.SetValueEx(key, "DnsOverHttpsTemplates", 0, winreg.REG_SZ, doh_url)
        return True, f"Применено в Chrome: {urlparse(doh_url).netloc or doh_url}"
    except PermissionError:
        return False, "Нужны права администратора для записи в HKLM"
    except OSError as exc:
        return False, f"Ошибка реестра: {exc}"


def load_servers_from_disk() -> list[str]:
    """Loads unique DoH URLs strictly from dns.txt."""
    if not DNS_FILE.is_file():
        return []
    found: list[str] = []
    try:
        with open(DNS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                urls = re.findall(r"https?://[^\s,;\"'<>]+", line)
                for u in urls:
                    found.append(u.rstrip(".,;"))
    except OSError:
        return []
    return list(dict.fromkeys(found))


def reload_services_from_disk() -> list[dict]:
    """Loads service entries strictly from sites.txt."""
    parsed_services: list[dict] = []
    seen_names: set[str] = set()
    if SITES_FILE.exists():
        try:
            raw_lines = SITES_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            raw_lines = []
        google_cidrs = get_google_cidrs()
        cf_cidrs = get_cloudflare_cidrs()
        ms_cidrs = get_microsoft_cidrs()
        for raw in raw_lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 2 and parts[0] and parts[1]:
                svc_name = parts[0]
                svc_dom = parts[1]
                svc_path = parts[2] if len(parts) >= 3 and parts[2] else "/"
                key = svc_name.lower()
                if key not in seen_names:
                    seen_names.add(key)
                    parsed_services.append({
                        "name": svc_name,
                        "domain": svc_dom,
                        "path": svc_path,
                        "cf_trace": svc_dom in ("chatgpt.com", "claude.ai"),
                        "vendor_cidrs": google_cidrs if "google" in svc_dom or "gemini" in svc_dom else (ms_cidrs if "microsoft" in svc_dom or "bing" in svc_dom else cf_cidrs),
                        "blocked_countries": {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "CU", "SY", "VE", "AF", "SD"} if svc_dom in ("chatgpt.com", "claude.ai") else set(),
                        "geo_block_markers": ("unsupported_country", "not available in your country", "banned the country or region", "error 1009", "access denied"),
                        "ok_markers": ("unauthorized", "detail", "token", "session", "aistudio", "gemini", "copilot"),
                    })

    AI_SERVICES.clear()
    AI_SERVICES.extend(parsed_services)
    return AI_SERVICES


def is_valid_public_ip(ip_str: str) -> bool:
    """Returns True if ip_str is a publicly routable IP address and not a sinkhole."""
    if ip_str in SINKHOLE_IPS:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_link_local
        )
    except ValueError:
        return False


def _ip_in_cidrs(ip_str: str, cidrs: tuple) -> bool:
    """Checks whether an IPv4 address belongs to any network in cidrs.

    Returns True when cidrs is empty (vendor unknown): an empty list means the
    CIDR download failed, so we must not flag the IP as an SNI proxy.
    """
    if not cidrs:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in cidrs)
    except ValueError:
        return True


def _slash24(ip_str: str) -> str:
    """Returns the /24 prefix string for an IPv4 address."""
    try:
        return str(ipaddress.ip_network(f"{ip_str}/24", strict=False))
    except ValueError:
        return ip_str


def resolve_system_dns_with_timing(domain: str) -> tuple[list[str], int, Optional[str]]:
    """Resolves a domain via the OS system DNS and measures latency."""
    start_ts = time.perf_counter()
    try:
        infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
        latency = int((time.perf_counter() - start_ts) * 1000)
        valid_ips: list[str] = []
        sinkhole_seen: Optional[str] = None
        for info in infos:
            ip_val = info[4][0]
            if is_valid_public_ip(ip_val):
                if ip_val not in valid_ips:
                    valid_ips.append(ip_val)
            else:
                sinkhole_seen = ip_val
        if valid_ips:
            return valid_ips, latency, None
        if sinkhole_seen:
            return [], latency, f"Sinkhole ({sinkhole_seen})"
        return [], latency, "Empty DNS answer"
    except socket.gaierror:
        return [], int((time.perf_counter() - start_ts) * 1000), "DNS Error"
    except Exception:
        return [], int((time.perf_counter() - start_ts) * 1000), "DNS Error"


def resolve_doh_with_timing(
    doh_url: str,
    domain: str,
    timeout: float = 5.0,
) -> tuple[list[str], int, Optional[str]]:
    """Performs RFC 8484 DoH resolution (wireformat POST with base64url GET fallback)."""
    query = dns.message.make_query(domain, dns.rdatatype.A)
    wire = query.to_wire()
    session = requests.Session()
    session.trust_env = False

    start_ts = time.perf_counter()
    last_err = "No A record"

    def _extract_ips(msg: dns.message.Message) -> tuple[list[str], Optional[str]]:
        if msg.rcode() != 0:
            return [], f"DNS RCODE {msg.rcode()}"
        valid_ips: list[str] = []
        sinkhole_seen: Optional[str] = None
        for rrset in msg.answer:
            if rrset.rdtype == dns.rdatatype.A:
                for rdata in rrset:
                    ip_val = str(rdata.address)
                    if is_valid_public_ip(ip_val):
                        if ip_val not in valid_ips:
                            valid_ips.append(ip_val)
                    else:
                        sinkhole_seen = ip_val
        if valid_ips:
            return valid_ips, None
        if sinkhole_seen:
            return [], f"Sinkhole ({sinkhole_seen})"
        return [], "Empty DNS answer"

    try:
        resp = session.post(
            doh_url,
            data=wire,
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            },
            timeout=timeout,
        )
        if resp.status_code == 200 and resp.content:
            msg = dns.message.from_wire(resp.content)
            ips, err = _extract_ips(msg)
            latency = int((time.perf_counter() - start_ts) * 1000)
            if ips:
                session.close()
                return ips, latency, None
            last_err = err or last_err
    except requests.exceptions.Timeout:
        last_err = "DoH Timeout"
    except requests.exceptions.SSLError:
        last_err = "DoH SSL"
    except Exception:
        last_err = "DoH Error"

    try:
        b64_query = base64.urlsafe_b64encode(wire).decode("ascii").rstrip("=")
        sep = "&" if "?" in doh_url else "?"
        resp = session.get(
            f"{doh_url}{sep}dns={b64_query}",
            headers={"Accept": "application/dns-message"},
            timeout=timeout,
        )
        latency = int((time.perf_counter() - start_ts) * 1000)
        if resp.status_code != 200:
            return [], latency, f"HTTP {resp.status_code}"
        msg = dns.message.from_wire(resp.content)
        ips, err = _extract_ips(msg)
        if ips:
            return ips, latency, None
        return [], latency, err or last_err
    except requests.exceptions.Timeout:
        return [], int((time.perf_counter() - start_ts) * 1000), "DoH Timeout"
    except Exception:
        return [], int((time.perf_counter() - start_ts) * 1000), last_err
    finally:
        session.close()


def _decode_chunked_body(raw_body: bytes) -> bytes:
    """Decodes HTTP/1.1 Transfer-Encoding: chunked payload safely."""
    out = bytearray()
    pos = 0
    length = len(raw_body)
    while pos < length:
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = raw_body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return raw_body
        pos = crlf + 2
        if chunk_size == 0:
            break
        out.extend(raw_body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def _tls_sni_http_once(
    domain: str,
    target_ip: str,
    path: str,
    timeout: float = 6.5,
) -> tuple[int, dict[str, str], str, str, str, int]:
    """Executes a direct TLS SNI handshake to target_ip:443 with strict X.509 validation."""
    ctx = ssl.create_default_context()
    start_ts = time.perf_counter()
    raw_sock = socket.create_connection((target_ip, 443), timeout=timeout)
    try:
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=domain)
        try:
            tls_ms = int((time.perf_counter() - start_ts) * 1000)
            cert = tls_sock.getpeercert()
            subject_cn = ""
            for rdn in cert.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        subject_cn = v

            req_lines = [
                f"GET {path} HTTP/1.1",
                f"Host: {domain}",
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                "Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                "Accept-Language: en-US,en;q=0.9",
                "Accept-Encoding: identity",
                "Connection: close",
                "",
                "",
            ]
            tls_sock.sendall("\r\n".join(req_lines).encode("utf-8"))

            buf = bytearray()
            header_end = -1
            content_length: Optional[int] = None
            is_chunked = False

            while len(buf) < 98304:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if header_end == -1:
                    idx = buf.find(b"\r\n\r\n")
                    if idx != -1:
                        header_end = idx
                        hdr_text = bytes(buf[:idx]).decode("latin-1", errors="replace").lower()
                        for line in hdr_text.split("\r\n")[1:]:
                            if line.startswith("content-length:"):
                                val = line.split(":", 1)[1].strip()
                                if val.isdigit():
                                    content_length = int(val)
                            elif line.startswith("transfer-encoding:") and "chunked" in line:
                                is_chunked = True
                if header_end != -1:
                    body_len = len(buf) - (header_end + 4)
                    if content_length is not None and body_len >= content_length:
                        break
                    if is_chunked and buf.endswith(b"\r\n0\r\n\r\n"):
                        break

            raw_response = bytes(buf)
        finally:
            tls_sock.close()
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass

    header_bytes, _, body_bytes = raw_response.partition(b"\r\n\r\n")
    header_text = header_bytes.decode("latin-1", errors="replace")
    lines = header_text.split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if headers.get("transfer-encoding", "").lower().find("chunked") != -1:
        body_bytes = _decode_chunked_body(body_bytes)

    body_text = body_bytes.decode("utf-8", errors="replace")
    location = headers.get("location", "")
    return status_code, headers, location, body_text, subject_cn, tls_ms


def _probe_cf_trace(domain: str, target_ip: str) -> tuple[Optional[str], Optional[str]]:
    """Queries /cdn-cgi/trace via the resolved IP to determine exit country and colo."""
    try:
        code, _, _, body, _, _ = _tls_sni_http_once(domain, target_ip, "/cdn-cgi/trace", timeout=4.5)
        if code != 200:
            return None, None
        loc: Optional[str] = None
        colo: Optional[str] = None
        for line in body.splitlines():
            if line.startswith("loc="):
                val = line.split("=", 1)[1].strip().upper()
                if len(val) == 2 and val.isalpha():
                    loc = val
            elif line.startswith("colo="):
                colo = line.split("=", 1)[1].strip().upper()
        return loc, colo
    except Exception:
        return None, None


def verify_service_via_doh(
    doh_url: str,
    service: dict,
    baseline_ips: set[str],
    stop_event: Optional[threading.Event] = None,
) -> ProbeResult:
    """Verifies AI service accessibility over DoH or system DNS with TLS SNI, redirect, and geo-block checks."""
    if stop_event is not None and stop_event.is_set():
        return ProbeResult("Стоп", "CANCEL", "Проверка остановлена", "error", "neutral")

    domain = service["domain"]
    path = service["path"]
    is_system_dns = (doh_url == SYSTEM_DNS_KEY)

    if is_system_dns:
        ips, doh_ms, err = resolve_system_dns_with_timing(domain)
    else:
        ips, doh_ms, err = resolve_doh_with_timing(doh_url, domain)

    if stop_event is not None and stop_event.is_set():
        return ProbeResult("Стоп", "CANCEL", "Проверка остановлена", "error", "neutral")

    if not ips:
        dns_tag = "DNS" if is_system_dns else "DoH"
        return ProbeResult(
            status=err or "DNS",
            code="DNS_FAIL",
            detail=f"{domain}: {err or 'No A record'} ({dns_tag} {doh_ms} ms)",
            icon_key="error",
            tone="err",
            doh_ms=doh_ms,
            ok=False,
        )

    baseline_s24 = {_slash24(b) for b in baseline_ips}
    chosen_ip = ips[0]
    last_net_result: Optional[ProbeResult] = None
    status_code = 0
    headers: dict[str, str] = {}
    location = ""
    body = ""
    cert_cn = ""
    tls_ms = 0

    for candidate_ip in ips[:2]:
        if stop_event is not None and stop_event.is_set():
            return ProbeResult("Стоп", "CANCEL", "Проверка остановлена", "error", "neutral")
        chosen_ip = candidate_ip
        is_smart = (
            not is_system_dns
            and bool(baseline_ips)
            and candidate_ip not in baseline_ips
            and _slash24(candidate_ip) not in baseline_s24
            and not _ip_in_cidrs(candidate_ip, service["vendor_cidrs"])
        )
        try:
            status_code, headers, location, body, cert_cn, tls_ms = _tls_sni_http_once(
                domain=domain,
                target_ip=candidate_ip,
                path=path,
            )
            last_net_result = None
            break
        except ssl.SSLCertVerificationError as ssl_err:
            return ProbeResult(
                status="SSL",
                code="SSL_MITM",
                detail=f"IP {candidate_ip}: invalid TLS certificate for {domain} ({ssl_err.reason})",
                icon_key="error",
                tone="err",
                resolved_ip=candidate_ip,
                doh_ms=doh_ms,
                is_proxied=is_smart,
                ok=False,
            )
        except socket.timeout:
            last_net_result = ProbeResult(
                status="Таймаут",
                code="TIMEOUT",
                detail=f"IP {candidate_ip}: TCP/TLS timeout on port 443",
                icon_key="clock",
                tone="warn",
                resolved_ip=candidate_ip,
                doh_ms=doh_ms,
                is_proxied=is_smart,
                ok=False,
            )
        except ConnectionResetError:
            last_net_result = ProbeResult(
                status="RST",
                code="RST",
                detail=f"IP {candidate_ip}: connection reset (TCP RST / DPI)",
                icon_key="error",
                tone="err",
                resolved_ip=candidate_ip,
                doh_ms=doh_ms,
                is_proxied=is_smart,
                ok=False,
            )
        except Exception as exc:
            last_net_result = ProbeResult(
                status="Сеть",
                code="NET_ERR",
                detail=f"IP {candidate_ip}: {type(exc).__name__}: {exc}",
                icon_key="error",
                tone="err",
                resolved_ip=candidate_ip,
                doh_ms=doh_ms,
                is_proxied=is_smart,
                ok=False,
            )

    if last_net_result is not None:
        return last_net_result

    is_smart = (
        not is_system_dns
        and bool(baseline_ips)
        and chosen_ip not in baseline_ips
        and _slash24(chosen_ip) not in baseline_s24
        and not _ip_in_cidrs(chosen_ip, service["vendor_cidrs"])
    )

    auth_hosts = (
        "accounts.google.com",
        "consent.google.com",
        "myaccount.google.com",
        "login.live.com",
        "login.microsoftonline.com",
        "auth.openai.com",
    )

    redirect_chain: list[str] = []
    current_domain = domain
    current_path = path
    current_ip = chosen_ip
    hops = 0

    while status_code in (301, 302, 303, 307, 308) and location and hops < 5:
        if stop_event is not None and stop_event.is_set():
            return ProbeResult("Стоп", "CANCEL", "Проверка остановлена", "error", "neutral")
        loc_low = location.lower()
        redirect_chain.append(location)
        if any(
            m in loc_low
            for m in (
                "available_regions",
                "available-regions",
                "app-unavailable-in-region",
                "unsupported_country",
                "unsupported",
                "unavailable",
                "faq#locations",
                "cn.bing.com",
            )
        ):
            return ProbeResult(
                status="Гео",
                code="GEO_BLOCK",
                detail=f"IP {chosen_ip}: redirect to region block ({status_code} -> {location})",
                icon_key="ban",
                tone="err",
                resolved_ip=chosen_ip,
                doh_ms=doh_ms,
                tls_ms=tls_ms,
                is_proxied=is_smart,
                ok=False,
            )
        if any(h in loc_low for h in auth_hosts):
            break

        next_url = urljoin(f"https://{current_domain}{current_path}", location)
        parsed = urlparse(next_url)
        next_host = parsed.netloc.split(":")[0]
        next_path = parsed.path or "/"
        if parsed.query:
            next_path = f"{next_path}?{parsed.query}"

        if next_host and next_host != current_domain:
            if is_system_dns:
                next_ips, _, _ = resolve_system_dns_with_timing(next_host)
            else:
                next_ips, _, _ = resolve_doh_with_timing(doh_url, next_host, timeout=4.0)
            if not next_ips:
                break
            current_domain = next_host
            current_ip = next_ips[0]

        current_path = next_path
        try:
            status_code, headers, location, body, _, hop_ms = _tls_sni_http_once(
                domain=current_domain,
                target_ip=current_ip,
                path=current_path,
                timeout=5.5,
            )
            tls_ms = tls_ms or hop_ms
        except Exception:
            break
        hops += 1

    exit_country: Optional[str] = None
    colo: Optional[str] = None
    if service.get("cf_trace"):
        exit_country, colo = _probe_cf_trace(domain, chosen_ip)

    loc_low = location.lower()
    body_low = html.unescape(body[:35000]).lower()
    headers_str = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()

    if exit_country and exit_country in service["blocked_countries"]:
        return ProbeResult(
            status=exit_country,
            code="GEO_BLOCK",
            detail=f"IP {chosen_ip} | Exit {exit_country} ({colo or '?'}) is restricted for {service['name']} | DoH {doh_ms} ms",
            icon_key="ban",
            tone="err",
            resolved_ip=chosen_ip,
            doh_ms=doh_ms,
            tls_ms=tls_ms,
            exit_country=exit_country,
            is_proxied=is_smart,
            ok=False,
        )

    if status_code == 451:
        return ProbeResult(
            status="451",
            code="GEO_BLOCK",
            detail=f"IP {chosen_ip} | HTTP 451 Unavailable For Legal Reasons",
            icon_key="ban",
            tone="err",
            resolved_ip=chosen_ip,
            doh_ms=doh_ms,
            tls_ms=tls_ms,
            exit_country=exit_country,
            is_proxied=is_smart,
            ok=False,
        )

    for marker in service["geo_block_markers"]:
        if marker in body_low or marker in loc_low:
            return ProbeResult(
                status=exit_country or "Гео",
                code="GEO_BLOCK",
                detail=f"IP {chosen_ip} | Region block marker '{marker}' detected (HTTP {status_code})",
                icon_key="ban",
                tone="err",
                resolved_ip=chosen_ip,
                doh_ms=doh_ms,
                tls_ms=tls_ms,
                exit_country=exit_country,
                is_proxied=is_smart,
                ok=False,
            )

    tone_ok = "smart" if is_smart else "direct"
    icon_ok = "smart" if is_smart else "check"
    mode_tag = "SNI Proxy" if is_smart else "Direct"
    country_note = f" | Exit {exit_country} ({colo or '-'})" if exit_country else ""
    redirect_note = f" | Hop {' -> '.join(redirect_chain)}" if redirect_chain else ""

    if status_code in (200, 204, 301, 302, 303, 307, 308):
        if (
            status_code in (200, 204)
            or any(h in loc_low for h in auth_hosts)
            or current_domain == domain
        ):
            short_badge = exit_country if exit_country else f"{doh_ms} ms"
            return ProbeResult(
                status=short_badge,
                code="OK",
                detail=(
                    f"IP {chosen_ip} ({mode_tag}) | TLS CN={cert_cn or domain} | "
                    f"HTTP {status_code}{country_note} | DoH {doh_ms} ms, TLS {tls_ms} ms{redirect_note}"
                ),
                icon_key=icon_ok,
                tone=tone_ok,
                resolved_ip=chosen_ip,
                doh_ms=doh_ms,
                tls_ms=tls_ms,
                exit_country=exit_country,
                is_proxied=is_smart,
                ok=True,
                clean_ok=True,
            )

    if status_code in (401, 403):
        is_cf_challenge = (
            headers.get("cf-mitigated", "").lower() == "challenge"
            or "just a moment..." in body_low
            or "_cf_chl_opt" in body_low
        )
        if is_cf_challenge:
            short_badge = f"CF · {exit_country}" if exit_country else "CF"
            return ProbeResult(
                status=short_badge,
                code="CF_CHALLENGE",
                detail=(
                    f"IP {chosen_ip} ({mode_tag}) | TLS CN={cert_cn or domain} | HTTP {status_code} Cloudflare Challenge "
                    f"(not geo-blocked{country_note}) | DoH {doh_ms} ms"
                ),
                icon_key="warn",
                tone="warn",
                resolved_ip=chosen_ip,
                doh_ms=doh_ms,
                tls_ms=tls_ms,
                exit_country=exit_country,
                is_proxied=is_smart,
                ok=True,
                clean_ok=False,
            )

        is_valid_api_auth = (
            status_code == 401
            or any(m in body_low for m in service["ok_markers"])
            or ("cloudflare" in headers_str and "1009" not in body_low and "1020" not in body_low and "banned" not in body_low)
        )
        if is_valid_api_auth:
            short_badge = exit_country if exit_country else f"{doh_ms} ms"
            return ProbeResult(
                status=short_badge,
                code="OK_AUTH",
                detail=(
                    f"IP {chosen_ip} ({mode_tag}) | TLS CN={cert_cn or domain} | "
                    f"HTTP {status_code} API reachable without geo-block{country_note} | DoH {doh_ms} ms"
                ),
                icon_key=icon_ok,
                tone=tone_ok,
                resolved_ip=chosen_ip,
                doh_ms=doh_ms,
                tls_ms=tls_ms,
                exit_country=exit_country,
                is_proxied=is_smart,
                ok=True,
                clean_ok=True,
            )

        return ProbeResult(
            status="403",
            code="HTTP_403",
            detail=f"IP {chosen_ip} | HTTP 403 Denied without valid API/CF markers{country_note}",
            icon_key="ban",
            tone="err",
            resolved_ip=chosen_ip,
            doh_ms=doh_ms,
            tls_ms=tls_ms,
            exit_country=exit_country,
            is_proxied=is_smart,
            ok=False,
        )

    if status_code == 429:
        return ProbeResult(
            status="429",
            code="RATE_LIMIT",
            detail=f"IP {chosen_ip} ({mode_tag}) | Reachable, proxy IP rate-limited (HTTP 429){country_note}",
            icon_key="warn",
            tone="warn",
            resolved_ip=chosen_ip,
            doh_ms=doh_ms,
            tls_ms=tls_ms,
            exit_country=exit_country,
            is_proxied=is_smart,
            ok=True,
            clean_ok=False,
        )

    return ProbeResult(
        status=f"{status_code}",
        code="OTHER",
        detail=f"IP {chosen_ip} | Unexpected HTTP {status_code}{country_note}{redirect_note}",
        icon_key="warn",
        tone="warn",
        resolved_ip=chosen_ip,
        doh_ms=doh_ms,
        tls_ms=tls_ms,
        exit_country=exit_country,
        is_proxied=is_smart,
        ok=False,
    )


def get_system_baseline_ips() -> dict[str, set[str]]:
    """Resolves target AI domains via system DNS to establish a Smart Proxy baseline."""
    baseline: dict[str, set[str]] = {}
    for svc in AI_SERVICES:
        domain = svc["domain"]
        ips: set[str] = set()
        try:
            infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
            for info in infos:
                ips.add(info[4][0])
        except Exception:
            pass
        baseline[domain] = ips
    return baseline


class AuditSignals(QObject):
    """Qt signal bridge for thread-safe UI updates from background worker pools."""
    baseline_ready = Signal(dict, int)
    cell_updated = Signal(str, str, object, float, int)
    audit_finished = Signal(int)
    single_finished = Signal(str, int)


class SvgIconButton(QPushButton):
    """Compact icon-only button with crisp SVG glyph and clean hover/checked states."""

    def __init__(
        self,
        svg_key: str,
        tooltip: str = "",
        size: int = 32,
        icon_size: int = 16,
        icon_color: str = THEME["text_secondary"],
        hover_bg: str = THEME["surface_highest"],
        checkable: bool = False,
        one_way_check: bool = False,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self._svg_key = svg_key
        self._icon_size = icon_size
        self._icon_color = icon_color
        self._hover_color = THEME["text_primary"]
        self._hover_bg = hover_bg
        self._hovered = False
        self._spinning = False
        self._one_way_check = one_way_check
        self.setFixedSize(size, size)
        self.setCheckable(checkable)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if tooltip:
            self.setToolTip(tooltip)
        self.setStyleSheet(
            f"""
            QPushButton {{
                background-color: transparent;
                border: 1px solid transparent;
                border-radius: 9px;
            }}
            QPushButton:hover {{
                background-color: {self._hover_bg};
            }}
            QPushButton:pressed {{
                background-color: {THEME["outline_subtle"]};
            }}
            QPushButton:checked {{
                background-color: {THEME["primary_container"]};
                border-color: {THEME["primary"]};
            }}
            QPushButton:disabled {{
                background-color: transparent;
                border-color: transparent;
            }}
            """
        )
        if checkable:
            self.toggled.connect(self._sync_icon)
        self._sync_icon()

    def _apply_icon(self, pixmap: QPixmap) -> None:
        """Sets an icon that keeps its exact colors in normal, hover, and disabled states."""
        icon = QIcon()
        for mode in (QIcon.Mode.Normal, QIcon.Mode.Disabled, QIcon.Mode.Active, QIcon.Mode.Selected):
            icon.addPixmap(pixmap, mode, QIcon.State.Off)
        self.setIcon(icon)
        self.setIconSize(QSize(self._icon_size, self._icon_size))

    def _sync_icon(self) -> None:
        if self._spinning:
            self._apply_icon(
                render_spinner_pixmap(self._icon_size, THEME["primary"], get_spinner_manager().angle)
            )
            return
        if not self.isEnabled():
            color = THEME["text_muted"]
        elif self.isChecked():
            color = THEME["on_primary_container"]
        elif self._hovered:
            color = self._hover_color
        else:
            color = self._icon_color
        self._apply_icon(render_svg_pixmap(self._svg_key, self._icon_size, color))

    def changeEvent(self, event) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.EnabledChange:
            self._sync_icon()

    def _on_spin_tick(self, angle: int) -> None:
        if self._spinning:
            self._apply_icon(render_spinner_pixmap(self._icon_size, THEME["primary"], angle))

    def set_spinning(self, spinning: bool) -> None:
        """Toggles animated spinner icon state on the button."""
        if self._spinning == spinning:
            return
        self._spinning = spinning
        mgr = get_spinner_manager()
        if spinning:
            mgr.tick.connect(self._on_spin_tick)
            mgr.acquire()
            self._on_spin_tick(mgr.angle)
        else:
            try:
                mgr.tick.disconnect(self._on_spin_tick)
            except RuntimeError:
                pass
            mgr.release()
            self._sync_icon()

    def set_svg(self, svg_key: str, icon_color: Optional[str] = None) -> None:
        """Updates the SVG glyph and optional color."""
        self._svg_key = svg_key
        if icon_color is not None:
            self._icon_color = icon_color
        self._sync_icon()

    def enterEvent(self, event) -> None:
        self._hovered = True
        self._sync_icon()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._hovered = False
        self._sync_icon()
        super().leaveEvent(event)

    def nextCheckState(self) -> None:
        if self._one_way_check:
            return
        super().nextCheckState()

    def mousePressEvent(self, event) -> None:
        if self._one_way_check and self.isChecked() and event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if self._one_way_check and self.isChecked() and event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if self._one_way_check and self.isChecked() and event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            return
        super().mouseDoubleClickEvent(event)

    def keyPressEvent(self, event) -> None:
        if self._one_way_check and self.isChecked() and event.key() in (
            Qt.Key.Key_Space,
            Qt.Key.Key_Return,
            Qt.Key.Key_Enter,
        ):
            event.accept()
            return
        super().keyPressEvent(event)


class ServiceStatusChip(QFrame):
    """Material 3 Tonal Assist Chip with 8dp radius and clean state presentation."""
    clicked = Signal(str, str)
    hovered = Signal(str, str)

    def __init__(self, server_url: str, service_name: str, compact: bool = False, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.server_url = server_url
        self.service_name = service_name
        self._compact = compact
        self._loading = False
        self._loading_color = THEME["primary"]
        self.result: Optional[ProbeResult] = None
        self.setFixedHeight(32)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 0, 10, 0)
        layout.setSpacing(6)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(15, 15)
        self.icon_lbl.setStyleSheet("background: transparent; border: none;")
        self.icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        self.text_lbl = QLabel("")
        self.text_lbl.setFont(QFont("Segoe UI", 8, QFont.Weight.DemiBold))
        self.text_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        layout.addStretch(1)
        layout.addWidget(self.icon_lbl)
        layout.addWidget(self.text_lbl)
        layout.addStretch(1)
        if not compact:
            self.setToolTip(service_name)

        self.apply_tone("neutral", "pending", "")

    def _set_loading_state(self, active: bool, color: str = THEME["primary"]) -> None:
        if self._loading == active and self._loading_color == color:
            return
        mgr = get_spinner_manager()
        if active and not self._loading:
            self._loading = True
            self._loading_color = color
            mgr.tick.connect(self._on_spin_tick)
            mgr.acquire()
            self._on_spin_tick(mgr.angle)
        elif active and self._loading:
            self._loading_color = color
            self._on_spin_tick(mgr.angle)
        elif not active and self._loading:
            self._loading = False
            try:
                mgr.tick.disconnect(self._on_spin_tick)
            except RuntimeError:
                pass
            mgr.release()

    def _on_spin_tick(self, angle: int) -> None:
        if self._loading:
            self.icon_lbl.setPixmap(render_spinner_pixmap(15, self._loading_color, angle))

    def apply_tone(self, tone: str, icon_key: str, text: str) -> None:
        """Updates Material 3 tonal container, SVG glyph, and label."""
        is_pending = (tone == "neutral" and icon_key == "pending" and not text)
        is_spinning = (icon_key == "spinner")
        fg = THEME.get(f"{tone}_fg", THEME["neutral_fg"])

        if is_spinning:
            bg = THEME["primary_container"] if not text else THEME.get(f"{tone}_bg", THEME["primary_container"])
            spin_fg = THEME["primary"] if not text else fg
            self.setStyleSheet(
                f"""
                ServiceStatusChip {{
                    background-color: {bg};
                    border: none;
                    border-radius: 8px;
                }}
                """
            )
            self._set_loading_state(True, spin_fg)
            self.icon_lbl.setVisible(True)
            self.text_lbl.setStyleSheet(f"color: {spin_fg}; background: transparent; border: none;")
            self.text_lbl.setText(text)
            self.text_lbl.setVisible(bool(text))
        elif is_pending:
            self._set_loading_state(False)
            bg = "transparent" if self._compact else THEME["surface_high"]
            self.setStyleSheet(
                f"""
                ServiceStatusChip {{
                    background-color: {bg};
                    border: none;
                    border-radius: 8px;
                }}
                """
            )
            self.icon_lbl.setPixmap(render_svg_pixmap("pending", 14, THEME["text_muted"]))
            self.icon_lbl.setVisible(True)
            self.text_lbl.setVisible(False)
        else:
            self._set_loading_state(False)
            bg = THEME.get(f"{tone}_bg", THEME["neutral_bg"])
            self.setStyleSheet(
                f"""
                ServiceStatusChip {{
                    background-color: {bg};
                    border: none;
                    border-radius: 8px;
                }}
                """
            )
            if icon_key:
                self.icon_lbl.setPixmap(render_svg_pixmap(icon_key, 15, fg))
                self.icon_lbl.setVisible(True)
            else:
                self.icon_lbl.clear()
                self.icon_lbl.setVisible(False)
            self.text_lbl.setStyleSheet(f"color: {fg}; background: transparent; border: none;")
            self.text_lbl.setText(text)
            self.text_lbl.setVisible(bool(text))

        if self._compact:
            self.adjustSize()

    def set_result(self, res: ProbeResult) -> None:
        """Applies a ProbeResult to this chip."""
        self.result = res
        if res.clean_ok:
            ms_text = f"{res.doh_ms} ms" if res.doh_ms is not None else res.status
            self.apply_tone(res.tone, "", ms_text)
        else:
            self.apply_tone(res.tone, res.icon_key, "")
        self.setToolTip(f"{self.service_name} [{res.status}]: {res.detail}")

    def enterEvent(self, event) -> None:
        self.hovered.emit(self.server_url, self.service_name)
        super().enterEvent(event)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.server_url, self.service_name)
        super().mousePressEvent(event)


class ServerRowCard(QFrame):
    """Flat Material 3 dark surface row card supporting compact and expanded views."""
    selected = Signal(str)
    copy_requested = Signal(str)
    retest_requested = Signal(str)
    cell_clicked = Signal(str, str)
    cell_hovered = Signal(str, str)
    summary_changed = Signal()

    def __init__(self, server_url: str, expanded: bool = False, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.server_url = server_url
        self._applied = False
        self._expanded = expanded
        self._checking = False
        self._hover_level = 0.0
        self.chips: dict[str, ServiceStatusChip] = {}

        self._hover_anim = QPropertyAnimation(self, b"hoverLevel", self)
        self._hover_anim.setDuration(140)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        self.setFixedHeight(56)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        root = QHBoxLayout(self)
        root.setContentsMargins(14, 8, 10, 8)
        root.setSpacing(10)

        self.left_box = QWidget()
        self.left_box.setStyleSheet("background: transparent;")
        left_layout = QVBoxLayout(self.left_box)
        left_layout.setContentsMargins(0, 0, 4, 0)
        left_layout.setSpacing(2)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(8)

        self.dot_lbl = QLabel()
        self.dot_lbl.setFixedSize(8, 8)
        self.dot_lbl.setStyleSheet(
            f"background-color: {THEME['text_muted']}; border-radius: 4px;"
        )

        if server_url == SYSTEM_DNS_KEY:
            host_text = "Системный DNS"
            host_tip = "Обычный системный DNS (без DoH)"
        else:
            parsed = urlparse(server_url)
            host_text = parsed.netloc or server_url
            host_tip = server_url

        self.host_lbl = QLabel(host_text)
        self.host_lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
        self.host_lbl.setStyleSheet(f"color: {THEME['text_primary']}; background: transparent;")
        self.host_lbl.setToolTip(host_tip)

        top_row.addWidget(self.dot_lbl)
        top_row.addWidget(self.host_lbl, 1)

        self.sub_lbl = QLabel("—")
        self.sub_lbl.setFont(QFont("Segoe UI", 8))
        self.sub_lbl.setStyleSheet(f"color: {THEME['text_muted']}; background: transparent;")

        left_layout.addLayout(top_row)
        left_layout.addWidget(self.sub_lbl)

        root.addWidget(self.left_box, 2)

        self.compact_badge = ServiceStatusChip(server_url, "Summary", compact=True, parent=self)
        self.compact_badge.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        self.compact_badge.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        root.addWidget(self.compact_badge)

        for svc in AI_SERVICES:
            svc_name = svc["name"]
            chip = ServiceStatusChip(server_url, svc_name, self)
            chip.setMinimumWidth(0)
            chip.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            chip.clicked.connect(self.cell_clicked.emit)
            chip.hovered.connect(self.cell_hovered.emit)
            self.chips[svc_name] = chip
            root.addWidget(chip, 1)

        self.actions_box = QWidget()
        self.actions_box.setFixedWidth(72)
        self.actions_box.setStyleSheet("background: transparent;")
        act_layout = QHBoxLayout(self.actions_box)
        act_layout.setContentsMargins(4, 0, 0, 0)
        act_layout.setSpacing(4)

        self.btn_retest = SvgIconButton("send", "Отправить запрос", size=32, icon_size=17)
        self.btn_retest.clicked.connect(lambda: self.retest_requested.emit(self.server_url))

        self.btn_copy = SvgIconButton("copy", "Копировать DoH URL", size=32, icon_size=17)
        self.btn_copy.clicked.connect(lambda: self.copy_requested.emit(self.server_url))
        if server_url == SYSTEM_DNS_KEY:
            sp = self.btn_copy.sizePolicy()
            sp.setRetainSizeWhenHidden(True)
            self.btn_copy.setSizePolicy(sp)
            self.btn_copy.setVisible(False)

        act_layout.addWidget(self.btn_retest)
        act_layout.addWidget(self.btn_copy)
        root.addWidget(self.actions_box)

        self.set_expanded(expanded)

    @Property(float)
    def hoverLevel(self) -> float:
        return self._hover_level

    @hoverLevel.setter
    def hoverLevel(self, val: float) -> None:
        self._hover_level = val
        self.update()

    def set_expanded(self, expanded: bool) -> None:
        """Toggles between compact summary view and expanded per-service view."""
        self._expanded = expanded
        self.compact_badge.setVisible(not expanded)
        self.sub_lbl.setVisible(expanded)
        # The fixed name column only makes sense while service chips actually
        # fill the rest of the row. Without chips (sites.txt missing) the layout
        # has nothing to stretch, so the whole row would be centred and the
        # action buttons would drift into the middle of the card.
        if expanded and self.chips:
            self.left_box.setMinimumWidth(165)
            self.left_box.setMaximumWidth(210)
        else:
            self.left_box.setMinimumWidth(160)
            self.left_box.setMaximumWidth(16777215)
        for chip in self.chips.values():
            chip.setVisible(expanded)

    def badge_natural_width(self) -> int:
        """Returns the intrinsic width the compact summary badge content needs."""
        layout = self.compact_badge.layout()
        if layout is None:
            return self.compact_badge.sizeHint().width()
        return layout.sizeHint().width()

    def set_applied(self, applied: bool) -> None:
        """Highlights this card as the currently active DNS in Chrome."""
        self._applied = applied
        fg = THEME["on_primary_container"] if applied else THEME["text_primary"]
        self.host_lbl.setStyleSheet(f"color: {fg}; background: transparent;")
        if applied:
            self.setToolTip("Текущий DNS в Chrome")
        elif self.server_url == SYSTEM_DNS_KEY:
            self.setToolTip("Нажмите, чтобы выбрать системный DNS")
        else:
            self.setToolTip(f"Нажмите, чтобы применить в Chrome: {self.server_url}")
        self.update()

    def set_checking(self, active: bool) -> None:
        """Marks this row card as actively probing and animates its indicators."""
        self._checking = active
        self.btn_retest.setEnabled(not active)
        if active:
            self.sub_lbl.setText(f"0/{len(AI_SERVICES)} · 0 ок")
            self.sub_lbl.setStyleSheet(f"color: {THEME['primary']}; background: transparent;")
            self.dot_lbl.setStyleSheet(f"background-color: {THEME['primary']}; border-radius: 4px;")
            self.compact_badge.apply_tone("direct", "spinner", f"0/{len(AI_SERVICES)}")
            for chip in self.chips.values():
                chip.apply_tone("direct", "spinner", "")
                chip.setToolTip(f"{chip.service_name}: проверка...")
            self.summary_changed.emit()

    def resume_checking(self, results: dict[str, ProbeResult]) -> None:
        """Resumes probing only the services not yet completed in results."""
        if not results:
            self.set_checking(True)
            return
        self._checking = True
        self.btn_retest.setEnabled(False)
        for svc_name, chip in self.chips.items():
            if svc_name not in results:
                chip.apply_tone("direct", "spinner", "")
                chip.setToolTip(f"{svc_name}: проверка...")
        self.update_summary(results)

    def reset_pending(self) -> None:
        """Resets card indicators to pending state."""
        self._checking = False
        self.btn_retest.set_spinning(False)
        self.btn_retest.setEnabled(True)
        self.sub_lbl.setText("—")
        self.sub_lbl.setStyleSheet(f"color: {THEME['text_muted']}; background: transparent;")
        self.dot_lbl.setStyleSheet(f"background-color: {THEME['text_muted']}; border-radius: 4px;")
        self.compact_badge.apply_tone("neutral", "pending", "")
        for chip in self.chips.values():
            chip.apply_tone("neutral", "pending", "")
            chip.setToolTip(chip.service_name)
        self.summary_changed.emit()

    def stop_checking(self, results: dict[str, ProbeResult]) -> None:
        """Immediately halts all spinning indicators on this card when a check is stopped."""
        self._checking = False
        self.btn_retest.set_spinning(False)
        self.btn_retest.setEnabled(True)
        for svc_name, chip in self.chips.items():
            if svc_name not in results:
                chip.apply_tone("neutral", "pending", "")
                chip.setToolTip(svc_name)
        if not results:
            self.reset_pending()
        else:
            self.update_summary(results, stopped=True)

    def update_summary(self, results: dict[str, ProbeResult], stopped: bool = False) -> None:
        """Refreshes host metrics, compact badge, and indicator dot."""
        vals = list(results.values())
        total_svcs = len(AI_SERVICES)
        in_progress = (len(vals) < total_svcs) and not stopped
        ok_cnt = sum(1 for r in vals if r.ok)
        smart_cnt = sum(1 for r in vals if r.ok and r.is_proxied)
        latencies = [r.doh_ms for r in vals if r.doh_ms is not None]
        avg_ms = f"{int(sum(latencies) / len(latencies))} ms" if latencies else "—"
        countries = sorted({r.exit_country for r in vals if r.ok and r.exit_country})
        country_str = f" · {'/'.join(countries[:2])}" if countries else ""

        if in_progress:
            self.sub_lbl.setText(f"{len(vals)}/{total_svcs} · {ok_cnt} ок")
            compact_text = f"{len(vals)}/{total_svcs} · {ok_cnt} ок"
            if smart_cnt > 0:
                dot_color = THEME["smart_fg"]
                sub_color = THEME["smart_fg"]
                self.compact_badge.apply_tone("smart", "spinner", compact_text)
            elif ok_cnt > 0:
                dot_color = THEME["direct_fg"]
                sub_color = THEME["direct_fg"]
                self.compact_badge.apply_tone("direct", "spinner", compact_text)
            else:
                dot_color = THEME["primary"]
                sub_color = THEME["primary"]
                self.compact_badge.apply_tone("direct", "spinner", compact_text)
        else:
            self._checking = False
            self.btn_retest.set_spinning(False)
            self.btn_retest.setEnabled(True)
            partial_stop = stopped and len(vals) < total_svcs
            if partial_stop:
                self.sub_lbl.setText(f"{len(vals)}/{total_svcs} · {ok_cnt} ок")
                compact_text = f"{len(vals)}/{total_svcs} · {ok_cnt} ок{country_str}"
                err_text = f"0/{len(vals)}"
            else:
                self.sub_lbl.setText(f"{ok_cnt}/{total_svcs} · {avg_ms}")
                compact_text = f"{ok_cnt}/{total_svcs} · {avg_ms}{country_str}"
                err_text = f"0/{total_svcs}"

            if smart_cnt > 0:
                dot_color = THEME["smart_fg"]
                sub_color = THEME["smart_fg"]
                self.compact_badge.apply_tone("smart", "smart", compact_text)
            elif ok_cnt > 0:
                dot_color = THEME["direct_fg"]
                sub_color = THEME["direct_fg"]
                self.compact_badge.apply_tone("direct", "check", compact_text)
            else:
                dot_color = THEME["err_fg"]
                sub_color = THEME["text_muted"]
                self.compact_badge.apply_tone("err", "error", err_text)

        self.dot_lbl.setStyleSheet(f"background-color: {dot_color}; border-radius: 4px;")
        self.sub_lbl.setStyleSheet(f"color: {sub_color}; background: transparent;")
        self.summary_changed.emit()

    def enterEvent(self, event) -> None:
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_level)
        self._hover_anim.setEndValue(1.0)
        self._hover_anim.start()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_level)
        self._hover_anim.setEndValue(0.0)
        self._hover_anim.start()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.selected.emit(self.server_url)
        super().mousePressEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect().adjusted(1, 1, -1, -1)

        path = QPainterPath()
        path.addRoundedRect(rect, 11, 11)

        if self._applied:
            base_c = QColor(THEME["primary_container"])
            if self._hover_level > 0.01:
                hover_c = QColor("#244370")
                r = int(base_c.red() + (hover_c.red() - base_c.red()) * self._hover_level)
                g = int(base_c.green() + (hover_c.green() - base_c.green()) * self._hover_level)
                b = int(base_c.blue() + (hover_c.blue() - base_c.blue()) * self._hover_level)
                base_c = QColor(r, g, b)
            border_color = QColor(THEME["primary"])
            border_width = 1.5
        else:
            base_c = QColor(THEME["surface"])
            if self._hover_level > 0.01:
                hover_c = QColor(THEME["surface_high"])
                r = int(base_c.red() + (hover_c.red() - base_c.red()) * self._hover_level)
                g = int(base_c.green() + (hover_c.green() - base_c.green()) * self._hover_level)
                b = int(base_c.blue() + (hover_c.blue() - base_c.blue()) * self._hover_level)
                base_c = QColor(r, g, b)
            if self._hover_level > 0.01:
                c1 = QColor(THEME["outline_subtle"])
                c2 = QColor(THEME["outline"])
                t = self._hover_level
                border_color = QColor(
                    int(c1.red() + (c2.red() - c1.red()) * t),
                    int(c1.green() + (c2.green() - c1.green()) * t),
                    int(c1.blue() + (c2.blue() - c1.blue()) * t),
                )
            else:
                border_color = QColor(THEME["outline_subtle"])
            border_width = 1.0

        painter.fillPath(path, base_c)
        painter.setPen(QPen(border_color, border_width))
        painter.drawRoundedRect(rect, 11, 11)


class CustomTopBar(QFrame):
    """Minimal Telegram Desktop-inspired frameless window bar with custom SVG controls."""

    def __init__(self, window: QWidget):
        super().__init__(window)
        self._win = window
        self._drag_origin = None
        self.setFixedHeight(38)
        self.setStyleSheet(
            f"""
            CustomTopBar {{
                background-color: {THEME["surface_low"]};
                border-bottom: 1px solid {THEME["outline_subtle"]};
            }}
            """
        )

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 0, 6, 0)
        layout.setSpacing(8)

        self.status_lbl = QLabel("")
        self.status_lbl.setFont(QFont("Segoe UI", 8))
        self.status_lbl.setStyleSheet(f"color: {THEME['text_muted']}; background: transparent;")

        self.btn_min = SvgIconButton("minimize", "Свернуть", size=30, icon_size=14)
        self.btn_max = SvgIconButton("maximize", "Развернуть", size=30, icon_size=13)
        self.btn_close = SvgIconButton(
            "close",
            "Закрыть",
            size=30,
            icon_size=14,
            hover_bg=THEME["close_hover"],
        )

        self.btn_min.clicked.connect(self._win.showMinimized)
        self.btn_max.clicked.connect(self._toggle_maximize)
        self.btn_close.clicked.connect(self._win.close)

        layout.addWidget(self.status_lbl)
        layout.addStretch(1)
        layout.addWidget(self.btn_min)
        layout.addWidget(self.btn_max)
        layout.addWidget(self.btn_close)

    def _toggle_maximize(self) -> None:
        if self._win.isMaximized():
            self._win.showNormal()
        else:
            self._win.showMaximized()
        self.sync_maximize_icon()

    def sync_maximize_icon(self) -> None:
        """Synchronizes maximize/restore SVG glyph with window state."""
        if self._win.isMaximized():
            self.btn_max.set_svg("restore")
            self.btn_max.setToolTip("Восстановить")
        else:
            self.btn_max.set_svg("maximize")
            self.btn_max.setToolTip("Развернуть")

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            child = self.childAt(event.position().toPoint())
            if not isinstance(child, QPushButton):
                self._drag_origin = event.globalPosition().toPoint()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_origin is not None and (event.buttons() & Qt.MouseButton.LeftButton):
            pos = event.globalPosition().toPoint()
            if (pos - self._drag_origin).manhattanLength() >= 4:
                self._drag_origin = None
                handle = self._win.windowHandle()
                if handle is not None:
                    handle.startSystemMove()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        self._drag_origin = None
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            child = self.childAt(event.position().toPoint())
            if not isinstance(child, QPushButton):
                self._toggle_maximize()
        super().mouseDoubleClickEvent(event)


class SmoothProgressLine(QWidget):
    """Thin Material 3 animated horizontal progress indicator."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setFixedHeight(3)
        self._fraction = 0.0
        self._anim = QPropertyAnimation(self, b"fraction", self)
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    @Property(float)
    def fraction(self) -> float:
        return self._fraction

    @fraction.setter
    def fraction(self, val: float) -> None:
        self._fraction = max(0.0, min(1.0, val))
        self.update()

    def set_progress(self, val: float, instant: bool = False) -> None:
        """Animates the progress bar to the target fraction."""
        target = max(0.0, min(1.0, val))
        if instant:
            self._anim.stop()
            self.fraction = target
            return
        self._anim.stop()
        self._anim.setStartValue(self._fraction)
        self._anim.setEndValue(target)
        self._anim.start()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor(THEME["bg_window"]))
        if self._fraction > 0.0:
            w = int(self.width() * self._fraction)
            if w > 0:
                painter.fillRect(0, 0, w, self.height(), QColor(THEME["primary"]))


class PillButton(QPushButton):
    """Material 3 rounded action button with optional custom SVG icon."""

    def __init__(
        self,
        text: str,
        svg_key: Optional[str] = None,
        variant: str = "tonal",
        parent: Optional[QWidget] = None,
    ):
        super().__init__(text, parent)
        self._svg_key = svg_key
        self._variant = variant
        self.setFixedHeight(36)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI", 9, QFont.Weight.DemiBold))
        self.apply_variant(variant)

    def apply_variant(self, variant: str) -> None:
        """Switches visual style between primary, smart, danger, tonal, and outlined."""
        self._variant = variant
        if variant == "primary":
            bg, hover, fg, border = THEME["primary"], THEME["primary_hover"], THEME["on_primary"], THEME["primary"]
        elif variant == "smart":
            bg, hover, fg, border = THEME["smart_bg"], "#174531", THEME["smart_fg"], THEME["smart_border"]
        elif variant == "danger":
            bg, hover, fg, border = THEME["err_bg"], "#4E2028", THEME["err_fg"], THEME["err_border"]
        elif variant == "outlined":
            bg, hover, fg, border = THEME["surface"], THEME["surface_high"], THEME["text_primary"], THEME["outline_subtle"]
        else:
            bg, hover, fg, border = THEME["surface_high"], THEME["surface_highest"], THEME["text_primary"], THEME["outline_subtle"]

        self._fg_color = fg
        self.setStyleSheet(
            f"""
            QPushButton {{
                background-color: {bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 18px;
                padding: 0px 14px;
            }}
            QPushButton:hover {{
                background-color: {hover};
            }}
            QPushButton:disabled {{
                background-color: {THEME["surface_high"]};
                color: {THEME["text_muted"]};
                border-color: {THEME["outline_subtle"]};
            }}
            """
        )
        if self._svg_key:
            self.setIcon(svg_icon(self._svg_key, 15, fg))
            self.setIconSize(QSize(15, 15))

    def set_svg(self, svg_key: str) -> None:
        """Updates button SVG glyph using current variant foreground color."""
        self._svg_key = svg_key
        self.setIcon(svg_icon(svg_key, 15, getattr(self, "_fg_color", THEME["text_primary"])))
        self.setIconSize(QSize(15, 15))


class DNSCheckerWindow(QWidget):
    """Streamlined Material 3 dark DoH AI checker reading strictly from dns.txt."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("DNS Checker")
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowSystemMenuHint
            | Qt.WindowType.WindowMinMaxButtonsHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.resize(940, 660)
        self.setMinimumSize(520, 360)
        self._resizing = False
        self._resize_edges = Qt.Edge(0)
        self._resize_start_pos = None
        self._resize_start_geom = None
        self._edge_cursor_active = False
        self._resize_timer = QTimer(self)
        self._resize_timer.setInterval(12)
        self._resize_timer.timeout.connect(self._on_resize_tick)
        self._badge_width = 0
        self._badge_sync_timer = QTimer(self)
        self._badge_sync_timer.setSingleShot(True)
        self._badge_sync_timer.setInterval(0)
        self._badge_sync_timer.timeout.connect(self._sync_badge_widths)
        self.setStyleSheet(f"background-color: {THEME['bg_window']}; color: {THEME['text_primary']};")
        QApplication.instance().installEventFilter(self)

        self._apply_win11_corners()

        self.is_running = False
        self.expanded_mode = False
        self._audit_run_id = 0
        self.stop_event = threading.Event()
        self.signals = AuditSignals()
        self.signals.baseline_ready.connect(self._on_baseline_ready)
        self.signals.cell_updated.connect(self._on_cell_updated)
        self.signals.audit_finished.connect(self._on_audit_finished)
        self.signals.single_finished.connect(self._on_single_finished)

        self.baseline_ips: dict[str, set[str]] = {}
        self.server_order: list[str] = []
        self.base_server_order: list[str] = []
        self.server_results: dict[str, dict[str, ProbeResult]] = {}
        self.row_cards: dict[str, ServerRowCard] = {}
        self.selected_server: Optional[str] = None

        reload_services_from_disk()
        self._build_ui()
        self.reload_servers()

    def _apply_win11_corners(self) -> None:
        if sys.platform != "win32":
            return
        try:
            hwnd = int(self.winId())
            pref = ctypes.c_int(2)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 33, ctypes.byref(pref), ctypes.sizeof(pref)
            )
        except Exception:
            pass

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.top_bar = CustomTopBar(self)
        outer.addWidget(self.top_bar)

        self.progress_line = SmoothProgressLine(self)
        outer.addWidget(self.progress_line)

        main = QWidget()
        main_layout = QVBoxLayout(main)
        main_layout.setContentsMargins(16, 12, 16, 12)
        main_layout.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)

        self.btn_run = PillButton("Проверить", "play", "primary")
        self.btn_run.clicked.connect(self.toggle_check)

        self.btn_filter_working = QPushButton("Только рабочие")
        self.btn_filter_working.setCheckable(True)
        self.btn_filter_working.setFixedHeight(36)
        self.btn_filter_working.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_filter_working.setFont(QFont("Segoe UI", 8, QFont.Weight.DemiBold))
        self.btn_filter_working.setIcon(svg_icon("filter", 14, THEME["text_secondary"]))
        self.btn_filter_working.setIconSize(QSize(14, 14))
        self.btn_filter_working.setStyleSheet(
            f"""
            QPushButton {{
                background-color: {THEME["surface"]};
                color: {THEME["text_secondary"]};
                border: 1px solid {THEME["outline_subtle"]};
                border-radius: 18px;
                padding: 0px 14px;
            }}
            QPushButton:hover {{
                background-color: {THEME["surface_high"]};
                color: {THEME["text_primary"]};
            }}
            QPushButton:checked {{
                background-color: {THEME["primary_container"]};
                color: {THEME["on_primary_container"]};
                border-color: {THEME["primary"]};
            }}
            """
        )
        self.btn_filter_working.clicked.connect(self._on_filter_toggled)

        self.btn_reset_policy = SvgIconButton(
            "reset_policy",
            "Сбросить политику DoH Chrome",
            size=36,
            icon_size=18,
            checkable=True,
            one_way_check=True,
        )
        self.btn_reset_policy.clicked.connect(self._reset_chrome_policy)

        self.btn_expand = SvgIconButton(
            "details", "Расширенный режим (показать сервисы)", size=36, icon_size=18, checkable=True
        )
        self.btn_expand.toggled.connect(self._toggle_expanded_mode)

        self.btn_reload = SvgIconButton("refresh", "Обновить списки", size=36, icon_size=17)
        self.btn_reload.clicked.connect(self._on_reload_clicked)

        bar.addWidget(self.btn_run)
        bar.addWidget(self.btn_filter_working)
        bar.addStretch(1)
        bar.addWidget(self.btn_reset_policy)
        bar.addWidget(self.btn_expand)
        bar.addWidget(self.btn_reload)
        main_layout.addLayout(bar)

        self.list_wrap = QWidget()
        self.list_wrap.setStyleSheet("background: transparent;")
        list_layout = QVBoxLayout(self.list_wrap)
        list_layout.setContentsMargins(0, 0, 0, 0)
        list_layout.setSpacing(0)

        self.pinned_box = QWidget()
        self.pinned_box.setStyleSheet("background: transparent;")
        self.pinned_layout = QVBoxLayout(self.pinned_box)
        self.pinned_layout.setContentsMargins(0, 0, 11, 0)
        self.pinned_layout.setSpacing(0)

        self.system_divider = QWidget(self.pinned_box)
        self.system_divider.setFixedHeight(14)
        self.system_divider.setStyleSheet("background: transparent;")
        div_layout = QHBoxLayout(self.system_divider)
        div_layout.setContentsMargins(4, 6, 4, 6)
        div_layout.setSpacing(0)
        div_line = QFrame()
        div_line.setFixedHeight(2)
        div_line.setStyleSheet(f"background-color: {THEME['neutral_border']}; border: none; border-radius: 1px;")
        div_layout.addWidget(div_line)
        self.system_divider.hide()

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setStyleSheet(
            f"""
            QScrollArea {{
                background: transparent;
                border: none;
            }}
            QScrollBar:vertical {{
                background: {THEME["bg_window"]};
                width: 7px;
                margin: 2px;
                border-radius: 3px;
            }}
            QScrollBar::handle:vertical {{
                background: {THEME["surface_highest"]};
                min-height: 24px;
                border-radius: 3px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: {THEME["outline"]};
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0px;
            }}
            """
        )

        self.cards_container = QWidget()
        self.cards_container.setStyleSheet("background: transparent;")
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(0, 0, 4, 0)
        self.cards_layout.setSpacing(6)
        self.cards_layout.addStretch(1)

        self.scroll.setWidget(self.cards_container)
        list_layout.addWidget(self.pinned_box)
        list_layout.addWidget(self.scroll, 1)
        main_layout.addWidget(self.list_wrap, 1)

        outer.addWidget(main, 1)

    def _cancel_pending_checks(self) -> None:
        """Cancels all in-flight retests so late results never land on a freshly rebuilt list."""
        self.stop_event.set()
        self._audit_run_id += 1
        self.stop_event = threading.Event()

    def _on_reload_clicked(self) -> None:
        if self.is_running:
            return
        self.reload_servers()

    def reload_servers(self) -> None:
        """Reloads services from sites.txt and DoH server cards from dns.txt."""
        self._cancel_pending_checks()
        reload_services_from_disk()
        servers = load_servers_from_disk()
        self._sync_expand_button()
        self._build_empty_cards(servers)
        self.progress_line.set_progress(0.0, instant=True)
        self._sync_run_button()
        dns_part = f"dns.txt {len(servers)}" if DNS_FILE.is_file() else "dns.txt не найден"
        sites_part = f"sites.txt {len(AI_SERVICES)}" if SITES_FILE.is_file() else "sites.txt не найден"
        self.top_bar.status_lbl.setText(f"{dns_part} · {sites_part}")

    def _sync_pinned_margin(self) -> None:
        sb = self.scroll.verticalScrollBar()
        sb_w = sb.width() if sb.isVisible() else 0
        self.pinned_layout.setContentsMargins(0, 0, 4 + sb_w, 0)

    def _schedule_badge_sync(self) -> None:
        """Coalesces per-row badge updates into a single width recalculation."""
        self._badge_sync_timer.start()

    def _sync_badge_widths(self) -> None:
        """Equalizes all compact summary badges to the widest island, keeping content centered."""
        cards = list(self.row_cards.values())
        if not cards:
            return
        target = max(card.badge_natural_width() for card in cards)
        if target == self._badge_width:
            return
        self._badge_width = target
        for card in cards:
            card.compact_badge.setMinimumWidth(target)

    def _build_empty_cards(self, servers: list[str]) -> None:
        self.pinned_layout.removeWidget(self.system_divider)
        for card in self.row_cards.values():
            self.pinned_layout.removeWidget(card)
            self.cards_layout.removeWidget(card)
            card.deleteLater()
        self.row_cards.clear()
        self._badge_width = 0

        all_targets = [SYSTEM_DNS_KEY, *servers]
        self.server_order = list(all_targets)
        self.base_server_order = list(all_targets)
        self.server_results = {srv: {} for srv in all_targets}

        active_policy = get_active_chrome_doh_policy()
        self.pinned_box.setVisible(True)

        for srv in all_targets:
            card = ServerRowCard(srv, expanded=self.expanded_mode)
            card.set_applied(active_policy == srv)
            card.selected.connect(self._apply_chrome_policy)
            card.copy_requested.connect(self._copy_server_url)
            card.retest_requested.connect(self._retest_single_server)
            card.cell_clicked.connect(self._on_cell_clicked)
            card.cell_hovered.connect(self._on_cell_hovered)
            card.summary_changed.connect(self._schedule_badge_sync)
            self.row_cards[srv] = card
            if srv == SYSTEM_DNS_KEY:
                self.pinned_layout.addWidget(card)
                self.pinned_layout.addWidget(self.system_divider)
            else:
                self.cards_layout.insertWidget(self.cards_layout.count() - 2, card)
        # Toggle the divider only after it lives in the pinned layout: showing a
        # parentless widget would flash it on screen as a stray top-level window.
        self.system_divider.setVisible(bool(servers))
        self._sync_reset_policy_button()
        QTimer.singleShot(0, self._sync_pinned_margin)
        QTimer.singleShot(0, self._sync_badge_widths)

    def _toggle_expanded_mode(self, checked: bool) -> None:
        self.expanded_mode = checked
        if checked and self.width() < 1040 and not self.isMaximized():
            target = 1120
            screen = self.screen()
            if screen is not None:
                target = min(target, screen.availableGeometry().width())
            self.resize(target, self.height())
        for card in self.row_cards.values():
            card.set_expanded(checked)

    def _remaining_audit_tasks(self) -> list[tuple[str, dict]]:
        return [
            (srv, svc)
            for srv in self.server_order
            for svc in AI_SERVICES
            if svc["name"] not in self.server_results.get(srv, {})
        ]

    def _sync_expand_button(self) -> None:
        """Keeps the expanded view toggle usable even when sites.txt is missing."""
        self.btn_expand.setEnabled(True)
        self.btn_expand.setToolTip("Расширенный режим (показать сервисы)")

    def _sync_run_button(self) -> None:
        if self.is_running:
            self.btn_run.setText("Стоп")
            self.btn_run.set_svg("stop")
            self.btn_run.apply_variant("danger")
            self.btn_run.setEnabled(True)
            return

        has_done = any(bool(self.server_results.get(s)) for s in self.server_order)
        has_left = bool(self._remaining_audit_tasks())
        self.btn_run.setText("Продолжить" if (has_done and has_left) else "Проверить")
        self.btn_run.set_svg("play")
        self.btn_run.apply_variant("primary")
        self.btn_run.setEnabled(True)

    def toggle_check(self) -> None:
        """Starts, resumes, or immediately stops a full DoH AI availability audit."""
        if self.is_running:
            self.stop_event.set()
            self._audit_run_id += 1
            self._stop_audit_immediately()
            return

        remaining = self._remaining_audit_tasks()
        has_done = any(bool(self.server_results.get(s)) for s in self.server_order)

        if has_done and remaining and AI_SERVICES:
            self.is_running = True
            self._audit_run_id += 1
            run_id = self._audit_run_id
            run_stop = threading.Event()
            self.stop_event = run_stop

            for srv, card in self.row_cards.items():
                res_map = self.server_results.get(srv, {})
                if len(res_map) < len(AI_SERVICES):
                    card.resume_checking(res_map)

            total_count = len(self.server_order) * len(AI_SERVICES)
            done_count = total_count - len(remaining)
            self.progress_line.set_progress(done_count / max(1, total_count), instant=True)
            self._sync_run_button()
            self._update_global_metrics()

            threading.Thread(
                target=self._run_audit_worker,
                args=(remaining, total_count, done_count, run_id, run_stop),
                daemon=True,
            ).start()
            return

        servers = load_servers_from_disk()
        reload_services_from_disk()
        if not AI_SERVICES:
            self.reload_servers()
            return

        self.is_running = True
        self._audit_run_id += 1
        run_id = self._audit_run_id
        run_stop = threading.Event()
        self.stop_event = run_stop
        self.selected_server = None
        self.baseline_ips = {}
        self._build_empty_cards(servers)
        for card in self.row_cards.values():
            card.set_checking(True)

        remaining = self._remaining_audit_tasks()
        total_count = len(self.server_order) * len(AI_SERVICES)
        self.progress_line.set_progress(0.03, instant=True)
        self._sync_run_button()
        self._update_global_metrics()

        threading.Thread(
            target=self._run_audit_worker,
            args=(remaining, total_count, 0, run_id, run_stop),
            daemon=True,
        ).start()

    def _stop_audit_immediately(self) -> None:
        """Stops all spinners and restores UI controls immediately on user cancel."""
        self.is_running = False
        for srv, card in self.row_cards.items():
            card.stop_checking(self.server_results.get(srv, {}))
        self._sync_run_button()
        total_count = len(self.server_order) * len(AI_SERVICES)
        done_count = sum(len(self.server_results.get(s, {})) for s in self.server_order)
        self.progress_line.set_progress(done_count / max(1, total_count) if done_count else 0.0)
        self._update_global_metrics()
        self._apply_filters_and_sort(sort=False)
        if not any(self.server_results.values()):
            self.top_bar.status_lbl.setText("Остановлено")

    def _run_audit_worker(
        self,
        tasks: list[tuple[str, dict]],
        total: int,
        initial_done: int,
        run_id: int,
        stop_event: threading.Event,
    ) -> None:
        baseline = self.baseline_ips or get_system_baseline_ips()
        if stop_event.is_set():
            return
        self.signals.baseline_ready.emit(baseline, run_id)

        completed = initial_done
        lock = threading.Lock()

        def task(srv: str, svc: dict) -> tuple[str, str, ProbeResult]:
            if stop_event.is_set():
                return srv, svc["name"], ProbeResult("Стоп", "CANCEL", "Проверка остановлена", "error", "neutral")
            res = verify_service_via_doh(srv, svc, baseline.get(svc["domain"], set()), stop_event=stop_event)
            return srv, svc["name"], res

        pool = ThreadPoolExecutor(max_workers=12)
        try:
            futures = []
            for srv, svc in tasks:
                if stop_event.is_set():
                    break
                futures.append(pool.submit(task, srv, svc))

            for fut in as_completed(futures):
                if stop_event.is_set():
                    break
                srv, svc_name, res = fut.result()
                if stop_event.is_set() or res.code == "CANCEL":
                    break
                with lock:
                    completed += 1
                    frac = completed / max(1, total)
                self.signals.cell_updated.emit(srv, svc_name, res, frac, run_id)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        if not stop_event.is_set():
            self.signals.audit_finished.emit(run_id)

    def _retest_single_server(self, srv: str) -> None:
        if self.is_running or not AI_SERVICES:
            return
        card = self.row_cards.get(srv)
        if not card or card._checking:
            return
        run_id = self._audit_run_id
        run_stop = self.stop_event
        self.server_results[srv] = {}
        card.set_checking(True)
        self.progress_line.set_progress(0.08, instant=True)

        def worker() -> None:
            baseline = self.baseline_ips or get_system_baseline_ips()
            self.baseline_ips = baseline
            pool = ThreadPoolExecutor(max_workers=max(1, len(AI_SERVICES)))
            try:
                futs = [
                    pool.submit(
                        lambda s: (
                            s["name"],
                            verify_service_via_doh(
                                srv, s, baseline.get(s["domain"], set()), stop_event=run_stop
                            ),
                        ),
                        svc,
                    )
                    for svc in AI_SERVICES
                ]
                for idx, f in enumerate(as_completed(futs), start=1):
                    if run_stop.is_set():
                        break
                    svc_name, res = f.result()
                    if run_stop.is_set() or res.code == "CANCEL":
                        break
                    self.signals.cell_updated.emit(
                        srv, svc_name, res, idx / max(1, len(AI_SERVICES)), run_id
                    )
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
            if not run_stop.is_set():
                self.signals.single_finished.emit(srv, run_id)

        threading.Thread(target=worker, daemon=True).start()

    def _on_baseline_ready(self, baseline: dict, run_id: int) -> None:
        if run_id != self._audit_run_id or not self.is_running:
            return
        self.baseline_ips = baseline
        self._update_global_metrics()

    def _on_cell_updated(self, srv: str, svc_name: str, res: ProbeResult, progress: float, run_id: int) -> None:
        if run_id != self._audit_run_id:
            return
        self.progress_line.set_progress(progress)
        self.server_results.setdefault(srv, {})[svc_name] = res

        card = self.row_cards.get(srv)
        if card and svc_name in card.chips:
            card.chips[svc_name].set_result(res)
            card.update_summary(self.server_results[srv])

        self._update_global_metrics()

    def _on_single_finished(self, srv: str, run_id: int) -> None:
        if run_id != self._audit_run_id:
            return
        card = self.row_cards.get(srv)
        if card and card._checking:
            card.update_summary(self.server_results.get(srv, {}))
        self.progress_line.set_progress(1.0)
        self._sync_run_button()
        self._update_global_metrics()
        self._apply_filters_and_sort(sort=False)

    def _on_audit_finished(self, run_id: int) -> None:
        if run_id != self._audit_run_id:
            return
        self.is_running = False
        for srv, card in self.row_cards.items():
            if card._checking:
                res_map = self.server_results.get(srv, {})
                if res_map:
                    card.update_summary(res_map)
                else:
                    card.reset_pending()
                card.btn_retest.set_spinning(False)
                card.btn_retest.setEnabled(True)
                card._checking = False

        self._sync_run_button()
        self.progress_line.set_progress(1.0)
        self._update_global_metrics()
        self._apply_filters_and_sort(sort=False)

    def _server_score(self, srv: str) -> tuple[int, int, int, int]:
        res_map = self.server_results.get(srv, {})
        smart_cnt = sum(1 for r in res_map.values() if r.ok and r.is_proxied)
        clean_cnt = sum(1 for r in res_map.values() if r.clean_ok)
        ok_cnt = sum(1 for r in res_map.values() if r.ok)
        latencies = [r.doh_ms for r in res_map.values() if r.doh_ms is not None]
        avg_lat = int(sum(latencies) / len(latencies)) if latencies else 99999
        return (smart_cnt, clean_cnt, ok_cnt, -avg_lat)

    def _update_global_metrics(self) -> None:
        total_srv = len(self.server_order)
        working_srv = sum(
            1
            for s in self.server_order
            if any(r.ok and r.is_proxied for r in self.server_results.get(s, {}).values())
        )
        self.top_bar.status_lbl.setText(f"{working_srv} / {total_srv}")

    def _on_filter_toggled(self, *_args) -> None:
        """Sorts the list while the "Только рабочие" filter is on; restores dns.txt order when off."""
        self._apply_filters_and_sort(self.btn_filter_working.isChecked())

    def _apply_filters_and_sort(self, sort: bool = True) -> None:
        """Applies the "Только рабочие" filter and, optionally, reorders DoH cards.

        sort=True — фильтр + сортировка по качеству/скорости (кнопка «Только рабочие»).
        sort=False — фильтр без сортировки и возврат списка к исходному порядку dns.txt,
        чтобы проверка и снятие фильтра не сдвигали карточки с их мест.
        """
        only_working = self.btn_filter_working.isChecked()
        sys_card = self.row_cards.get(SYSTEM_DNS_KEY)
        if sys_card is not None:
            sys_card.setVisible(True)

        if sort:
            doh_servers = [s for s in self.server_order if s != SYSTEM_DNS_KEY]
            has_any_results = any(bool(self.server_results.get(s)) for s in doh_servers)
            if has_any_results:
                orig_idx = {s: idx for idx, s in enumerate(doh_servers)}
                ordered_doh = sorted(
                    doh_servers,
                    key=lambda s: (
                        1 if self.server_results.get(s) else 0,
                        *self._server_score(s),
                        -orig_idx[s],
                    ),
                    reverse=True,
                )
            else:
                ordered_doh = doh_servers
        else:
            initial_doh = [
                s for s in self.base_server_order if s != SYSTEM_DNS_KEY and s in self.row_cards
            ]
            current_doh = [s for s in self.server_order if s != SYSTEM_DNS_KEY]
            ordered_doh = initial_doh + [s for s in current_doh if s not in initial_doh]

        any_doh_visible = False
        for srv in ordered_doh:
            card = self.row_cards.get(srv)
            if card is None:
                continue
            if only_working:
                has_green = any(r.ok and r.is_proxied for r in self.server_results.get(srv, {}).values())
                card.setVisible(has_green)
                if has_green:
                    any_doh_visible = True
            else:
                card.setVisible(True)
                any_doh_visible = True

        for srv in ordered_doh:
            card = self.row_cards.get(srv)
            if card is not None:
                self.cards_layout.removeWidget(card)

        insert_pos = 0

        for srv in ordered_doh:
            card = self.row_cards.get(srv)
            if card is None:
                continue
            self.cards_layout.insertWidget(insert_pos, card)
            insert_pos += 1

        self.server_order = ([SYSTEM_DNS_KEY] if sys_card is not None else []) + ordered_doh

        self.system_divider.setVisible(sys_card is not None and any_doh_visible)
        QTimer.singleShot(0, self._sync_pinned_margin)

    def _sync_reset_policy_button(self) -> None:
        is_reset = not has_any_chrome_doh_policy()
        self.btn_reset_policy.setChecked(is_reset)
        self.btn_reset_policy.setCursor(
            Qt.CursorShape.ArrowCursor if is_reset else Qt.CursorShape.PointingHandCursor
        )
        self.btn_reset_policy.setToolTip(
            "Политика DoH Chrome сброшена" if is_reset else "Сбросить политику DoH Chrome"
        )

    def _sync_applied_cards(self, active_url: Optional[str]) -> None:
        for srv, card in self.row_cards.items():
            card.set_applied(active_url == srv)
        self._sync_reset_policy_button()

    def _apply_chrome_policy(self, srv: str) -> None:
        if get_active_chrome_doh_policy() == srv:
            self._sync_applied_cards(srv)
            return
        ok, _ = apply_chrome_doh_policy(srv)
        if not ok and not is_windows_admin():
            if relaunch_as_admin(pending_doh_url=srv):
                QApplication.quit()
                return
        self._sync_applied_cards(get_active_chrome_doh_policy())

    def _reset_chrome_policy(self) -> None:
        if not has_any_chrome_doh_policy():
            self._sync_applied_cards(None)
            return
        ok, _ = apply_chrome_doh_policy(None)
        if not ok and not is_windows_admin():
            if relaunch_as_admin(clear_doh=True):
                QApplication.quit()
                return
        self._sync_applied_cards(get_active_chrome_doh_policy())

    def _copy_server_url(self, srv: str) -> None:
        if srv != SYSTEM_DNS_KEY:
            QApplication.clipboard().setText(srv)

    def _on_cell_clicked(self, srv: str, svc_name: str) -> None:
        pass

    def _on_cell_hovered(self, srv: str, svc_name: str) -> None:
        pass

    def changeEvent(self, event) -> None:
        if hasattr(self, "top_bar"):
            self.top_bar.sync_maximize_icon()
        if hasattr(self, "_edge_cursor_active") and event.type() in (
            QEvent.Type.ActivationChange,
            QEvent.Type.WindowStateChange,
        ):
            QTimer.singleShot(0, self._refresh_edge_cursor)
        super().changeEvent(event)

    def leaveEvent(self, event) -> None:
        if not self._resizing:
            self._apply_edge_cursor(None)
        super().leaveEvent(event)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        QTimer.singleShot(0, self._sync_pinned_margin)

    def _edges_at_global(self, global_pos) -> Qt.Edge:
        if self.isMaximized():
            return Qt.Edge(0)
        local = self.mapFromGlobal(global_pos)
        x, y = local.x(), local.y()
        w, h = self.width(), self.height()
        m = 9
        if x < -m or x > w + m or y < -m or y > h + m:
            return Qt.Edge(0)
        edges = Qt.Edge(0)
        if x <= m:
            edges |= Qt.Edge.LeftEdge
        elif x >= w - m:
            edges |= Qt.Edge.RightEdge
        if y <= m:
            edges |= Qt.Edge.TopEdge
        elif y >= h - m:
            edges |= Qt.Edge.BottomEdge
        return edges

    def _cursor_for_edges(self, edges: Qt.Edge):
        if edges in (Qt.Edge.LeftEdge | Qt.Edge.TopEdge, Qt.Edge.RightEdge | Qt.Edge.BottomEdge):
            return Qt.CursorShape.SizeFDiagCursor
        if edges in (Qt.Edge.RightEdge | Qt.Edge.TopEdge, Qt.Edge.LeftEdge | Qt.Edge.BottomEdge):
            return Qt.CursorShape.SizeBDiagCursor
        if edges in (Qt.Edge.LeftEdge, Qt.Edge.RightEdge):
            return Qt.CursorShape.SizeHorCursor
        if edges in (Qt.Edge.TopEdge, Qt.Edge.BottomEdge):
            return Qt.CursorShape.SizeVerCursor
        return None

    def _on_resize_tick(self) -> None:
        if not self._resizing or self._resize_start_geom is None or self._resize_start_pos is None:
            self._resize_timer.stop()
            return
        if not (QApplication.mouseButtons() & Qt.MouseButton.LeftButton):
            self._stop_resizing()
            return
        from PySide6.QtGui import QCursor
        gpos = QCursor.pos()
        dx = gpos.x() - self._resize_start_pos.x()
        dy = gpos.y() - self._resize_start_pos.y()
        geom = self._resize_start_geom.adjusted(0, 0, 0, 0)
        min_w, min_h = self.minimumWidth(), self.minimumHeight()
        if self._resize_edges & Qt.Edge.LeftEdge:
            geom.setLeft(min(geom.right() - min_w + 1, geom.left() + dx))
        if self._resize_edges & Qt.Edge.RightEdge:
            geom.setRight(max(geom.left() + min_w - 1, geom.right() + dx))
        if self._resize_edges & Qt.Edge.TopEdge:
            geom.setTop(min(geom.bottom() - min_h + 1, geom.top() + dy))
        if self._resize_edges & Qt.Edge.BottomEdge:
            geom.setBottom(max(geom.top() + min_h - 1, geom.bottom() + dy))
        self.setGeometry(geom)

    def _apply_edge_cursor(self, cur) -> None:
        """Applies or clears the frame-resize override cursor owned by this window."""
        if cur is None:
            if self._edge_cursor_active:
                if QApplication.overrideCursor() is not None:
                    QApplication.restoreOverrideCursor()
                self._edge_cursor_active = False
            return
        active_override = QApplication.overrideCursor()
        if self._edge_cursor_active and active_override is not None:
            if active_override.shape() != cur:
                QApplication.changeOverrideCursor(cur)
            return
        QApplication.setOverrideCursor(cur)
        self._edge_cursor_active = True

    def _refresh_edge_cursor(self) -> None:
        """Re-evaluates the resize cursor (and aborts a stale drag) after focus changes."""
        if not self.isVisible() or not self.isActiveWindow():
            if self._resizing:
                self._stop_resizing()
            else:
                self._apply_edge_cursor(None)
            return
        if self._resizing:
            return
        from PySide6.QtGui import QCursor
        edges = self._edges_at_global(QCursor.pos())
        self._apply_edge_cursor(self._cursor_for_edges(edges))

    def _stop_resizing(self) -> None:
        self._resizing = False
        self._resize_edges = Qt.Edge(0)
        self._resize_timer.stop()
        self._apply_edge_cursor(None)
        QTimer.singleShot(0, self._refresh_edge_cursor)

    def eventFilter(self, obj, event) -> bool:
        if not self.isVisible():
            return super().eventFilter(obj, event)
        etype = event.type()
        if etype in (QEvent.Type.WindowDeactivate, QEvent.Type.ApplicationDeactivate):
            if self._resizing:
                self._stop_resizing()
            self._apply_edge_cursor(None)
        elif etype == QEvent.Type.MouseMove:
            if self._resizing:
                self._on_resize_tick()
                return True
            if self.isActiveWindow():
                edges = self._edges_at_global(event.globalPosition().toPoint())
                self._apply_edge_cursor(self._cursor_for_edges(edges))
            else:
                self._apply_edge_cursor(None)
        elif etype == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton:
            if self.isActiveWindow():
                gpos = event.globalPosition().toPoint()
                edges = self._edges_at_global(gpos)
                if edges != Qt.Edge(0):
                    self._resizing = True
                    self._resize_edges = edges
                    self._resize_start_pos = gpos
                    self._resize_start_geom = self.geometry()
                    self._apply_edge_cursor(self._cursor_for_edges(edges))
                    self._resize_timer.start()
                    return True
        elif etype == QEvent.Type.MouseButtonRelease and self._resizing:
            self._stop_resizing()
            return True
        return super().eventFilter(obj, event)


def main() -> None:
    """Application entry point."""
    if sys.platform == "win32" and not is_windows_admin():
        pending_doh = None
        clear_doh = "--clear-doh" in sys.argv
        if "--apply-doh" in sys.argv:
            idx = sys.argv.index("--apply-doh")
            if idx + 1 < len(sys.argv):
                pending_doh = sys.argv[idx + 1]
        if relaunch_as_admin(pending_doh_url=pending_doh, clear_doh=clear_doh):
            return

    if "--clear-doh" in sys.argv:
        apply_chrome_doh_policy(None)
    elif "--apply-doh" in sys.argv:
        idx = sys.argv.index("--apply-doh")
        if idx + 1 < len(sys.argv):
            apply_chrome_doh_policy(sys.argv[idx + 1])

    app = QApplication(sys.argv)
    app.setApplicationName("DNS Checker")
    app.setApplicationDisplayName("DNS Checker")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 9))
    window = DNSCheckerWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
