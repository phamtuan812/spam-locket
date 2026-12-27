"""Centralized configuration, ANSI terminal styling, console I/O helpers, and session stats."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, fields
import json
import logging
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
from typing import Any, ClassVar, Iterable, Iterator, Mapping, Optional, Union
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_PROXY_SOURCES",
    "PRINT_LOCK",
    "SessionStats",
    "ToolConfig",
    "configure_ssl_warnings",
    "safe_console_utf8",
    "sfprint",
    "xColor",
]

DEFAULT_PROXY_SOURCES: tuple[str, ...] = (
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=https&timeout=20000&country=all&ssl=all&anonymity=all",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/refs/heads/master/http.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/refs/heads/master/https.txt",
)

PRINT_LOCK = threading.RLock()

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")

_XCOLOR_PALETTE: dict[str, str] = {
    "YELLOW": "\033[38;2;255;223;15m",
    "GREEN": "\033[38;2;0;209;35m",
    "RED": "\033[38;2;255;0;0m",
    "BLUE": "\033[38;2;0;132;255m",
    "PURPLE": "\033[38;2;170;0;255m",
    "PINK": "\033[38;2;255;0;170m",
    "MAGENTA": "\033[38;2;255;0;255m",
    "ORANGE": "\033[38;2;255;132;0m",
    "CYAN": "\033[38;2;0;255;255m",
    "PASTEL_YELLOW": "\033[38;2;255;255;153m",
    "PASTEL_GREEN": "\033[38;2;153;255;153m",
    "PASTEL_BLUE": "\033[38;2;153;204;255m",
    "PASTEL_PINK": "\033[38;2;255;153;204m",
    "PASTEL_PURPLE": "\033[38;2;204;153;255m",
    "DARK_RED": "\033[38;2;139;0;0m",
    "DARK_GREEN": "\033[38;2;0;100;0m",
    "DARK_BLUE": "\033[38;2;0;0;139m",
    "DARK_PURPLE": "\033[38;2;75;0;130m",
    "GOLD": "\033[38;2;255;215;0m",
    "SILVER": "\033[38;2;192;192;192m",
    "BRONZE": "\033[38;2;205;127;50m",
    "NEON_GREEN": "\033[38;2;57;255;20m",
    "NEON_PINK": "\033[38;2;255;20;147m",
    "NEON_BLUE": "\033[38;2;31;81;255m",
    "WHITE": "\033[38;2;255;255;255m",
    "BRIGHT": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}


class _DualMethod:
    """Descriptor binding a method to an instance when called on one, else the owner class."""

    def __init__(self, func: Any) -> None:
        self._func = func

    def __get__(self, instance: Any, owner: Any = None) -> Any:
        target = instance if instance is not None else owner
        return lambda *args, **kwargs: self._func(target, *args, **kwargs)


class xColor:
    """24-bit ANSI terminal color palette preserving legacy styling with optional no_color mode."""

    YELLOW: str = _XCOLOR_PALETTE["YELLOW"]
    GREEN: str = _XCOLOR_PALETTE["GREEN"]
    RED: str = _XCOLOR_PALETTE["RED"]
    BLUE: str = _XCOLOR_PALETTE["BLUE"]
    PURPLE: str = _XCOLOR_PALETTE["PURPLE"]
    PINK: str = _XCOLOR_PALETTE["PINK"]
    MAGENTA: str = _XCOLOR_PALETTE["MAGENTA"]
    ORANGE: str = _XCOLOR_PALETTE["ORANGE"]
    CYAN: str = _XCOLOR_PALETTE["CYAN"]
    PASTEL_YELLOW: str = _XCOLOR_PALETTE["PASTEL_YELLOW"]
    PASTEL_GREEN: str = _XCOLOR_PALETTE["PASTEL_GREEN"]
    PASTEL_BLUE: str = _XCOLOR_PALETTE["PASTEL_BLUE"]
    PASTEL_PINK: str = _XCOLOR_PALETTE["PASTEL_PINK"]
    PASTEL_PURPLE: str = _XCOLOR_PALETTE["PASTEL_PURPLE"]
    DARK_RED: str = _XCOLOR_PALETTE["DARK_RED"]
    DARK_GREEN: str = _XCOLOR_PALETTE["DARK_GREEN"]
    DARK_BLUE: str = _XCOLOR_PALETTE["DARK_BLUE"]
    DARK_PURPLE: str = _XCOLOR_PALETTE["DARK_PURPLE"]
    GOLD: str = _XCOLOR_PALETTE["GOLD"]
    SILVER: str = _XCOLOR_PALETTE["SILVER"]
    BRONZE: str = _XCOLOR_PALETTE["BRONZE"]
    NEON_GREEN: str = _XCOLOR_PALETTE["NEON_GREEN"]
    NEON_PINK: str = _XCOLOR_PALETTE["NEON_PINK"]
    NEON_BLUE: str = _XCOLOR_PALETTE["NEON_BLUE"]
    WHITE: str = _XCOLOR_PALETTE["WHITE"]
    BRIGHT: str = _XCOLOR_PALETTE["BRIGHT"]
    DIM: str = _XCOLOR_PALETTE["DIM"]
    RESET: str = _XCOLOR_PALETTE["RESET"]

    _no_color: ClassVar[bool] = False
    _lock: ClassVar[threading.RLock] = threading.RLock()

    def __init__(self, no_color: Optional[bool] = None) -> None:
        if no_color is None:
            disabled = type(self).is_no_color()
        else:
            disabled = bool(no_color)
        self.no_color: bool = disabled
        for name, code in _XCOLOR_PALETTE.items():
            setattr(self, name, "" if disabled else code)

    @classmethod
    def set_no_color(cls, enabled: bool) -> None:
        disabled = bool(enabled)
        with cls._lock:
            cls._no_color = disabled
            for name, code in _XCOLOR_PALETTE.items():
                setattr(cls, name, "" if disabled else code)

    @classmethod
    def is_no_color(cls) -> bool:
        with cls._lock:
            return cls._no_color

    @classmethod
    @contextmanager
    def no_color_mode(cls, enabled: bool = True) -> Iterator[type["xColor"]]:
        with cls._lock:
            previous = cls._no_color
            cls.set_no_color(enabled)
        try:
            yield cls
        finally:
            cls.set_no_color(previous)

    @classmethod
    def palette(cls) -> dict[str, str]:
        return dict(_XCOLOR_PALETTE)

    @staticmethod
    def strip_ansi(text: str) -> str:
        return _ANSI_ESCAPE_RE.sub("", text)

    @_DualMethod
    def colorize(target: Any, text: str, color: str, *, reset: bool = True) -> str:
        disabled = (
            target.no_color
            if isinstance(target, xColor)
            else target.is_no_color()
        )
        if disabled:
            return xColor.strip_ansi(text)

        upper_name = color.upper()
        if upper_name in _XCOLOR_PALETTE:
            prefix = getattr(target, upper_name)
        else:
            prefix = color
        suffix = getattr(target, "RESET", _XCOLOR_PALETTE["RESET"]) if reset else ""
        return f"{prefix}{text}{suffix}"

    @staticmethod
    def enable_windows_ansi() -> bool:
        """Enable ANSI VT processing on Windows consoles without failing on pipes/pytest."""
        if sys.platform != "win32":
            return True
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            enable_vt = 0x0004
            enabled_any = False
            for std_handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
                handle = kernel32.GetStdHandle(std_handle_id)
                if not handle or handle == -1:
                    continue
                mode = ctypes.c_ulong(0)
                if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                    continue
                if not (mode.value & enable_vt):
                    if kernel32.SetConsoleMode(handle, mode.value | enable_vt):
                        enabled_any = True
                else:
                    enabled_any = True
            return enabled_any
        except Exception:
            return False


def safe_console_utf8() -> bool:
    """Configure stdout/stderr for UTF-8 cleanly on Windows without crashing in pytest or pipes."""
    ok = True
    if sys.platform == "win32":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            pass
        xColor.enable_windows_ansi()

    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is None or getattr(stream, "closed", False):
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                ok = False
    return ok


def sfprint(*args: Any, **kwargs: Any) -> None:
    """Thread-safe print helper using PRINT_LOCK with automatic flush and encoding fallback."""
    target = kwargs.pop("file", None)
    if target is None:
        target = sys.stdout
    if target is None:
        return

    should_flush = kwargs.pop("flush", True)
    sep = kwargs.pop("sep", " ")
    if sep is None:
        sep = " "
    end = kwargs.pop("end", "\n")
    if end is None:
        end = "\n"
    if kwargs:
        unexpected = ", ".join(sorted(kwargs))
        raise TypeError(f"sfprint() got unexpected keyword arguments: {unexpected}")

    rendered = sep.join(str(arg) for arg in args) + end

    with PRINT_LOCK:
        try:
            target.write(rendered)
        except UnicodeEncodeError:
            encoding = getattr(target, "encoding", None) or "ascii"
            safe_text = rendered.encode(encoding, errors="replace").decode(
                encoding, errors="replace"
            )
            target.write(safe_text)

        if should_flush:
            flush_fn = getattr(target, "flush", None)
            if callable(flush_fn) and not getattr(target, "closed", False):
                try:
                    flush_fn()
                except (OSError, ValueError):
                    pass


def configure_ssl_warnings(verify_ssl: bool) -> bool:
    """Suppress urllib3 InsecureRequestWarning only when SSL verification is explicitly disabled.

    Returns True if warnings were suppressed, False otherwise.
    """
    if verify_ssl:
        return False
    try:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return True
    except ImportError:
        return False


def _coerce_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in {"1", "true", "yes", "y", "on"}:
            return True
        if norm in {"0", "false", "no", "n", "off"}:
            return False
    raise ValueError(f"Invalid boolean value for {field_name}: {value!r}")


def _coerce_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Invalid integer value for {field_name}: {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer value for {field_name}: {value!r}") from exc


def _coerce_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"Invalid float value for {field_name}: {value!r}")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid float value for {field_name}: {value!r}") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"{field_name} must be a finite number, got {value!r}")
    return parsed


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    return cleaned


def _validate_http_url(value: Any, field_name: str) -> str:
    cleaned = _validate_non_empty_str(value, field_name).rstrip("/")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_name} must not contain whitespace: {cleaned!r}")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{field_name} must be a valid http/https URL, got {value!r}")
    return cleaned


def _normalize_proxy_sources(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        raw_items: Iterable[Any] = re.split(r"[\r\n,]+", value)
    elif isinstance(value, Iterable):
        raw_items = value
    else:
        raise ValueError("proxy_sources must be an iterable of URLs")

    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            raise ValueError(f"proxy_sources entries must be strings, got {type(item).__name__}")
        candidate = item.strip()
        if not candidate:
            continue
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid proxy source URL: {candidate!r}")
        if candidate not in seen:
            seen.add(candidate)
            normalized.append(candidate)
    return tuple(normalized)


@dataclass
class ToolConfig:
    """Centralized configuration for PVTA spamlocket with validation and persistence."""

    # App / Firebase constants (Android MuMu-captured primary + iOS fallback)
    package_name: str = "com.locket.Locket"
    android_cert: str = "187A27D3D7364A044307F56E66230F973DCCD5B7"
    api_base_url: str = "https://api.locketcamera.com"
    firebase_auth_url: str = "https://www.googleapis.com/identitytoolkit/v3/relyingparty"
    firebase_securetoken_url: str = "https://securetoken.googleapis.com/v1/token"
    firebase_api_key: str = "AIzaSyB5dTd-xiLD5dEfWq5OpptnQtnMpE0W0u8"
    firebase_api_key_ios: str = "AIzaSyCQngaaXQIfJaH0aS2l7REgIjD7nL431So"
    firebase_gmpid: str = "1:641029076083:android:eac8183b796b856d4fa606"
    firebase_gmpid_ios: str = "1:641029076083:ios:cc8eb46290d69b234fa606"

    # Local state files
    token_file: str = "token.json"
    captured_api_file: str = "captured_api.json"
    proxy_file: str = "proxy.txt"
    config_file: str = "pvta_spamlocket_config.json"
    token_api_url: str = ""

    # Runtime tuning
    token_ttl_seconds: int = 1740
    request_timeout: float = 15.0
    num_threads: int = 10
    accounts_per_proxy: int = 8
    requests_per_account: int = 16
    allow_direct_fallback: bool = True
    fetch_remote_proxies: bool = False
    auto_mumu_capture: bool = True
    capture_timeout: float = 45.0
    use_emoji: bool = True
    display_name: str = "PVTA spamlocket"
    version: str = "2.0.0"
    verify_ssl: bool = True
    no_color: bool = False
    proxy_sources: tuple[str, ...] = DEFAULT_PROXY_SOURCES

    def __post_init__(self) -> None:
        self.package_name = _validate_non_empty_str(self.package_name, "package_name")
        if not _PACKAGE_NAME_RE.match(self.package_name):
            raise ValueError(
                f"package_name must be a valid reverse-DNS identifier, got {self.package_name!r}"
            )
        self.android_cert = _validate_non_empty_str(self.android_cert, "android_cert")

        self.api_base_url = _validate_http_url(self.api_base_url, "api_base_url")
        self.firebase_auth_url = _validate_http_url(
            self.firebase_auth_url, "firebase_auth_url"
        )
        self.firebase_securetoken_url = _validate_http_url(
            self.firebase_securetoken_url, "firebase_securetoken_url"
        )

        self.firebase_api_key = _validate_non_empty_str(
            self.firebase_api_key, "firebase_api_key"
        )
        self.firebase_api_key_ios = _validate_non_empty_str(
            self.firebase_api_key_ios, "firebase_api_key_ios"
        )
        self.firebase_gmpid = _validate_non_empty_str(self.firebase_gmpid, "firebase_gmpid")
        self.firebase_gmpid_ios = _validate_non_empty_str(
            self.firebase_gmpid_ios, "firebase_gmpid_ios"
        )

        self.token_file = _validate_non_empty_str(self.token_file, "token_file")
        self.captured_api_file = _validate_non_empty_str(
            self.captured_api_file, "captured_api_file"
        )
        self.proxy_file = _validate_non_empty_str(self.proxy_file, "proxy_file")
        self.config_file = _validate_non_empty_str(self.config_file, "config_file")
        if not isinstance(self.token_api_url, str):
            raise ValueError(
                f"token_api_url must be a string, got {type(self.token_api_url).__name__}"
            )
        cleaned_token_api_url = self.token_api_url.strip()
        self.token_api_url = (
            _validate_http_url(cleaned_token_api_url, "token_api_url")
            if cleaned_token_api_url
            else ""
        )

        self.token_ttl_seconds = max(
            1, min(86400, _coerce_int(self.token_ttl_seconds, "token_ttl_seconds"))
        )
        self.request_timeout = max(
            0.1, min(300.0, _coerce_float(self.request_timeout, "request_timeout"))
        )
        self.num_threads = max(
            1, min(200, _coerce_int(self.num_threads, "num_threads"))
        )
        self.accounts_per_proxy = max(
            1, min(1000, _coerce_int(self.accounts_per_proxy, "accounts_per_proxy"))
        )
        self.requests_per_account = max(
            1, min(1000, _coerce_int(self.requests_per_account, "requests_per_account"))
        )
        self.capture_timeout = max(
            0.5, min(600.0, _coerce_float(self.capture_timeout, "capture_timeout"))
        )

        self.allow_direct_fallback = _coerce_bool(
            self.allow_direct_fallback, "allow_direct_fallback"
        )
        self.fetch_remote_proxies = _coerce_bool(
            self.fetch_remote_proxies, "fetch_remote_proxies"
        )
        self.auto_mumu_capture = _coerce_bool(
            self.auto_mumu_capture, "auto_mumu_capture"
        )
        self.use_emoji = _coerce_bool(self.use_emoji, "use_emoji")
        self.verify_ssl = _coerce_bool(self.verify_ssl, "verify_ssl")
        self.no_color = _coerce_bool(self.no_color, "no_color")

        self.display_name = _validate_non_empty_str(self.display_name, "display_name")
        self.version = _validate_non_empty_str(self.version, "version")
        self.proxy_sources = _normalize_proxy_sources(self.proxy_sources)

    def firebase_credentials(self, platform: str = "android") -> tuple[str, str]:
        """Return (api_key, gmpid) pair for 'android' or 'ios'."""
        norm = platform.strip().lower()
        if norm == "android":
            return self.firebase_api_key, self.firebase_gmpid
        if norm == "ios":
            return self.firebase_api_key_ios, self.firebase_gmpid_ios
        raise ValueError(f"Unsupported platform {platform!r}; expected 'android' or 'ios'")

    def apply_ssl_policy(self) -> bool:
        """Apply SSL warning behavior matching verify_ssl. Returns True if warnings suppressed."""
        return configure_ssl_warnings(self.verify_ssl)

    def apply_runtime(self) -> None:
        """Apply console UTF-8, ANSI color mode, and SSL warning policy."""
        safe_console_utf8()
        xColor.set_no_color(self.no_color)
        self.apply_ssl_policy()

    def to_dict(self) -> dict[str, Any]:
        """Convert configuration into a JSON-serializable dictionary."""
        result: dict[str, Any] = {}
        for f in fields(self):
            val = getattr(self, f.name)
            if f.name == "proxy_sources":
                val = list(val)
            result[f.name] = val
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ToolConfig":
        """Construct a validated ToolConfig from a mapping, ignoring unknown keys."""
        if not isinstance(data, Mapping):
            raise ValueError(f"Expected mapping for ToolConfig, got {type(data).__name__}")
        valid_names = {f.name for f in fields(cls)}
        unknown = [k for k in data if k not in valid_names]
        if unknown:
            logger.warning("Ignoring unknown config keys: %s", ", ".join(sorted(unknown)))
        filtered = {k: v for k, v in data.items() if k in valid_names}
        return cls(**filtered)

    @classmethod
    def load(cls, path: Optional[Union[str, os.PathLike[str]]] = None) -> "ToolConfig":
        """Load configuration from a JSON file, returning defaults if the file does not exist."""
        target = Path(path if path is not None else cls.config_file)
        if not target.exists():
            return cls()
        try:
            raw_text = target.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in config file {target}: {exc}") from exc
        except OSError as exc:
            raise ValueError(f"Unable to read config file {target}: {exc}") from exc

        if not isinstance(parsed, dict):
            raise ValueError(f"Config file {target} must contain a JSON object at top level")
        return cls.from_dict(parsed)

    def save(self, path: Optional[Union[str, os.PathLike[str]]] = None) -> Path:
        """Persist configuration atomically as UTF-8 JSON."""
        target = Path(path if path is not None else self.config_file)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            text=True,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return target

    @classmethod
    def from_env(
        cls,
        prefix: str = "PVTA_",
        base: Optional["ToolConfig"] = None,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "ToolConfig":
        """Create a ToolConfig applying environment variable overrides on top of base/defaults."""
        env = os.environ if environ is None else environ
        merged = base.to_dict() if base is not None else cls().to_dict()

        bool_fields = {
            "allow_direct_fallback",
            "fetch_remote_proxies",
            "auto_mumu_capture",
            "use_emoji",
            "verify_ssl",
            "no_color",
        }
        int_fields = {
            "token_ttl_seconds",
            "num_threads",
            "accounts_per_proxy",
            "requests_per_account",
        }
        float_fields = {"request_timeout", "capture_timeout"}

        for f in fields(cls):
            env_key = f"{prefix}{f.name.upper()}"
            if env_key not in env:
                continue
            raw_val = env[env_key]
            if f.name in bool_fields:
                merged[f.name] = _coerce_bool(raw_val, env_key)
            elif f.name in int_fields:
                merged[f.name] = _coerce_int(raw_val.strip(), env_key)
            elif f.name in float_fields:
                merged[f.name] = _coerce_float(raw_val.strip(), env_key)
            elif f.name == "proxy_sources":
                stripped = raw_val.strip()
                if stripped.startswith("["):
                    try:
                        parsed_list = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Invalid JSON array in {env_key}: {exc}") from exc
                    if not isinstance(parsed_list, list):
                        raise ValueError(f"{env_key} JSON value must be a list")
                    merged[f.name] = parsed_list
                else:
                    merged[f.name] = raw_val
            else:
                merged[f.name] = raw_val

        # Convenient alias PVTA_TOKEN_URL when PVTA_TOKEN_API_URL is absent
        if f"{prefix}TOKEN_API_URL" not in env and f"{prefix}TOKEN_URL" in env:
            merged["token_api_url"] = env[f"{prefix}TOKEN_URL"]

        # Respect standard https://no-color.org convention if PVTA_NO_COLOR was not explicitly set.
        if f"{prefix}NO_COLOR" not in env and "NO_COLOR" in env and str(env["NO_COLOR"]).strip():
            merged["no_color"] = True

        return cls.from_dict(merged)

    def with_env(
        self,
        prefix: str = "PVTA_",
        environ: Optional[Mapping[str, str]] = None,
    ) -> "ToolConfig":
        """Return a new ToolConfig with environment overrides layered on top of this instance."""
        return type(self).from_env(prefix=prefix, base=self, environ=environ)


def _format_duration(seconds: float) -> str:
    total_seconds = max(0, int(seconds))
    hours, rem = divmod(total_seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


class SessionStats:
    """Thread-safe runtime statistics tracker protected by an RLock."""

    _COUNTER_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "accounts_created",
            "requests_succeeded",
            "requests_failed",
            "requests_deleted",
            "token_resyncs",
            "proxy_rotations",
            "active_threads",
        }
    )

    def __init__(
        self,
        start_time: Optional[float] = None,
        accounts_created: int = 0,
        requests_succeeded: int = 0,
        requests_failed: int = 0,
        requests_deleted: int = 0,
        token_resyncs: int = 0,
        proxy_rotations: int = 0,
        active_threads: int = 0,
    ) -> None:
        self._lock = threading.RLock()
        self._start_time: float = float(time.time() if start_time is None else start_time)
        self._accounts_created: int = max(0, int(accounts_created))
        self._requests_succeeded: int = max(0, int(requests_succeeded))
        self._requests_failed: int = max(0, int(requests_failed))
        self._requests_deleted: int = max(0, int(requests_deleted))
        self._token_resyncs: int = max(0, int(token_resyncs))
        self._proxy_rotations: int = max(0, int(proxy_rotations))
        self._active_threads: int = max(0, int(active_threads))

    @property
    def start_time(self) -> float:
        with self._lock:
            return self._start_time

    @start_time.setter
    def start_time(self, value: float) -> None:
        with self._lock:
            self._start_time = float(value)

    @property
    def accounts_created(self) -> int:
        with self._lock:
            return self._accounts_created

    @accounts_created.setter
    def accounts_created(self, value: int) -> None:
        with self._lock:
            self._accounts_created = max(0, int(value))

    @property
    def requests_succeeded(self) -> int:
        with self._lock:
            return self._requests_succeeded

    @requests_succeeded.setter
    def requests_succeeded(self, value: int) -> None:
        with self._lock:
            self._requests_succeeded = max(0, int(value))

    @property
    def requests_failed(self) -> int:
        with self._lock:
            return self._requests_failed

    @requests_failed.setter
    def requests_failed(self, value: int) -> None:
        with self._lock:
            self._requests_failed = max(0, int(value))

    @property
    def requests_deleted(self) -> int:
        with self._lock:
            return self._requests_deleted

    @requests_deleted.setter
    def requests_deleted(self, value: int) -> None:
        with self._lock:
            self._requests_deleted = max(0, int(value))

    @property
    def token_resyncs(self) -> int:
        with self._lock:
            return self._token_resyncs

    @token_resyncs.setter
    def token_resyncs(self, value: int) -> None:
        with self._lock:
            self._token_resyncs = max(0, int(value))

    @property
    def proxy_rotations(self) -> int:
        with self._lock:
            return self._proxy_rotations

    @proxy_rotations.setter
    def proxy_rotations(self, value: int) -> None:
        with self._lock:
            self._proxy_rotations = max(0, int(value))

    @property
    def active_threads(self) -> int:
        with self._lock:
            return self._active_threads

    @active_threads.setter
    def active_threads(self, value: int) -> None:
        with self._lock:
            self._active_threads = max(0, int(value))

    def increment(self, field_name: str, delta: int = 1) -> int:
        if field_name not in self._COUNTER_FIELDS:
            raise ValueError(f"Unknown stats field: {field_name!r}")
        attr = f"_{field_name}"
        with self._lock:
            updated = max(0, getattr(self, attr) + int(delta))
            setattr(self, attr, updated)
            return updated

    def record_account_created(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("accounts_created", count)

    def record_request_success(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("requests_succeeded", count)

    def record_request_failure(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("requests_failed", count)

    def record_request_deleted(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("requests_deleted", count)

    def record_token_resync(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("token_resyncs", count)

    def record_proxy_rotation(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("proxy_rotations", count)

    def thread_started(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("active_threads", count)

    def thread_finished(self, count: int = 1) -> int:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.increment("active_threads", -count)

    @contextmanager
    def track_thread(self) -> Iterator[None]:
        self.thread_started(1)
        try:
            yield
        finally:
            self.thread_finished(1)

    def reset(self) -> None:
        with self._lock:
            self._start_time = time.time()
            self._accounts_created = 0
            self._requests_succeeded = 0
            self._requests_failed = 0
            self._requests_deleted = 0
            self._token_resyncs = 0
            self._proxy_rotations = 0
            self._active_threads = 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            elapsed_seconds = max(0.0, now - self._start_time)
            total_requests = self._requests_succeeded + self._requests_failed
            success_rate = (
                (self._requests_succeeded / total_requests) * 100.0
                if total_requests > 0
                else 0.0
            )
            requests_per_second = (
                total_requests / elapsed_seconds if elapsed_seconds > 0.0 else 0.0
            )
            return {
                "start_time": self._start_time,
                "elapsed_seconds": elapsed_seconds,
                "elapsed_formatted": _format_duration(elapsed_seconds),
                "accounts_created": self._accounts_created,
                "requests_succeeded": self._requests_succeeded,
                "requests_failed": self._requests_failed,
                "requests_deleted": self._requests_deleted,
                "total_requests": total_requests,
                "success_rate": round(success_rate, 2),
                "requests_per_second": round(requests_per_second, 2),
                "token_resyncs": self._token_resyncs,
                "proxy_rotations": self._proxy_rotations,
                "active_threads": self._active_threads,
            }

    def format_summary(
        self,
        *,
        no_color: Optional[bool] = None,
        color: Optional[xColor] = None,
    ) -> str:
        snap = self.snapshot()
        if color is not None:
            c: Any = color
        elif no_color is not None:
            c = xColor(no_color=no_color)
        else:
            c = xColor

        lines = [
            f"{c.CYAN}┌──{c.YELLOW}[ {c.WHITE}SESSION STATISTICS {c.YELLOW}]{c.CYAN}─────────────────────────────────────┐",
            f"{c.GREEN} ● Runtime         : {c.WHITE}{snap['elapsed_formatted']}",
            f"{c.CYAN} ● Active Threads  : {c.WHITE}{snap['active_threads']}",
            f"{c.GOLD} ● Accounts Created: {c.WHITE}{snap['accounts_created']:,}",
            f"{c.GREEN} ● Success Rate    : {c.WHITE}{snap['success_rate']:.1f}% ({snap['requests_per_second']:.2f} req/s)",
            f"{c.GREEN} ● Succeeded       : {c.WHITE}{snap['requests_succeeded']:,}",
            f"{c.RED} ● Failed          : {c.WHITE}{snap['requests_failed']:,}",
            f"{c.ORANGE} ● Deleted         : {c.WHITE}{snap['requests_deleted']:,}",
            f"{c.PURPLE} ● Token Resyncs   : {c.WHITE}{snap['token_resyncs']:,}",
            f"{c.BLUE} ● Proxy Rotations : {c.WHITE}{snap['proxy_rotations']:,}",
            f"{c.CYAN}└─────────────────────────────────────────────────────────────┘{c.RESET}",
        ]
        return "\n".join(lines)
