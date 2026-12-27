"""Interactive and headless CLI entrypoint for PVTA spamlocket."""

from __future__ import annotations

import argparse
import copy
from dataclasses import asdict
import getpass
import inspect
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional, Sequence, Union
from urllib.parse import urlparse

from pvta_spamlocket.adb_mumu import AdbError, AdbMumuClient, discover_mumu_instances
from pvta_spamlocket.capture import CaptureError, MuMuApiCapturer, load_captured_profile
from pvta_spamlocket.config import SessionStats, ToolConfig, safe_console_utf8, sfprint, xColor
from pvta_spamlocket.locket_api import LocketApiClient, LocketApiError
from pvta_spamlocket.proxy_pool import ProxyPool
from pvta_spamlocket.runner import LocketRunner, RunnerError
from pvta_spamlocket.token_sync import (
    DEFAULT_ANDROID_CERT,
    TokenBundle,
    TokenSyncError,
    TokenSyncManager,
    is_error_app_check_token,
)

_CREDENTIAL_RE = re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}):(\S+)")

_ERROR_APPCHECK_WARNING = (
    "[!] AppCheck token là fallback error từ Play Integrity trên emulator; "
    "dùng --manual-token nếu endpoint yêu cầu JWT hợp lệ"
)


def parse_credentials_from_txt(
    path: Union[str, os.PathLike[str]] = "txt.txt",
) -> Optional[tuple[str, str]]:
    """Safely extract ``email:password`` from a local txt file (e.g. ``txt.txt``), if present."""
    target = Path(path)
    if not target.is_file():
        return None
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _CREDENTIAL_RE.search(line)
        if match:
            email = match.group(1).strip()
            password = match.group(2).strip()
            if email and password:
                return email, password
    return None


def resolve_login_credentials(
    args: argparse.Namespace,
    *,
    txt_path: Optional[Union[str, os.PathLike[str]]] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve MuMu/Firebase login credentials from CLI flags or fallback ``txt.txt``."""
    raw_account = getattr(args, "login_account", None)
    raw_email = getattr(args, "login_email", None)
    raw_password = getattr(args, "login_password", None)

    acct_email: Optional[str] = None
    acct_password: Optional[str] = None
    if raw_account is not None and str(raw_account).strip():
        acct_str = str(raw_account).strip()
        if ":" not in acct_str:
            raise ValueError("Invalid --login-account format; expected email:password")
        left, right = acct_str.split(":", 1)
        left = left.strip()
        right = right.strip()
        if "@" not in left or not right:
            raise ValueError("Invalid --login-account format; expected email:password")
        acct_email, acct_password = left, right

    email = str(raw_email).strip() if raw_email is not None and str(raw_email).strip() else acct_email
    password = raw_password if (raw_password is not None and str(raw_password)) else acct_password

    if email and not password:
        raise ValueError("--login-password is required when --login-email is provided")
    if password and not email:
        raise ValueError("--login-email is required when --login-password is provided")
    if email and password:
        return email, password

    if txt_path is not None:
        candidate_txt = Path(txt_path)
    elif getattr(args, "config", None):
        candidate_txt = Path(args.config).parent / "txt.txt"
    else:
        candidate_txt = Path("txt.txt")

    parsed = parse_credentials_from_txt(candidate_txt)
    if parsed is not None:
        return parsed
    return None, None


def _signature_accepts(fn: Any, param_name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return param_name in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _is_bundle_error_token(bundle: Optional[TokenBundle]) -> bool:
    if bundle is None or not bundle.app_check_token:
        return False
    return bool(bundle.app_check_is_error or is_error_app_check_token(bundle.app_check_token))


def _normalize_http_url(raw: str, field_name: str = "token_api_url") -> str:
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_name} must not contain whitespace: {cleaned!r}")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{field_name} must be a valid http/https URL, got {raw!r}")
    return cleaned


class _ExplicitValueAction(argparse.Action):
    """Argparse action recording whether an option with a non-None default was passed."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, f"_{self.dest}_explicit", True)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for both headless and interactive invocations."""
    parser = argparse.ArgumentParser(
        prog="PVTA-SpamLocket.py",
        description=(
            "PVTA spamlocket — Tự Lấy Token, Spam Kết Bạn & Hủy Kết Bạn."
        ),
    )

    # Action modes
    parser.add_argument(
        "--get-token",
        action="store_true",
        help=(
            "Unified token-acquisition mode: --token-url/--manual-token/--from-captured for HTTP/manual/file sync, "
            "--capture-mode/--serial for MuMu capture, or --watch/default for iPhone LAN MITM."
        ),
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Auto-connect MuMu ADB, capture/sync AppCheck token, and run friend requests.",
    )
    parser.add_argument(
        "--verify-adb",
        action="store_true",
        help="Discover/connect MuMu ADB instance and display device + Locket package info.",
    )
    parser.add_argument(
        "--capture-api",
        action="store_true",
        help="Capture Locket/Firebase API endpoints and AppCheck token from MuMuPlayer.",
    )
    parser.add_argument(
        "--ios-mitm",
        action="store_true",
        help="Start LAN Wi-Fi MITM proxy to capture real iPhone/device AppCheck JWT.",
    )
    parser.add_argument(
        "--sync-token",
        action="store_true",
        help="Synchronize local token.json from captured_api.json, MuMu capture, or --manual-token.",
    )
    parser.add_argument(
        "--delete-incoming",
        action="store_true",
        help="Sign in and delete incoming Locket friend requests.",
    )

    # Target & delete options
    parser.add_argument(
        "--target",
        type=str,
        default=None,
        help="Target UID, https://locket.camera/invites/<uid>, https://locket.cam/<user>, or @handle.",
    )
    parser.add_argument(
        "--email",
        type=str,
        default=None,
        help="Account email (used by --delete-incoming).",
    )
    parser.add_argument(
        "--password",
        type=str,
        default=None,
        help="Account password (used by --delete-incoming).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum incoming friend requests to delete.",
    )

    # MuMu & capture options
    parser.add_argument(
        "--serial",
        type=str,
        default=None,
        help="Explicit ADB device serial (e.g. 127.0.0.1:16384).",
    )
    parser.add_argument(
        "--capture-mode",
        action=_ExplicitValueAction,
        choices=("hybrid", "mitm", "frida"),
        default="hybrid",
        help="API capture backend mode (default: hybrid).",
    )
    parser.add_argument(
        "--drive-ui",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Automatically tap onboarding UI during MuMu capture (default: enabled).",
    )
    parser.add_argument(
        "--capture-timeout",
        type=float,
        default=None,
        help="Maximum seconds to wait during MuMu API capture.",
    )
    parser.add_argument(
        "--lan-port",
        type=int,
        default=8888,
        help="Listening port for LAN/iOS MITM proxy (default: 8888).",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Keep --ios-mitm listening continuously to auto-refresh token.json on each iPhone request.",
    )
    parser.add_argument(
        "--from-captured",
        type=str,
        default=None,
        help="Path to an existing captured API JSON profile (e.g. captured_api_ios.json) to import.",
    )
    parser.add_argument(
        "--capture-email",
        type=str,
        default=None,
        help="Optional synthetic email to enter during onboarding capture.",
    )
    parser.add_argument(
        "--login-email",
        type=str,
        default=None,
        help="Existing Locket account email for MuMu login capture / Firebase sign-in.",
    )
    parser.add_argument(
        "--login-password",
        type=str,
        default=None,
        help="Existing Locket account password for MuMu login capture / Firebase sign-in.",
    )
    parser.add_argument(
        "--login-account",
        type=str,
        default=None,
        help="Existing Locket account formatted as email:password.",
    )
    parser.add_argument(
        "--force-capture",
        action="store_true",
        help="Force fresh MuMu capture/token refresh even if cache is valid.",
    )
    parser.add_argument(
        "--manual-token",
        type=str,
        default=None,
        help="Manually store an AppCheck token into token.json.",
    )
    parser.add_argument(
        "--token-url",
        type=str,
        default=None,
        help="Pure HTTP endpoint URL returning an X-Firebase-AppCheck JWT JSON/text.",
    )

    # Execution tuning
    parser.add_argument(
        "--threads",
        type=int,
        default=None,
        help="Worker thread count (1..200).",
    )
    parser.add_argument(
        "--max-accounts",
        type=int,
        default=None,
        help="Maximum synthetic accounts to create before stopping.",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Maximum successful friend requests to send before stopping.",
    )
    parser.add_argument(
        "--requests-per-account",
        type=int,
        default=None,
        help="Friend requests to send per created account (1..1000; 1 = fastest unique-account mode, default from config=16).",
    )
    parser.add_argument(
        "--rate-limit-backoff",
        type=float,
        default=None,
        help="Base backoff seconds on HTTP 429 before retrying (default: 1.0 in live runs).",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Maximum run duration in seconds.",
    )
    parser.add_argument(
        "--display-name",
        type=str,
        default=None,
        help="Custom first_name used during profile finalization.",
    )
    parser.add_argument(
        "--no-emoji",
        action="store_true",
        help="Disable random emojis in generated profile last_name.",
    )

    # Proxy configuration
    parser.add_argument(
        "--proxy",
        action="append",
        default=None,
        help="Explicit proxy endpoint (repeatable, e.g. host:port:user:pass or http://user:pass@host:port).",
    )
    parser.add_argument(
        "--rotating-proxy",
        action="store_true",
        help="Treat configured proxies as rotating gateways (high concurrency, skip static per-use cooldown).",
    )
    parser.add_argument(
        "--strict-proxy",
        action="store_true",
        help="Disable direct-connection fallback so requests strictly use configured proxies.",
    )
    parser.add_argument(
        "--proxy-file",
        type=str,
        default=None,
        help="Path to proxy list file (default: proxy.txt).",
    )
    parser.add_argument(
        "--fetch-proxies",
        action="store_true",
        help="Fetch public proxies from configured remote proxy sources.",
    )
    parser.add_argument(
        "--validate-proxies",
        action="store_true",
        help="Probe loaded proxies concurrently and filter out dead endpoints.",
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        help="Allow direct-connection fallback when proxy pool has no ready proxy.",
    )
    parser.add_argument(
        "--no-proxy",
        action="store_true",
        help="Run strictly in direct mode without loading proxy.txt or fetching proxies.",
    )

    # Config & formatting
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to JSON ToolConfig file (default: pvta_spamlocket_config.json if present).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of styled terminal text.",
    )
    return parser


def load_runtime_config(args: argparse.Namespace) -> ToolConfig:
    """Load ToolConfig from JSON file + env overrides + CLI arguments."""
    cfg_path = args.config if args.config else ToolConfig.config_file
    cfg = ToolConfig.load(cfg_path).with_env()

    if args.threads is not None:
        cfg.num_threads = max(1, min(200, int(args.threads)))
    raw_rpa = getattr(args, "requests_per_account", None)
    if raw_rpa is not None:
        cfg.requests_per_account = max(1, min(1000, int(raw_rpa)))
    if args.display_name is not None and args.display_name.strip():
        cfg.display_name = args.display_name.strip()
    if args.no_emoji:
        cfg.use_emoji = False
    if args.proxy_file is not None and args.proxy_file.strip():
        cfg.proxy_file = args.proxy_file.strip()
    if args.fetch_proxies:
        cfg.fetch_remote_proxies = True
    if args.capture_timeout is not None:
        cfg.capture_timeout = max(0.5, min(600.0, float(args.capture_timeout)))
    raw_cli_proxies = getattr(args, "proxy", None)
    if isinstance(raw_cli_proxies, str):
        has_cli_proxy = bool(raw_cli_proxies.strip())
    elif raw_cli_proxies:
        has_cli_proxy = any(str(p).strip() for p in raw_cli_proxies)
    else:
        has_cli_proxy = False

    if args.direct or args.no_proxy:
        cfg.allow_direct_fallback = True
    if bool(getattr(args, "strict_proxy", False)):
        cfg.allow_direct_fallback = False
    elif has_cli_proxy and not args.direct and not args.no_proxy:
        cfg.allow_direct_fallback = False
    if args.no_color or args.json:
        cfg.no_color = True
    raw_token_url = getattr(args, "token_url", None)
    if raw_token_url is not None and str(raw_token_url).strip():
        cfg.token_api_url = _normalize_http_url(str(raw_token_url), "token_url")

    safe_console_utf8()
    cfg.apply_ssl_policy()
    return cfg


def build_proxy_pool(
    cfg: ToolConfig,
    *,
    no_proxy: bool = False,
    validate: bool = False,
    cli_proxies: Optional[Sequence[str]] = None,
    rotating: bool = False,
) -> ProxyPool:
    """Build ProxyPool without any legacy minimum-200 crash."""
    effective_rotating = bool(rotating)
    allow_direct = bool(cfg.allow_direct_fallback or no_proxy)
    init_kwargs: dict[str, Any] = {"allow_direct": allow_direct}
    if _signature_accepts(ProxyPool.__init__, "rotating"):
        init_kwargs["rotating"] = effective_rotating
    if effective_rotating and _signature_accepts(ProxyPool.__init__, "rotating_concurrency"):
        init_kwargs["rotating_concurrency"] = max(50, int(getattr(cfg, "num_threads", 20) or 20))

    pool = ProxyPool(**init_kwargs)
    if isinstance(cli_proxies, str):
        raw_items: Sequence[str] = [cli_proxies]
    elif cli_proxies is not None:
        raw_items = cli_proxies
    else:
        raw_items = ()
    proxy_items = [str(item).strip() for item in raw_items if str(item).strip()]

    if not no_proxy:
        if proxy_items:
            if _signature_accepts(pool.add_proxies, "rotating"):
                pool.add_proxies(proxy_items, rotating=True if effective_rotating else None)
            else:
                pool.add_proxies(proxy_items)
                if effective_rotating:
                    for entry in getattr(pool, "_entries", ()):
                        entry.rotating = True
        else:
            pool.load_from_file(cfg.proxy_file)
            if effective_rotating:
                for entry in getattr(pool, "_entries", ()):
                    entry.rotating = True
                    if hasattr(entry, "max_concurrent") and hasattr(pool, "rotating_concurrency"):
                        entry.max_concurrent = max(entry.max_concurrent, pool.rotating_concurrency)
            if cfg.fetch_remote_proxies:
                pool.fetch_from_urls(cfg.proxy_sources, timeout=cfg.request_timeout)
        if validate and len(pool) > 0:
            pool.validate_proxies(timeout=min(5.0, cfg.request_timeout))
    return pool


class _ConfiguredCapturer:
    """Adapter forwarding CLI `drive_ui`, `capture_email`, and login credentials into `capture_from_mumu`."""

    def __init__(
        self,
        inner: Any,
        *,
        drive_ui: bool = True,
        capture_email: Optional[str] = None,
        login_email: Optional[str] = None,
        login_password: Optional[str] = None,
    ) -> None:
        self._inner = inner
        self._drive_ui = bool(drive_ui)
        self._capture_email = capture_email
        self._login_email = login_email
        self._login_password = login_password

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def capture_from_mumu(
        self,
        *,
        timeout: float = 45.0,
        output_path: Optional[Any] = None,
        drive_ui: Optional[bool] = None,
        email: Optional[str] = None,
        stop_event: Optional[Any] = None,
    ) -> Any:
        kwargs: dict[str, Any] = {
            "timeout": timeout,
            "output_path": output_path,
            "drive_ui": self._drive_ui if drive_ui is None else drive_ui,
            "email": self._capture_email if email is None else email,
            "stop_event": stop_event,
        }
        if self._login_email and self._login_password:
            fn = getattr(self._inner, "capture_from_mumu", None)
            if callable(fn) and _signature_accepts(fn, "login_email"):
                kwargs["login_email"] = self._login_email
                kwargs["login_password"] = self._login_password
                if _signature_accepts(fn, "flow_mode"):
                    kwargs["flow_mode"] = "login"
        return self._inner.capture_from_mumu(**kwargs)


def build_capturer(
    cfg: ToolConfig,
    args: argparse.Namespace,
    adb_client: Optional[AdbMumuClient] = None,
    *,
    login_email: Optional[str] = None,
    login_password: Optional[str] = None,
) -> Any:
    """Construct MuMuApiCapturer using CLI and ToolConfig options."""
    adb = adb_client if adb_client is not None else AdbMumuClient(serial=args.serial, auto_connect=False)
    init_kwargs: dict[str, Any] = {
        "adb_client": adb,
        "package_name": cfg.package_name,
        "output_path": cfg.captured_api_file,
        "mode": args.capture_mode,
        "drive_ui": bool(args.drive_ui),
    }
    if login_email and login_password and _signature_accepts(MuMuApiCapturer.__init__, "login_email"):
        init_kwargs["login_email"] = login_email
        init_kwargs["login_password"] = login_password
        if _signature_accepts(MuMuApiCapturer.__init__, "flow_mode"):
            init_kwargs["flow_mode"] = "login"

    capturer = MuMuApiCapturer(**init_kwargs)
    if (
        getattr(args, "capture_email", None) is not None
        or not bool(args.drive_ui)
        or (login_email and login_password)
    ):
        return _ConfiguredCapturer(
            capturer,
            drive_ui=bool(args.drive_ui),
            capture_email=getattr(args, "capture_email", None),
            login_email=login_email,
            login_password=login_password,
        )
    return capturer


def build_token_sync(
    cfg: ToolConfig,
    capturer: Optional[Any] = None,
    *,
    drive_ui: bool = True,
    capture_email: Optional[str] = None,
) -> TokenSyncManager:
    """Construct TokenSyncManager wired to MuMuApiCapturer when available."""
    init_kwargs: dict[str, Any] = {
        "token_file": cfg.token_file,
        "captured_api_file": cfg.captured_api_file,
        "default_ttl_seconds": cfg.token_ttl_seconds,
        "verify_ssl": cfg.verify_ssl,
    }
    token_api_url = str(getattr(cfg, "token_api_url", "") or "").strip()
    if _signature_accepts(TokenSyncManager.__init__, "token_api_url"):
        init_kwargs["token_api_url"] = token_api_url

    manager = TokenSyncManager(**init_kwargs)

    if capturer is not None:

        def _sync_callback() -> Optional[TokenBundle | dict[str, Any]]:
            profile = capturer.capture_from_mumu(
                timeout=cfg.capture_timeout,
                output_path=cfg.captured_api_file,
                drive_ui=drive_ui,
                email=capture_email,
            )
            synced = manager.sync_from_captured_profile(cfg.captured_api_file)
            if synced is not None:
                return synced
            if isinstance(profile, Mapping) and str(profile.get("app_check_token") or "").strip():
                return dict(profile)
            return None

        manager.register_sync_callback(_sync_callback)

    return manager


def _render_banner(cfg: ToolConfig) -> None:
    c = xColor(no_color=cfg.no_color)
    border = "═" * 62
    title = f"PVTA SPAMLOCKET v{cfg.version}"
    subtitle = "Tự Lấy Token • Spam Kết Bạn • Hủy Kết Bạn"
    if len(title) > 62:
        title = title[:62]
    if len(subtitle) > 62:
        subtitle = subtitle[:62]
    sfprint(f"\n{c.CYAN}╔{border}╗")
    sfprint(f"{c.CYAN}║{c.YELLOW}{title:^62}{c.CYAN}║")
    sfprint(f"{c.CYAN}║{c.GREEN}{subtitle:^62}{c.CYAN}║")
    sfprint(f"{c.CYAN}╚{border}╝{c.RESET}")


def _emit_json(payload: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _prompt(
    label: str,
    *,
    section: str = "cli",
    default: Optional[str] = None,
    no_color: bool = False,
    eof_raises: bool = False,
) -> str:
    c = xColor(no_color=no_color)
    suffix = f" [{default}]" if default is not None else ""
    sfprint(f"{c.CYAN}[{c.PURPLE}{section}{c.CYAN}] {c.WHITE}{label}{suffix}: {c.RESET}", end="")
    try:
        val = input().strip()
    except EOFError:
        if eof_raises:
            raise
        return default if default is not None else ""
    if not val and default is not None:
        return default
    return val


def _handle_verify_adb(cfg: ToolConfig, args: argparse.Namespace) -> int:
    c = xColor(no_color=cfg.no_color)
    instances = discover_mumu_instances()
    adb = AdbMumuClient(serial=args.serial, auto_connect=False)
    serial = adb.ensure_connected()
    dev = adb.device_info()
    pkg = adb.get_package_info(cfg.package_name)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "action": "verify-adb",
                "serial": serial,
                "instances": [
                    {
                        "index": inst.index,
                        "name": inst.name,
                        "serial": inst.serial,
                        "is_running": inst.is_running,
                        "player_state": inst.player_state,
                        "source": inst.source,
                    }
                    for inst in instances
                ],
                "device": asdict(dev),
                "package": asdict(pkg),
            }
        )
        return 0

    sfprint(f"{c.GREEN}[+] Kết nối MuMu ADB thành công: {c.WHITE}{serial}{c.RESET}")
    sfprint(
        f"{c.CYAN}[*] Thiết bị: {c.WHITE}{dev.model} | Android {dev.android_version} (SDK {dev.sdk_int}) "
        f"| ABIs={','.join(dev.abis)} | Root={dev.is_rooted} ({dev.root_method}){c.RESET}"
    )
    if pkg.installed:
        sfprint(
            f"{c.GREEN}[+] {pkg.package}: {c.WHITE}v{pkg.version_name} (code={pkg.version_code}, "
            f"abi={pkg.primary_cpu_abi}, pid={pkg.pid}){c.RESET}"
        )
    else:
        sfprint(f"{c.YELLOW}[!] Chưa cài gói {pkg.package} trên emulator.{c.RESET}")
    return 0


def _login_fallback_if_needed(
    cfg: ToolConfig,
    token_sync: TokenSyncManager,
    bundle: Optional[TokenBundle],
    login_email: Optional[str],
    login_password: Optional[str],
    *,
    json_mode: bool = False,
) -> Optional[TokenBundle]:
    if not (login_email and login_password):
        return bundle
    if bundle is not None and bundle.id_token and bundle.refresh_token:
        return bundle

    c = xColor(no_color=cfg.no_color)
    api_key = (bundle.firebase_api_key if bundle else "") or cfg.firebase_api_key
    android_package = (bundle.android_package if bundle else "") or cfg.package_name
    android_cert = (
        (bundle.android_cert if bundle else "")
        or getattr(cfg, "android_cert", "")
        or DEFAULT_ANDROID_CERT
    )
    try:
        return token_sync.login_with_credentials(
            login_email,
            login_password,
            api_key=api_key,
            android_package=android_package,
            android_cert=android_cert,
            timeout=cfg.request_timeout,
        )
    except TokenSyncError as exc:
        if bundle is not None and bundle.app_check_token:
            if not json_mode:
                sfprint(f"{c.YELLOW}[!] Firebase login fallback thất bại: {exc}{c.RESET}")
            return bundle
        raise


def _handle_capture_api(cfg: ToolConfig, args: argparse.Namespace) -> int:
    c = xColor(no_color=cfg.no_color)
    login_email, login_password = resolve_login_credentials(args)
    capturer = build_capturer(
        cfg,
        args,
        login_email=login_email,
        login_password=login_password,
    )
    token_sync = build_token_sync(
        cfg,
        capturer=capturer,
        drive_ui=bool(args.drive_ui),
        capture_email=args.capture_email,
    )

    if not args.json:
        mode_note = f", login={login_email}" if (login_email and login_password) else ""
        sfprint(
            f"{c.CYAN}[*] Đang kết nối MuMu & bắt API ({args.capture_mode}, timeout={cfg.capture_timeout}s{mode_note})...{c.RESET}"
        )

    cap_kwargs: dict[str, Any] = {
        "timeout": cfg.capture_timeout,
        "output_path": cfg.captured_api_file,
        "drive_ui": bool(args.drive_ui),
        "email": args.capture_email,
    }
    if login_email and login_password:
        cap_fn = getattr(capturer, "capture_from_mumu", None)
        if callable(cap_fn) and _signature_accepts(cap_fn, "login_email"):
            cap_kwargs["login_email"] = login_email
            cap_kwargs["login_password"] = login_password
            if _signature_accepts(cap_fn, "flow_mode"):
                cap_kwargs["flow_mode"] = "login"

    profile = capturer.capture_from_mumu(**cap_kwargs)
    bundle = token_sync.sync_from_captured_profile(cfg.captured_api_file)
    if bundle is None and isinstance(profile, Mapping):
        tok = str(profile.get("app_check_token") or "").strip()
        if tok:
            tmpl = profile.get("headers_template")
            bundle = token_sync.set_manual_token(
                tok,
                headers_template=dict(tmpl) if isinstance(tmpl, Mapping) else None,
            )
    bundle = _login_fallback_if_needed(
        cfg,
        token_sync,
        bundle,
        login_email,
        login_password,
        json_mode=bool(args.json),
    )

    endpoints = list((profile.get("endpoints") or {}).keys()) if isinstance(profile, Mapping) else []
    flows_count = len(profile.get("flows") or []) if isinstance(profile, Mapping) else 0
    profile_tok = str(profile.get("app_check_token") or "").strip() if isinstance(profile, Mapping) else ""
    app_check_is_error = (
        _is_bundle_error_token(bundle)
        if bundle is not None
        else (
            bool(profile.get("app_check_is_error")) or is_error_app_check_token(profile_tok)
            if isinstance(profile, Mapping) and profile_tok
            else False
        )
    )
    has_id_token = bool(bundle and bundle.id_token)
    local_id = bundle.local_id if bundle else ""

    if args.json:
        _emit_json(
            {
                "ok": True,
                "action": "capture-api",
                "output_path": str(cfg.captured_api_file),
                "flows_count": flows_count,
                "endpoints": endpoints,
                "token_synced": bool(bundle and bundle.app_check_token),
                "app_check_is_error": app_check_is_error,
                "has_id_token": has_id_token,
                "local_id": local_id,
                "masked_token": bundle.masked_token() if bundle else "",
                "ttl_seconds": round(bundle.ttl_seconds(), 2) if bundle else 0.0,
            }
        )
        return 0

    sfprint(
        f"{c.GREEN}[+] Đã lưu profile API vào {c.WHITE}{cfg.captured_api_file} "
        f"{c.GREEN}({flows_count} flows, {len(endpoints)} endpoints){c.RESET}"
    )
    if endpoints:
        sfprint(f"{c.CYAN}[*] Endpoints: {c.WHITE}{', '.join(endpoints)}{c.RESET}")
    if bundle and bundle.app_check_token:
        sfprint(
            f"{c.GREEN}[+] Token AppCheck đã đồng bộ: {c.YELLOW}{bundle.masked_token()} "
            f"{c.WHITE}(TTL ~{int(bundle.ttl_seconds())}s | id_token={'YES' if has_id_token else 'NO'}"
            f"{f' uid={local_id}' if local_id else ''}){c.RESET}"
        )
        if app_check_is_error:
            sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
    elif has_id_token:
        sfprint(
            f"{c.GREEN}[+] Đã lấy Firebase id_token thành công (uid={local_id or 'unknown'}), "
            f"{c.YELLOW}chưa có X-Firebase-AppCheck.{c.RESET}"
        )
    else:
        sfprint(
            f"{c.YELLOW}[!] Chưa bắt được X-Firebase-AppCheck trong phiên này; hãy thao tác đăng nhập/tạo tài khoản trên MuMu.{c.RESET}"
        )
    return 0


def _handle_ios_mitm(cfg: ToolConfig, args: argparse.Namespace) -> int:
    c = xColor(no_color=cfg.no_color)
    lan_port = int(getattr(args, "lan_port", 8888) or 8888)
    if not (1 <= lan_port <= 65535):
        raise ValueError(f"--lan-port must be between 1 and 65535, got {lan_port}")

    watch_mode = bool(getattr(args, "watch", False))
    raw_timeout = getattr(args, "capture_timeout", None)
    if watch_mode:
        timeout = float(raw_timeout) if raw_timeout is not None else 0.0
        if timeout < 0:
            raise ValueError(f"capture_timeout must be >= 0 in watch mode, got {timeout}")
    else:
        timeout = float(raw_timeout) if raw_timeout is not None else 180.0
        if timeout <= 0:
            raise ValueError(f"capture_timeout must be > 0, got {timeout}")

    valid_modes = getattr(MuMuApiCapturer, "VALID_MODES", ("hybrid", "mitm", "frida"))
    chosen_mode = "ios-mitm" if "ios-mitm" in valid_modes else "mitm"
    capturer = MuMuApiCapturer(
        adb_client=None,
        package_name=cfg.package_name,
        output_path=cfg.captured_api_file,
        mode=chosen_mode,
        drive_ui=False,
    )

    announced: dict[str, Any] = {"lan_ip": "", "listen_port": lan_port}
    token_sync = build_token_sync(cfg)
    login_email, login_password = resolve_login_credentials(args)
    watch_state: dict[str, Any] = {
        "sync_count": 0,
        "latest_bundle": None,
        "latest_profile": None,
    }

    def _sync_profile_to_bundle(prof: Any) -> Optional[TokenBundle]:
        synced = token_sync.sync_from_captured_profile(cfg.captured_api_file)
        if synced is None and isinstance(prof, Mapping):
            tok = str(prof.get("app_check_token") or "").strip()
            if tok:
                tmpl = prof.get("headers_template")
                synced = token_sync.set_manual_token(
                    tok,
                    headers_template=dict(tmpl) if isinstance(tmpl, Mapping) else None,
                )
        elif (
            synced is not None
            and isinstance(prof, Mapping)
            and str(prof.get("app_check_token") or "").strip()
            and str(prof.get("app_check_token") or "").strip() != synced.app_check_token
        ):
            tok = str(prof.get("app_check_token") or "").strip()
            tmpl = prof.get("headers_template")
            synced = token_sync.set_manual_token(
                tok,
                headers_template=dict(tmpl) if isinstance(tmpl, Mapping) else None,
            )
        return _login_fallback_if_needed(
            cfg,
            token_sync,
            synced,
            login_email,
            login_password,
            json_mode=bool(args.json),
        )

    def _on_token(prof: Mapping[str, Any]) -> None:
        synced = _sync_profile_to_bundle(prof)
        watch_state["sync_count"] += 1
        watch_state["latest_bundle"] = synced
        watch_state["latest_profile"] = dict(prof) if isinstance(prof, Mapping) else None
        if watch_mode and synced is not None and not args.json:
            sfprint(
                f"{c.GREEN}[+] Token mới đã tự đồng bộ ({c.YELLOW}{synced.masked_token()} "
                f"{c.WHITE}| TTL ~{int(synced.ttl_seconds())}s){c.RESET}"
            )

    def _on_ready(lan_ip: str, listen_port: int) -> None:
        announced["lan_ip"] = lan_ip
        announced["listen_port"] = listen_port
        if not args.json:
            sfprint(f"{c.CYAN}[*] LAN MITM Proxy đang lắng nghe tại {c.WHITE}{lan_ip}:{listen_port}{c.RESET}")
            sfprint(
                f"{c.YELLOW}[*] Trên iPhone: Cài đặt > Wi-Fi > Proxy > Thủ công: "
                f"{c.WHITE}{lan_ip}:{listen_port}{c.RESET}"
            )
            sfprint(
                f"{c.YELLOW}[*] Cài CA tại {c.WHITE}http://mitm.it "
                f"{c.YELLOW}(và bật Tin cậy chứng chỉ trong Cài đặt > Giới thiệu).{c.RESET}"
            )
            if watch_mode:
                sfprint(
                    f"{c.CYAN}[*] Chế độ liên tục --watch đang chạy — nhấn Ctrl+C để dừng "
                    f"(tự gia hạn {cfg.token_file} mỗi khi iPhone gửi token mới).{c.RESET}"
                )
            else:
                sfprint(f"{c.CYAN}[*] Đang chờ iPhone gửi AppCheck JWT hợp lệ (tối đa {int(timeout)}s)...{c.RESET}")

    lan_fn = getattr(capturer, "capture_from_lan_mitm", None)
    if not callable(lan_fn):
        raise CaptureError("MuMuApiCapturer.capture_from_lan_mitm is not available.")

    lan_kwargs: dict[str, Any] = {
        "listen_host": "0.0.0.0",
        "listen_port": lan_port,
        "timeout": timeout,
        "require_non_error_token": True,
        "on_ready": _on_ready,
    }
    if _signature_accepts(lan_fn, "require_new"):
        lan_kwargs["require_new"] = True
    if watch_mode:
        if _signature_accepts(lan_fn, "watch"):
            lan_kwargs["watch"] = True
        if _signature_accepts(lan_fn, "on_token"):
            lan_kwargs["on_token"] = _on_token

    interrupted_watch = False
    profile: Any = None
    try:
        profile = lan_fn(**lan_kwargs)
    except KeyboardInterrupt:
        if not watch_mode:
            raise
        interrupted_watch = True
        if Path(cfg.captured_api_file).is_file():
            try:
                profile = load_captured_profile(cfg.captured_api_file)
            except CaptureError:
                profile = watch_state["latest_profile"]
        else:
            profile = watch_state["latest_profile"]

    if watch_mode and watch_state["latest_bundle"] is not None:
        if interrupted_watch:
            try:
                bundle = token_sync.load() or watch_state["latest_bundle"]
            except TokenSyncError:
                bundle = watch_state["latest_bundle"]
        else:
            bundle = watch_state["latest_bundle"]
    else:
        bundle = _sync_profile_to_bundle(profile)

    endpoints = list((profile.get("endpoints") or {}).keys()) if isinstance(profile, Mapping) else []
    flows_count = len(profile.get("flows") or []) if isinstance(profile, Mapping) else 0
    app_check_is_error = _is_bundle_error_token(bundle)
    has_id_token = bool(bundle and bundle.id_token)
    local_id = bundle.local_id if bundle else ""

    if args.json:
        json_out: dict[str, Any] = {
            "ok": True,
            "action": "ios-mitm",
            "output_path": str(cfg.captured_api_file),
            "lan_ip": announced["lan_ip"],
            "lan_port": announced["listen_port"],
            "flows_count": flows_count,
            "endpoints": endpoints,
            "token_synced": bool(bundle and bundle.app_check_token),
            "app_check_is_error": app_check_is_error,
            "has_id_token": has_id_token,
            "local_id": local_id,
            "masked_token": bundle.masked_token() if bundle else "",
            "ttl_seconds": round(bundle.ttl_seconds(), 2) if bundle else 0.0,
            "token_file": str(cfg.token_file),
        }
        if watch_mode:
            json_out["watch"] = True
            json_out["stopped"] = interrupted_watch
            json_out["sync_count"] = watch_state["sync_count"]
        _emit_json(json_out)
        return 0

    if watch_mode and interrupted_watch:
        sfprint(
            f"\n{c.GREEN}[*] Đã dừng --watch iPhone MITM "
            f"(đã tự đồng bộ {watch_state['sync_count']} lần).{c.RESET}"
        )
    else:
        sfprint(
            f"{c.GREEN}[+] Đã lưu profile iOS/LAN MITM vào {c.WHITE}{cfg.captured_api_file} "
            f"{c.GREEN}({flows_count} flows, {len(endpoints)} endpoints){c.RESET}"
        )
    if bundle and bundle.app_check_token:
        sfprint(
            f"{c.GREEN}[+] Token AppCheck đã đồng bộ vào {c.WHITE}{cfg.token_file}: "
            f"{c.YELLOW}{bundle.masked_token()} {c.WHITE}(TTL ~{int(bundle.ttl_seconds())}s"
            f" | id_token={'YES' if has_id_token else 'NO'}){c.RESET}"
        )
        if app_check_is_error:
            sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
    elif not (watch_mode and interrupted_watch):
        sfprint(
            f"{c.YELLOW}[!] Chưa bắt được X-Firebase-AppCheck từ thiết bị LAN trong {int(timeout)}s.{c.RESET}"
        )
    return 0


def _handle_sync_token(cfg: ToolConfig, args: argparse.Namespace) -> int:
    c = xColor(no_color=cfg.no_color)
    login_email, login_password = resolve_login_credentials(args)
    from_captured = getattr(args, "from_captured", None)
    token_api_url = str(getattr(cfg, "token_api_url", "") or "").strip()
    if args.manual_token:
        token_sync = build_token_sync(cfg)
        bundle = token_sync.set_manual_token(args.manual_token)
    elif from_captured:
        cap_path = Path(from_captured)
        if not cap_path.is_file():
            raise TokenSyncError(f"Captured profile file not found: {cap_path}")
        token_sync = build_token_sync(cfg)
        bundle = token_sync.sync_from_captured_profile(cap_path)
        if bundle is None:
            raise TokenSyncError(f"No valid AppCheck token found in captured profile: {cap_path}")
    elif token_api_url and not args.force_capture:
        token_sync = build_token_sync(cfg)
        fetch_fn = getattr(token_sync, "fetch_from_token_url", None)
        if callable(fetch_fn):
            bundle = fetch_fn(token_api_url, timeout=cfg.request_timeout)
        else:
            bundle = token_sync.sync_now(force=True)
    else:
        capturer = (
            build_capturer(
                cfg,
                args,
                login_email=login_email,
                login_password=login_password,
            )
            if (args.force_capture or cfg.auto_mumu_capture)
            else None
        )
        token_sync = build_token_sync(
            cfg,
            capturer=capturer,
            drive_ui=bool(args.drive_ui),
            capture_email=args.capture_email,
        )
        if args.force_capture:
            bundle = token_sync.sync_now(force=True)
        else:
            bundle = None
            loaded = token_sync.load()
            if loaded is not None and loaded.has_valid_app_check(token_sync.refresh_margin_seconds):
                bundle = loaded
            if bundle is None:
                bundle = token_sync.sync_from_captured_profile(cfg.captured_api_file)
            if bundle is None:
                bundle = token_sync.sync_now(force=False)

    bundle = _login_fallback_if_needed(
        cfg,
        token_sync,
        bundle,
        login_email,
        login_password,
        json_mode=bool(args.json),
    )
    assert bundle is not None

    app_check_is_error = _is_bundle_error_token(bundle)
    has_id_token = bool(bundle.id_token)
    if args.json:
        _emit_json(
            {
                "ok": True,
                "action": "sync-token",
                "source": bundle.source,
                "app_check_is_error": app_check_is_error,
                "has_id_token": has_id_token,
                "local_id": bundle.local_id,
                "masked_token": bundle.masked_token(),
                "ttl_seconds": round(bundle.ttl_seconds(), 2),
                "expiry": bundle.expiry,
                "token_file": str(cfg.token_file),
            }
        )
        return 0

    sfprint(
        f"{c.GREEN}[+] Token AppCheck sẵn sàng ({bundle.source}): "
        f"{c.YELLOW}{bundle.masked_token()} {c.WHITE}| TTL: {int(bundle.ttl_seconds())}s"
        f" | id_token={'YES' if has_id_token else 'NO'}"
        f"{f' (uid={bundle.local_id})' if bundle.local_id else ''}{c.RESET}"
    )
    if app_check_is_error:
        sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
    return 0


def _handle_friend_requests(cfg: ToolConfig, args: argparse.Namespace, *, auto_mode: bool) -> int:
    c = xColor(no_color=cfg.no_color)
    if not args.target:
        msg = "--target is required when running friend requests."
        if args.json:
            _emit_json({"ok": False, "error": msg})
        else:
            sfprint(f"{c.RED}[x] {msg}{c.RESET}")
        return 2

    login_email, login_password = resolve_login_credentials(args)
    need_capturer = bool(auto_mode or getattr(args, "force_capture", False))
    capturer = (
        build_capturer(
            cfg,
            args,
            login_email=login_email,
            login_password=login_password,
        )
        if need_capturer
        else None
    )
    token_sync = build_token_sync(
        cfg,
        capturer=capturer,
        drive_ui=bool(args.drive_ui),
        capture_email=args.capture_email,
    )
    proxy_pool = build_proxy_pool(
        cfg,
        no_proxy=bool(args.no_proxy),
        validate=bool(args.validate_proxies),
        cli_proxies=getattr(args, "proxy", None),
        rotating=bool(getattr(args, "rotating_proxy", False)),
    )
    stats = SessionStats()
    api_client = LocketApiClient(cfg, token_sync=token_sync, stats=stats)
    from_captured = getattr(args, "from_captured", None)
    if from_captured:
        cap_path = Path(from_captured)
        if not cap_path.is_file():
            raise TokenSyncError(f"Captured profile file not found: {cap_path}")
        token_sync.sync_from_captured_profile(cap_path)
        api_client.captured_profile = load_captured_profile(cap_path)
    if getattr(args, "manual_token", None):
        token_sync.set_manual_token(args.manual_token)
    runner_kwargs: dict[str, Any] = {
        "api_client": api_client,
        "proxy_pool": proxy_pool,
        "token_sync": token_sync,
        "capturer": capturer,
        "stats": stats,
        "quiet": bool(args.json),
    }
    if _signature_accepts(LocketRunner.__init__, "rate_limit_backoff"):
        raw_backoff = getattr(args, "rate_limit_backoff", None)
        runner_kwargs["rate_limit_backoff"] = (
            max(0.0, float(raw_backoff)) if raw_backoff is not None else 1.0
        )
    runner = LocketRunner(cfg, **runner_kwargs)

    effective_force_capture = bool(args.force_capture) or (
        auto_mode and not Path(cfg.captured_api_file).is_file()
    )

    try:
        token = runner.ensure_ready(force_capture=effective_force_capture)
        current_bundle = token_sync.current_bundle
        if login_email and login_password and (
            current_bundle is None or not current_bundle.id_token or not current_bundle.refresh_token
        ):
            current_bundle = _login_fallback_if_needed(
                cfg,
                token_sync,
                current_bundle,
                login_email,
                login_password,
                json_mode=bool(args.json),
            )
        token_is_error = _is_bundle_error_token(current_bundle) or is_error_app_check_token(token)
        if not args.json:
            pstats = proxy_pool.stats()
            rot_tag = (
                f" {c.GREEN}| Rotating: {c.WHITE}YES"
                if callable(getattr(proxy_pool, "has_rotating", None)) and proxy_pool.has_rotating()
                else ""
            )
            sfprint(
                f"{c.GREEN}[+] Token sẵn sàng | Proxies: {c.WHITE}{pstats['alive']}/{pstats['total']} "
                f"{c.GREEN}| Direct fallback: {c.WHITE}{pstats['direct_mode']}{rot_tag}{c.RESET}"
            )
            if token_is_error:
                sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
        runner.run_friend_requests(
            args.target,
            max_accounts=args.max_accounts,
            max_requests=args.max_requests,
            duration_seconds=args.duration,
        )
    except KeyboardInterrupt:
        if not args.json:
            sfprint(f"\n{c.YELLOW}[!] Đã nhận tín hiệu dừng (Ctrl+C).{c.RESET}")
            sfprint(stats.format_summary(no_color=cfg.no_color))
        return 130

    if args.json:
        cur = token_sync.current_bundle
        _emit_json(
            {
                "ok": True,
                "action": "auto" if auto_mode else "friend-requests",
                "target": args.target,
                "token_length": len(token),
                "app_check_is_error": token_is_error,
                "has_id_token": bool(cur and cur.id_token),
                "local_id": cur.local_id if cur else "",
                "proxy_stats": proxy_pool.stats(),
                "stats": stats.snapshot(),
            }
        )
    else:
        sfprint(stats.format_summary(no_color=cfg.no_color))
    return 0


def _handle_delete_incoming(cfg: ToolConfig, args: argparse.Namespace) -> int:
    c = xColor(no_color=cfg.no_color)
    email = (args.email or "").strip()
    password = args.password or ""

    if not email or not password:
        raw_account = getattr(args, "login_account", None)
        if raw_account is not None and str(raw_account).strip():
            acct_str = str(raw_account).strip()
            if ":" not in acct_str:
                msg = "Invalid --login-account format; expected email:password"
                if args.json:
                    _emit_json({"ok": False, "error": msg})
                else:
                    sfprint(f"{c.RED}[x] {msg}{c.RESET}")
                return 2
            left, right = acct_str.split(":", 1)
            left = left.strip()
            right = right.strip()
            if "@" not in left or not right:
                msg = "Invalid --login-account format; expected email:password"
                if args.json:
                    _emit_json({"ok": False, "error": msg})
                else:
                    sfprint(f"{c.RED}[x] {msg}{c.RESET}")
                return 2
            if not email:
                email = left
            if not password:
                password = right

        login_email = (getattr(args, "login_email", None) or "").strip()
        login_password = getattr(args, "login_password", None) or ""
        if not email and login_email:
            email = login_email
        if not password and login_password:
            password = login_password

    if not email:
        if sys.stdin is not None and sys.stdin.isatty() and not args.json:
            email = _prompt("Nhập email Locket", section="login", no_color=cfg.no_color)
        else:
            msg = "--email is required with --delete-incoming."
            if args.json:
                _emit_json({"ok": False, "error": msg})
            else:
                sfprint(f"{c.RED}[x] {msg}{c.RESET}")
            return 2

    if not password:
        if sys.stdin is not None and sys.stdin.isatty() and not args.json:
            try:
                password = getpass.getpass("Mật khẩu Locket: ")
            except EOFError:
                password = ""
        else:
            msg = "--password is required with --delete-incoming."
            if args.json:
                _emit_json({"ok": False, "error": msg})
            else:
                sfprint(f"{c.RED}[x] {msg}{c.RESET}")
            return 2

    token_sync = build_token_sync(cfg)
    proxy_pool = build_proxy_pool(
        cfg,
        no_proxy=bool(args.no_proxy),
        validate=bool(args.validate_proxies),
        cli_proxies=getattr(args, "proxy", None),
        rotating=bool(getattr(args, "rotating_proxy", False)),
    )
    stats = SessionStats()
    api_client = LocketApiClient(cfg, token_sync=token_sync, stats=stats)
    from_captured = getattr(args, "from_captured", None)
    if from_captured:
        cap_path = Path(from_captured)
        if not cap_path.is_file():
            raise TokenSyncError(f"Captured profile file not found: {cap_path}")
        token_sync.sync_from_captured_profile(cap_path)
        api_client.captured_profile = load_captured_profile(cap_path)
    else:
        try:
            token_sync.load()
        except TokenSyncError:
            pass
    runner = LocketRunner(
        cfg,
        api_client=api_client,
        proxy_pool=proxy_pool,
        token_sync=token_sync,
        stats=stats,
        quiet=bool(args.json),
    )

    try:
        deleted = runner.run_delete_incoming(
            email,
            password,
            limit=args.limit,
            num_threads=args.threads,
        )
    except KeyboardInterrupt:
        if not args.json:
            sfprint(f"\n{c.YELLOW}[!] Đã hủy xóa yêu cầu kết bạn.{c.RESET}")
            sfprint(stats.format_summary(no_color=cfg.no_color))
        return 130

    if args.json:
        _emit_json(
            {
                "ok": True,
                "action": "delete-incoming",
                "deleted": deleted,
                "stats": stats.snapshot(),
            }
        )
    else:
        sfprint(f"{c.GREEN}[+] Đã xóa thành công {c.WHITE}{deleted}{c.GREEN} yêu cầu kết bạn đến.{c.RESET}")
        sfprint(stats.format_summary(no_color=cfg.no_color))
    return 0


def _show_status(cfg: ToolConfig, args: argparse.Namespace) -> None:
    c = xColor(no_color=cfg.no_color)
    sfprint(f"{c.CYAN}--- TRẠNG THÁI HỆ THỐNG ---{c.RESET}")
    try:
        instances = discover_mumu_instances()
        if instances:
            for inst in instances:
                sfprint(
                    f"{c.GREEN}[+] MuMu #{inst.index} ({inst.name}): {c.WHITE}{inst.serial} "
                    f"| running={inst.is_running} | state={inst.player_state}{c.RESET}"
                )
        else:
            sfprint(f"{c.YELLOW}[!] Không tìm thấy instance MuMuPlayer nào.{c.RESET}")
        try:
            adb = AdbMumuClient(serial=args.serial, auto_connect=False)
            serial = adb.ensure_connected()
            dev = adb.device_info()
            pkg = adb.get_package_info(cfg.package_name)
            sfprint(
                f"{c.GREEN}[+] ADB Connected: {c.WHITE}{serial} | Android {dev.android_version} "
                f"| Root={dev.is_rooted} ({dev.root_method}){c.RESET}"
            )
            sfprint(
                f"{c.CYAN}[*] {pkg.package}: {c.WHITE}installed={pkg.installed}, "
                f"v{pkg.version_name}, pid={pkg.pid}{c.RESET}"
            )
        except AdbError as exc:
            sfprint(f"{c.YELLOW}[!] ADB chưa kết nối: {exc}{c.RESET}")
    except Exception as exc:
        sfprint(f"{c.YELLOW}[!] Lỗi kiểm tra MuMu: {exc}{c.RESET}")

    token_sync = build_token_sync(cfg)
    warned_error_token = False
    try:
        bundle = token_sync.load()
        if bundle and bundle.app_check_token:
            valid_tag = (
                f"{c.GREEN}VALID{c.RESET}"
                if bundle.has_valid_app_check(token_sync.refresh_margin_seconds)
                else f"{c.RED}EXPIRED{c.RESET}"
            )
            bundle_is_error = _is_bundle_error_token(bundle)
            sfprint(
                f"{c.CYAN}[*] Token ({cfg.token_file}): {c.YELLOW}{bundle.masked_token()} "
                f"{c.WHITE}[{valid_tag}{c.WHITE}] TTL={int(bundle.ttl_seconds())}s "
                f"source={bundle.source} app_check_is_error={bundle_is_error} "
                f"id_token={'YES' if bundle.id_token else 'NO'}"
                f"{f' uid={bundle.local_id}' if bundle.local_id else ''}{c.RESET}"
            )
            if bundle_is_error:
                warned_error_token = True
                sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
        else:
            sfprint(f"{c.YELLOW}[!] Chưa có token trong {cfg.token_file}.{c.RESET}")
    except TokenSyncError as exc:
        sfprint(f"{c.RED}[x] Lỗi đọc {cfg.token_file}: {exc}{c.RESET}")

    if Path(cfg.captured_api_file).is_file():
        try:
            prof = load_captured_profile(cfg.captured_api_file)
            prof_tok = str(prof.get("app_check_token") or "").strip()
            prof_is_error = bool(prof_tok) and (
                bool(prof.get("app_check_is_error")) or is_error_app_check_token(prof_tok)
            )
            sfprint(
                f"{c.CYAN}[*] Captured API ({cfg.captured_api_file}): "
                f"{c.WHITE}{len(prof.get('flows', []))} flows, {len(prof.get('endpoints', {}))} endpoints, "
                f"app_check_is_error={prof_is_error}{c.RESET}"
            )
            if prof_is_error and not warned_error_token:
                sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
        except CaptureError as exc:
            sfprint(f"{c.YELLOW}[!] Lỗi đọc {cfg.captured_api_file}: {exc}{c.RESET}")
    else:
        sfprint(f"{c.YELLOW}[!] Chưa có {cfg.captured_api_file}.{c.RESET}")

    cli_proxies = getattr(args, "proxy", None)
    pool = build_proxy_pool(
        cfg,
        no_proxy=bool(args.no_proxy),
        validate=False,
        cli_proxies=cli_proxies,
        rotating=bool(getattr(args, "rotating_proxy", False)),
    )
    pstats = pool.stats()
    source_desc = "CLI --proxy" if cli_proxies and not args.no_proxy else cfg.proxy_file
    rotating_label = (
        ", rotating=YES"
        if callable(getattr(pool, "has_rotating", None)) and pool.has_rotating()
        else ""
    )
    sfprint(
        f"{c.CYAN}[*] Proxy Pool ({source_desc}): {c.WHITE}total={pstats['total']}, "
        f"alive={pstats['alive']}, direct_mode={pstats['direct_mode']}{rotating_label}{c.RESET}"
    )


def _handle_get_token(cfg: ToolConfig, args: argparse.Namespace) -> int:
    if (
        getattr(args, "manual_token", None)
        or getattr(args, "from_captured", None)
        or getattr(args, "token_url", None)
    ):
        return _handle_sync_token(cfg, args)

    use_mumu = bool(
        getattr(args, "serial", None)
        or getattr(args, "_capture_mode_explicit", False)
        or getattr(args, "force_capture", False)
        or getattr(args, "capture_email", None)
        or getattr(args, "drive_ui", True) is False
    )
    if use_mumu and not bool(getattr(args, "watch", False)):
        return _handle_capture_api(cfg, args)
    return _handle_ios_mitm(cfg, args)


def run_interactive_menu(cfg: ToolConfig, args: argparse.Namespace) -> int:
    """Run simplified 3-mode interactive Vietnamese menu loop cleanly."""
    c = xColor(no_color=cfg.no_color)

    while True:
        _render_banner(cfg)
        sfprint(f"  {c.WHITE}[{c.GREEN}01{c.WHITE}] {c.YELLOW}Tự Lấy Token{c.RESET}")
        sfprint(f"  {c.WHITE}[{c.GREEN}02{c.WHITE}] {c.YELLOW}Spam Kết Bạn{c.RESET}")
        sfprint(f"  {c.WHITE}[{c.GREEN}03{c.WHITE}] {c.YELLOW}Hủy Kết Bạn{c.RESET}")
        sfprint(f"  {c.WHITE}[{c.RED}00{c.WHITE}] {c.RED}Thoát Tool{c.RESET}\n")

        try:
            choice = _prompt(
                "Hãy chọn chức năng",
                section="menu",
                no_color=cfg.no_color,
                eof_raises=True,
            ).strip()

            if choice in ("0", "00", "exit", "quit", "q"):
                sfprint(f"{c.GREEN}[*] Đã thoát PVTA spamlocket.{c.RESET}")
                return 0

            if choice in ("1", "01"):
                sfprint(f"  {c.WHITE}[{c.GREEN}1{c.WHITE}] {c.CYAN}Bắt từ iPhone qua Wi-Fi Proxy (1 lần){c.RESET}")
                sfprint(f"  {c.WHITE}[{c.GREEN}2{c.WHITE}] {c.CYAN}Giữ MITM iPhone tự gia hạn liên tục (--watch){c.RESET}")
                sfprint(f"  {c.WHITE}[{c.GREEN}3{c.WHITE}] {c.CYAN}Tự kết nối MuMuPlayer & bắt API/Token{c.RESET}")
                sfprint(f"  {c.WHITE}[{c.GREEN}4{c.WHITE}] {c.CYAN}Nhập URL HTTP (--token-url) hoặc nhập JWT thủ công{c.RESET}")
                sfprint(f"  {c.WHITE}[{c.RED}0{c.WHITE}] {c.RED}Quay lại{c.RESET}")
                tok_mode = _prompt(
                    "Chọn cách lấy token",
                    section="token",
                    default="0",
                    no_color=cfg.no_color,
                    eof_raises=True,
                ).strip()

                if tok_mode in ("0", "00", "back", "q"):
                    continue

                if tok_mode == "1":
                    port_raw = _prompt(
                        "Cổng LAN MITM proxy",
                        section="ios-mitm",
                        default=str(getattr(args, "lan_port", 8888) or 8888),
                        no_color=cfg.no_color,
                        eof_raises=True,
                    )
                    timeout_raw = _prompt(
                        "Thời gian chờ tối đa (giây)",
                        section="ios-mitm",
                        default="180",
                        no_color=cfg.no_color,
                        eof_raises=True,
                    )
                    ios_args = argparse.Namespace(**vars(args))
                    try:
                        ios_args.lan_port = int(port_raw)
                    except ValueError:
                        sfprint(f"{c.YELLOW}[!] Cổng không hợp lệ, dùng mặc định 8888.{c.RESET}")
                        ios_args.lan_port = 8888
                    try:
                        ios_args.capture_timeout = float(timeout_raw)
                    except ValueError:
                        sfprint(f"{c.YELLOW}[!] Timeout không hợp lệ, dùng mặc định 180s.{c.RESET}")
                        ios_args.capture_timeout = 180.0
                    ios_args.watch = False
                    try:
                        _handle_ios_mitm(cfg, ios_args)
                    except (CaptureError, TokenSyncError, ValueError, OSError) as exc:
                        sfprint(f"{c.RED}[x] Lỗi LAN MITM iOS: {exc}{c.RESET}")
                    continue

                if tok_mode == "2":
                    port_raw = _prompt(
                        "Cổng LAN MITM proxy",
                        section="ios-mitm",
                        default=str(getattr(args, "lan_port", 8888) or 8888),
                        no_color=cfg.no_color,
                        eof_raises=True,
                    )
                    ios_args = argparse.Namespace(**vars(args))
                    try:
                        ios_args.lan_port = int(port_raw)
                    except ValueError:
                        sfprint(f"{c.YELLOW}[!] Cổng không hợp lệ, dùng mặc định 8888.{c.RESET}")
                        ios_args.lan_port = 8888
                    ios_args.watch = True
                    ios_args.capture_timeout = 0.0
                    try:
                        _handle_ios_mitm(cfg, ios_args)
                    except (CaptureError, TokenSyncError, ValueError, OSError) as exc:
                        sfprint(f"{c.RED}[x] Lỗi LAN MITM iOS (--watch): {exc}{c.RESET}")
                    continue

                if tok_mode == "3":
                    try:
                        _handle_capture_api(cfg, args)
                    except (AdbError, CaptureError, TokenSyncError, ValueError) as exc:
                        sfprint(f"{c.RED}[x] Lỗi capture MuMu: {exc}{c.RESET}")
                    continue

                if tok_mode == "4":
                    raw_tok_input = _prompt(
                        "Nhập URL HTTP (--token-url) hoặc chuỗi JWT X-Firebase-AppCheck",
                        section="token",
                        no_color=cfg.no_color,
                        eof_raises=True,
                    ).strip()
                    if not raw_tok_input:
                        sfprint(f"{c.RED}[x] URL hoặc JWT token không được để trống.{c.RESET}")
                        continue
                    try:
                        lower_input = raw_tok_input.lower()
                        if lower_input.startswith(("http://", "https://")) or "://" in raw_tok_input:
                            valid_url = _normalize_http_url(raw_tok_input, "token_url")
                            url_cfg = copy.copy(cfg)
                            url_cfg.token_api_url = valid_url
                            ts = build_token_sync(url_cfg)
                            fetch_fn = getattr(ts, "fetch_from_token_url", None)
                            if callable(fetch_fn):
                                bundle = fetch_fn(valid_url, timeout=url_cfg.request_timeout)
                            else:
                                bundle = ts.sync_now(force=True)
                            if not bundle or not bundle.app_check_token or not bundle.has_valid_app_check(0.0):
                                sfprint(f"{c.RED}[x] URL không trả về AppCheck JWT hợp lệ.{c.RESET}")
                                continue
                        else:
                            ts = build_token_sync(cfg)
                            bundle = ts.set_manual_token(raw_tok_input)
                        is_err = _is_bundle_error_token(bundle)
                        sfprint(
                            f"{c.GREEN}[+] Token AppCheck đã lưu ({bundle.source}): "
                            f"{c.YELLOW}{bundle.masked_token()} {c.WHITE}(TTL ~{int(bundle.ttl_seconds())}s){c.RESET}"
                        )
                        if is_err:
                            sfprint(f"{c.YELLOW}{_ERROR_APPCHECK_WARNING}{c.RESET}")
                    except (TokenSyncError, ValueError) as exc:
                        sfprint(f"{c.RED}[x] Nạp token thất bại: {exc}{c.RESET}")
                    continue

                sfprint(f"{c.RED}[x] Lựa chọn không hợp lệ: {tok_mode!r}{c.RESET}")
                continue

            if choice in ("2", "02"):
                opt_cfg = cfg
                opt_args = argparse.Namespace(**vars(args))

                has_explicit_source = bool(
                    getattr(args, "manual_token", None)
                    or getattr(args, "from_captured", None)
                    or getattr(args, "force_capture", False)
                    or str(getattr(cfg, "token_api_url", "") or "").strip()
                )
                if not has_explicit_source:
                    check_ts = build_token_sync(cfg)
                    ready_bundle: Optional[TokenBundle] = None
                    try:
                        loaded_bundle = check_ts.load()
                        if (
                            loaded_bundle is not None
                            and loaded_bundle.has_valid_app_check(check_ts.refresh_margin_seconds)
                            and not _is_bundle_error_token(loaded_bundle)
                        ):
                            ready_bundle = loaded_bundle
                    except TokenSyncError:
                        ready_bundle = None

                    if ready_bundle is None:
                        try:
                            synced_bundle = check_ts.sync_from_captured_profile(cfg.captured_api_file)
                            if (
                                synced_bundle is not None
                                and synced_bundle.has_valid_app_check(check_ts.refresh_margin_seconds)
                                and not _is_bundle_error_token(synced_bundle)
                            ):
                                ready_bundle = synced_bundle
                        except TokenSyncError:
                            ready_bundle = None

                    if ready_bundle is None:
                        sfprint(
                            f"{c.YELLOW}[!] Chế độ Pure HTTP Requests không tự mở MuMu/ADB. "
                            f"Các endpoint createAccountWithEmailPassword/sendFriendRequest cần JWT X-Firebase-AppCheck hợp lệ (~1h; "
                            f"signupNewUser trả ADMIN_ONLY_OPERATION).{c.RESET}"
                        )
                        sfprint(f"  {c.WHITE}[{c.GREEN}1{c.WHITE}] {c.CYAN}Nhập JWT X-Firebase-AppCheck trực tiếp{c.RESET}")
                        sfprint(f"  {c.WHITE}[{c.GREEN}2{c.WHITE}] {c.CYAN}Nhập URL API Token HTTP (--token-url){c.RESET}")
                        sfprint(f"  {c.WHITE}[{c.GREEN}3{c.WHITE}] {c.CYAN}Bắt qua iPhone MITM{c.RESET}")
                        sfprint(f"  {c.WHITE}[{c.RED}0{c.WHITE}] {c.RED}Quay lại{c.RESET}")
                        tok_choice = _prompt(
                            "Chọn cách nạp token",
                            section="token",
                            default="0",
                            no_color=cfg.no_color,
                            eof_raises=True,
                        ).strip()

                        if tok_choice == "1":
                            manual_jwt = _prompt(
                                "Nhập JWT X-Firebase-AppCheck",
                                section="token",
                                no_color=cfg.no_color,
                                eof_raises=True,
                            ).strip()
                            if not manual_jwt:
                                sfprint(f"{c.RED}[x] Token JWT không được để trống.{c.RESET}")
                                continue
                            try:
                                check_ts.set_manual_token(manual_jwt)
                            except TokenSyncError as exc:
                                sfprint(f"{c.RED}[x] Lưu token thất bại: {exc}{c.RESET}")
                                continue
                        elif tok_choice == "2":
                            raw_url = _prompt(
                                "Nhập URL API Token HTTP",
                                section="token",
                                no_color=cfg.no_color,
                                eof_raises=True,
                            ).strip()
                            if not raw_url:
                                sfprint(f"{c.RED}[x] URL không được để trống.{c.RESET}")
                                continue
                            try:
                                valid_url = _normalize_http_url(raw_url, "token_url")
                                opt_cfg = copy.copy(cfg)
                                opt_cfg.token_api_url = valid_url
                                opt_args.token_url = valid_url
                                url_ts = build_token_sync(opt_cfg)
                                fetch_fn = getattr(url_ts, "fetch_from_token_url", None)
                                if callable(fetch_fn):
                                    fetched = fetch_fn(valid_url, timeout=opt_cfg.request_timeout)
                                else:
                                    fetched = url_ts.sync_now(force=True)
                                if not fetched or not fetched.has_valid_app_check(0.0) or _is_bundle_error_token(fetched):
                                    sfprint(f"{c.RED}[x] URL không trả về AppCheck JWT hợp lệ.{c.RESET}")
                                    continue
                            except (TokenSyncError, ValueError) as exc:
                                sfprint(f"{c.RED}[x] Lấy token từ URL thất bại: {exc}{c.RESET}")
                                continue
                        elif tok_choice == "3":
                            port_raw = _prompt(
                                "Cổng LAN MITM proxy",
                                section="ios-mitm",
                                default=str(getattr(args, "lan_port", 8888) or 8888),
                                no_color=cfg.no_color,
                                eof_raises=True,
                            )
                            timeout_raw = _prompt(
                                "Thời gian chờ tối đa (giây)",
                                section="ios-mitm",
                                default="180",
                                no_color=cfg.no_color,
                                eof_raises=True,
                            )
                            ios_args = argparse.Namespace(**vars(args))
                            try:
                                ios_args.lan_port = int(port_raw)
                            except ValueError:
                                ios_args.lan_port = 8888
                            try:
                                ios_args.capture_timeout = float(timeout_raw)
                            except ValueError:
                                ios_args.capture_timeout = 180.0
                            ios_args.watch = False
                            try:
                                _handle_ios_mitm(cfg, ios_args)
                            except (CaptureError, TokenSyncError, ValueError, OSError) as exc:
                                sfprint(f"{c.RED}[x] Lỗi LAN MITM iOS: {exc}{c.RESET}")
                                continue
                            post_mitm = check_ts.load()
                            if (
                                post_mitm is None
                                or not post_mitm.has_valid_app_check(check_ts.refresh_margin_seconds)
                                or _is_bundle_error_token(post_mitm)
                            ):
                                sfprint(f"{c.YELLOW}[!] Chưa thu được AppCheck JWT hợp lệ từ iPhone MITM.{c.RESET}")
                                continue
                        else:
                            continue

                target = _prompt(
                    "Nhập UID, Link Locket (locket.cam/...), hoặc @username",
                    section="target",
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                if not target:
                    sfprint(f"{c.RED}[x] Target không được để trống!{c.RESET}")
                    continue
                custom_name = _prompt(
                    "Tên hiển thị custom",
                    section="profile",
                    default=cfg.display_name,
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                if custom_name:
                    cfg.display_name = custom_name[:20]

                emoji_ans = _prompt(
                    "Bật Random Emoji? (y/n)",
                    section="emoji",
                    default="y" if cfg.use_emoji else "n",
                    no_color=cfg.no_color,
                    eof_raises=True,
                ).lower()
                cfg.use_emoji = emoji_ans in ("y", "yes", "1", "true")

                threads_ans = _prompt(
                    "Số luồng (1-200)",
                    section="threads",
                    default=str(cfg.num_threads),
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                try:
                    cfg.num_threads = max(1, min(200, int(threads_ans)))
                except ValueError:
                    sfprint(f"{c.YELLOW}[!] Số luồng không hợp lệ, giữ nguyên {cfg.num_threads}.{c.RESET}")

                max_acc_ans = _prompt(
                    "Giới hạn số tài khoản (Enter = không giới hạn)",
                    section="limit",
                    default="",
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                max_accounts: Optional[int] = None
                if max_acc_ans:
                    try:
                        max_accounts = max(1, int(max_acc_ans))
                    except ValueError:
                        sfprint(f"{c.YELLOW}[!] Giá trị max_accounts không hợp lệ, bỏ qua.{c.RESET}")
                if cfg.requests_per_account > 1:
                    sfprint(
                        f"{c.CYAN}[i] Mẹo tốc độ: đang gửi {cfg.requests_per_account} req/acc "
                        f"(dùng --requests-per-account 1 để tối ưu tốc độ gửi kb nhanh nhất).{c.RESET}"
                    )

                run_args = opt_args
                run_args.target = target
                run_args.max_accounts = max_accounts
                run_cfg = opt_cfg
                if run_cfg is not cfg:
                    run_cfg.display_name = cfg.display_name
                    run_cfg.use_emoji = cfg.use_emoji
                    run_cfg.num_threads = cfg.num_threads

                existing_proxy = getattr(args, "proxy", None)
                default_proxy = (
                    existing_proxy
                    if isinstance(existing_proxy, str)
                    else (", ".join(existing_proxy) if existing_proxy else "")
                )
                proxy_ans = _prompt(
                    "Proxy cụ thể (Enter để dùng proxy.txt)",
                    section="proxy",
                    default=default_proxy,
                    no_color=cfg.no_color,
                    eof_raises=True,
                ).strip()
                if proxy_ans:
                    if proxy_ans != default_proxy or not existing_proxy:
                        run_args.proxy = [proxy_ans]
                    run_args.no_proxy = False
                    strict_default = (
                        "n"
                        if (args.direct and not getattr(args, "strict_proxy", False))
                        else "y"
                    )
                    strict_ans = _prompt(
                        "Tắt fallback IP thật (strict proxy)? (y/n)",
                        section="proxy",
                        default=strict_default,
                        no_color=cfg.no_color,
                        eof_raises=True,
                    ).lower()
                    strict_on = strict_ans in ("y", "yes", "1", "true")
                    run_args.strict_proxy = strict_on
                    if run_cfg is cfg:
                        run_cfg = copy.copy(cfg)
                    run_cfg.allow_direct_fallback = not strict_on

                    rot_default = (
                        "y"
                        if (
                            getattr(args, "rotating_proxy", False)
                            or "(rotating" in proxy_ans.lower()
                            or "# rotating" in proxy_ans.lower()
                        )
                        else "n"
                    )
                    rot_ans = _prompt(
                        "Proxy xoay (rotating proxy)? (y/n)",
                        section="proxy",
                        default=rot_default,
                        no_color=cfg.no_color,
                        eof_raises=True,
                    ).lower()
                    run_args.rotating_proxy = rot_ans in ("y", "yes", "1", "true")

                try:
                    _handle_friend_requests(run_cfg, run_args, auto_mode=False)
                except (AdbError, CaptureError, TokenSyncError, LocketApiError, RunnerError, ValueError) as exc:
                    sfprint(f"{c.RED}[x] Lỗi thực thi: {exc}{c.RESET}")
                continue

            if choice in ("3", "03"):
                email = _prompt(
                    "Nhập email Locket",
                    section="login",
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                if not email:
                    sfprint(f"{c.RED}[x] Email không được để trống!{c.RESET}")
                    continue
                password = _prompt(
                    "Nhập mật khẩu",
                    section="login",
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                if not password:
                    sfprint(f"{c.RED}[x] Mật khẩu không được để trống!{c.RESET}")
                    continue
                lim_raw = _prompt(
                    "Giới hạn số lượng xóa (Enter = tất cả)",
                    section="limit",
                    default="",
                    no_color=cfg.no_color,
                    eof_raises=True,
                )
                limit_val: Optional[int] = None
                if lim_raw:
                    try:
                        limit_val = max(1, int(lim_raw))
                    except ValueError:
                        sfprint(f"{c.YELLOW}[!] Số lượng không hợp lệ, xóa toàn bộ.{c.RESET}")

                del_args = argparse.Namespace(**vars(args))
                del_args.email = email
                del_args.password = password
                del_args.limit = limit_val
                try:
                    _handle_delete_incoming(cfg, del_args)
                except (LocketApiError, RunnerError, TokenSyncError, ValueError) as exc:
                    sfprint(f"{c.RED}[x] Lỗi xóa yêu cầu kết bạn: {exc}{c.RESET}")
                continue

            sfprint(f"{c.RED}[x] Lựa chọn không hợp lệ: {choice!r}{c.RESET}")
        except EOFError:
            sfprint(f"\n{c.GREEN}[*] Đã thoát PVTA spamlocket.{c.RESET}")
            return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI main entry point returning a POSIX/Windows process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    prev_no_color = xColor.is_no_color()
    c = xColor(no_color=bool(getattr(args, "no_color", False) or getattr(args, "json", False)))

    has_action = bool(
        args.verify_adb
        or args.capture_api
        or args.ios_mitm
        or args.sync_token
        or args.get_token
        or args.from_captured
        or args.auto
        or args.target
        or args.delete_incoming
    )

    try:
        cfg = load_runtime_config(args)
        cfg.apply_runtime()
        c = xColor(no_color=cfg.no_color)

        if args.verify_adb:
            return _handle_verify_adb(cfg, args)
        if args.capture_api:
            return _handle_capture_api(cfg, args)
        if args.ios_mitm:
            return _handle_ios_mitm(cfg, args)
        if args.sync_token:
            return _handle_sync_token(cfg, args)
        if args.get_token:
            return _handle_get_token(cfg, args)
        if args.delete_incoming:
            return _handle_delete_incoming(cfg, args)
        if args.auto or args.target:
            return _handle_friend_requests(cfg, args, auto_mode=bool(args.auto))
        if args.from_captured:
            return _handle_sync_token(cfg, args)

        if args.json and not has_action:
            _emit_json({"ok": False, "error": "Specify an action flag when using --json."})
            return 2

        return run_interactive_menu(cfg, args)
    except KeyboardInterrupt:
        if not args.json:
            sfprint(f"\n{c.YELLOW}[!] Đã dừng bởi người dùng.{c.RESET}")
        return 130
    except (AdbError, CaptureError, TokenSyncError, LocketApiError, RunnerError, ValueError) as exc:
        if args.json:
            _emit_json({"ok": False, "error": str(exc), "error_type": type(exc).__name__})
        else:
            sfprint(f"{c.RED}[x] {exc}{c.RESET}")
        return 1
    finally:
        xColor.set_no_color(prev_no_color)


__all__ = [
    "build_capturer",
    "build_parser",
    "build_proxy_pool",
    "build_token_sync",
    "load_runtime_config",
    "main",
    "parse_credentials_from_txt",
    "resolve_login_credentials",
    "run_interactive_menu",
]

if __name__ == "__main__":
    raise SystemExit(main())
