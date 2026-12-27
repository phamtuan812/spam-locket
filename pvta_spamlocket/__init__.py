"""PVTA spamlocket modular package."""

from __future__ import annotations

from pvta_spamlocket.adb_mumu import (
    DEFAULT_MUMU_PORTS,
    AdbError,
    AdbMumuClient,
    AdbTimeoutError,
    DeviceInfo,
    MuMuInstance,
    PackageInfo,
    discover_mumu_instances,
    find_adb_binary,
    find_mumu_manager,
)
from pvta_spamlocket.capture import (
    CaptureError,
    MuMuApiCapturer,
    compute_android_cert_hash,
    drive_signup_ui,
    ensure_mitmproxy_ca,
    find_ui_node,
    install_mitm_ca_android15,
    load_captured_profile,
    parse_ui_nodes,
    save_captured_profile,
)
from pvta_spamlocket.config import (
    DEFAULT_PROXY_SOURCES,
    PRINT_LOCK,
    SessionStats,
    ToolConfig,
    configure_ssl_warnings,
    safe_console_utf8,
    sfprint,
    xColor,
)
from pvta_spamlocket.locket_api import (
    ApiResult,
    AuthTokens,
    LocketApiClient,
    LocketApiError,
)
from pvta_spamlocket.proxy_pool import (
    ProxyEntry,
    ProxyPool,
    parse_proxy_line,
)
from pvta_spamlocket.runner import (
    LocketRunner,
    RunnerError,
    RunnerEvent,
    random_email,
    random_password,
    random_username,
)
from pvta_spamlocket.token_sync import (
    TokenBundle,
    TokenSyncError,
    TokenSyncManager,
)

__version__ = "2.0.0"

__all__ = [
    "__version__",
    # config
    "DEFAULT_PROXY_SOURCES",
    "PRINT_LOCK",
    "SessionStats",
    "ToolConfig",
    "configure_ssl_warnings",
    "safe_console_utf8",
    "sfprint",
    "xColor",
    # adb_mumu
    "AdbError",
    "AdbMumuClient",
    "AdbTimeoutError",
    "DEFAULT_MUMU_PORTS",
    "DeviceInfo",
    "MuMuInstance",
    "PackageInfo",
    "discover_mumu_instances",
    "find_adb_binary",
    "find_mumu_manager",
    # proxy_pool
    "ProxyEntry",
    "ProxyPool",
    "parse_proxy_line",
    # capture
    "CaptureError",
    "MuMuApiCapturer",
    "compute_android_cert_hash",
    "drive_signup_ui",
    "ensure_mitmproxy_ca",
    "find_ui_node",
    "install_mitm_ca_android15",
    "load_captured_profile",
    "parse_ui_nodes",
    "save_captured_profile",
    # token_sync
    "TokenBundle",
    "TokenSyncError",
    "TokenSyncManager",
    # locket_api
    "ApiResult",
    "AuthTokens",
    "LocketApiClient",
    "LocketApiError",
    # runner
    "LocketRunner",
    "RunnerError",
    "RunnerEvent",
    "random_email",
    "random_password",
    "random_username",
]
