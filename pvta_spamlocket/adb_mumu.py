"""MuMuPlayer ADB auto-discovery, connection management, and device controller.

Designed for Windows + MuMuPlayer (Android 15) with consistent single-adb-binary
selection (avoiding port 5037 daemon restarts), MuMuManager JSON discovery plus
TCP port-scan fallback, KernelSU/su/adb-root support, package management, HTTP
proxy + adb reverse helpers, file transfer, and UI automation primitives.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import base64
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Optional, Sequence


DEFAULT_MUMU_PORTS: tuple[int, ...] = (16384, 16416, 16448, 7555, 5555)
DUSK_BINARY_PATH: str = "/system/xbin/dusk"

_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
_KEYEVENT_RE = re.compile(r"^[A-Za-z0-9_]+$")
_ACTIVITY_RE = re.compile(r"^[A-Za-z0-9_./$]+$")

_TRANSIENT_ADB_ERRORS = (
    "not found",
    "device offline",
    "offline",
    "cannot connect to daemon",
    "daemon not running",
    "daemon still not running",
    "protocol fault",
    "connection reset",
    "broken pipe",
    "error: closed",
    "closed",
)

_WINDOWS_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


class AdbError(RuntimeError):
    """Raised when an ADB or MuMuPlayer control operation fails."""

    def __init__(
        self,
        message: str,
        *,
        returncode: Optional[int] = None,
        cmd: Optional[Sequence[str]] = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.cmd = list(cmd) if cmd is not None else None
        self.stdout = stdout
        self.stderr = stderr


class AdbTimeoutError(AdbError):
    """Raised when an ADB or MuMuManager subprocess call times out."""


@dataclass(slots=True)
class MuMuInstance:
    """Represents a discovered MuMuPlayer emulator instance."""

    index: int
    name: str
    adb_host: str
    adb_port: int
    is_android_started: bool = False
    is_process_started: bool = False
    player_state: str = ""
    android_version: str = ""
    pid: Optional[int] = None
    source: str = "mumumanager"
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def serial(self) -> str:
        return f"{self.adb_host}:{self.adb_port}"

    @property
    def is_running(self) -> bool:
        return bool(
            self.is_android_started
            or self.player_state == "start_finished"
            or self.source == "port_scan"
        )


@dataclass(slots=True)
class DeviceInfo:
    """Android device properties and root capabilities for a connected instance."""

    serial: str
    android_version: str
    sdk_int: Optional[int]
    abis: list[str]
    model: str
    manufacturer: str = ""
    is_rooted: bool = False
    root_method: Optional[str] = None
    uid: Optional[int] = None
    dusk_present: bool = False
    su_present: bool = False


@dataclass(slots=True)
class PackageInfo:
    """Package metadata gathered from PackageManager and process table."""

    package: str
    installed: bool
    version_name: Optional[str] = None
    version_code: Optional[int] = None
    code_path: Optional[str] = None
    primary_cpu_abi: Optional[str] = None
    pid: Optional[int] = None
    uid: Optional[int] = None

    @property
    def versionName(self) -> Optional[str]:
        return self.version_name

    @property
    def versionCode(self) -> Optional[int]:
        return self.version_code

    @property
    def codePath(self) -> Optional[str]:
        return self.code_path

    @property
    def primaryCpuAbi(self) -> Optional[str]:
        return self.primary_cpu_abi


def _run_subprocess(
    args: Sequence[str],
    *,
    timeout: float,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess with explicit timeout and UTF-8 decoding."""
    cmd = [str(a) for a in args]
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if _WINDOWS_NO_WINDOW:
        kwargs["creationflags"] = _WINDOWS_NO_WINDOW
    try:
        proc = subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        raise AdbTimeoutError(
            f"Command timed out after {timeout}s: {' '.join(cmd)}",
            cmd=cmd,
            stdout=out,
            stderr=err,
        ) from exc
    except OSError as exc:
        raise AdbError(f"Failed to execute command {' '.join(cmd)}: {exc}", cmd=cmd) from exc

    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise AdbError(
            f"Command exited with code {proc.returncode}: {detail or ' '.join(cmd)}",
            returncode=proc.returncode,
            cmd=cmd,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    return proc


def _iter_mumu_registry_dirs() -> list[Path]:
    """Query Windows Uninstall registry keys for MuMuPlayer install directories."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    roots_and_paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    found: list[Path] = []
    for root, subkey_path in roots_and_paths:
        try:
            with winreg.OpenKey(root, subkey_path) as parent:
                count = winreg.QueryInfoKey(parent)[0]
                for idx in range(count):
                    try:
                        name = winreg.EnumKey(parent, idx)
                        with winreg.OpenKey(parent, name) as item:
                            display_name = ""
                            try:
                                display_name = str(winreg.QueryValueEx(item, "DisplayName")[0])
                            except OSError:
                                pass
                            if "mumu" not in display_name.lower() and "mumu" not in name.lower():
                                continue
                            for val_name in ("InstallLocation", "DisplayIcon"):
                                try:
                                    raw_val = str(winreg.QueryValueEx(item, val_name)[0]).strip().strip('"')
                                except OSError:
                                    continue
                                if not raw_val:
                                    continue
                                path = Path(raw_val.split(",")[0])
                                if path.suffix.lower() in (".exe", ".ico"):
                                    path = path.parent
                                    if path.name.lower() in ("nx_main", "shell"):
                                        path = path.parent
                                found.append(path)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def find_mumu_manager(preferred_path: Optional[str | Path] = None) -> Optional[str]:
    """Locate MuMuManager.exe on Windows."""
    candidates: list[Path] = []
    if preferred_path:
        candidates.append(Path(preferred_path))

    env_path = os.environ.get("MUMU_MANAGER_PATH")
    if env_path:
        candidates.append(Path(env_path))

    common_roots = [
        Path(r"D:\Program Files\Netease\MuMuPlayer"),
        Path(r"C:\Program Files\Netease\MuMuPlayer"),
        Path(r"D:\Program Files\Netease\MuMuPlayerGlobal-12.0"),
        Path(r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0"),
        Path(r"D:\Program Files\Netease\MuMuPlayer-12.0"),
        Path(r"C:\Program Files\Netease\MuMuPlayer-12.0"),
        Path(r"C:\Program Files (x86)\Netease\MuMuPlayer"),
    ]
    for base in [*common_roots, *_iter_mumu_registry_dirs()]:
        candidates.append(base / "nx_main" / "MuMuManager.exe")
        candidates.append(base / "shell" / "MuMuManager.exe")
        candidates.append(base / "MuMuManager.exe")

    seen: set[str] = set()
    for candidate in candidates:
        norm = os.path.normcase(str(candidate))
        if norm in seen:
            continue
        seen.add(norm)
        if candidate.is_file():
            return str(candidate)

    for exe_name in ("MuMuManager.exe", "MuMuManager"):
        which_hit = shutil.which(exe_name)
        if which_hit:
            return which_hit
    return None


def find_adb_binary(
    preferred_path: Optional[str | Path] = None,
    mumu_manager_path: Optional[str | Path] = None,
) -> str:
    """Resolve ONE consistent adb executable path.

    Preference order:
      1. Explicit `preferred_path`
      2. `PVTA_ADB_PATH` / `ADB_PATH` environment variable
      3. `D:\\platform-tools\\adb.exe` (and `C:\\platform-tools\\adb.exe`, SDK env)
      4. `adb` on PATH
      5. Bundled MuMu `nx_main\\adb.exe` / `shell\\adb.exe`
    """
    candidates: list[Path] = []
    if preferred_path:
        p = Path(preferred_path)
        if p.is_file():
            return str(p)
        which_pref = shutil.which(str(preferred_path))
        if which_pref:
            return which_pref
        raise AdbError(f"Preferred adb binary not found: {preferred_path}")

    for env_key in ("PVTA_ADB_PATH", "ADB_PATH"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val))

    candidates.extend(
        [
            Path(r"D:\platform-tools\adb.exe"),
            Path(r"C:\platform-tools\adb.exe"),
        ]
    )
    for sdk_env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk_dir = os.environ.get(sdk_env)
        if sdk_dir:
            exe = "adb.exe" if sys.platform == "win32" else "adb"
            candidates.append(Path(sdk_dir) / "platform-tools" / exe)

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    for exe_name in ("adb", "adb.exe"):
        which_hit = shutil.which(exe_name)
        if which_hit:
            return which_hit

    mgr = find_mumu_manager(mumu_manager_path)
    if mgr:
        mgr_dir = Path(mgr).parent
        for adb_candidate in (
            mgr_dir / "adb.exe",
            mgr_dir.parent / "nx_main" / "adb.exe",
            mgr_dir.parent / "shell" / "adb.exe",
        ):
            if adb_candidate.is_file():
                return str(adb_candidate)

    raise AdbError("No adb binary found (checked D:\\platform-tools\\adb.exe, PATH, and MuMuPlayer).")


def _coerce_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        lowered = val.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off", ""):
            return False
    return default


def _coerce_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _extract_json_payload(text: str) -> Any:
    """Parse JSON from MuMuManager stdout, tolerating leading/trailing log lines."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Empty MuMuManager output")
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        for idx, ch in enumerate(stripped):
            if ch not in "{[":
                continue
            try:
                obj, _ = decoder.raw_decode(stripped, idx)
                return obj
            except json.JSONDecodeError:
                continue
        raise ValueError(f"No valid JSON payload found in MuMuManager output: {stripped[:120]!r}")


def parse_mumu_info_json(payload: str) -> list[MuMuInstance]:
    """Parse `MuMuManager.exe info -v all` (or single-VM) JSON into MuMuInstance objects."""
    data = _extract_json_payload(payload)
    entries: list[tuple[Optional[str], dict[str, Any]]] = []

    if isinstance(data, dict):
        if "adb_port" in data or "player_state" in data or "is_android_started" in data:
            entries.append((str(data.get("index", "0")), data))
        else:
            for key, val in data.items():
                if isinstance(val, dict):
                    entries.append((str(key), val))
    elif isinstance(data, list):
        for idx, val in enumerate(data):
            if isinstance(val, dict):
                entries.append((str(val.get("index", idx)), val))

    instances: list[MuMuInstance] = []
    for key, item in entries:
        port = _coerce_int(item.get("adb_port"))
        if port is None or not (1 <= port <= 65535):
            continue
        host = str(item.get("adb_host_ip") or "127.0.0.1").strip() or "127.0.0.1"
        idx = _coerce_int(item.get("index"), _coerce_int(key, 0))
        assert idx is not None
        instances.append(
            MuMuInstance(
                index=idx,
                name=str(item.get("name") or f"MuMu-{idx}"),
                adb_host=host,
                adb_port=port,
                is_android_started=_coerce_bool(item.get("is_android_started"), False),
                is_process_started=_coerce_bool(item.get("is_process_started"), False),
                player_state=str(item.get("player_state") or ""),
                android_version=str(item.get("android_version") or ""),
                pid=_coerce_int(item.get("pid")),
                source="mumumanager",
                raw=dict(item),
            )
        )

    instances.sort(key=lambda inst: (not inst.is_running, inst.index, inst.adb_port))
    return instances


def scan_adb_ports(
    host: str = "127.0.0.1",
    ports: Sequence[int] = DEFAULT_MUMU_PORTS,
    *,
    timeout: float = 0.4,
) -> list[MuMuInstance]:
    """Probe localhost TCP ports commonly bound by MuMuPlayer ADB forwarding."""
    discovered: list[MuMuInstance] = []
    seen_ports: set[int] = set()
    for idx, port in enumerate(ports):
        if port in seen_ports or not (1 <= int(port) <= 65535):
            continue
        seen_ports.add(int(port))
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                discovered.append(
                    MuMuInstance(
                        index=idx,
                        name=f"MuMu-Port-{port}",
                        adb_host=host,
                        adb_port=int(port),
                        is_android_started=True,
                        is_process_started=True,
                        player_state="port_open",
                        source="port_scan",
                    )
                )
        except OSError:
            continue
    return discovered


def discover_mumu_instances(
    mumu_manager_path: Optional[str | Path] = None,
    *,
    only_running: bool = False,
    fallback_port_scan: bool = True,
    ports: Sequence[int] = DEFAULT_MUMU_PORTS,
    timeout: float = 8.0,
    port_scan_timeout: float = 0.4,
) -> list[MuMuInstance]:
    """Discover MuMuPlayer instances via MuMuManager.exe plus localhost TCP port-scan fallback."""
    instances: list[MuMuInstance] = []
    mgr = find_mumu_manager(mumu_manager_path)
    if mgr:
        try:
            proc = _run_subprocess([mgr, "info", "-v", "all"], timeout=timeout, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                instances = parse_mumu_info_json(proc.stdout)
        except (AdbError, ValueError, json.JSONDecodeError):
            instances = []

    if only_running:
        filtered = [inst for inst in instances if inst.is_running]
    else:
        filtered = list(instances)

    has_running = any(inst.is_running for inst in filtered)
    if fallback_port_scan and (not filtered or not has_running):
        known = {(inst.adb_host, inst.adb_port) for inst in filtered}
        for scanned in scan_adb_ports("127.0.0.1", ports=ports, timeout=port_scan_timeout):
            if (scanned.adb_host, scanned.adb_port) not in known:
                filtered.append(scanned)
                known.add((scanned.adb_host, scanned.adb_port))

    filtered.sort(key=lambda inst: (not inst.is_running, inst.source != "mumumanager", inst.index, inst.adb_port))
    return filtered


def _validate_package_name(pkg: str) -> str:
    cleaned = pkg.strip()
    if not _PACKAGE_RE.match(cleaned):
        raise ValueError(f"Invalid Android package name: {pkg!r}")
    return cleaned


def _format_input_text(text: str) -> str:
    """Format text safely for Android `input text` over `/system/bin/sh`."""
    encoded = text.replace(" ", "%s")
    return shlex.quote(encoded)


def build_mumu_sh_command(cmd: str, *, rc_marker: str = "__PVTA_RC__") -> str:
    """Build a base64-safe shell wrapper for `MuMuManager.exe sh -v <idx> -c` with exit code marker."""
    encoded = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    return f"echo {encoded} | base64 -d | sh; echo {rc_marker}=$?"


def build_root_shell_command(
    cmd: str,
    method: str,
    *,
    dusk_path: str = DUSK_BINARY_PATH,
) -> str:
    """Construct a shell command wrapped for the selected root elevation method."""
    if method in ("direct", "adb_root"):
        return cmd
    if method == "dusk":
        return f"{dusk_path} sh -c {shlex.quote(cmd)}"
    if method == "su":
        return f"su -c {shlex.quote(cmd)}"
    if method == "mumumanager":
        return build_mumu_sh_command(cmd)
    raise AdbError(f"Unsupported root execution method: {method!r}")


class AdbMumuClient:
    """Production ADB controller tailored for MuMuPlayer Android 15 on Windows."""

    def __init__(
        self,
        serial: Optional[str] = None,
        *,
        host: str = "127.0.0.1",
        port: Optional[int] = None,
        adb_path: Optional[str | Path] = None,
        mumu_manager_path: Optional[str | Path] = None,
        vm_index: Optional[int] = None,
        default_timeout: float = 15.0,
        retry_count: int = 2,
        retry_delay: float = 0.35,
        auto_connect: bool = False,
        root_method: Optional[str] = None,
    ) -> None:
        self._mumu_manager_disabled = mumu_manager_path == ""
        self.mumu_manager_path = (
            str(mumu_manager_path) if (mumu_manager_path and not self._mumu_manager_disabled) else None
        )
        self.adb_path = find_adb_binary(
            adb_path,
            mumu_manager_path=None if self._mumu_manager_disabled else self.mumu_manager_path,
        )
        self.default_timeout = float(default_timeout)
        self.retry_count = max(0, int(retry_count))
        self.retry_delay = max(0.0, float(retry_delay))
        self._forced_root_method = root_method
        self._cached_root_method: Optional[str] = None
        self._cached_vm_index: Optional[int] = vm_index
        self._reverse_ports: set[int] = set()

        if serial:
            self.serial: Optional[str] = serial.strip()
        elif port is not None:
            self.serial = f"{host}:{int(port)}"
        else:
            self.serial = None

        if auto_connect:
            self.ensure_connected()

    @staticmethod
    def _is_transient_failure(proc: subprocess.CompletedProcess[str]) -> bool:
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        return any(marker in combined for marker in _TRANSIENT_ADB_ERRORS)

    def _run_adb_raw(
        self,
        args: Sequence[str],
        *,
        timeout: Optional[float] = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return _run_subprocess(
            [self.adb_path, *args],
            timeout=timeout or self.default_timeout,
            check=check,
        )

    def _get_device_state(self, serial: str, *, timeout: Optional[float] = None) -> str:
        proc = self._run_adb_raw(["-s", serial, "get-state"], timeout=timeout or 5.0, check=False)
        if proc.returncode == 0:
            return proc.stdout.strip()
        return ""

    def _connect_serial(self, serial: str, *, timeout: Optional[float] = None) -> None:
        if ":" in serial:
            proc = self._run_adb_raw(["connect", serial], timeout=timeout or 10.0, check=False)
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            lowered = combined.lower()
            if proc.returncode != 0 or any(
                err in lowered for err in ("unable to connect", "cannot connect", "failed to connect", "refused")
            ):
                raise AdbError(
                    f"adb connect {serial} failed: {combined}",
                    returncode=proc.returncode,
                    cmd=[self.adb_path, "connect", serial],
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                )

    def ensure_connected(
        self,
        *,
        force_reconnect: bool = False,
        timeout: Optional[float] = None,
    ) -> str:
        """Ensure ADB is connected to the target (or auto-discovered) MuMu instance."""
        if not self.serial:
            instances = discover_mumu_instances(
                self.mumu_manager_path,
                only_running=True,
                fallback_port_scan=True,
            )
            if not instances:
                instances = discover_mumu_instances(
                    self.mumu_manager_path,
                    only_running=False,
                    fallback_port_scan=True,
                )
            if not instances:
                raise AdbError("No MuMuPlayer ADB instance discovered via MuMuManager or TCP port scan.")
            self.serial = instances[0].serial

        if not force_reconnect and self._get_device_state(self.serial, timeout=timeout) == "device":
            return self.serial

        last_err: Optional[AdbError] = None
        for attempt in range(self.retry_count + 1):
            try:
                if force_reconnect and ":" in self.serial and attempt == 0:
                    pass
                self._connect_serial(self.serial, timeout=timeout)
                state = self._get_device_state(self.serial, timeout=timeout)
                if state == "device":
                    return self.serial
                if state == "offline" and ":" in self.serial:
                    self._run_adb_raw(["disconnect", self.serial], timeout=5.0, check=False)
                    if self.retry_delay > 0:
                        time.sleep(self.retry_delay)
                    self._connect_serial(self.serial, timeout=timeout)
                    if self._get_device_state(self.serial, timeout=timeout) == "device":
                        return self.serial
                last_err = AdbError(f"Device {self.serial} state is {state or 'unknown'} after connect")
            except AdbError as exc:
                last_err = exc
            if attempt < self.retry_count and self.retry_delay > 0:
                time.sleep(self.retry_delay)

        raise last_err or AdbError(f"Failed to connect to MuMu ADB device {self.serial}")

    def disconnect(self) -> None:
        """Disconnect from the current network serial if set."""
        if self.serial and ":" in self.serial:
            self._run_adb_raw(["disconnect", self.serial], timeout=5.0, check=False)

    def _run_device_adb(
        self,
        args: Sequence[str],
        *,
        timeout: Optional[float] = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if not self.serial:
            self.ensure_connected(timeout=timeout)
        assert self.serial is not None

        last_proc: Optional[subprocess.CompletedProcess[str]] = None
        for attempt in range(self.retry_count + 1):
            cmd = ["-s", self.serial, *args]
            proc = self._run_adb_raw(cmd, timeout=timeout, check=False)
            last_proc = proc
            if proc.returncode == 0:
                return proc
            if attempt < self.retry_count and self._is_transient_failure(proc):
                self._cached_root_method = None
                if self.retry_delay > 0:
                    time.sleep(self.retry_delay)
                self.ensure_connected(force_reconnect=True, timeout=timeout)
                continue
            break

        assert last_proc is not None
        if check and last_proc.returncode != 0:
            detail = (last_proc.stderr or last_proc.stdout or "").strip()
            raise AdbError(
                f"ADB command failed ({last_proc.returncode}): {detail or ' '.join(args)}",
                returncode=last_proc.returncode,
                cmd=[self.adb_path, "-s", self.serial, *args],
                stdout=last_proc.stdout or "",
                stderr=last_proc.stderr or "",
            )
        return last_proc

    def try_adb_root(self, *, timeout: Optional[float] = None) -> bool:
        """Attempt `adb root` and verify whether shell runs as uid=0."""
        if not self.serial:
            self.ensure_connected(timeout=timeout)
        assert self.serial is not None

        proc = self._run_adb_raw(["-s", self.serial, "root"], timeout=timeout or 10.0, check=False)
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if proc.returncode != 0 or any(
            err in combined for err in ("cannot run as root", "production builds", "permission denied")
        ):
            return False

        if "already running as root" not in combined and self.retry_delay > 0:
            time.sleep(self.retry_delay)

        try:
            self.ensure_connected(force_reconnect=True, timeout=timeout)
        except AdbError:
            return False

        uid_out = self.run_shell("id -u", root=False, timeout=timeout, check=False).strip()
        if uid_out.splitlines() and uid_out.splitlines()[-1].strip() == "0":
            self._cached_root_method = "adb_root"
            return True
        return False

    def _get_mumu_manager(self) -> Optional[str]:
        if self._mumu_manager_disabled:
            return None
        return find_mumu_manager(self.mumu_manager_path)

    def resolve_vm_index(self, *, force_refresh: bool = False) -> Optional[int]:
        """Resolve the MuMuPlayer VM index corresponding to `self.serial`."""
        if not force_refresh and self._cached_vm_index is not None:
            return self._cached_vm_index
        mgr = self._get_mumu_manager()
        if not mgr:
            return None
        if not self.serial:
            self.ensure_connected()
        if not self.serial:
            return None
        try:
            instances = discover_mumu_instances(
                mgr,
                only_running=False,
                fallback_port_scan=False,
                timeout=min(self.default_timeout, 8.0),
            )
        except (AdbError, ValueError):
            return None

        for inst in instances:
            if inst.serial == self.serial:
                self._cached_vm_index = inst.index
                return inst.index
        if ":" in self.serial:
            target_port = _coerce_int(self.serial.rsplit(":", 1)[1])
            for inst in instances:
                if target_port is not None and inst.adb_port == target_port:
                    self._cached_vm_index = inst.index
                    return inst.index
        return None

    def _run_mumu_root_shell(
        self,
        cmd: str,
        *,
        timeout: Optional[float] = None,
        check: bool = True,
    ) -> str:
        mgr = self._get_mumu_manager()
        vm_index = self.resolve_vm_index()
        if not mgr or vm_index is None:
            raise AdbError("MuMuManager.exe root shell backend is unavailable for this target.")
        marker = "__PVTA_RC__"
        wrapped = build_mumu_sh_command(cmd, rc_marker=marker)
        proc = _run_subprocess(
            [mgr, "sh", "-v", str(vm_index), "-c", wrapped],
            timeout=timeout or self.default_timeout,
            check=True,
        )
        raw_out = proc.stdout or ""
        rc = 0
        lines = raw_out.splitlines(keepends=True)
        for i in range(len(lines) - 1, -1, -1):
            stripped_line = lines[i].strip()
            if stripped_line.startswith(f"{marker}="):
                parsed_rc = _coerce_int(stripped_line.split("=", 1)[1])
                if parsed_rc is not None:
                    rc = parsed_rc
                del lines[i]
                break
        clean_out = "".join(lines)
        if check and rc != 0:
            raise AdbError(
                f"MuMuManager root shell command exited with code {rc}: {cmd}",
                returncode=rc,
                cmd=[mgr, "sh", "-v", str(vm_index), "-c", cmd],
                stdout=clean_out,
                stderr=proc.stderr or "",
            )
        return clean_out

    def detect_root_method(
        self,
        *,
        try_adb_root_fallback: bool = True,
        force_refresh: bool = False,
    ) -> Optional[str]:
        """Detect usable root execution method: mumumanager, direct, dusk, su, or adb_root."""
        if self._forced_root_method and self._forced_root_method != "auto":
            return self._forced_root_method
        if not force_refresh and self._cached_root_method is not None:
            return self._cached_root_method

        mgr = self._get_mumu_manager()
        if mgr:
            vm_index = self.resolve_vm_index()
            if vm_index is not None:
                try:
                    probe_proc = _run_subprocess(
                        [mgr, "sh", "-v", str(vm_index), "-c", "id -u"],
                        timeout=min(self.default_timeout, 8.0),
                        check=False,
                    )
                    last_line = (probe_proc.stdout or "").strip().splitlines()
                    if probe_proc.returncode == 0 and last_line and last_line[-1].strip() == "0":
                        self._cached_root_method = "mumumanager"
                        return "mumumanager"
                except AdbError:
                    pass

        probe = (
            'if [ "$(id -u)" = "0" ]; then echo direct; '
            f'elif [ -x {DUSK_BINARY_PATH} ] && {DUSK_BINARY_PATH} sh -c "id -u" 2>/dev/null | grep -q "^0$"; then echo dusk; '
            'elif command -v su >/dev/null 2>&1 && su -c "id -u" 2>/dev/null | grep -q "^0$"; then echo su; '
            'else echo none; fi'
        )
        out = self.run_shell(probe, root=False, check=False).strip()
        token = out.splitlines()[-1].strip() if out else "none"
        if token in ("direct", "dusk", "su"):
            self._cached_root_method = token
            return token

        if try_adb_root_fallback and self.try_adb_root():
            self._cached_root_method = "adb_root"
            return "adb_root"
        return None

    def run_shell(
        self,
        cmd: str | Sequence[str],
        *,
        root: bool = False,
        timeout: Optional[float] = None,
        check: bool = True,
    ) -> str:
        """Execute a command on the Android shell, optionally elevating to root."""
        cmd_str = cmd if isinstance(cmd, str) else shlex.join([str(part) for part in cmd])
        if root:
            method = self.detect_root_method(try_adb_root_fallback=True)
            if not method:
                raise AdbError("Root access is unavailable via MuMuManager sh, uid=0, dusk, su, or adb root.")
            if method == "mumumanager":
                return self._run_mumu_root_shell(cmd_str, timeout=timeout, check=check)
            cmd_str = build_root_shell_command(cmd_str, method)

        proc = self._run_device_adb(["shell", cmd_str], timeout=timeout, check=check)
        return proc.stdout

    def device_info(self, *, probe_adb_root: bool = True) -> DeviceInfo:
        """Collect Android version, ABI list, model, and root capability status."""
        self.ensure_connected()
        assert self.serial is not None

        script = (
            'echo "release=$(getprop ro.build.version.release)"; '
            'echo "sdk=$(getprop ro.build.version.sdk)"; '
            'echo "abilist=$(getprop ro.product.cpu.abilist)"; '
            'echo "model=$(getprop ro.product.model)"; '
            'echo "manufacturer=$(getprop ro.product.manufacturer)"; '
            'echo "uid=$(id -u)"; '
            f'if [ -x {DUSK_BINARY_PATH} ]; then echo "dusk_present=1"; else echo "dusk_present=0"; fi; '
            'if command -v su >/dev/null 2>&1; then echo "su_present=1"; else echo "su_present=0"; fi'
        )
        raw = self.run_shell(script, root=False, check=True)
        kv: dict[str, str] = {}
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()

        uid = _coerce_int(kv.get("uid"))
        sdk_int = _coerce_int(kv.get("sdk"))
        abis = [a.strip() for a in kv.get("abilist", "").split(",") if a.strip()]
        dusk_present = kv.get("dusk_present") == "1"
        su_present = kv.get("su_present") == "1"

        root_method: Optional[str] = self.detect_root_method(
            try_adb_root_fallback=probe_adb_root,
            force_refresh=True,
        )
        if root_method == "adb_root":
            uid = 0

        return DeviceInfo(
            serial=self.serial,
            android_version=kv.get("release", ""),
            sdk_int=sdk_int,
            abis=abis,
            model=kv.get("model", ""),
            manufacturer=kv.get("manufacturer", ""),
            is_rooted=root_method is not None,
            root_method=root_method,
            uid=uid,
            dusk_present=dusk_present,
            su_present=su_present,
        )

    def is_package_installed(self, pkg: str) -> bool:
        """Check whether an Android package is installed."""
        package = _validate_package_name(pkg)
        out = self.run_shell(f"pm path {package}", check=False)
        return any(line.startswith("package:") for line in out.splitlines())

    def get_pid(self, pkg: str) -> Optional[int]:
        """Return the primary PID of a running package, or None if not running."""
        package = _validate_package_name(pkg)
        out = self.run_shell(f"pidof {package}", check=False).strip()
        if not out:
            return None
        for token in out.split():
            pid = _coerce_int(token)
            if pid is not None and pid > 0:
                return pid
        return None

    def get_package_info(self, pkg: str) -> PackageInfo:
        """Inspect package metadata (versionName, versionCode, codePath, primaryCpuAbi, pid)."""
        package = _validate_package_name(pkg)
        if not self.is_package_installed(package):
            return PackageInfo(package=package, installed=False)

        dumpsys_out = self.run_shell(f"dumpsys package {package}", check=False)
        if f"Unable to find package: {package}" in dumpsys_out:
            return PackageInfo(package=package, installed=False)

        version_name: Optional[str] = None
        version_code: Optional[int] = None
        code_path: Optional[str] = None
        primary_cpu_abi: Optional[str] = None
        uid: Optional[int] = None

        in_package_block = False
        pkg_header = f"Package [{package}]"
        for raw_line in dumpsys_out.splitlines():
            line = raw_line.strip()
            if line.startswith("Package ["):
                if in_package_block:
                    break
                in_package_block = line.startswith(pkg_header)
                continue
            if in_package_block and line.startswith(("Hidden system package:", "SharedUser [")):
                break
            if not in_package_block:
                continue

            if uid is None:
                m_uid = re.search(r"\b(?:appId|userId)=(\d+)", line)
                if m_uid:
                    uid = int(m_uid.group(1))
            if code_path is None and line.startswith("codePath="):
                code_path = line.split("=", 1)[1].strip()
            if primary_cpu_abi is None and line.startswith("primaryCpuAbi="):
                val = line.split("=", 1)[1].strip()
                primary_cpu_abi = None if val == "null" else val
            if version_code is None:
                m_vc = re.search(r"\bversionCode=(\d+)", line)
                if m_vc:
                    version_code = int(m_vc.group(1))
            if version_name is None and line.startswith("versionName="):
                version_name = line.split("=", 1)[1].strip()

        pid = self.get_pid(package)
        return PackageInfo(
            package=package,
            installed=True,
            version_name=version_name,
            version_code=version_code,
            code_path=code_path,
            primary_cpu_abi=primary_cpu_abi,
            pid=pid,
            uid=uid,
        )

    def launch_app(self, pkg: str, activity: Optional[str] = None) -> str:
        """Launch an installed app by package name and optional activity component."""
        package = _validate_package_name(pkg)
        component: Optional[str] = None
        if activity:
            cleaned_act = activity.strip()
            if not _ACTIVITY_RE.match(cleaned_act):
                raise ValueError(f"Invalid activity name: {activity!r}")
            if "/" in cleaned_act:
                component = cleaned_act
            else:
                component = f"{package}/{cleaned_act}"
        else:
            resolved = self.run_shell(
                f"cmd package resolve-activity --brief {package}",
                check=False,
            )
            for line in resolved.splitlines():
                candidate = line.strip()
                if "/" in candidate and not candidate.startswith("priority="):
                    component = candidate
                    break

        if component:
            out = self.run_shell(f"am start -n {shlex.quote(component)}", check=True)
        else:
            out = self.run_shell(
                f"monkey -p {package} -c android.intent.category.LAUNCHER 1",
                check=True,
            )

        if "Error:" in out or "Activity not started" in out and "Warning:" not in out:
            raise AdbError(f"Failed to launch {package}: {out.strip()}", stdout=out)
        return out.strip()

    def force_stop(self, pkg: str) -> None:
        """Force-stop an Android package."""
        package = _validate_package_name(pkg)
        self.run_shell(f"am force-stop {package}", check=True)

    def is_app_running(self, pkg: str) -> bool:
        """Return True if the target package has at least one active process."""
        return self.get_pid(pkg) is not None

    def reverse(self, remote_port: int, local_port: Optional[int] = None) -> None:
        """Forward a device TCP port back to a host TCP port via `adb reverse`."""
        rport = int(remote_port)
        lport = int(local_port if local_port is not None else remote_port)
        if not (1 <= rport <= 65535 and 1 <= lport <= 65535):
            raise ValueError(f"Invalid TCP port(s): remote={rport}, local={lport}")
        self._run_device_adb(["reverse", f"tcp:{rport}", f"tcp:{lport}"], check=True)
        self._reverse_ports.add(rport)

    def reverse_remove(self, remote_port: Optional[int] = None) -> None:
        """Remove one or all `adb reverse` port forwards."""
        if remote_port is None:
            self._run_device_adb(["reverse", "--remove-all"], check=True)
            self._reverse_ports.clear()
        else:
            rport = int(remote_port)
            self._run_device_adb(["reverse", "--remove", f"tcp:{rport}"], check=True)
            self._reverse_ports.discard(rport)

    def reverse_list(self) -> list[tuple[str, str]]:
        """List active `adb reverse` rules as `(remote, local)` tuples."""
        proc = self._run_device_adb(["reverse", "--list"], check=True)
        rules: list[tuple[str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                rules.append((parts[1], parts[2]))
        return rules

    def set_http_proxy(
        self,
        host: str,
        port: int,
        *,
        reverse: Optional[bool] = None,
    ) -> None:
        """Configure Android global HTTP proxy and optionally bind `adb reverse`."""
        clean_host = host.strip()
        clean_port = int(port)
        if not clean_host or any(ch.isspace() for ch in clean_host):
            raise ValueError(f"Invalid proxy host: {host!r}")
        if not (1 <= clean_port <= 65535):
            raise ValueError(f"Invalid proxy port: {port}")

        use_reverse = (clean_host in ("127.0.0.1", "localhost")) if reverse is None else bool(reverse)
        if use_reverse:
            self.reverse(clean_port, clean_port)

        self.run_shell(f"settings put global http_proxy {shlex.quote(f'{clean_host}:{clean_port}')}", check=True)

    def clear_http_proxy(
        self,
        *,
        remove_reverse: bool = True,
        port: Optional[int] = None,
    ) -> None:
        """Reset Android global HTTP proxy (`:0`) and clean up `adb reverse` rules."""
        self.run_shell("settings put global http_proxy :0", check=True)
        if remove_reverse:
            if port is not None:
                self.reverse_remove(int(port))
            elif self._reverse_ports:
                for tracked_port in list(self._reverse_ports):
                    self.reverse_remove(tracked_port)
            else:
                self.reverse_remove(None)

    def push_file(
        self,
        local: str | Path,
        remote: str,
        *,
        timeout: Optional[float] = None,
    ) -> str:
        """Push a local file to the Android device."""
        local_path = Path(local)
        if not local_path.exists():
            raise AdbError(f"Local file does not exist: {local_path}")
        proc = self._run_device_adb(
            ["push", str(local_path), remote],
            timeout=timeout or max(self.default_timeout, 60.0),
            check=True,
        )
        return (proc.stdout or proc.stderr).strip()

    def pull_file(
        self,
        remote: str,
        local: str | Path,
        *,
        timeout: Optional[float] = None,
    ) -> Path:
        """Pull a file from the Android device to a local path."""
        local_path = Path(local)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        self._run_device_adb(
            ["pull", remote, str(local_path)],
            timeout=timeout or max(self.default_timeout, 60.0),
            check=True,
        )
        return local_path

    def dump_ui_xml(
        self,
        remote_path: str = "/data/local/tmp/window_dump.xml",
        *,
        timeout: Optional[float] = None,
    ) -> str:
        """Dump the current UI hierarchy XML via uiautomator.

        Note: On MuMuPlayer Android 15 x86_64, `uiautomator dump` frequently writes the
        valid XML file and exits with 139 (SIGSEGV) on process teardown, so we read and
        validate the generated XML file directly rather than trusting exit code alone.
        """
        quoted_remote = shlex.quote(remote_path)
        dump_proc = self._run_device_adb(
            ["shell", f"rm -f {quoted_remote} && uiautomator dump {quoted_remote}"],
            timeout=timeout or max(self.default_timeout, 25.0),
            check=False,
        )
        try:
            xml_text = self.run_shell(f"cat {quoted_remote}", check=False, timeout=timeout)
        finally:
            self.run_shell(f"rm -f {quoted_remote}", check=False, timeout=5.0)

        stripped = xml_text.strip()
        if not stripped or ("<hierarchy" not in stripped and "<?xml" not in stripped):
            detail = (dump_proc.stderr or dump_proc.stdout or stripped or "empty UI dump").strip()
            raise AdbError(
                f"Failed to dump UI hierarchy: {detail}",
                returncode=dump_proc.returncode,
                stdout=dump_proc.stdout,
                stderr=dump_proc.stderr,
            )
        return stripped

    def tap(self, x: int, y: int) -> None:
        """Send a touchscreen tap at `(x, y)`."""
        self.run_shell(f"input tap {int(x)} {int(y)}", check=True)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        """Send a touchscreen swipe from `(x1, y1)` to `(x2, y2)`."""
        self.run_shell(
            f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {max(1, int(duration_ms))}",
            check=True,
        )

    def input_text(self, text: str) -> None:
        """Type text into the currently focused Android input field."""
        if not text:
            return
        self.run_shell(f"input text {_format_input_text(text)}", check=True)

    def keyevent(self, code: int | str) -> None:
        """Send an Android keyevent code (integer or KEYCODE_* constant)."""
        code_str = str(code).strip()
        if not _KEYEVENT_RE.match(code_str):
            raise ValueError(f"Invalid keyevent code: {code!r}")
        self.run_shell(f"input keyevent {code_str}", check=True)

    def screenshot(
        self,
        local_path: str | Path,
        remote_path: str = "/data/local/tmp/screen.png",
        *,
        timeout: Optional[float] = None,
    ) -> Path:
        """Capture a PNG screenshot via `screencap -p` and pull it locally."""
        quoted_remote = shlex.quote(remote_path)
        self.run_shell(
            f"screencap -p {quoted_remote}",
            check=True,
            timeout=timeout or max(self.default_timeout, 20.0),
        )
        try:
            dest = self.pull_file(remote_path, local_path, timeout=timeout)
        finally:
            self.run_shell(f"rm -f {quoted_remote}", check=False, timeout=5.0)
        return dest


__all__ = [
    "AdbError",
    "AdbMumuClient",
    "AdbTimeoutError",
    "DEFAULT_MUMU_PORTS",
    "DUSK_BINARY_PATH",
    "DeviceInfo",
    "MuMuInstance",
    "PackageInfo",
    "build_mumu_sh_command",
    "build_root_shell_command",
    "discover_mumu_instances",
    "find_adb_binary",
    "find_mumu_manager",
    "parse_mumu_info_json",
    "scan_adb_ports",
]
