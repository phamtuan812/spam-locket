"""Automated MuMu Android 15 HTTP/HTTPS API & header capture harness."""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence, Union
import xml.etree.ElementTree as ET

from cryptography import x509

try:
    import frida
except ImportError:  # pragma: no cover - optional in pure-mitm environments
    frida = None  # type: ignore[assignment]

from pvta_spamlocket.adb_mumu import AdbError, AdbMumuClient
from pvta_spamlocket.mitm_addon import (
    DEFAULT_CAPTURE_HOSTS,
    DEFAULT_CAPTURE_OUT,
    LocketCaptureAddon,
    _is_error_app_check_token,
    _is_jwt_token,
    atomic_write_json,
    extract_jwt_expiry,
    parse_capture_hosts,
    parse_ttl_seconds,
)

DEFAULT_CAPTURE_OUTPUT = DEFAULT_CAPTURE_OUT
DEFAULT_PACKAGE_NAME = "com.locket.Locket"
DEFAULT_FRIDA_SERVER_PATH = Path(
    r"C:\Users\Admin\Downloads\Google_AI_Ultra\.runtime\frida-server-16.7.19"
)
DEFAULT_FRIDA_FALLBACK_PATH = Path(r"D:\python\bypass ssl\frida-server")
DEFAULT_FRIDA_REMOTE_PATH = "/data/local/tmp/frida-server"
DEFAULT_FRIDA_PORT = 27042

MITM_ADDON_PATH = Path(__file__).resolve().with_name("mitm_addon.py")
FRIDA_HOOKS_PATH = Path(__file__).resolve().with_name("frida_hooks.js")

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_WINDOWS_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
logger = logging.getLogger(__name__)


class CaptureError(RuntimeError):
    """Raised when Android CA setup, mitmdump, Frida, or UI capture fails."""


# ---------------------------------------------------------------------------
# UI XML parsing & onboarding driver
# ---------------------------------------------------------------------------


def _extract_xml_fragment(xml_text: str) -> str:
    stripped = xml_text.strip()
    if not stripped:
        return ""
    xml_start = stripped.find("<?xml")
    if xml_start != -1:
        return stripped[xml_start:]
    hier_start = stripped.find("<hierarchy")
    if hier_start != -1:
        return stripped[hier_start:]
    return stripped


def parse_ui_nodes(xml_text: str) -> list[dict[str, Any]]:
    """Parse Android `uiautomator dump` XML into structured UI node dictionaries."""
    cleaned = _extract_xml_fragment(xml_text)
    if not cleaned:
        return []
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid UI hierarchy XML: {exc}") from exc

    nodes: list[dict[str, Any]] = []
    for elem in root.iter():
        if elem.tag != "node" and "bounds" not in elem.attrib and "resource-id" not in elem.attrib:
            continue
        attrib = elem.attrib
        bounds_raw = attrib.get("bounds", "")
        bounds: Optional[tuple[int, int, int, int]] = None
        center_x: Optional[int] = None
        center_y: Optional[int] = None
        match = _BOUNDS_RE.search(bounds_raw)
        if match:
            x1, y1, x2, y2 = (int(match.group(i)) for i in range(1, 5))
            bounds = (x1, y1, x2, y2)
            center_x = (x1 + x2) // 2
            center_y = (y1 + y2) // 2

        nodes.append(
            {
                "text": attrib.get("text", ""),
                "resource_id": attrib.get("resource-id", ""),
                "content_desc": attrib.get("content-desc", ""),
                "clickable": attrib.get("clickable", "false").strip().lower() == "true",
                "bounds": bounds,
                "center_x": center_x,
                "center_y": center_y,
            }
        )
    return nodes


def _matches_resource_id(candidate: str, expected: str) -> int:
    """Return match rank (0=no match, 3=exact, 2=id suffix, 1=substring)."""
    if not candidate:
        return 0
    if candidate == expected:
        return 3
    if candidate.endswith(f"/{expected}") or candidate.endswith(f":{expected}"):
        return 2
    if expected in candidate:
        return 1
    return 0


def find_ui_node(
    nodes: Sequence[Mapping[str, Any]],
    resource_id: Optional[str] = None,
    text_contains: Optional[str] = None,
    *,
    content_desc_contains: Optional[str] = None,
    clickable_only: bool = False,
) -> Optional[dict[str, Any]]:
    """Locate the best matching UI node by `resource_id`, `text_contains`, or `content_desc`."""
    candidates: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    needle_text = text_contains.lower() if text_contains is not None else None
    needle_desc = content_desc_contains.lower() if content_desc_contains is not None else None

    for raw_node in nodes:
        node = dict(raw_node)
        if clickable_only and not node.get("clickable"):
            continue

        res_rank = 0
        if resource_id is not None:
            res_rank = _matches_resource_id(str(node.get("resource_id") or ""), resource_id)
            if res_rank == 0:
                continue

        text_val = str(node.get("text") or "")
        desc_val = str(node.get("content_desc") or "")
        text_rank = 0
        if needle_text is not None:
            if needle_text in text_val.lower():
                text_rank = 2
            elif needle_text in desc_val.lower():
                text_rank = 1
            else:
                continue

        if needle_desc is not None and needle_desc not in desc_val.lower():
            continue

        bounds = node.get("bounds")
        has_area = 0
        if isinstance(bounds, (tuple, list)) and len(bounds) == 4:
            has_area = 1 if (bounds[2] > bounds[0] and bounds[3] > bounds[1]) else 0

        score = (res_rank, 1 if node.get("clickable") else 0, text_rank, has_area)
        candidates.append((score, node))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def drive_signup_ui(
    adb_client: Any,
    *,
    step_delay: float = 0.8,
    email: Optional[str] = None,
    password: Optional[str] = None,
    completed_steps: Optional[set[str]] = None,
) -> dict[str, Any]:
    """Inspect current UI hierarchy and drive Locket 3-step Compose onboarding screens.

    Supports starting at any stage:
      1. `onboarding-page-welcome`: `account-continue` (`Create an account`)
      2. `What's your email?`: `auth-email` + `auth-continue`
      3. `onboarding-page-password`: `auth-new-password` + `auth-continue`
    Never wipes or clears application data.
    """
    steps = completed_steps if completed_steps is not None else set()
    xml_text = adb_client.dump_ui_xml()
    nodes = parse_ui_nodes(xml_text)

    tapped: list[str] = []
    current_nodes = nodes

    def _find_password_field(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-new-password")
            or find_ui_node(ns, resource_id="password")
            or find_ui_node(ns, text_contains="Password", clickable_only=True)
        )

    def _find_email_field(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-email")
            or find_ui_node(ns, resource_id="email")
            or find_ui_node(ns, text_contains="Email", clickable_only=True)
        )

    def _find_continue_btn(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-continue")
            or find_ui_node(ns, resource_id="continue")
            or find_ui_node(ns, text_contains="Continue", clickable_only=True)
        )

    pwd_field = _find_password_field(current_nodes) if "password" not in steps else None
    email_field = _find_email_field(current_nodes) if (pwd_field is None and "email" not in steps) else None

    if "welcome" not in steps and pwd_field is None and email_field is None:
        trigger = (
            find_ui_node(current_nodes, resource_id="account-continue")
            or find_ui_node(current_nodes, text_contains="Create an account")
            or find_ui_node(current_nodes, text_contains="Get started")
        )
        if trigger is None or trigger.get("center_x") is None or trigger.get("center_y") is None:
            return {
                "onboarding_active": False,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }

        adb_client.tap(int(trigger["center_x"]), int(trigger["center_y"]))
        tapped.append(trigger.get("resource_id") or trigger.get("text") or "account-continue")
        steps.add("welcome")

        if not email and not password:
            return {
                "onboarding_active": True,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }

        if step_delay > 0:
            time.sleep(step_delay)
        try:
            current_nodes = parse_ui_nodes(adb_client.dump_ui_xml())
        except Exception:
            return {
                "onboarding_active": True,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }
        pwd_field = _find_password_field(current_nodes) if "password" not in steps else None
        email_field = _find_email_field(current_nodes) if (pwd_field is None and "email" not in steps) else None

    if (
        "email" not in steps
        and email
        and email_field
        and email_field.get("center_x") is not None
        and email_field.get("center_y") is not None
    ):
        adb_client.tap(int(email_field["center_x"]), int(email_field["center_y"]))
        adb_client.input_text(email)
        tapped.append(email_field.get("resource_id") or "auth-email")
        if step_delay > 0:
            time.sleep(min(step_delay, 0.4))
        continue_btn = _find_continue_btn(current_nodes)
        if continue_btn and continue_btn.get("center_x") is not None and continue_btn.get("center_y") is not None:
            adb_client.tap(int(continue_btn["center_x"]), int(continue_btn["center_y"]))
            tapped.append(continue_btn.get("resource_id") or "auth-continue")
            steps.add("email")

        if password and "password" not in steps:
            if step_delay > 0:
                time.sleep(max(step_delay, 1.5))
            try:
                current_nodes = parse_ui_nodes(adb_client.dump_ui_xml())
                pwd_field = _find_password_field(current_nodes)
            except Exception:
                pwd_field = None

    if (
        "password" not in steps
        and password
        and pwd_field
        and pwd_field.get("center_x") is not None
        and pwd_field.get("center_y") is not None
    ):
        adb_client.tap(int(pwd_field["center_x"]), int(pwd_field["center_y"]))
        adb_client.input_text(password)
        tapped.append(pwd_field.get("resource_id") or "auth-new-password")
        if step_delay > 0:
            time.sleep(min(step_delay, 0.4))
        continue_btn = _find_continue_btn(current_nodes)
        if continue_btn and continue_btn.get("center_x") is not None and continue_btn.get("center_y") is not None:
            adb_client.tap(int(continue_btn["center_x"]), int(continue_btn["center_y"]))
            tapped.append(continue_btn.get("resource_id") or "auth-continue")
            steps.add("password")

    return {
        "onboarding_active": bool(tapped or email_field is not None or pwd_field is not None),
        "tapped": tapped,
        "completed_steps": sorted(steps),
        "nodes_count": len(nodes),
    }


def drive_login_ui(
    adb_client: Any,
    email: str,
    password: str,
    step_delay: float = 1.0,
    completed_steps: Optional[set[str]] = None,
) -> dict[str, Any]:
    """Inspect current UI hierarchy and drive Locket v2.6.2 Sign-In Compose screens.

    Supports starting at:
      - Home screen (`home-friends-filter` / `home-profile`) -> returns `logged_in=True`
      - Welcome screen: `account-sign-in` (`Sign in`)
      - Email screen: `auth-email` + `auth-continue`
      - Password screen: `auth-password` + `auth-continue`
    Never wipes or clears application data.
    """
    steps = completed_steps if completed_steps is not None else set()
    xml_text = adb_client.dump_ui_xml()
    nodes = parse_ui_nodes(xml_text)

    tapped: list[str] = []
    current_nodes = nodes

    def _is_home_screen(ns: Sequence[Mapping[str, Any]]) -> bool:
        return bool(
            find_ui_node(ns, resource_id="home-friends-filter")
            or find_ui_node(ns, resource_id="home-profile")
        )

    def _find_login_password(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-password")
            or find_ui_node(ns, resource_id="password")
            or find_ui_node(ns, text_contains="Password", clickable_only=True)
        )

    def _find_login_email(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-email")
            or find_ui_node(ns, resource_id="email")
            or find_ui_node(ns, text_contains="Email", clickable_only=True)
        )

    def _find_continue_btn(ns: Sequence[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
        return (
            find_ui_node(ns, resource_id="auth-continue")
            or find_ui_node(ns, resource_id="continue")
            or find_ui_node(ns, text_contains="Continue", clickable_only=True)
        )

    if _is_home_screen(current_nodes):
        steps.add("home")
        return {
            "logged_in": True,
            "onboarding_active": False,
            "tapped": tapped,
            "completed_steps": sorted(steps),
            "nodes_count": len(nodes),
        }

    pwd_field = _find_login_password(current_nodes) if "password" not in steps else None
    email_field = _find_login_email(current_nodes) if (pwd_field is None and "email" not in steps) else None

    if "welcome" not in steps and pwd_field is None and email_field is None:
        sign_in_btn = (
            find_ui_node(current_nodes, resource_id="account-sign-in")
            or find_ui_node(current_nodes, resource_id="sign-in-button")
            or find_ui_node(current_nodes, text_contains="Sign in")
        )
        if sign_in_btn is None or sign_in_btn.get("center_x") is None or sign_in_btn.get("center_y") is None:
            return {
                "logged_in": False,
                "onboarding_active": False,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }

        adb_client.tap(int(sign_in_btn["center_x"]), int(sign_in_btn["center_y"]))
        tapped.append(sign_in_btn.get("resource_id") or sign_in_btn.get("text") or "account-sign-in")
        steps.add("welcome")

        if step_delay > 0:
            time.sleep(step_delay)
        try:
            current_nodes = parse_ui_nodes(adb_client.dump_ui_xml())
        except Exception:
            return {
                "logged_in": False,
                "onboarding_active": True,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }
        if _is_home_screen(current_nodes):
            steps.add("home")
            return {
                "logged_in": True,
                "onboarding_active": False,
                "tapped": tapped,
                "completed_steps": sorted(steps),
                "nodes_count": len(nodes),
            }
        pwd_field = _find_login_password(current_nodes) if "password" not in steps else None
        email_field = _find_login_email(current_nodes) if (pwd_field is None and "email" not in steps) else None

    if (
        "email" not in steps
        and email
        and email_field
        and email_field.get("center_x") is not None
        and email_field.get("center_y") is not None
    ):
        adb_client.tap(int(email_field["center_x"]), int(email_field["center_y"]))
        adb_client.input_text(email)
        tapped.append(email_field.get("resource_id") or "auth-email")
        if step_delay > 0:
            time.sleep(min(step_delay, 0.4))
        continue_btn = _find_continue_btn(current_nodes)
        if continue_btn and continue_btn.get("center_x") is not None and continue_btn.get("center_y") is not None:
            adb_client.tap(int(continue_btn["center_x"]), int(continue_btn["center_y"]))
            tapped.append(continue_btn.get("resource_id") or "auth-continue")
            steps.add("email")

        if password and "password" not in steps:
            if step_delay > 0:
                time.sleep(max(step_delay, 1.5))
            try:
                current_nodes = parse_ui_nodes(adb_client.dump_ui_xml())
                if _is_home_screen(current_nodes):
                    steps.add("home")
                    return {
                        "logged_in": True,
                        "onboarding_active": False,
                        "tapped": tapped,
                        "completed_steps": sorted(steps),
                        "nodes_count": len(nodes),
                    }
                pwd_field = _find_login_password(current_nodes)
            except Exception:
                pwd_field = None

    if (
        "password" not in steps
        and password
        and pwd_field
        and pwd_field.get("center_x") is not None
        and pwd_field.get("center_y") is not None
    ):
        adb_client.tap(int(pwd_field["center_x"]), int(pwd_field["center_y"]))
        adb_client.input_text(password)
        tapped.append(pwd_field.get("resource_id") or "auth-password")
        if step_delay > 0:
            time.sleep(min(step_delay, 0.4))
        continue_btn = _find_continue_btn(current_nodes)
        if continue_btn and continue_btn.get("center_x") is not None and continue_btn.get("center_y") is not None:
            adb_client.tap(int(continue_btn["center_x"]), int(continue_btn["center_y"]))
            tapped.append(continue_btn.get("resource_id") or "auth-continue")
            steps.add("password")

    return {
        "logged_in": "home" in steps,
        "onboarding_active": bool(tapped or email_field is not None or pwd_field is not None),
        "tapped": tapped,
        "completed_steps": sorted(steps),
        "nodes_count": len(nodes),
    }


# ---------------------------------------------------------------------------
# Certificate hashing & Android 15 APEX Conscrypt installation
# ---------------------------------------------------------------------------


def compute_android_cert_hash(pem_path: Union[str, os.PathLike[str]]) -> str:
    """Compute OpenSSL `-subject_hash_old` (8 lowercase hex chars) using `cryptography.x509`.

    Falls back to the `openssl` CLI if present and X.509 parsing fails.
    """
    target = Path(pem_path)
    if not target.is_file():
        raise FileNotFoundError(f"Certificate file not found: {target}")

    raw_bytes = target.read_bytes()
    try:
        if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
            cert = x509.load_pem_x509_certificate(raw_bytes)
        else:
            cert = x509.load_der_x509_certificate(raw_bytes)
        subject_der = cert.subject.public_bytes()
        digest = hashlib.md5(subject_der).digest()
        val_le = struct.unpack("<I", digest[:4])[0]
        return f"{val_le:08x}"
    except Exception as exc:
        openssl_bin = shutil.which("openssl")
        if openssl_bin:
            proc = subprocess.run(
                [openssl_bin, "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", str(target)],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0].strip().lower()
        raise CaptureError(f"Failed to compute Android certificate hash for {target}: {exc}") from exc


def ensure_mitmproxy_ca(cert_path: Optional[Union[str, os.PathLike[str]]] = None) -> Path:
    """Ensure mitmproxy CA PEM certificate exists on disk, generating it once if missing."""
    target = (
        Path(cert_path).expanduser()
        if cert_path is not None
        else (Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem")
    )
    if target.is_file() and target.stat().st_size > 0:
        return target

    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        from mitmproxy import certs

        certs.CertStore.from_store(target.parent, "mitmproxy", 2048)
        default_pem = target.parent / "mitmproxy-ca-cert.pem"
        if default_pem.is_file() and not target.exists():
            target.write_bytes(default_pem.read_bytes())
    except Exception:
        pass

    if target.is_file() and target.stat().st_size > 0:
        return target

    mitmdump_bin = find_mitmdump_binary()
    if mitmdump_bin:
        kwargs: dict[str, Any] = {
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if _WINDOWS_NO_WINDOW:
            kwargs["creationflags"] = _WINDOWS_NO_WINDOW
        proc = subprocess.Popen(
            [mitmdump_bin, "--listen-host", "127.0.0.1", "--listen-port", "0", "--set", f"confdir={target.parent}"],
            **kwargs,
        )
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if target.is_file() and target.stat().st_size > 0:
                    return target
                time.sleep(0.1)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    if not target.is_file():
        raise CaptureError(f"Failed to initialize mitmproxy CA certificate at {target}")
    return target


def install_mitm_ca_android15(
    adb_client: Any,
    cert_path: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    package_name: str = DEFAULT_PACKAGE_NAME,
) -> dict[str, Any]:
    """Install mitmproxy CA cert into Android 15 system + APEX Conscrypt namespaces."""
    pem_path = ensure_mitmproxy_ca(cert_path)
    cert_hash = compute_android_cert_hash(pem_path)
    cert_name = f"{cert_hash}.0"
    remote_tmp = f"/data/local/tmp/{cert_name}"

    adb_client.push_file(str(pem_path), remote_tmp)

    script = "\n".join(
        [
            "set -e",
            f'CERT_SRC="{remote_tmp}"',
            f'CERT_NAME="{cert_name}"',
            'SYS_CACERTS="/system/etc/security/cacerts"',
            'APEX_CACERTS="/apex/com.android.conscrypt/cacerts"',
            'STAGE_DIR="/data/local/tmp/pvta_cacerts"',
            'rm -rf "$STAGE_DIR" && mkdir -p "$STAGE_DIR"',
            'if [ -d "$APEX_CACERTS" ]; then',
            '  cp -r "$APEX_CACERTS"/. "$STAGE_DIR"/',
            'elif [ -d "$SYS_CACERTS" ]; then',
            '  cp -r "$SYS_CACERTS"/. "$STAGE_DIR"/',
            "fi",
            'cp "$CERT_SRC" "$STAGE_DIR/$CERT_NAME"',
            'if ! grep -qs " $SYS_CACERTS " /proc/mounts; then',
            '  mount -t tmpfs tmpfs "$SYS_CACERTS"',
            "fi",
            'cp -a "$STAGE_DIR"/. "$SYS_CACERTS"/',
            'chmod 755 "$SYS_CACERTS"',
            'chmod 644 "$SYS_CACERTS"/*',
            'chown root:root "$SYS_CACERTS"/* 2>/dev/null || true',
            'chcon u:object_r:system_file:s0 "$SYS_CACERTS" "$SYS_CACERTS"/* 2>/dev/null || true',
            'rm -rf "$STAGE_DIR"',
            'APEX_MOUNTED=0',
            'if [ -d "$APEX_CACERTS" ]; then',
            f'  PIDS="$(pidof zygote64 zygote system_server {package_name} 2>/dev/null || true)"',
            '  for p in 1 $PIDS; do',
            '    if [ -e "/proc/$p/ns/mnt" ]; then',
            '      if nsenter --mount=/proc/$p/ns/mnt -- mount --bind "$SYS_CACERTS" "$APEX_CACERTS" 2>/dev/null; then',
            '        APEX_MOUNTED=1',
            "      fi",
            "    fi",
            "  done",
            "fi",
            'test -f "$SYS_CACERTS/$CERT_NAME"',
            'echo "APEX_MOUNTED=$APEX_MOUNTED"',
            'echo "CA_INSTALLED=$CERT_NAME"',
        ]
    )
    out = adb_client.run_shell(script, root=True)
    apex_mounted = "APEX_MOUNTED=1" in out
    return {
        "cert_hash": cert_hash,
        "cert_filename": cert_name,
        "pem_path": str(pem_path),
        "remote_tmp": remote_tmp,
        "apex_mounted": apex_mounted,
        "output": out.strip(),
    }


# ---------------------------------------------------------------------------
# Profile load / save helpers
# ---------------------------------------------------------------------------


def _empty_profile() -> dict[str, Any]:
    return {
        "flows": [],
        "endpoints": {},
        "headers_template": {},
        "app_check_token": "",
        "app_check_expiry": 0.0,
        "app_check_is_error": False,
        "firebase_api_key": "",
        "id_token": "",
        "refresh_token": "",
        "local_id": "",
    }


def load_captured_profile(path: Union[str, os.PathLike[str]]) -> dict[str, Any]:
    """Load `captured_api.json` safely, returning normalized structure."""
    target = Path(path)
    if not target.exists():
        return _empty_profile()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CaptureError(f"Failed to read captured profile {target}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CaptureError(f"Captured profile {target} must be a JSON object")

    profile = _empty_profile()
    profile.update(raw)
    if not isinstance(profile["flows"], list):
        profile["flows"] = []
    if not isinstance(profile["endpoints"], dict):
        profile["endpoints"] = {}
    if not isinstance(profile["headers_template"], dict):
        profile["headers_template"] = {}
    profile["app_check_token"] = str(profile.get("app_check_token") or "")
    try:
        profile["app_check_expiry"] = float(profile.get("app_check_expiry") or 0.0)
    except (TypeError, ValueError):
        profile["app_check_expiry"] = 0.0
    profile["app_check_is_error"] = _is_error_app_check_token(profile["app_check_token"])
    profile["firebase_api_key"] = str(profile.get("firebase_api_key") or "")
    profile["id_token"] = str(profile.get("id_token") or "")
    profile["refresh_token"] = str(profile.get("refresh_token") or "")
    profile["local_id"] = str(profile.get("local_id") or "")
    return profile


def save_captured_profile(
    path: Union[str, os.PathLike[str]],
    data: Mapping[str, Any],
) -> Path:
    """Atomically persist captured API profile JSON."""
    profile = _empty_profile()
    profile.update(dict(data))
    return atomic_write_json(path, profile)


# ---------------------------------------------------------------------------
# Process, port, and ADB helpers
# ---------------------------------------------------------------------------


def allocate_free_port(host: str = "127.0.0.1") -> int:
    """Allocate an ephemeral free TCP port on `host`."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def detect_lan_ip() -> str:
    """Detect the local host LAN IPv4 address for LAN/iPhone MITM proxy instructions."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("8.8.8.8", 80))
            ip = str(sock.getsockname()[0] or "").strip()
            if ip and ip != "0.0.0.0":
                return ip
    except OSError:
        pass
    try:
        host_ip = str(socket.gethostbyname(socket.gethostname()) or "").strip()
        if host_ip and host_ip != "0.0.0.0":
            return host_ip
    except OSError:
        pass
    return "127.0.0.1"


def find_mitmdump_binary(preferred: Optional[Union[str, os.PathLike[str]]] = None) -> Optional[str]:
    """Locate the `mitmdump` executable matching the current Python environment or PATH."""
    if preferred:
        p = Path(preferred)
        if p.is_file():
            return str(p)
        hit = shutil.which(str(preferred))
        if hit:
            return hit

    py_dir = Path(sys.executable).parent
    for name in ("mitmdump.exe", "mitmdump"):
        candidate = py_dir / name
        if candidate.is_file():
            return str(candidate)
        scripts_candidate = py_dir / "Scripts" / name
        if scripts_candidate.is_file():
            return str(scripts_candidate)

    for name in ("mitmdump", "mitmdump.exe"):
        hit = shutil.which(name)
        if hit:
            return hit
    return None


def _resolve_frida_server_path(preferred: Optional[Union[str, os.PathLike[str]]] = None) -> Optional[Path]:
    candidates: list[Path] = []
    if preferred is not None:
        candidates.append(Path(preferred))
    env_path = os.environ.get("PVTA_FRIDA_SERVER")
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend([DEFAULT_FRIDA_SERVER_PATH, DEFAULT_FRIDA_FALLBACK_PATH])
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _adb_forward(adb_client: Any, local_port: int, remote_port: int) -> None:
    if hasattr(adb_client, "forward") and callable(adb_client.forward):
        adb_client.forward(local_port, remote_port)
        return
    if hasattr(adb_client, "_run_device_adb") and callable(adb_client._run_device_adb):
        adb_client._run_device_adb(
            ["forward", f"tcp:{int(local_port)}", f"tcp:{int(remote_port)}"],
            check=True,
        )
        return
    adb_path = getattr(adb_client, "adb_path", "adb")
    serial = getattr(adb_client, "serial", None)
    cmd = [str(adb_path)]
    if serial:
        cmd.extend(["-s", str(serial)])
    cmd.extend(["forward", f"tcp:{int(local_port)}", f"tcp:{int(remote_port)}"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0, check=False)
    if proc.returncode != 0:
        raise CaptureError(f"adb forward failed: {(proc.stderr or proc.stdout).strip()}")


def _adb_forward_remove(adb_client: Any, local_port: int) -> None:
    if hasattr(adb_client, "forward_remove") and callable(adb_client.forward_remove):
        adb_client.forward_remove(local_port)
        return
    if hasattr(adb_client, "_run_device_adb") and callable(adb_client._run_device_adb):
        adb_client._run_device_adb(
            ["forward", "--remove", f"tcp:{int(local_port)}"],
            check=False,
        )
        return
    adb_path = getattr(adb_client, "adb_path", "adb")
    serial = getattr(adb_client, "serial", None)
    cmd = [str(adb_path)]
    if serial:
        cmd.extend(["-s", str(serial)])
    cmd.extend(["forward", "--remove", f"tcp:{int(local_port)}"])
    subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False)


# ---------------------------------------------------------------------------
# MuMuApiCapturer orchestrator
# ---------------------------------------------------------------------------


class MuMuApiCapturer:
    """Orchestrates mitmproxy CA setup, mitmdump, Frida TLS-unpinning, and UI driving on MuMu."""

    VALID_MODES: tuple[str, ...] = ("hybrid", "mitm", "frida", "ios-mitm")
    VALID_FLOW_MODES: tuple[str, ...] = ("auto", "login", "signup")
    LOGIN_ENDPOINTS: tuple[str, ...] = (
        "verifyPassword",
        "getAccountInfo",
        "getGroupsState",
        "getLatestMomentV2",
    )

    def __init__(
        self,
        adb_client: Optional[AdbMumuClient] = None,
        *,
        package_name: str = DEFAULT_PACKAGE_NAME,
        output_path: Union[str, os.PathLike[str]] = DEFAULT_CAPTURE_OUTPUT,
        mode: str = "hybrid",
        mitm_port: int = 0,
        capture_hosts: Optional[Sequence[str]] = None,
        cert_path: Optional[Union[str, os.PathLike[str]]] = None,
        frida_server_path: Optional[Union[str, os.PathLike[str]]] = None,
        frida_port: int = DEFAULT_FRIDA_PORT,
        mitmdump_path: Optional[Union[str, os.PathLike[str]]] = None,
        install_ca: Optional[bool] = None,
        drive_ui: bool = True,
        auto_email: bool = True,
        auto_password: bool = True,
        login_email: Optional[str] = None,
        login_password: Optional[str] = None,
        flow_mode: str = "auto",
        ui_step_delay: float = 0.8,
        ui_settle_delay: float = 0.8,
        restart_app: bool = True,
        target_endpoints: Optional[Sequence[str]] = None,
        poll_interval: float = 0.4,
        response_grace_seconds: float = 3.0,
    ) -> None:
        norm_mode = mode.strip().lower()
        if norm_mode not in self.VALID_MODES:
            raise ValueError(f"Unsupported capture mode {mode!r}; expected one of {self.VALID_MODES}")
        norm_flow_mode = flow_mode.strip().lower()
        if norm_flow_mode not in self.VALID_FLOW_MODES:
            raise ValueError(f"Unsupported flow_mode {flow_mode!r}; expected one of {self.VALID_FLOW_MODES}")

        self.adb_client: Any = (
            adb_client
            if adb_client is not None
            else (None if norm_mode == "ios-mitm" else AdbMumuClient())
        )
        self.package_name = package_name.strip()
        self.output_path = Path(output_path)
        self.mode = norm_mode
        self.mitm_port = int(mitm_port)
        self.capture_hosts = parse_capture_hosts(capture_hosts if capture_hosts is not None else DEFAULT_CAPTURE_HOSTS)
        self.cert_path = cert_path
        self.frida_server_path = frida_server_path
        self.frida_port = int(frida_port)
        self.mitmdump_path = mitmdump_path
        self.install_ca = (norm_mode in ("hybrid", "mitm")) if install_ca is None else bool(install_ca)
        self.drive_ui = bool(drive_ui)
        self.auto_email = bool(auto_email)
        self.auto_password = bool(auto_password)
        self.login_email = login_email.strip() if isinstance(login_email, str) and login_email.strip() else None
        self.login_password = login_password if login_password else None
        self.flow_mode = norm_flow_mode
        self.ui_step_delay = max(0.0, float(ui_step_delay))
        self.ui_settle_delay = max(0.0, float(ui_settle_delay))
        self.restart_app = bool(restart_app)
        self.target_endpoints = tuple(target_endpoints) if target_endpoints else (
            "createAccountWithEmailPassword",
            "createAccountWithEmailPasswordV2",
            "verifyPassword",
            "signUp",
            "getAccountInfo",
            "getGroupsState",
            "getLatestMomentV2",
            "finalizeTemporaryUser",
            "sendFriendRequest",
            "sendFriendRequestV2",
            "retrieveAppCheckToken",
            "exchangePlayIntegrityToken",
        )
        self.poll_interval = max(0.05, float(poll_interval))
        self.response_grace_seconds = max(0.0, float(response_grace_seconds))

        self._lock = threading.RLock()
        self._frida_state = LocketCaptureAddon(
            output_path=self.output_path,
            capture_hosts=self.capture_hosts,
            auto_flush=False,
        )
        self.hook_statuses: list[dict[str, Any]] = []

    def parse_frida_message(
        self,
        message: Mapping[str, Any],
        data: Any = None,
    ) -> Optional[dict[str, Any]]:
        """Process a raw Frida `script.on('message', ...)` payload."""
        if not isinstance(message, Mapping):
            return None
        if message.get("type") != "send":
            return None
        payload = message.get("payload")
        if not isinstance(payload, Mapping):
            return None

        evt_type = str(payload.get("type") or "").strip().lower()
        with self._lock:
            if evt_type == "hook_status":
                status_item = dict(payload)
                self.hook_statuses.append(status_item)
                return status_item

            if evt_type in ("http_request", "http_response", "app_check"):
                self._frida_state.record_frida_event(payload)
                return dict(payload)
        return None

    def _merge_profiles(self, disk_profile: dict[str, Any], frida_profile: dict[str, Any]) -> dict[str, Any]:
        merged = dict(disk_profile)
        if not merged.get("flows") and frida_profile.get("flows"):
            merged["flows"] = list(frida_profile["flows"])
        elif frida_profile.get("flows"):
            existing_keys = {
                (f.get("method"), f.get("url"), f.get("timestamp"))
                for f in merged["flows"]
                if isinstance(f, dict)
            }
            for item in frida_profile["flows"]:
                if (item.get("method"), item.get("url"), item.get("timestamp")) not in existing_keys:
                    merged["flows"].append(item)

        merged_eps = dict(frida_profile.get("endpoints") or {})
        merged_eps.update(merged.get("endpoints") or {})
        merged["endpoints"] = merged_eps

        merged_hdrs = dict(frida_profile.get("headers_template") or {})
        merged_hdrs.update(merged.get("headers_template") or {})
        merged["headers_template"] = merged_hdrs

        disk_tok = str(merged.get("app_check_token") or "").strip()
        frida_tok = str(frida_profile.get("app_check_token") or "").strip()
        take_frida_tok = False
        if frida_tok:
            if not disk_tok:
                take_frida_tok = True
            elif _is_jwt_token(frida_tok) and _is_error_app_check_token(disk_tok):
                take_frida_tok = True
            elif not _is_error_app_check_token(frida_tok) and _is_error_app_check_token(disk_tok):
                take_frida_tok = True

        if take_frida_tok:
            merged["app_check_token"] = frida_tok
            merged["app_check_expiry"] = frida_profile.get("app_check_expiry") or 0.0
            merged["headers_template"]["X-Firebase-AppCheck"] = frida_tok
        elif not merged.get("app_check_expiry") and frida_profile.get("app_check_expiry") and (
            not disk_tok or disk_tok == frida_tok
        ):
            merged["app_check_expiry"] = frida_profile["app_check_expiry"]

        if not merged.get("app_check_expiry") and merged.get("app_check_token"):
            jwt_exp = extract_jwt_expiry(merged["app_check_token"])
            if jwt_exp is not None:
                merged["app_check_expiry"] = jwt_exp

        merged["app_check_is_error"] = _is_error_app_check_token(merged.get("app_check_token"))
        if not merged.get("firebase_api_key") and frida_profile.get("firebase_api_key"):
            merged["firebase_api_key"] = frida_profile["firebase_api_key"]
        if not merged.get("id_token") and frida_profile.get("id_token"):
            merged["id_token"] = frida_profile["id_token"]
        if not merged.get("refresh_token") and frida_profile.get("refresh_token"):
            merged["refresh_token"] = frida_profile["refresh_token"]
        if not merged.get("local_id") and frida_profile.get("local_id"):
            merged["local_id"] = frida_profile["local_id"]

        return merged

    def build_merged_profile(self) -> dict[str, Any]:
        """Combine mitmdump output on disk (if any) with Frida-captured events."""
        with self._lock:
            frida_profile = self._frida_state.to_dict()
        disk_profile = load_captured_profile(self.output_path) if self.output_path.exists() else _empty_profile()
        return self._merge_profiles(disk_profile, frida_profile)

    def _has_capture_goal(
        self,
        profile: Mapping[str, Any],
        *,
        use_mitm: Optional[bool] = None,
        wait_for_response: Optional[bool] = None,
        require_login: bool = False,
    ) -> bool:
        token = str(profile.get("app_check_token") or "").strip()
        if not token:
            return False
        endpoints = profile.get("endpoints") or {}
        if not isinstance(endpoints, Mapping) or not endpoints:
            return False
        candidate_names = self.LOGIN_ENDPOINTS if require_login else self.target_endpoints
        matched = [
            endpoints[ep]
            for ep in candidate_names
            if ep in endpoints and isinstance(endpoints[ep], Mapping)
        ]
        if require_login:
            has_id_token = bool(str(profile.get("id_token") or "").strip())
            if not has_id_token and not matched:
                return False
            if has_id_token and not matched:
                # Accept id_token + any target endpoint when login flow completed
                matched = [
                    endpoints[ep]
                    for ep in self.target_endpoints
                    if ep in endpoints and isinstance(endpoints[ep], Mapping)
                ]
        if not matched:
            return False
        effective_mitm = (self.mode in ("hybrid", "mitm")) if use_mitm is None else bool(use_mitm)
        require_response = effective_mitm if wait_for_response is None else bool(wait_for_response)
        if not require_response:
            return True
        return any(ep_obj.get("status_code") is not None for ep_obj in matched)

    @staticmethod
    def _build_allow_hosts_regex(capture_hosts: Sequence[str]) -> str:
        parts = [re.escape(h.strip()) for h in capture_hosts if h and h.strip()]
        if not parts:
            return r".*"
        return rf"^(?:[A-Za-z0-9-]+\.)*(?:{'|'.join(parts)})(?::\d+)?$"

    def _start_mitmdump(
        self,
        port: int,
        *,
        listen_host: str = "127.0.0.1",
        extra_allow_hosts: Sequence[str] = (),
    ) -> subprocess.Popen[str]:
        mitmdump_bin = find_mitmdump_binary(self.mitmdump_path)
        if not mitmdump_bin:
            raise CaptureError("mitmdump binary not found in Python environment or PATH")
        if not MITM_ADDON_PATH.is_file():
            raise CaptureError(f"mitm_addon.py not found at {MITM_ADDON_PATH}")

        env = os.environ.copy()
        env["PVTA_CAPTURE_OUT"] = str(self.output_path)
        env["PVTA_CAPTURE_HOSTS"] = ",".join(self.capture_hosts)
        allow_hosts = list(self.capture_hosts)
        for extra in extra_allow_hosts:
            if extra and extra not in allow_hosts:
                allow_hosts.append(extra)
        allow_regex = self._build_allow_hosts_regex(allow_hosts)

        cmd = [
            mitmdump_bin,
            "--listen-host",
            listen_host,
            "--listen-port",
            str(port),
            "--set",
            "block_global=false",
            "--allow-hosts",
            allow_regex,
            "-q",
            "-s",
            str(MITM_ADDON_PATH),
        ]
        popen_kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
        }
        if _WINDOWS_NO_WINDOW:
            popen_kwargs["creationflags"] = _WINDOWS_NO_WINDOW

        probe_host = "127.0.0.1" if listen_host in ("0.0.0.0", "::", "") else listen_host
        proc = subprocess.Popen(cmd, **popen_kwargs)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                _, stderr = proc.communicate(timeout=2.0)
                raise CaptureError(f"mitmdump exited prematurely ({proc.returncode}): {stderr.strip()}")
            try:
                with socket.create_connection((probe_host, port), timeout=0.2):
                    return proc
            except OSError:
                time.sleep(0.1)
        return proc

    def _ensure_frida_server(self) -> None:
        pid_out = self.adb_client.run_shell("pidof frida-server", root=True, check=False).strip()
        if pid_out:
            return
        local_server = _resolve_frida_server_path(self.frida_server_path)
        if local_server is None:
            raise CaptureError(
                f"frida-server binary not found (checked {self.frida_server_path or DEFAULT_FRIDA_SERVER_PATH})"
            )
        self.adb_client.push_file(str(local_server), DEFAULT_FRIDA_REMOTE_PATH)
        self.adb_client.run_shell(f"chmod 755 {DEFAULT_FRIDA_REMOTE_PATH}", root=True)
        self.adb_client.run_shell(
            f"nohup {DEFAULT_FRIDA_REMOTE_PATH} -l 127.0.0.1:{self.frida_port} </dev/null >/dev/null 2>&1 &",
            root=True,
            timeout=10.0,
            check=False,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            check_pid = self.adb_client.run_shell("pidof frida-server", root=True, check=False).strip()
            if check_pid:
                return
            time.sleep(0.2)
        raise CaptureError("Timed out waiting for frida-server to start on MuMu")

    def _wait_for_app_pid(self, timeout: float = 10.0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pid = self.adb_client.get_pid(self.package_name)
            if pid is not None and pid > 0:
                return int(pid)
            time.sleep(0.25)
        raise CaptureError(f"Timed out waiting for {self.package_name} PID")

    def _attach_frida_script(self, *, spawn: bool = False) -> tuple[Any, Any]:
        if frida is None:
            raise CaptureError("Python `frida` package is not installed")
        if not FRIDA_HOOKS_PATH.is_file():
            raise CaptureError(f"frida_hooks.js not found at {FRIDA_HOOKS_PATH}")

        js_source = FRIDA_HOOKS_PATH.read_text(encoding="utf-8")
        manager = frida.get_device_manager()
        device = manager.add_remote_device(f"127.0.0.1:{self.frida_port}")

        if spawn:
            session: Any = None
            script: Any = None
            try:
                spawned_pid = device.spawn([self.package_name])
                if not isinstance(spawned_pid, int) or isinstance(spawned_pid, bool) or spawned_pid <= 0:
                    raise CaptureError(f"Frida spawn returned invalid PID: {spawned_pid!r}")
                session = device.attach(spawned_pid)
                script = session.create_script(js_source)
                script.on("message", self.parse_frida_message)
                script.load()
                device.resume(spawned_pid)
                return session, script
            except Exception:
                if script is not None:
                    try:
                        script.unload()
                    except Exception:
                        pass
                if session is not None:
                    try:
                        session.detach()
                    except Exception:
                        pass
                raise

        pid = self._wait_for_app_pid()
        session = device.attach(pid)
        script = session.create_script(js_source)
        script.on("message", self.parse_frida_message)
        script.load()
        return session, script

    def capture_from_lan_mitm(
        self,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8888,
        timeout: float = 180.0,
        require_non_error_token: bool = True,
        min_ttl_seconds: float = 60.0,
        require_new: bool = False,
        watch: bool = False,
        on_ready: Optional[Callable[[str, int], None]] = None,
        on_token: Optional[Callable[[dict[str, Any]], None]] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> dict[str, Any]:
        """Run LAN/iPhone MITM capture without ADB, optionally watching continuously."""
        port = int(listen_port) if int(listen_port) > 0 else allocate_free_port("127.0.0.1")
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

        def _safe_read_profile(fallback: Optional[dict[str, Any]] = None) -> dict[str, Any]:
            if not self.output_path.exists():
                return fallback if fallback is not None else _empty_profile()
            try:
                return load_captured_profile(self.output_path)
            except CaptureError:
                return fallback if fallback is not None else _empty_profile()

        initial_profile = _safe_read_profile(_empty_profile())
        initial_token = str(initial_profile.get("app_check_token") or "").strip()
        try:
            initial_updated_at = float(initial_profile.get("updated_at") or 0.0)
        except (TypeError, ValueError):
            initial_updated_at = 0.0

        def _is_usable_lan_profile(prof: Mapping[str, Any]) -> bool:
            token = str(prof.get("app_check_token") or "").strip()
            if not token:
                return False
            is_err = bool(prof.get("app_check_is_error")) or _is_error_app_check_token(token)
            if require_non_error_token and is_err:
                return False

            exp_val = 0.0
            try:
                exp_val = float(prof.get("app_check_expiry") or 0.0)
            except (TypeError, ValueError):
                exp_val = 0.0
            if exp_val <= 0.0:
                jwt_exp = extract_jwt_expiry(token)
                if jwt_exp is not None:
                    exp_val = jwt_exp
            if exp_val > 0.0 and exp_val <= (time.time() + float(min_ttl_seconds)):
                return False

            if require_new and initial_token:
                try:
                    upd_val = float(prof.get("updated_at") or 0.0)
                except (TypeError, ValueError):
                    upd_val = 0.0
                if token == initial_token and upd_val <= initial_updated_at:
                    return False

            return True

        def _emit_token(prof: dict[str, Any]) -> None:
            if on_token is None:
                return
            try:
                on_token(prof)
            except Exception as exc:
                logger.warning("on_token callback raised an error: %s", exc)

        mitm_proc: Optional[subprocess.Popen[str]] = None
        last_profile = initial_profile
        last_emitted_key: Optional[tuple[str, float]] = None

        try:
            mitm_proc = self._start_mitmdump(
                port,
                listen_host=listen_host,
                extra_allow_hosts=("mitm.it",),
            )
            lan_ip = detect_lan_ip() if listen_host in ("0.0.0.0", "::", "") else listen_host
            if on_ready is not None:
                on_ready(lan_ip, port)

            timeout_val = float(timeout)
            has_deadline = (not watch) or (timeout_val > 0.0)
            deadline: Optional[float] = (
                (time.monotonic() + max(0.1, timeout_val)) if has_deadline else None
            )

            profile = _safe_read_profile(last_profile)
            last_profile = profile
            while deadline is None or time.monotonic() < deadline:
                if stop_event is not None and stop_event.is_set():
                    break
                if _is_usable_lan_profile(profile):
                    if not watch:
                        _emit_token(profile)
                        break
                    tok = str(profile.get("app_check_token") or "").strip()
                    try:
                        upd_val = float(profile.get("updated_at") or 0.0)
                    except (TypeError, ValueError):
                        upd_val = 0.0
                    emit_key = (tok, upd_val)
                    if emit_key != last_emitted_key:
                        last_emitted_key = emit_key
                        _emit_token(profile)

                if mitm_proc.poll() is not None:
                    break
                sleep_sec = (
                    self.poll_interval
                    if deadline is None
                    else min(self.poll_interval, max(0.05, deadline - time.monotonic()))
                )
                time.sleep(sleep_sec)
                profile = _safe_read_profile(last_profile)
                last_profile = profile

            if mitm_proc is not None:
                try:
                    mitm_proc.terminate()
                    mitm_proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    mitm_proc.kill()
                    mitm_proc.wait(timeout=2.0)
                except Exception:
                    pass
                mitm_proc = None

            return _safe_read_profile(last_profile)
        finally:
            if mitm_proc is not None:
                try:
                    mitm_proc.terminate()
                    mitm_proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        mitm_proc.kill()
                        mitm_proc.wait(timeout=2.0)
                    except Exception:
                        pass
                except Exception:
                    pass

    def capture(
        self,
        *,
        timeout: float = 45.0,
        drive_ui: Optional[bool] = None,
        email: Optional[str] = None,
        password: Optional[str] = None,
        login_email: Optional[str] = None,
        login_password: Optional[str] = None,
        flow_mode: Optional[str] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> dict[str, Any]:
        """Run end-to-end capture on MuMu and always restore device proxy state on exit."""
        if self.mode == "ios-mitm":
            return self.capture_from_lan_mitm(
                listen_port=self.mitm_port if self.mitm_port > 0 else 8888,
                timeout=timeout,
                stop_event=stop_event,
            )

        if self.adb_client is None:
            self.adb_client = AdbMumuClient()
        use_mitm = self.mode in ("hybrid", "mitm")
        use_frida = self.mode in ("hybrid", "frida")
        should_drive_ui = self.drive_ui if drive_ui is None else bool(drive_ui)

        eff_login_email = (
            login_email.strip()
            if isinstance(login_email, str) and login_email.strip()
            else self.login_email
        )
        eff_login_password = login_password if login_password else self.login_password
        eff_flow_mode = (flow_mode if flow_mode is not None else self.flow_mode).strip().lower()
        if eff_flow_mode not in self.VALID_FLOW_MODES:
            raise ValueError(
                f"Unsupported flow_mode {eff_flow_mode!r}; expected one of {self.VALID_FLOW_MODES}"
            )

        use_login = eff_flow_mode == "login" or (
            eff_flow_mode == "auto" and bool(eff_login_email and eff_login_password)
        )
        if eff_flow_mode == "login" and not (eff_login_email and eff_login_password):
            raise ValueError("login_email and login_password are required when flow_mode='login'")

        if use_login:
            effective_email = eff_login_email
            effective_password = eff_login_password
        else:
            effective_email = email
            if should_drive_ui and effective_email is None and self.auto_email:
                effective_email = f"probe.{secrets.token_hex(4)}@example.com"
            effective_password = password
            if should_drive_ui and effective_password is None and self.auto_password:
                effective_password = f"ZlProbe!{secrets.token_hex(4)}"

        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._frida_state = LocketCaptureAddon(
                output_path=self.output_path,
                capture_hosts=self.capture_hosts,
                auto_flush=False,
            )
            self.hook_statuses.clear()

        mitm_proc: Optional[subprocess.Popen[str]] = None
        proxy_configured = False
        frida_forwarded = False
        frida_session: Any = None
        frida_script: Any = None
        listen_port = 0

        try:
            self.adb_client.ensure_connected()

            if use_mitm:
                listen_port = self.mitm_port if self.mitm_port > 0 else allocate_free_port("127.0.0.1")
                if self.install_ca:
                    install_mitm_ca_android15(
                        self.adb_client,
                        cert_path=self.cert_path,
                        package_name=self.package_name,
                    )
                mitm_proc = self._start_mitmdump(listen_port)
                proxy_configured = True
                self.adb_client.set_http_proxy("127.0.0.1", listen_port)

            if use_frida:
                self._ensure_frida_server()
                frida_forwarded = True
                _adb_forward(self.adb_client, self.frida_port, self.frida_port)

            if use_frida and self.restart_app:
                self.adb_client.force_stop(self.package_name)
                try:
                    frida_session, frida_script = self._attach_frida_script(spawn=True)
                except Exception:
                    self.adb_client.launch_app(self.package_name)
                    frida_session, frida_script = self._attach_frida_script(spawn=False)
            else:
                if self.restart_app:
                    self.adb_client.force_stop(self.package_name)
                self.adb_client.launch_app(self.package_name)
                if use_frida:
                    frida_session, frida_script = self._attach_frida_script(spawn=False)

            ui_attempts = 0
            max_ui_attempts = 4
            completed_steps: set[str] = set()
            next_ui_retry_at = 0.0

            def _is_ui_done() -> bool:
                if use_login:
                    return "home" in completed_steps or "password" in completed_steps
                if effective_password:
                    return "password" in completed_steps
                if effective_email:
                    return "email" in completed_steps
                return "welcome" in completed_steps

            def _run_ui_step() -> None:
                if use_login:
                    assert effective_email and effective_password
                    drive_login_ui(
                        self.adb_client,
                        effective_email,
                        effective_password,
                        step_delay=self.ui_step_delay,
                        completed_steps=completed_steps,
                    )
                else:
                    drive_signup_ui(
                        self.adb_client,
                        step_delay=self.ui_step_delay,
                        email=effective_email,
                        password=effective_password,
                        completed_steps=completed_steps,
                    )

            if should_drive_ui:
                if self.ui_settle_delay > 0:
                    time.sleep(self.ui_settle_delay)
                try:
                    _run_ui_step()
                except Exception:
                    pass
                ui_attempts = 1
                if not _is_ui_done():
                    next_ui_retry_at = time.monotonic() + max(self.ui_step_delay, 1.5)

            deadline = time.monotonic() + max(0.1, float(timeout))
            goal_seen_at: Optional[float] = None
            profile = self.build_merged_profile()
            while time.monotonic() < deadline:
                if stop_event is not None and stop_event.is_set():
                    break
                ui_ready_or_bypassed = (not should_drive_ui) or _is_ui_done() or (
                    use_login and bool(str(profile.get("id_token") or "").strip())
                )
                if ui_ready_or_bypassed and self._has_capture_goal(
                    profile, use_mitm=use_mitm, require_login=use_login
                ):
                    break
                if (
                    use_mitm
                    and ui_ready_or_bypassed
                    and self._has_capture_goal(profile, use_mitm=False, require_login=use_login)
                ):
                    now_mono = time.monotonic()
                    if goal_seen_at is None:
                        goal_seen_at = now_mono
                    elif (now_mono - goal_seen_at) >= self.response_grace_seconds:
                        break
                if mitm_proc is not None and mitm_proc.poll() is not None:
                    break
                if (
                    should_drive_ui
                    and not _is_ui_done()
                    and ui_attempts < max_ui_attempts
                    and time.monotonic() >= next_ui_retry_at
                ):
                    try:
                        _run_ui_step()
                    except Exception:
                        pass
                    ui_attempts += 1
                    if not _is_ui_done():
                        next_ui_retry_at = time.monotonic() + 1.5
                time.sleep(min(self.poll_interval, max(0.05, deadline - time.monotonic())))
                profile = self.build_merged_profile()

            if mitm_proc is not None:
                try:
                    mitm_proc.terminate()
                    mitm_proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    mitm_proc.kill()
                    mitm_proc.wait(timeout=2.0)
                except Exception:
                    pass
                mitm_proc = None

            profile = self.build_merged_profile()
            save_captured_profile(self.output_path, profile)
            return profile
        finally:
            if frida_script is not None:
                try:
                    frida_script.unload()
                except Exception:
                    pass
            if frida_session is not None:
                try:
                    frida_session.detach()
                except Exception:
                    pass
            if frida_forwarded:
                try:
                    _adb_forward_remove(self.adb_client, self.frida_port)
                except Exception:
                    pass
            if proxy_configured:
                try:
                    self.adb_client.clear_http_proxy()
                except Exception:
                    pass
            if mitm_proc is not None:
                try:
                    mitm_proc.terminate()
                    mitm_proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        mitm_proc.kill()
                        mitm_proc.wait(timeout=2.0)
                    except Exception:
                        pass
                except Exception:
                    pass

    def capture_from_mumu(
        self,
        *,
        timeout: float = 45.0,
        output_path: Optional[Union[str, os.PathLike[str]]] = None,
        drive_ui: Optional[bool] = None,
        email: Optional[str] = None,
        password: Optional[str] = None,
        login_email: Optional[str] = None,
        login_password: Optional[str] = None,
        flow_mode: Optional[str] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> dict[str, Any]:
        """Alias wrapper for `capture()` accepting optional `output_path` override."""
        if output_path is not None:
            self.output_path = Path(output_path)
        return self.capture(
            timeout=timeout,
            drive_ui=drive_ui,
            email=email,
            password=password,
            login_email=login_email,
            login_password=login_password,
            flow_mode=flow_mode,
            stop_event=stop_event,
        )


__all__ = [
    "CaptureError",
    "DEFAULT_CAPTURE_OUT",
    "DEFAULT_FRIDA_PORT",
    "DEFAULT_FRIDA_REMOTE_PATH",
    "DEFAULT_FRIDA_SERVER_PATH",
    "DEFAULT_PACKAGE_NAME",
    "FRIDA_HOOKS_PATH",
    "MITM_ADDON_PATH",
    "MuMuApiCapturer",
    "allocate_free_port",
    "compute_android_cert_hash",
    "detect_lan_ip",
    "drive_login_ui",
    "drive_signup_ui",
    "ensure_mitmproxy_ca",
    "find_mitmdump_binary",
    "find_ui_node",
    "install_mitm_ca_android15",
    "load_captured_profile",
    "parse_ttl_seconds",
    "parse_ui_nodes",
    "save_captured_profile",
]
