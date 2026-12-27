"""Modular Locket & Firebase REST client without third-party dead service dependencies."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import copy
from dataclasses import dataclass
import json
import logging
from pathlib import Path
import random
import re
import secrets
import string
import threading
import time
from typing import Any, Iterable, Iterator, Mapping, NoReturn, Optional
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse
import uuid

import requests

try:
    from curl_cffi import requests as curl_requests
except ImportError:  # pragma: no cover
    curl_requests = None  # type: ignore[assignment]

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

from pvta_spamlocket.config import SessionStats, ToolConfig

logger = logging.getLogger(__name__)

__all__ = [
    "ApiResult",
    "AuthTokens",
    "LocketApiClient",
    "LocketApiError",
]

_RAW_UID_RE = re.compile(r"^[A-Za-z0-9_-]{20,40}$")
_INVITE_URL_RE = re.compile(r"https?://locket\.camera/invites/([A-Za-z0-9_-]{10,64})")
_WINDOW_LOCATION_RE = re.compile(
    r"""window\.location(?:\.href)?\s*=\s*["']([^"']+)["']"""
)
_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_EMOJIS: tuple[str, ...] = (
    "😀", "😂", "😍", "🥰", "😊", "😇", "😚", "😘", "😻", "😽", "🤗",
    "😎", "🥳", "😜", "🤩", "🙈", "🙌", "💖", "🔥", "👍", "✨", "🌟",
    "🍎", "🍕", "🚀", "🎉", "🎈", "🌈", "🐶", "🐱", "🦁", "🌹", "🍒",
    "🍉", "⚡", "💡", "✈️", "🌊", "☀️", "🌙", "🐼", "🦄", "🦋", "🌸",
)

_FIREBASE_ERROR_MESSAGES: dict[str, str] = {
    "INVALID_EMAIL": "Invalid email address format.",
    "EMAIL_NOT_FOUND": "No account found for this email address.",
    "INVALID_PASSWORD": "Incorrect password.",
    "INVALID_LOGIN_CREDENTIALS": "Invalid email or password.",
    "TOO_MANY_ATTEMPTS_TRY_LATER": "Too many failed sign-in attempts; try again later.",
    "USER_DISABLED": "This account has been disabled.",
}


class LocketApiError(RuntimeError):
    """Raised when a Locket or Firebase API operation fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        error_code: str = "",
        result: Optional["ApiResult"] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.result = result


@dataclass(slots=True)
class ApiResult:
    """Structured outcome of an HTTP API request."""

    ok: bool
    status_code: Optional[int] = None
    data: Any = None
    error_code: str = ""
    error_message: str = ""
    proxy_dead: bool = False
    rate_limited: bool = False
    auth_invalid: bool = False


@dataclass(slots=True)
class AuthTokens:
    """Firebase authentication tokens returned by sign_in."""

    id_token: str
    local_id: str
    refresh_token: str = ""
    display_name: str = ""
    email: str = ""


def _random_username(length: int = 8) -> str:
    return "".join(random.choice(string.ascii_lowercase) for _ in range(length))


def _random_emojis(count: int = 5) -> str:
    return " ".join(random.sample(_EMOJIS, min(count, len(_EMOJIS))))


def _merge_headers(*layers: Optional[Mapping[str, Any]]) -> dict[str, str]:
    """Merge header mappings case-insensitively, dropping hop-by-hop/stale Host headers."""
    merged: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}
    skip_lower = {"host", "content-length"}

    for layer in layers:
        if not layer:
            continue
        for raw_key, raw_val in layer.items():
            if raw_key is None or raw_val is None:
                continue
            key = str(raw_key).strip()
            if not key:
                continue
            low = key.lower()
            if low in skip_lower:
                continue
            if low in lower_to_key:
                old_key = lower_to_key.pop(low)
                merged.pop(old_key, None)
            merged[key] = str(raw_val)
            lower_to_key[low] = key
    return merged


def _get_header_ci(headers: Mapping[str, str], target_name: str) -> Optional[str]:
    low_target = target_name.lower()
    for key, val in headers.items():
        if key.lower() == low_target:
            return val
    return None


def _set_header_ci(headers: dict[str, str], name: str, value: str) -> None:
    low_target = name.lower()
    for existing in list(headers.keys()):
        if existing.lower() == low_target and existing != name:
            headers.pop(existing, None)
    headers[name] = value


def _pop_header_ci(headers: dict[str, str], name: str) -> None:
    low_target = name.lower()
    for existing in list(headers.keys()):
        if existing.lower() == low_target:
            headers.pop(existing, None)


def _filter_locket_template_headers(layer: Optional[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
    """Strip Firebase SDK User-Agent and X-Client-Version headers from Locket templates."""
    if not layer:
        return None
    filtered: dict[str, Any] = {}
    for key, val in layer.items():
        if key is None or val is None:
            continue
        k_low = str(key).strip().lower()
        v_low = str(val).strip().lower()
        if k_low == "user-agent" and v_low.startswith("firebaseauth."):
            continue
        if k_low == "x-client-version" and (
            v_low.startswith("ios/firebasesdk")
            or v_low.startswith("android/firebasecore")
        ):
            continue
        filtered[key] = val
    return filtered


_APPCHECK_ERROR_MARKERS: tuple[str, ...] = (
    "appcheck",
    "app_check",
    "app check",
    "app-check",
    "attestation",
    "firebase app check",
)


def _is_appcheck_error(err_code: str, err_msg: str, parsed_data: Any) -> bool:
    parts = [err_code, err_msg]
    if isinstance(parsed_data, str):
        parts.append(parsed_data)
    elif isinstance(parsed_data, Mapping):
        try:
            parts.append(json.dumps(parsed_data))
        except (TypeError, ValueError):
            parts.append(str(parsed_data))
    haystack = " ".join(p for p in parts if p).lower()
    return any(marker in haystack for marker in _APPCHECK_ERROR_MARKERS)


def _decode_jwt_uid(token: str) -> str:
    """Extract Firebase UID (`user_id` or `sub`) from a JWT payload without verification."""
    if not isinstance(token, str):
        return ""
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[1]:
        return ""
    try:
        segment = parts[1]
        padded = segment + ("=" * (-len(segment) % 4))
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        claims = json.loads(raw.decode("utf-8"))
    except Exception:
        return ""
    if not isinstance(claims, Mapping):
        return ""
    uid = claims.get("user_id") or claims.get("sub") or ""
    return str(uid).strip()


def _extract_error_info(data: Any, status_code: Optional[int]) -> tuple[str, str]:
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            code = str(
                err.get("status")
                or err.get("message")
                or err.get("code")
                or ""
            )
            msg = str(err.get("message") or data.get("message") or code)
            return code, msg
        if isinstance(err, str):
            msg = str(data.get("message") or err)
            return err, msg
        result_obj = data.get("result")
        if isinstance(result_obj, dict) and (
            "error" in result_obj or isinstance(result_obj.get("status"), int)
        ):
            r_err = result_obj.get("error")
            if isinstance(r_err, dict):
                code = str(r_err.get("status") or r_err.get("message") or "")
                msg = str(r_err.get("message") or code)
                return code, msg
            if isinstance(r_err, str):
                return r_err, r_err
        code = str(data.get("code") or "")
        msg = str(data.get("message") or data.get("msg") or "")
        if code or msg:
            return code, msg
    if isinstance(data, str) and data.strip():
        return (f"HTTP_{status_code}" if status_code else "ERROR", data.strip()[:200])
    return (f"HTTP_{status_code}" if status_code else "", "")


def _extract_uid_from_invite_url(candidate: str) -> Optional[str]:
    if not candidate:
        return None
    parsed = urlparse(candidate.strip())
    host = (parsed.hostname or "").lower()
    if host != "locket.camera":
        return None
    if not parsed.path.startswith("/invites/"):
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return None
    uid = parts[1].strip()
    if _RAW_UID_RE.fullmatch(uid):
        return uid
    if len(uid) > 40 and _RAW_UID_RE.fullmatch(uid[:28]):
        return uid[:28]
    if re.fullmatch(r"[A-Za-z0-9_-]{10,64}", uid):
        return uid
    return None


def _extract_uid_from_dynamic_url(url: str) -> Optional[str]:
    direct = _extract_uid_from_invite_url(url)
    if direct:
        return direct
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    for key in ("link", "deep_link_id", "url"):
        for val in query.get(key, []):
            decoded = unquote(val)
            uid = _extract_uid_from_invite_url(decoded)
            if uid:
                return uid
    return None


def _raise_mapped_curl_error(
    exc: Exception, proxies: Optional[dict[str, str]]
) -> NoReturn:
    resp = getattr(exc, "response", None)
    if curl_requests is not None and isinstance(exc, curl_requests.exceptions.ProxyError):
        raise requests.exceptions.ProxyError(str(exc), response=resp) from exc
    msg = str(exc)
    if proxies and "proxy" in msg.lower():
        raise requests.exceptions.ProxyError(msg, response=resp) from exc
    raise requests.exceptions.RequestException(msg, response=resp) from exc


def _raise_mapped_httpx_error(exc: Exception) -> NoReturn:
    resp = getattr(exc, "response", None)
    if httpx is not None and isinstance(exc, httpx.ProxyError):
        raise requests.exceptions.ProxyError(str(exc), response=resp) from exc
    raise requests.exceptions.RequestException(str(exc), response=resp) from exc


def _build_httpx_client_kwargs(
    proxies: Optional[dict[str, str]],
    verify_ssl: bool,
    timeout: float,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "http2": True,
        "verify": verify_ssl,
        "timeout": timeout,
        "follow_redirects": True,
    }
    if proxies:
        http_proxy = proxies.get("http")
        https_proxy = proxies.get("https")
        if http_proxy and https_proxy and http_proxy != https_proxy:
            kwargs["mounts"] = {
                "http://": httpx.HTTPTransport(proxy=http_proxy, verify=verify_ssl),
                "https://": httpx.HTTPTransport(proxy=https_proxy, verify=verify_ssl),
            }
        else:
            single_proxy = https_proxy or http_proxy
            if single_proxy:
                kwargs["proxy"] = single_proxy
    return kwargs


class LocketApiClient:
    """Thread-safe REST client for Locket and Firebase IdentityToolkit endpoints."""

    def __init__(
        self,
        config: ToolConfig,
        token_sync: Optional[Any] = None,
        stats: Optional[SessionStats] = None,
        captured_profile: Optional[Mapping[str, Any]] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.config = config
        self.token_sync = token_sync
        self.stats = stats
        self._session = session
        self._thread_local = threading.local()
        if captured_profile is not None:
            self.captured_profile: dict[str, Any] = dict(captured_profile)
        else:
            self.captured_profile = self._load_captured_profile_safe(config.captured_api_file)

    @staticmethod
    def _load_captured_profile_safe(path: str) -> dict[str, Any]:
        file_path = Path(path)
        if not file_path.is_file():
            return {}
        try:
            raw = json.loads(file_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Failed to parse captured profile %s: %s", file_path, exc)
            return {}
        return raw if isinstance(raw, dict) else {}

    def _is_ios_mode(self) -> bool:
        tmpl = self.captured_profile.get("headers_template")
        if isinstance(tmpl, Mapping):
            ua = str(_get_header_ci(tmpl, "User-Agent") or "").lower()
            if "iphone" in ua or "ios" in ua:
                return True
            if _get_header_ci(tmpl, "X-Ios-Bundle-Identifier") and not _get_header_ci(
                tmpl, "X-Android-Package"
            ):
                return True
            gmpid = str(_get_header_ci(tmpl, "X-Firebase-GMPID") or "").lower()
            if ":ios:" in gmpid:
                return True

        bundle = getattr(self.token_sync, "current_bundle", None)
        if bundle is not None:
            b_gmpid = str(getattr(bundle, "firebase_gmpid", "") or "").lower()
            if ":ios:" in b_gmpid:
                return True
            b_tmpl = getattr(bundle, "headers_template", None)
            if isinstance(b_tmpl, Mapping):
                b_ua = str(_get_header_ci(b_tmpl, "User-Agent") or "").lower()
                if "iphone" in b_ua or "ios" in b_ua:
                    return True
                if _get_header_ci(b_tmpl, "X-Ios-Bundle-Identifier") and not _get_header_ci(
                    b_tmpl, "X-Android-Package"
                ):
                    return True
        return False

    def _firebase_api_key(self) -> str:
        captured_key = self.captured_profile.get("firebase_api_key")
        if isinstance(captured_key, str) and captured_key.strip():
            return captured_key.strip()
        platform = "ios" if self._is_ios_mode() else "android"
        api_key, _ = self.config.firebase_credentials(platform)
        return api_key

    def _firebase_gmpid(self) -> str:
        platform = "ios" if self._is_ios_mode() else "android"
        _, gmpid = self.config.firebase_credentials(platform)
        return gmpid

    def _resolve_app_check_token(self, explicit_token: Optional[str]) -> Optional[str]:
        if explicit_token is not None:
            return explicit_token
        if self.token_sync is None:
            return None
        getter = getattr(self.token_sync, "get_app_check_token", None)
        if callable(getter):
            try:
                tok = getter(force_refresh=False)
                return str(tok) if tok else None
            except Exception as exc:
                logger.debug("AppCheck token lookup skipped: %s", exc)
        return None

    def _captured_endpoint_entry(self, *names: str) -> tuple[Optional[str], dict[str, str]]:
        endpoints = self.captured_profile.get("endpoints")
        if not isinstance(endpoints, Mapping):
            return None, {}
        for name in names:
            entry = endpoints.get(name)
            if isinstance(entry, str) and entry.strip():
                return entry.strip(), {}
            if isinstance(entry, Mapping):
                url = entry.get("url")
                if isinstance(url, str) and url.strip():
                    hdrs = entry.get("headers")
                    hdr_dict = (
                        {str(k): str(v) for k, v in hdrs.items() if v is not None}
                        if isinstance(hdrs, Mapping)
                        else {}
                    )
                    return url.strip(), hdr_dict
        return None, {}

    def _endpoint_url(self, *names: str, default_path: str) -> tuple[str, dict[str, str]]:
        captured_url, captured_headers = self._captured_endpoint_entry(*names)
        if captured_url:
            return captured_url, captured_headers
        base = self.config.api_base_url.rstrip("/")
        path = default_path if default_path.startswith("/") else f"/{default_path}"
        return f"{base}{path}", {}

    def _captured_body_sample(self, *names: str) -> dict[str, Any]:
        endpoints = self.captured_profile.get("endpoints")
        if not isinstance(endpoints, Mapping):
            return {}
        for name in names:
            entry = endpoints.get(name)
            if not isinstance(entry, Mapping):
                continue
            sample = entry.get("body_sample")
            if isinstance(sample, Mapping):
                return dict(sample)
            if isinstance(sample, str) and sample.strip().startswith("{"):
                try:
                    parsed = json.loads(sample)
                    if isinstance(parsed, dict):
                        return parsed
                except ValueError:
                    pass
        return {}

    def _captured_body_data_field(self, endpoint_name: str, field_name: str) -> str:
        sample = self._captured_body_sample(endpoint_name)
        data = sample.get("data")
        if isinstance(data, Mapping):
            val = data.get(field_name)
            if isinstance(val, str):
                return val.strip()
        val = sample.get(field_name)
        return val.strip() if isinstance(val, str) else ""

    def _build_analytics(
        self,
        *,
        override: Optional[Mapping[str, Any]] = None,
        endpoint_names: tuple[str, ...] = (
            "createAccountWithEmailPasswordV2",
            "validateEmailAddress",
        ),
    ) -> dict[str, Any]:
        template: Optional[dict[str, Any]] = None
        for name in endpoint_names:
            sample = self._captured_body_sample(name)
            data = sample.get("data") if isinstance(sample.get("data"), Mapping) else sample
            if isinstance(data, Mapping) and isinstance(data.get("analytics"), Mapping):
                template = copy.deepcopy(dict(data["analytics"]))
                break

        fresh_session_ms = str(int(time.time() * 1000))
        if template is None:
            if self._is_ios_mode():
                template = {
                    "platform": "ios",
                    "ios_version": "1.121.1.1",
                    "amplitude": {
                        "device_id": str(uuid.uuid4()).upper(),
                        "session_id": {
                            "value": fresh_session_ms,
                            "@type": "type.googleapis.com/google.protobuf.Int64Value",
                        },
                    },
                }
            else:
                template = {
                    "platform": "android",
                    "android_version": "2.6.2",
                    "android_build": "688",
                    "amplitude": {
                        "device_id": str(uuid.uuid4()).lower(),
                        "session_id": {
                            "value": fresh_session_ms,
                            "@type": "type.googleapis.com/google.protobuf.Int64Value",
                        },
                    },
                }
        else:
            amp = template.get("amplitude")
            if isinstance(amp, dict):
                sess = amp.get("session_id")
                if isinstance(sess, dict):
                    sess["value"] = fresh_session_ms
                else:
                    amp["session_id"] = {
                        "value": fresh_session_ms,
                        "@type": "type.googleapis.com/google.protobuf.Int64Value",
                    }
            else:
                template["amplitude"] = {
                    "device_id": str(uuid.uuid4()).lower(),
                    "session_id": {
                        "value": fresh_session_ms,
                        "@type": "type.googleapis.com/google.protobuf.Int64Value",
                    },
                }

        if override:
            for k, v in override.items():
                if isinstance(v, Mapping) and isinstance(template.get(k), dict):
                    merged_nested = dict(template[k])
                    merged_nested.update(copy.deepcopy(dict(v)))
                    template[k] = merged_nested
                else:
                    template[k] = copy.deepcopy(v)
        return template

    def headers_locket(self, app_check_token: Optional[str] = None) -> dict[str, str]:
        """Build deduplicated Locket API headers merging defaults, captured profile, and token_sync."""
        ios_mode = self._is_ios_mode()
        if ios_mode:
            defaults: dict[str, str] = {
                "Accept": "*/*",
                "Accept-Language": "vi-VN,vi;q=0.9",
                "Content-Type": "application/json",
                "User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
                "X-Ios-Bundle-Identifier": self.config.package_name,
                "X-Firebase-GMPID": self._firebase_gmpid(),
                "Connection": "keep-alive",
            }
        else:
            defaults = {
                "Accept": "*/*",
                "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8",
                "Content-Type": "application/json",
                "User-Agent": f"{self.config.package_name}/2.6.2 (Android 15)",
                "X-Android-Package": self.config.package_name,
                "X-Android-Cert": self.config.android_cert,
                "X-Firebase-GMPID": self._firebase_gmpid(),
                "Connection": "keep-alive",
            }
        captured_tmpl = self.captured_profile.get("headers_template")
        captured_layer = _filter_locket_template_headers(
            captured_tmpl if isinstance(captured_tmpl, Mapping) else None
        )

        merged = _merge_headers(defaults, captured_layer)
        if self.token_sync is not None:
            get_tmpl = getattr(self.token_sync, "get_headers_template", None)
            if callable(get_tmpl):
                try:
                    synced = get_tmpl(base_headers=merged)
                    if isinstance(synced, Mapping):
                        filtered_synced = _filter_locket_template_headers(synced)
                        merged = _merge_headers(merged, filtered_synced)
                except Exception as exc:
                    logger.debug("token_sync.get_headers_template skipped: %s", exc)

        if ios_mode:
            _pop_header_ci(merged, "X-Android-Package")
            _pop_header_ci(merged, "X-Android-Cert")

        resolved_token = self._resolve_app_check_token(app_check_token)
        if resolved_token:
            _set_header_ci(merged, "X-Firebase-AppCheck", resolved_token)
        elif app_check_token == "":
            _pop_header_ci(merged, "X-Firebase-AppCheck")
        return merged

    def firebase_headers(self, app_check_token: Optional[str] = None) -> dict[str, str]:
        """Build deduplicated Firebase IdentityToolkit headers without duplicate keys."""
        ios_mode = self._is_ios_mode()
        locket_base = self.headers_locket(app_check_token=app_check_token)
        firebase_defaults: dict[str, str] = {
            "Accept": "*/*",
            "Accept-Language": "vi",
            "Content-Type": "application/json",
            "X-Firebase-GMPID": self._firebase_gmpid(),
            "Connection": "keep-alive",
        }
        if ios_mode:
            firebase_defaults["X-Ios-Bundle-Identifier"] = self.config.package_name
            firebase_defaults["X-Client-Version"] = "iOS/FirebaseSDK/10.23.1/FirebaseCore-iOS"
        else:
            if not _get_header_ci(locket_base, "X-Android-Package"):
                firebase_defaults["X-Android-Package"] = self.config.package_name
            if not _get_header_ci(locket_base, "X-Android-Cert"):
                firebase_defaults["X-Android-Cert"] = self.config.android_cert
            firebase_defaults["X-Client-Version"] = "Android/FirebaseCore/21.0.0"

        merged = _merge_headers(locket_base, firebase_defaults)
        if ios_mode:
            _pop_header_ci(merged, "X-Android-Package")
            _pop_header_ci(merged, "X-Android-Cert")
            _set_header_ci(merged, "X-Ios-Bundle-Identifier", self.config.package_name)
            if not _get_header_ci(merged, "User-Agent"):
                _set_header_ci(
                    merged,
                    "User-Agent",
                    f"FirebaseAuth.iOS/10.23.1 {self.config.package_name}",
                )
        resolved_token = self._resolve_app_check_token(app_check_token)
        if resolved_token:
            _set_header_ci(merged, "X-Firebase-AppCheck", resolved_token)
        return merged

    def _clear_thread_local_session(self) -> None:
        sess = getattr(self._thread_local, "session", None)
        self._thread_local.session = None
        self._thread_local.depth = 0
        if sess is not None:
            close_fn = getattr(sess, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

    @contextmanager
    def connection_scope(self) -> Iterator[None]:
        """Reuse a thread-local HTTP/2 curl_cffi Session across a multi-step pipeline."""
        if self._session is not None or curl_requests is None:
            yield
            return

        existing = getattr(self._thread_local, "session", None)
        if existing is not None:
            prev_depth = int(getattr(self._thread_local, "depth", 1))
            self._thread_local.depth = prev_depth + 1
            try:
                yield
            finally:
                self._thread_local.depth = prev_depth
            return

        session_cls = getattr(curl_requests, "Session", None)
        if not callable(session_cls):
            yield
            return

        impersonate_err = getattr(
            getattr(curl_requests, "exceptions", None), "ImpersonateError", ()
        )
        try:
            sess = session_cls(impersonate="chrome")
        except impersonate_err:
            logger.debug("curl_cffi Session(impersonate='chrome') unavailable, skipping scope")
            yield
            return

        self._thread_local.session = sess
        self._thread_local.depth = 1
        try:
            yield
        finally:
            self._clear_thread_local_session()

    def _http_get(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        proxies: Optional[dict[str, str]] = None,
    ) -> Any:
        if self._session is not None:
            return self._session.get(
                url,
                headers=headers,
                proxies=proxies,
                timeout=self.config.request_timeout,
                verify=self.config.verify_ssl,
                allow_redirects=True,
            )

        if curl_requests is not None:
            impersonate_err = getattr(curl_requests.exceptions, "ImpersonateError", ())
            curl_exc_types = (curl_requests.exceptions.RequestException, OSError)
            tl_session = getattr(self._thread_local, "session", None)
            if tl_session is not None:
                try:
                    return tl_session.get(
                        url,
                        headers=headers,
                        proxies=proxies,
                        timeout=self.config.request_timeout,
                        verify=self.config.verify_ssl,
                        allow_redirects=True,
                    )
                except impersonate_err:
                    logger.debug("curl_cffi thread-local impersonate='chrome' unavailable, falling back")
                    self._clear_thread_local_session()
                except curl_exc_types as exc:
                    _raise_mapped_curl_error(exc, proxies)

            try:
                return curl_requests.get(
                    url,
                    headers=headers,
                    proxies=proxies,
                    timeout=self.config.request_timeout,
                    verify=self.config.verify_ssl,
                    allow_redirects=True,
                    impersonate="chrome",
                )
            except impersonate_err:
                logger.debug("curl_cffi impersonate='chrome' unavailable, falling back")
            except curl_exc_types as exc:
                _raise_mapped_curl_error(exc, proxies)

        if httpx is not None:
            try:
                client_kwargs = _build_httpx_client_kwargs(
                    proxies, self.config.verify_ssl, self.config.request_timeout
                )
                with httpx.Client(**client_kwargs) as client:
                    return client.get(url, headers=headers)
            except ImportError:
                logger.debug("httpx HTTP/2 dependency unavailable, falling back to requests")
            except httpx.HTTPError as exc:
                _raise_mapped_httpx_error(exc)

        return requests.get(
            url,
            headers=headers,
            proxies=proxies,
            timeout=self.config.request_timeout,
            verify=self.config.verify_ssl,
            allow_redirects=True,
        )

    def _http_post(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        proxies: Optional[dict[str, str]] = None,
    ) -> Any:
        if self._session is not None:
            return self._session.post(
                url,
                headers=headers,
                json=json_body,
                proxies=proxies,
                timeout=self.config.request_timeout,
                verify=self.config.verify_ssl,
            )

        if curl_requests is not None:
            impersonate_err = getattr(curl_requests.exceptions, "ImpersonateError", ())
            curl_exc_types = (curl_requests.exceptions.RequestException, OSError)
            tl_session = getattr(self._thread_local, "session", None)
            if tl_session is not None:
                try:
                    return tl_session.post(
                        url,
                        headers=headers,
                        json=json_body,
                        proxies=proxies,
                        timeout=self.config.request_timeout,
                        verify=self.config.verify_ssl,
                    )
                except impersonate_err:
                    logger.debug("curl_cffi thread-local impersonate='chrome' unavailable, falling back")
                    self._clear_thread_local_session()
                except curl_exc_types as exc:
                    _raise_mapped_curl_error(exc, proxies)

            try:
                return curl_requests.post(
                    url,
                    headers=headers,
                    json=json_body,
                    proxies=proxies,
                    timeout=self.config.request_timeout,
                    verify=self.config.verify_ssl,
                    impersonate="chrome",
                )
            except impersonate_err:
                logger.debug("curl_cffi impersonate='chrome' unavailable, falling back")
            except curl_exc_types as exc:
                _raise_mapped_curl_error(exc, proxies)

        if httpx is not None:
            try:
                client_kwargs = _build_httpx_client_kwargs(
                    proxies, self.config.verify_ssl, self.config.request_timeout
                )
                with httpx.Client(**client_kwargs) as client:
                    return client.post(url, headers=headers, json=json_body)
            except ImportError:
                logger.debug("httpx HTTP/2 dependency unavailable, falling back to requests")
            except httpx.HTTPError as exc:
                _raise_mapped_httpx_error(exc)

        return requests.post(
            url,
            headers=headers,
            json=json_body,
            proxies=proxies,
            timeout=self.config.request_timeout,
            verify=self.config.verify_ssl,
        )

    def resolve_target_uid(
        self,
        target: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> str:
        """Resolve a raw UID, invite URL, locket.cam URL, or @username into a Locket UID."""
        if not isinstance(target, str) or not target.strip():
            raise LocketApiError("Target UID, handle, or invite URL must not be empty.")

        raw = target.strip()
        if _RAW_UID_RE.fullmatch(raw):
            return raw

        if raw.startswith("locket.camera/") or raw.startswith("locket.cam/"):
            candidate_url = f"https://{raw}"
        elif raw.startswith(("http://", "https://")):
            candidate_url = raw
        elif raw.startswith("@") or _HANDLE_RE.fullmatch(raw):
            handle = raw.lstrip("@").strip()
            if not handle or not _HANDLE_RE.fullmatch(handle):
                raise LocketApiError(f"Invalid Locket handle: {target!r}")
            candidate_url = f"https://locket.cam/{handle}"
        else:
            raise LocketApiError(f"Unsupported Locket target format: {target!r}")

        parsed = urlparse(candidate_url)
        host = (parsed.hostname or "").lower()
        if host == "locket.camera":
            uid = _extract_uid_from_invite_url(candidate_url)
            if not uid:
                raise LocketApiError(f"Invalid Locket invite URL: {candidate_url}")
            return uid

        if host != "locket.cam":
            raise LocketApiError(f"Unsupported Locket host: {host or candidate_url}")

        try:
            resp = self._http_get(
                candidate_url,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) "
                        "Gecko/20100101 Firefox/124.0"
                    ),
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
                proxies=proxies,
            )
        except requests.exceptions.RequestException as exc:
            raise LocketApiError(f"Failed to resolve Locket URL {candidate_url}: {exc}") from exc

        if resp.status_code >= 400:
            raise LocketApiError(
                f"Locket target lookup returned HTTP {resp.status_code} for {candidate_url}",
                status_code=resp.status_code,
            )

        # 1. Check final redirected URL (including ?link=...)
        if getattr(resp, "url", None):
            uid = _extract_uid_from_dynamic_url(str(resp.url))
            if uid:
                return uid

        html = resp.text or ""
        # 2. Parse window.location(.href) redirects (with optional ?link=... parameter)
        for match in _WINDOW_LOCATION_RE.finditer(html):
            uid = _extract_uid_from_dynamic_url(match.group(1))
            if uid:
                return uid

        # 3. Parse direct locket.camera/invites/<uid> URLs or URL-encoded link=... occurrences
        invite_match = _INVITE_URL_RE.search(html)
        if invite_match:
            uid = _extract_uid_from_invite_url(invite_match.group(0))
            if uid:
                return uid

        encoded_match = re.search(
            r"locket\.camera%2Finvites%2F([A-Za-z0-9_-]{10,64})", html
        )
        if encoded_match:
            candidate_uid = encoded_match.group(1)
            if _RAW_UID_RE.fullmatch(candidate_uid):
                return candidate_uid
            return candidate_uid[:28] if len(candidate_uid) > 40 else candidate_uid

        raise LocketApiError(f"Could not extract Locket UID from {candidate_url}")

    def post_json(
        self,
        url: str,
        json_body: Any,
        headers: Optional[dict[str, str]] = None,
        proxies: Optional[dict[str, str]] = None,
        retry_on_appcheck: bool = True,
    ) -> ApiResult:
        """Execute JSON POST with ProxyError/429 handling, AppCheck refresh retry, and stats."""
        req_headers = _merge_headers(headers) if headers is not None else self.headers_locket()

        for attempt in range(2):
            try:
                resp = self._http_post(
                    url,
                    headers=req_headers,
                    json_body=json_body,
                    proxies=proxies,
                )
            except requests.exceptions.ProxyError as exc:
                if self.stats is not None:
                    self.stats.record_request_failure(1)
                return ApiResult(
                    ok=False,
                    status_code=None,
                    data=None,
                    error_code="PROXY_ERROR",
                    error_message=str(exc),
                    proxy_dead=True,
                )
            except requests.exceptions.RequestException as exc:
                if self.stats is not None:
                    self.stats.record_request_failure(1)
                status_code = getattr(getattr(exc, "response", None), "status_code", None)
                return ApiResult(
                    ok=False,
                    status_code=status_code,
                    data=None,
                    error_code="REQUEST_ERROR",
                    error_message=str(exc),
                    rate_limited=(status_code == 429),
                    auth_invalid=(status_code in (401, 403)),
                )

            status_code = resp.status_code
            parsed_data: Any = None
            if getattr(resp, "content", None):
                try:
                    parsed_data = resp.json()
                except ValueError:
                    parsed_data = resp.text

            if status_code == 429:
                if self.stats is not None:
                    self.stats.record_request_failure(1)
                err_code, err_msg = _extract_error_info(parsed_data, status_code)
                return ApiResult(
                    ok=False,
                    status_code=status_code,
                    data=parsed_data,
                    error_code=err_code or "RATE_LIMITED",
                    error_message=err_msg or "Too many requests",
                    rate_limited=True,
                )

            if status_code in (401, 403):
                err_code, err_msg = _extract_error_info(parsed_data, status_code)
                has_user_auth = bool(
                    (_get_header_ci(req_headers, "Authorization") or "").strip()
                )
                should_refresh_appcheck = (
                    not has_user_auth
                    or _is_appcheck_error(err_code, err_msg, parsed_data)
                )
                if (
                    attempt == 0
                    and retry_on_appcheck
                    and self.token_sync is not None
                    and should_refresh_appcheck
                ):
                    failed_token = _get_header_ci(req_headers, "X-Firebase-AppCheck")
                    invalidate_fn = getattr(self.token_sync, "invalidate_app_check", None)
                    get_fn = getattr(self.token_sync, "get_app_check_token", None)
                    if callable(invalidate_fn):
                        try:
                            invalidate_fn(failed_token)
                        except Exception as exc:
                            logger.debug("invalidate_app_check failed: %s", exc)
                    if callable(get_fn):
                        try:
                            new_token = get_fn(force_refresh=True)
                            if new_token:
                                _set_header_ci(req_headers, "X-Firebase-AppCheck", str(new_token))
                                continue
                        except Exception as exc:
                            logger.warning("AppCheck re-sync failed on HTTP %s: %s", status_code, exc)

                if self.stats is not None:
                    self.stats.record_request_failure(1)
                return ApiResult(
                    ok=False,
                    status_code=status_code,
                    data=parsed_data,
                    error_code=err_code or "UNAUTHORIZED",
                    error_message=err_msg or f"HTTP {status_code}",
                    auth_invalid=True,
                )

            if 200 <= status_code < 300:
                if isinstance(parsed_data, dict):
                    has_top_error = bool(parsed_data.get("error"))
                    res_obj = parsed_data.get("result")
                    res_status = (
                        res_obj.get("status")
                        if isinstance(res_obj, dict) and isinstance(res_obj.get("status"), int)
                        else None
                    )
                    if has_top_error or (res_status is not None and res_status >= 400):
                        if self.stats is not None:
                            self.stats.record_request_failure(1)
                        err_code, err_msg = _extract_error_info(parsed_data, res_status or status_code)
                        return ApiResult(
                            ok=False,
                            status_code=res_status or status_code,
                            data=parsed_data,
                            error_code=err_code,
                            error_message=err_msg,
                            rate_limited=(res_status == 429),
                            auth_invalid=(res_status in (401, 403)),
                        )

                if self.stats is not None:
                    self.stats.record_request_success(1)
                return ApiResult(
                    ok=True,
                    status_code=status_code,
                    data=parsed_data,
                )

            if self.stats is not None:
                self.stats.record_request_failure(1)
            err_code, err_msg = _extract_error_info(parsed_data, status_code)
            return ApiResult(
                ok=False,
                status_code=status_code,
                data=parsed_data,
                error_code=err_code or f"HTTP_{status_code}",
                error_message=err_msg or f"HTTP {status_code}",
            )

        # Unreachable safeguard
        return ApiResult(ok=False, error_code="UNKNOWN", error_message="Retry exhausted")

    def validate_email_address(
        self,
        email: str,
        operation: str = "create_account",
        proxies: Optional[dict[str, str]] = None,
        analytics: Optional[Mapping[str, Any]] = None,
    ) -> ApiResult:
        """Validate email availability via Locket /validateEmailAddress."""
        url, ep_headers = self._endpoint_url(
            "validateEmailAddress",
            default_path="/validateEmailAddress",
        )
        payload = {
            "data": {
                "email": email,
                "operation": operation,
                "analytics": self._build_analytics(
                    override=analytics,
                    endpoint_names=(
                        "validateEmailAddress",
                        "createAccountWithEmailPasswordV2",
                    ),
                ),
            }
        }
        headers = _merge_headers(self.headers_locket(), ep_headers)
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def create_account(
        self,
        email: str,
        password: str,
        proxies: Optional[dict[str, str]] = None,
        client_token: Optional[str] = None,
        platform: Optional[str] = None,
        recaptcha_token: Optional[str] = None,
        analytics: Optional[Mapping[str, Any]] = None,
        use_v1_fallback: bool = True,
    ) -> ApiResult:
        """Create a Locket account via V1 createAccountWithEmailPassword or V2."""
        base = self.config.api_base_url.rstrip("/")
        v1_url, v1_headers = self._captured_endpoint_entry("createAccountWithEmailPassword")
        v2_url, v2_headers = self._captured_endpoint_entry("createAccountWithEmailPasswordV2")
        captured_recaptcha = self._captured_body_data_field(
            "createAccountWithEmailPasswordV2",
            "recaptcha_token",
        )

        use_v2 = False
        effective_recaptcha = ""
        if recaptcha_token is not None:
            use_v2 = True
            effective_recaptcha = recaptcha_token
        elif not v1_url and v2_url and (captured_recaptcha or not use_v1_fallback):
            use_v2 = True
            effective_recaptcha = captured_recaptcha

        if use_v2:
            url = v2_url or f"{base}/createAccountWithEmailPasswordV2"
            ep_headers = v2_headers
            payload: dict[str, Any] = {
                "data": {
                    "email": email,
                    "password": password,
                    "recaptcha_token": effective_recaptcha,
                    "analytics": self._build_analytics(
                        override=analytics,
                        endpoint_names=(
                            "createAccountWithEmailPasswordV2",
                            "validateEmailAddress",
                        ),
                    ),
                }
            }
        else:
            url = v1_url or f"{base}/createAccountWithEmailPassword"
            ep_headers = v1_headers
            chosen_platform = platform or ("ios" if self._is_ios_mode() else "android")
            payload = {
                "data": {
                    "email": email,
                    "password": password,
                    "client_email_verif": True,
                    "client_token": client_token or secrets.token_hex(20),
                    "platform": chosen_platform,
                }
            }

        headers = _merge_headers(self.headers_locket(), ep_headers)
        result = self.post_json(url, payload, headers=headers, proxies=proxies)
        if result.ok and self.stats is not None:
            self.stats.record_account_created(1)
        return result

    def sign_in(
        self,
        email: str,
        password: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> AuthTokens:
        """Authenticate against Firebase verifyPassword and return AuthTokens."""
        captured_url, ep_headers = self._captured_endpoint_entry("verifyPassword")
        api_key = self._firebase_api_key()
        if captured_url:
            parsed = urlparse(captured_url)
            query = parse_qs(parsed.query, keep_blank_values=True)
            if "key" not in query or not query["key"]:
                query["key"] = [api_key]
            url = urlunparse(
                parsed._replace(query=urlencode(query, doseq=True))
            )
        else:
            url = f"{self.config.firebase_auth_url}/verifyPassword?key={api_key}"

        payload = {
            "email": email,
            "password": password,
            "clientType": "CLIENT_TYPE_IOS" if self._is_ios_mode() else "CLIENT_TYPE_ANDROID",
            "returnSecureToken": True,
        }
        headers = _merge_headers(self.firebase_headers(), ep_headers)
        result = self.post_json(url, payload, headers=headers, proxies=proxies)
        if not result.ok:
            code = result.error_code
            friendly = _FIREBASE_ERROR_MESSAGES.get(code)
            detail = friendly or result.error_message or f"Sign-in failed (HTTP {result.status_code})"
            raise LocketApiError(
                f"Firebase sign-in error [{code or result.status_code}]: {detail}",
                status_code=result.status_code,
                error_code=code,
                result=result,
            )

        data = result.data if isinstance(result.data, Mapping) else {}
        id_token = data.get("idToken")
        local_id = data.get("localId")
        if not id_token or not local_id:
            raise LocketApiError(
                "Firebase sign-in response missing idToken or localId",
                status_code=result.status_code,
                result=result,
            )

        return AuthTokens(
            id_token=str(id_token),
            local_id=str(local_id),
            refresh_token=str(data.get("refreshToken") or ""),
            display_name=str(data.get("displayName") or ""),
            email=str(data.get("email") or email),
        )

    def finalize_user(
        self,
        id_token: str,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None,
        username: Optional[str] = None,
        use_emoji: Optional[bool] = None,
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Finalize temporary user profile via finalizeTemporaryUser."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "finalizeTemporaryUser",
            default_path="/finalizeTemporaryUser",
        )
        resolved_first = first_name if first_name is not None else self.config.display_name
        use_emo = self.config.use_emoji if use_emoji is None else bool(use_emoji)
        resolved_last = (
            last_name
            if last_name is not None
            else (_random_emojis(5) if use_emo else "")
        )
        resolved_user = username if username is not None else _random_username(8)

        payload = {
            "data": {
                "username": resolved_user,
                "last_name": resolved_last,
                "require_username": True,
                "first_name": resolved_first,
            }
        }
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def send_friend_request(
        self,
        id_token: str,
        target_uid: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Send a friend request to target_uid via sendFriendRequest."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "sendFriendRequest",
            "sendFriendRequestV2",
            default_path="/sendFriendRequest",
        )
        payload = {
            "data": {
                "user_uid": target_uid,
                "source": "signUp",
                "platform": "iOS" if self._is_ios_mode() else "android",
                "messenger": "Messages",
                "invite_variant": {
                    "value": "1002",
                    "@type": "type.googleapis.com/google.protobuf.Int64Value",
                },
                "share_history_eligible": True,
                "rollcall": False,
                "prompted_reengagement": False,
                "create_ofr_for_temp_users": False,
                "get_reengagement_status": False,
            }
        }
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def delete_friend_request(
        self,
        id_token: str,
        user_uid: str,
        direction: str = "incoming",
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Delete a friend request via deleteFriendRequest."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "deleteFriendRequest",
            default_path="/deleteFriendRequest",
        )
        payload = {
            "data": {
                "direction": direction,
                "user_uid": user_uid,
            }
        }
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        result = self.post_json(url, payload, headers=headers, proxies=proxies)
        if result.ok and self.stats is not None:
            self.stats.record_request_deleted(1)
        return result

    def get_user_by_username(
        self,
        id_token: str,
        username: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Fetch user metadata by username via getUserByUsername."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "getUserByUsername",
            default_path="/getUserByUsername",
        )
        payload = {"data": {"username": username.lstrip("@").strip()}}
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def fetch_user_v2(
        self,
        id_token: str,
        user_uid: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Fetch single user profile via POST /fetchUserV2."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "fetchUserV2",
            default_path="/fetchUserV2",
        )
        payload = {"data": {"user_uid": user_uid}}
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def fetch_users(
        self,
        id_token: str,
        user_uids: Iterable[str],
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Fetch batch user profiles via POST /fetchUsers."""
        if not id_token:
            return ApiResult(
                ok=False,
                error_code="INVALID_TOKEN",
                error_message="id_token is required",
                auth_invalid=True,
            )
        url, ep_headers = self._endpoint_url(
            "fetchUsers",
            default_path="/fetchUsers",
        )
        payload = {"data": {"user_uids": list(user_uids)}}
        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def fetch_user_for_invite_token(
        self,
        invite_token: str,
        id_token: Optional[str] = None,
        proxies: Optional[dict[str, str]] = None,
    ) -> ApiResult:
        """Resolve user metadata for an invite token via fetchUserForInviteToken."""
        url, ep_headers = self._endpoint_url(
            "fetchUserForInviteToken",
            default_path="/fetchUserForInviteToken",
        )
        payload = {"data": {"invite_token": invite_token}}
        headers = _merge_headers(self.headers_locket(), ep_headers)
        if id_token:
            _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        return self.post_json(url, payload, headers=headers, proxies=proxies)

    def _fetch_incoming_via_firestore(
        self,
        id_token: str,
        local_id: str,
        proxies: Optional[dict[str, str]] = None,
    ) -> list[dict[str, Any]]:
        project_id = (
            str(getattr(self.config, "firebase_project_id", "locket-4252a") or "locket-4252a").strip()
        )
        base_fs_url = (
            f"https://firestore.googleapis.com/v1/projects/{quote(project_id, safe='')}"
            f"/databases/(default)/documents/users/{quote(local_id, safe='')}/incoming_friend_requests"
        )
        headers = {
            "Authorization": f"Bearer {id_token}",
            "Accept": "application/json",
        }
        results: list[dict[str, Any]] = []
        page_token: Optional[str] = None

        for _ in range(100):
            params: dict[str, Any] = {"pageSize": 100}
            if page_token:
                params["pageToken"] = page_token
            fs_url = f"{base_fs_url}?{urlencode(params)}"

            try:
                resp = self._http_get(fs_url, headers=headers, proxies=proxies)
            except requests.exceptions.RequestException as exc:
                raise LocketApiError(
                    f"Failed to query Firestore incoming friend requests: {exc}"
                ) from exc

            parsed: Any = {}
            if getattr(resp, "content", None):
                try:
                    parsed = resp.json()
                except ValueError:
                    parsed = resp.text

            if resp.status_code >= 400:
                err_code, err_msg = _extract_error_info(parsed, resp.status_code)
                raise LocketApiError(
                    err_msg
                    or f"Firestore incoming friend requests returned HTTP {resp.status_code}",
                    status_code=resp.status_code,
                    error_code=err_code,
                )

            if not isinstance(parsed, Mapping):
                break

            documents = parsed.get("documents")
            if isinstance(documents, list):
                for doc in documents:
                    if not isinstance(doc, Mapping):
                        continue
                    doc_name = str(doc.get("name") or "")
                    fields = (
                        doc.get("fields")
                        if isinstance(doc.get("fields"), Mapping)
                        else {}
                    )
                    req_user = (
                        fields.get("requesting_user")
                        if isinstance(fields.get("requesting_user"), Mapping)
                        else {}
                    )
                    uid = str(
                        req_user.get("stringValue")
                        or (doc_name.rsplit("/", 1)[-1] if doc_name else "")
                    ).strip()
                    if not uid:
                        continue

                    created_field = fields.get("created_at")
                    created_at: Any = ""
                    if isinstance(created_field, Mapping):
                        created_at = (
                            created_field.get("timestampValue")
                            or created_field.get("stringValue")
                            or created_field.get("integerValue")
                            or ""
                        )
                    if not created_at:
                        created_at = doc.get("createTime") or ""

                    results.append(
                        {
                            "user_uid": uid,
                            "name": doc_name,
                            "created_at": created_at,
                        }
                    )

            next_token = str(parsed.get("nextPageToken") or "").strip()
            if not next_token:
                break
            page_token = next_token

        return results

    def fetch_incoming_friend_requests(
        self,
        id_token: str,
        local_id: Optional[str] = None,
        proxies: Optional[dict[str, str]] = None,
    ) -> list[dict[str, Any]]:
        """Fetch incoming friend requests via captured endpoint or Firestore REST fallback."""
        if not id_token:
            raise LocketApiError("id_token is required to fetch incoming friend requests.")

        url, ep_headers = self._endpoint_url(
            "fetchIncomingFriendRequests",
            "getIncomingFriendRequests",
            "getFriendRequests",
            "listFriendRequests",
            default_path="/fetchIncomingFriendRequests",
        )
        payload: dict[str, Any] = {"data": {"direction": "incoming"}}
        if local_id:
            payload["data"]["local_id"] = local_id

        headers = _merge_headers(self.headers_locket(), ep_headers)
        _set_header_ci(headers, "Authorization", f"Bearer {id_token}")
        result = self.post_json(url, payload, headers=headers, proxies=proxies)

        if not result.ok:
            if result.status_code == 404:
                resolved_uid = (local_id or _decode_jwt_uid(id_token)).strip()
                if resolved_uid:
                    return self._fetch_incoming_via_firestore(
                        id_token,
                        resolved_uid,
                        proxies=proxies,
                    )
            raise LocketApiError(
                result.error_message
                or f"Failed to fetch incoming friend requests (HTTP {result.status_code})",
                status_code=result.status_code,
                error_code=result.error_code,
                result=result,
            )

        raw_items = self._extract_request_items(result.data)
        normalized: list[dict[str, Any]] = []
        for item in raw_items:
            if isinstance(item, Mapping):
                entry = dict(item)
                uid = (
                    entry.get("user_uid")
                    or entry.get("userId")
                    or entry.get("uid")
                    or entry.get("id")
                    or ""
                )
                if uid and "user_uid" not in entry:
                    entry["user_uid"] = str(uid)
                normalized.append(entry)
            elif isinstance(item, str) and item.strip():
                normalized.append({"user_uid": item.strip()})
        return normalized

    @staticmethod
    def _extract_request_items(data: Any) -> list[Any]:
        if isinstance(data, list):
            return data
        if not isinstance(data, Mapping):
            return []
        for container in (data, data.get("result"), data.get("data")):
            if isinstance(container, list):
                return container
            if isinstance(container, Mapping):
                for key in ("requests", "friends", "list", "items", "data", "users"):
                    val = container.get(key)
                    if isinstance(val, list):
                        return val
        return []
