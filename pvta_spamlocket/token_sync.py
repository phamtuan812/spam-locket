"""Thread-safe local token synchronization, migration, and caching manager.

Provides local ``token.json`` caching and migration, extraction from captured
``captured_api.json`` profiles, pure-HTTP ``--token-url`` fetching, single-flight
refresh locking across concurrent workers, stale-token invalidation guards, and
Firebase SecureToken / VerifyPassword credential sync for PVTA spamlocket.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import base64
import json
import logging
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Optional, Union
from urllib.parse import parse_qs, urlparse

import requests

logger = logging.getLogger(__name__)

DEFAULT_ANDROID_PACKAGE = "com.locket.Locket"
DEFAULT_ANDROID_CERT = "187A27D3D7364A044307F56E66230F973DCCD5B7"
DEFAULT_SECURETOKEN_URL = "https://securetoken.googleapis.com/v1/token"
DEFAULT_VERIFY_PASSWORD_URL = "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword"
DEFAULT_TOKEN_TTL_SECONDS = 1740
DEFAULT_REFRESH_MARGIN_SECONDS = 60.0

VALID_TOKEN_SOURCES: frozenset[str] = frozenset(
    {"cache", "captured_api", "mumu_sync", "manual", "securetoken", "token_url"}
)

_TTL_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*s?\s*$", re.IGNORECASE)
_PER_REQUEST_HEADERS = frozenset(
    {"host", "content-length", "authorization", "proxy-authorization", "cookie"}
)

__all__ = [
    "DEFAULT_ANDROID_CERT",
    "DEFAULT_ANDROID_PACKAGE",
    "DEFAULT_REFRESH_MARGIN_SECONDS",
    "DEFAULT_SECURETOKEN_URL",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "DEFAULT_VERIFY_PASSWORD_URL",
    "TokenBundle",
    "TokenSyncError",
    "TokenSyncManager",
    "VALID_TOKEN_SOURCES",
    "is_error_app_check_token",
]


class TokenSyncError(RuntimeError):
    """Raised when token loading, synchronization, or refresh fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        error_code: Optional[str] = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.details = details


def _coerce_finite_float(value: Any, field_name: str, default: float = 0.0) -> float:
    if value is None or value == "":
        return float(default)
    if isinstance(value, bool):
        raise TokenSyncError(f"Invalid numeric value for {field_name}: {value!r}")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise TokenSyncError(f"Invalid numeric value for {field_name}: {value!r}") from exc
    if not math.isfinite(parsed):
        raise TokenSyncError(f"{field_name} must be finite, got {value!r}")
    return parsed


def _parse_ttl_seconds(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        parsed = float(value)
        return parsed if math.isfinite(parsed) and parsed > 0 else None
    if isinstance(value, str):
        match = _TTL_DURATION_RE.match(value)
        if not match:
            return None
        parsed = float(match.group(1))
        return parsed if math.isfinite(parsed) and parsed > 0 else None
    return None


def _clean_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        return str(value).strip()
    return value.strip()


def _normalize_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, Mapping):
        return {}
    result: dict[str, str] = {}
    for key, val in headers.items():
        if key is None or val is None:
            continue
        k = str(key).strip()
        v = str(val).strip()
        if k:
            _set_header_ci(result, k, v)
    return result


def _get_header_ci(headers: Mapping[str, str], target_name: str) -> str:
    target_lower = target_name.lower()
    for key, val in headers.items():
        if key.lower() == target_lower:
            return str(val).strip()
    return ""


def _set_header_ci(headers: dict[str, str], name: str, value: str) -> None:
    target_lower = name.lower()
    existing = [k for k in headers if k.lower() == target_lower]
    for k in existing:
        del headers[k]
    headers[name] = value


def _delete_header_ci(headers: dict[str, str], name: str) -> None:
    target_lower = name.lower()
    existing = [k for k in headers if k.lower() == target_lower]
    for k in existing:
        del headers[k]


def _merge_headers_ci(target: dict[str, str], incoming: Mapping[str, str]) -> dict[str, str]:
    for key, val in incoming.items():
        if key is None or val is None:
            continue
        k = str(key).strip()
        if k:
            _set_header_ci(target, k, str(val))
    return target


def _extract_query_param(url: Any, param: str) -> str:
    if not isinstance(url, str) or not url:
        return ""
    try:
        parsed = urlparse(url)
        values = parse_qs(parsed.query).get(param)
        if values:
            return str(values[0]).strip()
    except Exception:
        return ""
    return ""


def is_error_app_check_token(token: Optional[str]) -> bool:
    """Return True when an App Check token is a base64 JSON error fallback (e.g. UNKNOWN_ERROR)."""
    if not isinstance(token, str):
        return False
    cleaned = token.strip()
    if not cleaned or "." in cleaned:
        return False
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        raw_bytes = base64.urlsafe_b64decode((cleaned + pad).encode("ascii"))
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return False
    return isinstance(parsed, Mapping) and "error" in parsed


@dataclass
class TokenBundle:
    """In-memory and on-disk representation of Locket App Check & Firebase tokens."""

    app_check_token: str = ""
    expiry: float = 0.0
    created_at: float = 0.0
    source: str = "cache"
    headers_template: dict[str, str] = field(default_factory=dict)
    firebase_api_key: str = ""
    firebase_gmpid: str = ""
    android_package: str = DEFAULT_ANDROID_PACKAGE
    android_cert: str = ""
    id_token: str = ""
    refresh_token: str = ""
    local_id: str = ""
    app_check_is_error: bool = False

    def __post_init__(self) -> None:
        self.app_check_token = _clean_str(self.app_check_token)
        self.expiry = _coerce_finite_float(self.expiry, "expiry", default=0.0)
        self.created_at = _coerce_finite_float(self.created_at, "created_at", default=0.0)
        self.source = _clean_str(self.source, "cache") or "cache"
        self.headers_template = _normalize_headers(self.headers_template)
        self.firebase_api_key = _clean_str(self.firebase_api_key)
        self.firebase_gmpid = _clean_str(self.firebase_gmpid)
        self.android_package = _clean_str(self.android_package, DEFAULT_ANDROID_PACKAGE) or DEFAULT_ANDROID_PACKAGE
        self.android_cert = _clean_str(self.android_cert)
        self.id_token = _clean_str(self.id_token)
        self.refresh_token = _clean_str(self.refresh_token)
        self.local_id = _clean_str(self.local_id)
        if self.app_check_token:
            self.app_check_is_error = bool(self.app_check_is_error) or is_error_app_check_token(
                self.app_check_token
            )
        else:
            self.app_check_is_error = False

    def ttl_seconds(self, *, now: Optional[float] = None) -> float:
        """Return remaining lifetime in seconds (>= 0.0)."""
        if self.expiry <= 0.0:
            return 0.0
        current_time = time.time() if now is None else float(now)
        return max(0.0, self.expiry - current_time)

    def is_expired(self, margin_seconds: float = DEFAULT_REFRESH_MARGIN_SECONDS, *, now: Optional[float] = None) -> bool:
        """Return True if token expiry has passed or falls within ``margin_seconds``."""
        if self.expiry <= 0.0:
            return True
        margin = max(0.0, float(margin_seconds))
        current_time = time.time() if now is None else float(now)
        return (self.expiry - current_time) <= margin

    def has_valid_app_check(self, margin_seconds: float = DEFAULT_REFRESH_MARGIN_SECONDS, *, now: Optional[float] = None) -> bool:
        """Return True if an App Check token is present and not expired."""
        return bool(self.app_check_token) and not self.is_expired(margin_seconds=margin_seconds, now=now)

    def masked_token(self, token: Optional[str] = None) -> str:
        """Return a redacted representation of ``token`` (or ``self.app_check_token``)."""
        target = self.app_check_token if token is None else _clean_str(token)
        if not target:
            return ""
        if len(target) > 24:
            return f"{target[:10]}...{target[-10:]}"
        if len(target) > 8:
            return f"{target[:3]}...{target[-3:]}"
        return "*" * len(target)

    def to_dict(self) -> dict[str, Any]:
        """Serialize bundle into a JSON-compatible dictionary."""
        return {
            "app_check_token": self.app_check_token,
            "expiry": self.expiry,
            "created_at": self.created_at,
            "source": self.source,
            "headers_template": dict(self.headers_template),
            "firebase_api_key": self.firebase_api_key,
            "firebase_gmpid": self.firebase_gmpid,
            "android_package": self.android_package,
            "android_cert": self.android_cert,
            "id_token": self.id_token,
            "refresh_token": self.refresh_token,
            "local_id": self.local_id,
            "app_check_is_error": self.app_check_is_error,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "TokenBundle":
        """Construct a TokenBundle from modern or legacy ``token.json`` dictionaries."""
        if not isinstance(raw, Mapping):
            raise TokenSyncError(f"Expected mapping for TokenBundle, got {type(raw).__name__}")

        headers = _normalize_headers(raw.get("headers_template") or raw.get("headers"))

        # Support both current schema ("app_check_token") and legacy token.json ("token").
        app_check_token = _clean_str(raw.get("app_check_token"))
        if not app_check_token:
            app_check_token = _clean_str(raw.get("token"))
        if not app_check_token:
            app_check_token = _clean_str(raw.get("X-Firebase-AppCheck"))
        if not app_check_token:
            app_check_token = _get_header_ci(headers, "X-Firebase-AppCheck")

        created_raw = (
            raw.get("created_at")
            if raw.get("created_at") is not None
            else raw.get("captured_at")
            if raw.get("captured_at") is not None
            else raw.get("updated_at")
        )
        created_at = _coerce_finite_float(created_raw, "created_at", default=0.0)

        expiry_raw = (
            raw.get("expiry")
            if raw.get("expiry") is not None
            else raw.get("app_check_expiry")
            if raw.get("app_check_expiry") is not None
            else raw.get("expires_at")
        )
        expiry = _coerce_finite_float(expiry_raw, "expiry", default=0.0)
        if expiry <= 0.0:
            ttl_val = _parse_ttl_seconds(raw.get("ttl_seconds") or raw.get("ttl"))
            if ttl_val is not None:
                base_ts = created_at if created_at > 0.0 else time.time()
                if created_at <= 0.0:
                    created_at = base_ts
                expiry = base_ts + ttl_val

        source = _clean_str(raw.get("source"), "cache") or "cache"
        firebase_api_key = _clean_str(raw.get("firebase_api_key") or raw.get("api_key"))
        if not firebase_api_key:
            firebase_api_key = _get_header_ci(headers, "x-goog-api-key")

        firebase_gmpid = _clean_str(raw.get("firebase_gmpid")) or _get_header_ci(headers, "X-Firebase-GMPID")
        android_package = (
            _clean_str(raw.get("android_package"))
            or _get_header_ci(headers, "X-Android-Package")
            or DEFAULT_ANDROID_PACKAGE
        )
        android_cert = _clean_str(raw.get("android_cert")) or _get_header_ci(headers, "X-Android-Cert")
        id_token = _clean_str(raw.get("id_token") or raw.get("idToken"))
        refresh_token = _clean_str(raw.get("refresh_token") or raw.get("refreshToken"))
        local_id = _clean_str(raw.get("local_id") or raw.get("localId") or raw.get("user_id"))
        raw_err = raw.get("app_check_is_error")
        app_check_is_error = (
            bool(raw_err) if raw_err is not None else is_error_app_check_token(app_check_token)
        )

        return cls(
            app_check_token=app_check_token,
            expiry=expiry,
            created_at=created_at,
            source=source,
            headers_template=headers,
            firebase_api_key=firebase_api_key,
            firebase_gmpid=firebase_gmpid,
            android_package=android_package,
            android_cert=android_cert,
            id_token=id_token,
            refresh_token=refresh_token,
            local_id=local_id,
            app_check_is_error=app_check_is_error,
        )


class TokenSyncManager:
    """Thread-safe local token cache and single-flight synchronization manager."""

    def __init__(
        self,
        token_file: Union[str, os.PathLike[str]] = "token.json",
        captured_api_file: Union[str, os.PathLike[str]] = "captured_api.json",
        default_ttl_seconds: float = DEFAULT_TOKEN_TTL_SECONDS,
        refresh_margin_seconds: float = DEFAULT_REFRESH_MARGIN_SECONDS,
        sync_callback: Optional[Callable[[], Union[TokenBundle, Mapping[str, Any], str, None]]] = None,
        *,
        verify_ssl: bool = True,
        securetoken_url: str = DEFAULT_SECURETOKEN_URL,
        verify_password_url: str = DEFAULT_VERIFY_PASSWORD_URL,
        token_api_url: str = "",
    ) -> None:
        ttl = float(default_ttl_seconds)
        margin = float(refresh_margin_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError(f"default_ttl_seconds must be > 0, got {default_ttl_seconds!r}")
        if not math.isfinite(margin) or margin < 0:
            raise ValueError(f"refresh_margin_seconds must be >= 0, got {refresh_margin_seconds!r}")

        self.token_file: Path = Path(token_file)
        self.captured_api_file: Path = Path(captured_api_file)
        self.default_ttl_seconds: float = ttl
        self.refresh_margin_seconds: float = margin
        self.verify_ssl: bool = bool(verify_ssl)
        self.securetoken_url: str = _clean_str(securetoken_url, DEFAULT_SECURETOKEN_URL).rstrip("/")
        self.verify_password_url: str = _clean_str(
            verify_password_url, DEFAULT_VERIFY_PASSWORD_URL
        ).rstrip("/")
        self.token_api_url: str = _clean_str(token_api_url)

        # Lock ordering invariant: ALWAYS acquire _refresh_lock BEFORE _lock, never the reverse.
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._bundle: Optional[TokenBundle] = None
        self._generation: int = 0
        self._invalidated_at: dict[str, float] = {}
        self._sync_callback: Optional[Callable[[], Any]] = None

        if sync_callback is not None:
            self.register_sync_callback(sync_callback)

    @property
    def current_bundle(self) -> Optional[TokenBundle]:
        """Return a copy of the currently loaded/cached TokenBundle, if any."""
        with self._lock:
            if self._bundle is None:
                return None
            return TokenBundle.from_dict(self._bundle.to_dict())

    def register_sync_callback(
        self,
        callback: Optional[Callable[[], Union[TokenBundle, Mapping[str, Any], str, None]]],
    ) -> None:
        """Register (or clear when None) the MuMu sync fallback callback."""
        if callback is not None and not callable(callback):
            raise TypeError(f"sync_callback must be callable or None, got {type(callback).__name__}")
        with self._lock:
            self._sync_callback = callback

    def load(self) -> Optional[TokenBundle]:
        """Load TokenBundle from ``token_file`` (migrating legacy ``token.json`` format)."""
        with self._lock:
            if not self.token_file.exists():
                return None
            try:
                raw_text = self.token_file.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise TokenSyncError(f"Invalid JSON in token cache {self.token_file}: {exc}") from exc
            except OSError as exc:
                raise TokenSyncError(f"Failed to read token cache {self.token_file}: {exc}") from exc

            if not isinstance(parsed, Mapping):
                raise TokenSyncError(
                    f"Token cache {self.token_file} must contain a JSON object, got {type(parsed).__name__}"
                )

            bundle = TokenBundle.from_dict(parsed)
            self._bundle = bundle
            return bundle

    def save(self, bundle: TokenBundle) -> Path:
        """Persist ``bundle`` atomically to ``token_file`` via temp file + ``os.replace``."""
        if not isinstance(bundle, TokenBundle):
            raise TypeError(f"bundle must be a TokenBundle, got {type(bundle).__name__}")

        stored = TokenBundle.from_dict(bundle.to_dict())
        payload = json.dumps(stored.to_dict(), indent=2, ensure_ascii=False) + "\n"

        with self._lock:
            self.token_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=str(self.token_file.parent),
                prefix=f".{self.token_file.name}.",
                suffix=".tmp",
                text=True,
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(payload)
                    handle.flush()
                    try:
                        os.fsync(handle.fileno())
                    except OSError:
                        pass
                os.replace(tmp_name, self.token_file)
            except Exception as exc:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                if isinstance(exc, TokenSyncError):
                    raise
                raise TokenSyncError(f"Failed to save token cache {self.token_file}: {exc}") from exc

            self._bundle = stored
            if stored.app_check_token:
                self._invalidated_at.pop(stored.app_check_token, None)
            return self.token_file

    def sync_from_captured_profile(
        self,
        profile_path: Optional[Union[str, os.PathLike[str]]] = None,
    ) -> Optional[TokenBundle]:
        """Extract App Check token & headers from ``captured_api.json`` and persist to ``token.json``."""
        target = Path(profile_path) if profile_path is not None else self.captured_api_file
        with self._lock:
            base = self._get_cached_or_load_locked(ignore_corrupt=True)

        bundle = self._parse_captured_profile(target, fallback_bundle=base)
        if bundle is None:
            return None

        with self._lock:
            # Re-read latest base in case id_token/refresh_token updated concurrently while parsing.
            latest = self._get_cached_or_load_locked(ignore_corrupt=True)
            bundle = self._merge_preserved_fields(bundle, latest)
            self.save(bundle)
            self._generation += 1
            return bundle

    def sync_now(self, force: bool = True) -> TokenBundle:
        """Synchronize App Check token under single-flight lock.

        Fast-paths when ``force=False`` and a valid cached token exists. Otherwise
        acquires ``_refresh_lock``, checks whether another thread already refreshed
        during the wait, checks whether ``captured_api.json`` contains a newer valid
        token, and otherwise invokes the registered ``sync_callback``.
        """
        with self._lock:
            observed_gen = self._generation
            cached = self._get_cached_or_load_locked(ignore_corrupt=True)
            if not force and cached is not None and cached.has_valid_app_check(self.refresh_margin_seconds):
                return cached

        with self._refresh_lock:
            with self._lock:
                current = self._get_cached_or_load_locked(ignore_corrupt=True)
                if not force and current is not None and current.has_valid_app_check(self.refresh_margin_seconds):
                    return current
                # If another thread completed a refresh while we waited for _refresh_lock,
                # reuse its fresh token instead of triggering a duplicate MuMu capture.
                if (
                    self._generation != observed_gen
                    and current is not None
                    and current.has_valid_app_check(0.0)
                ):
                    return current
                callback = self._sync_callback
                invalidated_snapshot = dict(self._invalidated_at)

            captured_candidate = self._try_parse_captured_profile(
                self.captured_api_file,
                fallback_bundle=current,
            )
            if self._is_usable_captured_candidate(
                captured_candidate,
                current=current,
                invalidated_at=invalidated_snapshot,
            ):
                assert captured_candidate is not None
                with self._lock:
                    latest = self._get_cached_or_load_locked(ignore_corrupt=True)
                    final_bundle = self._merge_preserved_fields(captured_candidate, latest)
                    self.save(final_bundle)
                    self._generation += 1
                    return final_bundle

            if self.token_api_url:
                try:
                    return self.fetch_from_token_url(self.token_api_url)
                except TokenSyncError as exc:
                    if callback is None:
                        raise
                    logger.warning(
                        "Failed fetching App Check token from token_api_url %s (%s); falling back to sync_callback",
                        self.token_api_url,
                        exc,
                    )

            if callback is None:
                raise TokenSyncError(
                    "Cannot synchronize App Check token in Pure HTTP mode: "
                    "no valid cached token.json, captured_api.json, or --token-url configured. "
                    "Note: createAccountWithEmailPassword/sendFriendRequest require a valid "
                    "X-Firebase-AppCheck JWT (~1h); provide --manual-token <jwt>, --token-url <url>, "
                    "[06] --ios-mitm (iPhone), or [01] --auto (MuMu)."
                )

            try:
                raw_result = callback()
            except TokenSyncError:
                raise
            except Exception as exc:
                raise TokenSyncError(f"sync_callback failed: {exc}") from exc

            if raw_result is None:
                # Support callbacks that write captured_api.json on disk and return None.
                post_cb_candidate = self._try_parse_captured_profile(
                    self.captured_api_file,
                    fallback_bundle=current,
                )
                if (
                    post_cb_candidate is not None
                    and post_cb_candidate.has_valid_app_check(0.0)
                    and post_cb_candidate.app_check_token not in invalidated_snapshot
                ):
                    with self._lock:
                        latest = self._get_cached_or_load_locked(ignore_corrupt=True)
                        final_bundle = self._merge_preserved_fields(post_cb_candidate, latest)
                        self.save(final_bundle)
                        self._generation += 1
                        return final_bundle
                raise TokenSyncError(
                    "sync_callback returned None without producing a valid captured_api.json"
                )

            with self._lock:
                latest = self._get_cached_or_load_locked(ignore_corrupt=True)
                new_bundle = self._coerce_callback_result(raw_result, fallback_bundle=latest)
                self.save(new_bundle)
                self._generation += 1
                return new_bundle

    def get_app_check_token(self, force_refresh: bool = False) -> str:
        """Return a valid App Check token, refreshing under single-flight lock if needed."""
        if not force_refresh:
            with self._lock:
                cached = self._get_cached_or_load_locked(ignore_corrupt=True)
                if cached is not None and cached.has_valid_app_check(self.refresh_margin_seconds):
                    return cached.app_check_token
        bundle = self.sync_now(force=force_refresh)
        return bundle.app_check_token

    def invalidate_app_check(self, failed_token: Optional[str] = None) -> bool:
        """Clear the active App Check token only if ``failed_token`` is None or matches it.

        Prevents thundering-herd re-invalidation when multiple threads observe an HTTP
        rejection for the same already-rotated token.
        """
        target_token = _clean_str(failed_token) if failed_token is not None else None
        now = time.time()

        with self._lock:
            current = self._get_cached_or_load_locked(ignore_corrupt=True)
            if current is None:
                if target_token:
                    self._invalidated_at[target_token] = now
                return False

            active_token = current.app_check_token
            if target_token is not None:
                if not active_token or target_token != active_token:
                    if target_token:
                        self._invalidated_at.setdefault(target_token, now)
                    return False

            if not active_token and current.expiry <= 0.0:
                return False

            if active_token:
                self._invalidated_at[active_token] = now

            cleared_headers = dict(current.headers_template)
            _delete_header_ci(cleared_headers, "X-Firebase-AppCheck")

            cleared = TokenBundle(
                app_check_token="",
                expiry=0.0,
                created_at=current.created_at,
                source=current.source,
                headers_template=cleared_headers,
                firebase_api_key=current.firebase_api_key,
                firebase_gmpid=current.firebase_gmpid,
                android_package=current.android_package,
                android_cert=current.android_cert,
                id_token=current.id_token,
                refresh_token=current.refresh_token,
                local_id=current.local_id,
            )

            if self.token_file.exists():
                self.save(cleared)
            else:
                self._bundle = cleared
            return True

    def set_manual_token(
        self,
        app_check_token: str,
        ttl_seconds: Optional[float] = None,
        headers_template: Optional[dict[str, str]] = None,
    ) -> TokenBundle:
        """Manually set and persist an App Check token (with optional TTL & headers)."""
        token = _clean_str(app_check_token)
        if not token:
            raise TokenSyncError("app_check_token must not be empty")

        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            raise TokenSyncError(f"ttl_seconds must be > 0, got {ttl_seconds!r}")

        now = time.time()
        with self._lock:
            current = self._get_cached_or_load_locked(ignore_corrupt=True)
            if headers_template is not None:
                merged_headers = _normalize_headers(headers_template)
            elif current is not None:
                merged_headers = dict(current.headers_template)
            else:
                merged_headers = {}

            if _get_header_ci(merged_headers, "X-Firebase-AppCheck"):
                _set_header_ci(merged_headers, "X-Firebase-AppCheck", token)

            bundle = TokenBundle(
                app_check_token=token,
                expiry=now + ttl,
                created_at=now,
                source="manual",
                headers_template=merged_headers,
                firebase_api_key=current.firebase_api_key if current else "",
                firebase_gmpid=current.firebase_gmpid if current else "",
                android_package=(current.android_package if current else DEFAULT_ANDROID_PACKAGE),
                android_cert=current.android_cert if current else "",
                id_token=current.id_token if current else "",
                refresh_token=current.refresh_token if current else "",
                local_id=current.local_id if current else "",
            )
            self.save(bundle)
            self._generation += 1
            return bundle

    def fetch_from_token_url(
        self,
        url: str,
        *,
        timeout: float = 15.0,
        headers: Optional[Mapping[str, str]] = None,
    ) -> TokenBundle:
        """Fetch an ``X-Firebase-AppCheck`` JWT from a Pure HTTP endpoint and persist to ``token.json``."""
        clean_url = _clean_str(url)
        parsed_url = urlparse(clean_url)
        if parsed_url.scheme.lower() not in {"http", "https"} or not parsed_url.netloc:
            raise TokenSyncError(f"token_api_url must be a valid HTTP/HTTPS URL, got {url!r}")

        req_timeout = float(timeout)
        if not math.isfinite(req_timeout) or req_timeout <= 0:
            raise TokenSyncError(f"timeout must be > 0, got {timeout!r}")

        req_headers: dict[str, str] = {
            "Accept": "application/json, text/plain;q=0.9, */*;q=0.8",
        }
        if headers:
            _merge_headers_ci(req_headers, headers)

        try:
            response = requests.get(
                clean_url,
                headers=req_headers,
                timeout=req_timeout,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            raise TokenSyncError(f"Failed to fetch App Check token from {clean_url}: {exc}") from exc

        raw_text = response.text if isinstance(getattr(response, "text", None), str) else ""
        payload: Any = None
        try:
            candidate_json = response.json()
            if isinstance(candidate_json, (Mapping, str, list)):
                payload = candidate_json
        except ValueError:
            payload = None

        if payload is None and raw_text.strip().startswith(("{", "[")):
            try:
                payload = json.loads(raw_text)
            except ValueError:
                payload = None

        status_code = getattr(response, "status_code", None)
        valid_status = isinstance(status_code, int) and not isinstance(status_code, bool)
        is_http_error = (valid_status and status_code >= 400) or (getattr(response, "ok", True) is False)
        if is_http_error:
            err_msg = ""
            if isinstance(payload, Mapping):
                err_obj = payload.get("error")
                if isinstance(err_obj, Mapping):
                    err_msg = _clean_str(err_obj.get("message") or err_obj.get("error"))
                elif err_obj is not None:
                    err_msg = _clean_str(err_obj)
                if not err_msg:
                    err_msg = _clean_str(payload.get("message"))
            if not err_msg:
                err_msg = _clean_str(raw_text) or (f"HTTP {status_code}" if valid_status else "HTTP error")
            raise TokenSyncError(
                f"Token URL request failed ({status_code if valid_status else 'error'}): {err_msg}",
                status_code=status_code if valid_status else None,
                error_code=err_msg,
                details=payload,
            )

        now = time.time()
        app_check_token = ""
        explicit_expiry = 0.0
        explicit_ttl: Optional[float] = None
        explicit_created = 0.0
        extracted_headers: dict[str, str] = {}
        firebase_api_key = ""
        firebase_gmpid = ""
        android_package = ""
        android_cert = ""

        if isinstance(payload, Mapping):
            nested: Optional[Mapping[str, Any]] = None
            if isinstance(payload.get("result"), Mapping):
                nested = payload["result"]
            elif isinstance(payload.get("data"), Mapping):
                nested = payload["data"]

            sources = [src for src in (payload, nested) if src is not None]
            token_keys = (
                "app_check_token",
                "appCheckToken",
                "token",
                "jwt",
                "firebase_app_check",
                "firebaseAppCheck",
                "X-Firebase-AppCheck",
            )
            for src in sources:
                for key in token_keys:
                    cand = _clean_str(src.get(key))
                    if cand:
                        app_check_token = cand
                        break
                if app_check_token:
                    break

            if not app_check_token:
                for container_key in ("result", "data"):
                    raw_val = payload.get(container_key)
                    if isinstance(raw_val, str) and raw_val.strip():
                        app_check_token = raw_val.strip()
                        break

            for src in reversed(sources):
                raw_hdrs = src.get("headers_template") or src.get("headers")
                if isinstance(raw_hdrs, Mapping):
                    _merge_headers_ci(extracted_headers, _normalize_headers(raw_hdrs))

            if not app_check_token and extracted_headers:
                app_check_token = _get_header_ci(extracted_headers, "X-Firebase-AppCheck")

            for src in sources:
                if explicit_created <= 0.0:
                    c_raw = (
                        src.get("created_at")
                        if src.get("created_at") is not None
                        else src.get("captured_at")
                        if src.get("captured_at") is not None
                        else src.get("updated_at")
                    )
                    if c_raw is not None:
                        explicit_created = _coerce_finite_float(c_raw, "created_at", default=0.0)

                if explicit_expiry <= 0.0:
                    e_raw = (
                        src.get("expiry")
                        if src.get("expiry") is not None
                        else src.get("app_check_expiry")
                        if src.get("app_check_expiry") is not None
                        else src.get("expires_at")
                        if src.get("expires_at") is not None
                        else src.get("exp")
                    )
                    if e_raw is not None:
                        explicit_expiry = _coerce_finite_float(e_raw, "expiry", default=0.0)

                if explicit_ttl is None:
                    explicit_ttl = (
                        _parse_ttl_seconds(src.get("ttl_seconds"))
                        or _parse_ttl_seconds(src.get("ttl"))
                        or _parse_ttl_seconds(src.get("expires_in"))
                    )

                if not firebase_api_key:
                    firebase_api_key = _clean_str(src.get("firebase_api_key") or src.get("api_key"))
                if not firebase_gmpid:
                    firebase_gmpid = _clean_str(src.get("firebase_gmpid"))
                if not android_package:
                    android_package = _clean_str(src.get("android_package"))
                if not android_cert:
                    android_cert = _clean_str(src.get("android_cert"))

            if not app_check_token and payload.get("error"):
                raise TokenSyncError(
                    f"Token URL {clean_url} returned error payload: {payload.get('error')}",
                    details=dict(payload),
                )
        else:
            text_cand = _clean_str(payload if isinstance(payload, str) else raw_text)
            if len(text_cand) >= 2 and text_cand[0] == text_cand[-1] == '"':
                text_cand = text_cand[1:-1].strip()
            if not text_cand:
                raise TokenSyncError(f"Token URL {clean_url} returned an empty response")
            if (
                any(ch.isspace() for ch in text_cand)
                or text_cand.startswith("<")
                or (text_cand.count(".") != 2 and not text_cand.startswith("eyJ"))
            ):
                raise TokenSyncError(
                    f"Token URL {clean_url} returned an unexpected non-JWT text payload"
                )
            app_check_token = text_cand

        if not app_check_token:
            raise TokenSyncError(f"Token URL {clean_url} response did not contain an App Check token")
        if is_error_app_check_token(app_check_token):
            raise TokenSyncError(
                f"Token URL {clean_url} returned a Firebase error fallback token (not a valid JWT)"
            )

        created_at = explicit_created if explicit_created > 0.0 else now
        if explicit_expiry > 0.0:
            expiry = explicit_expiry
        elif explicit_ttl is not None:
            expiry = created_at + explicit_ttl
        else:
            jwt_exp = self._extract_jwt_expiry(app_check_token)
            expiry = jwt_exp if jwt_exp is not None else (created_at + self.default_ttl_seconds)

        if extracted_headers and _get_header_ci(extracted_headers, "X-Firebase-AppCheck"):
            _set_header_ci(extracted_headers, "X-Firebase-AppCheck", app_check_token)

        candidate = TokenBundle(
            app_check_token=app_check_token,
            expiry=expiry,
            created_at=created_at,
            source="token_url",
            headers_template=extracted_headers,
            firebase_api_key=firebase_api_key,
            firebase_gmpid=firebase_gmpid,
            android_package=android_package or DEFAULT_ANDROID_PACKAGE,
            android_cert=android_cert,
        )

        with self._lock:
            latest = self._get_cached_or_load_locked(ignore_corrupt=True)
            final_bundle = self._merge_preserved_fields(candidate, latest)
            self.save(final_bundle)
            self._generation += 1
            return final_bundle

    def get_headers_template(
        self,
        base_headers: Optional[dict[str, str]] = None,
    ) -> dict[str, str]:
        """Return HTTP headers combining ``base_headers``, captured template, and active App Check token."""
        result: dict[str, str] = {}
        if base_headers:
            _merge_headers_ci(result, base_headers)

        with self._lock:
            bundle = self._get_cached_or_load_locked(ignore_corrupt=True)
            if bundle is None:
                return result

            if bundle.headers_template:
                _merge_headers_ci(result, bundle.headers_template)

            if bundle.app_check_token:
                _set_header_ci(result, "X-Firebase-AppCheck", bundle.app_check_token)
            else:
                _delete_header_ci(result, "X-Firebase-AppCheck")

        return result

    def refresh_firebase_id_token(
        self,
        refresh_token: str,
        api_key: str,
        timeout: float = 15.0,
        proxies: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        """Exchange a Firebase ``refresh_token`` via Google SecureToken and persist updated credentials."""
        clean_rt = _clean_str(refresh_token)
        if not clean_rt:
            raise TokenSyncError("refresh_token must not be empty")

        clean_key = _clean_str(api_key)
        if not clean_key:
            raise TokenSyncError("api_key must not be empty")

        req_timeout = float(timeout)
        if not math.isfinite(req_timeout) or req_timeout <= 0:
            raise TokenSyncError(f"timeout must be > 0, got {timeout!r}")

        headers: dict[str, str] = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        with self._lock:
            current = self._get_cached_or_load_locked(ignore_corrupt=True)
            if current is not None:
                if current.android_package and current.android_cert:
                    headers["X-Android-Package"] = current.android_package
                    headers["X-Android-Cert"] = current.android_cert

        url = f"{self.securetoken_url}?key={clean_key}"
        try:
            response = requests.post(
                url,
                headers=headers,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": clean_rt,
                },
                timeout=req_timeout,
                proxies=proxies,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            raise TokenSyncError(f"Firebase securetoken request failed: {exc}") from exc

        payload: Any = None
        try:
            payload = response.json()
        except ValueError:
            payload = None

        if not response.ok:
            err_msg = ""
            if isinstance(payload, Mapping):
                err_obj = payload.get("error")
                if isinstance(err_obj, Mapping):
                    err_msg = _clean_str(err_obj.get("message"))
                if not err_msg:
                    err_msg = _clean_str(payload.get("message"))
            if not err_msg:
                err_msg = _clean_str(getattr(response, "text", "")) or f"HTTP {response.status_code}"
            raise TokenSyncError(
                f"Firebase token refresh failed (HTTP {response.status_code}): {err_msg}",
                status_code=response.status_code,
                error_code=err_msg,
                details=payload,
            )

        if not isinstance(payload, Mapping):
            raise TokenSyncError("Firebase securetoken response must be a JSON object", details=payload)

        new_id_token = _clean_str(payload.get("id_token") or payload.get("access_token"))
        if not new_id_token:
            raise TokenSyncError("Firebase securetoken response missing id_token", details=dict(payload))

        new_refresh_token = _clean_str(payload.get("refresh_token")) or clean_rt
        new_local_id = _clean_str(
            payload.get("user_id") or payload.get("local_id") or payload.get("localId")
        )

        with self._lock:
            existing = self._get_cached_or_load_locked(ignore_corrupt=True)
            if existing is None:
                updated = TokenBundle(
                    source="securetoken",
                    firebase_api_key=clean_key,
                    id_token=new_id_token,
                    refresh_token=new_refresh_token,
                    local_id=new_local_id,
                )
            else:
                updated = TokenBundle(
                    app_check_token=existing.app_check_token,
                    expiry=existing.expiry,
                    created_at=existing.created_at,
                    source="securetoken",
                    headers_template=dict(existing.headers_template),
                    firebase_api_key=existing.firebase_api_key or clean_key,
                    firebase_gmpid=existing.firebase_gmpid,
                    android_package=existing.android_package,
                    android_cert=existing.android_cert,
                    id_token=new_id_token,
                    refresh_token=new_refresh_token,
                    local_id=new_local_id or existing.local_id,
                    app_check_is_error=existing.app_check_is_error,
                )
            self.save(updated)

        return dict(payload)

    def login_with_credentials(
        self,
        email: str,
        password: str,
        *,
        api_key: str,
        android_package: str = DEFAULT_ANDROID_PACKAGE,
        android_cert: str = DEFAULT_ANDROID_CERT,
        timeout: float = 15.0,
        proxies: Optional[dict[str, str]] = None,
    ) -> TokenBundle:
        """Sign in against Firebase ``verifyPassword`` with Android headers and persist tokens."""
        clean_email = _clean_str(email)
        if not clean_email:
            raise TokenSyncError("email must not be empty")
        if not isinstance(password, str) or not password:
            raise TokenSyncError("password must not be empty")
        clean_key = _clean_str(api_key)
        if not clean_key:
            raise TokenSyncError("api_key must not be empty")

        req_timeout = float(timeout)
        if not math.isfinite(req_timeout) or req_timeout <= 0:
            raise TokenSyncError(f"timeout must be > 0, got {timeout!r}")

        clean_pkg = _clean_str(android_package, DEFAULT_ANDROID_PACKAGE) or DEFAULT_ANDROID_PACKAGE
        clean_cert = _clean_str(android_cert, DEFAULT_ANDROID_CERT) or DEFAULT_ANDROID_CERT

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Android-Package": clean_pkg,
            "X-Android-Cert": clean_cert,
        }
        url = f"{self.verify_password_url}?key={clean_key}"
        body = {
            "email": clean_email,
            "password": password,
            "clientType": "CLIENT_TYPE_ANDROID",
            "returnSecureToken": True,
        }

        try:
            response = requests.post(
                url,
                headers=headers,
                json=body,
                timeout=req_timeout,
                proxies=proxies,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            raise TokenSyncError(f"Firebase verifyPassword request failed: {exc}") from exc

        payload: Any = None
        try:
            payload = response.json()
        except ValueError:
            payload = None

        if not response.ok:
            err_msg = ""
            if isinstance(payload, Mapping):
                err_obj = payload.get("error")
                if isinstance(err_obj, Mapping):
                    err_msg = _clean_str(err_obj.get("message"))
                if not err_msg:
                    err_msg = _clean_str(payload.get("message"))
            if not err_msg:
                err_msg = _clean_str(getattr(response, "text", "")) or f"HTTP {response.status_code}"
            raise TokenSyncError(
                f"Firebase verifyPassword failed (HTTP {response.status_code}): {err_msg}",
                status_code=response.status_code,
                error_code=err_msg,
                details=payload,
            )

        if not isinstance(payload, Mapping):
            raise TokenSyncError("Firebase verifyPassword response must be a JSON object", details=payload)

        new_id_token = _clean_str(payload.get("idToken") or payload.get("id_token"))
        if not new_id_token:
            raise TokenSyncError("Firebase verifyPassword response missing idToken", details=dict(payload))

        new_refresh_token = _clean_str(payload.get("refreshToken") or payload.get("refresh_token"))
        new_local_id = _clean_str(payload.get("localId") or payload.get("local_id"))

        with self._lock:
            existing = self._get_cached_or_load_locked(ignore_corrupt=True)
            if existing is None:
                updated = TokenBundle(
                    source="securetoken",
                    firebase_api_key=clean_key,
                    android_package=clean_pkg,
                    android_cert=clean_cert,
                    id_token=new_id_token,
                    refresh_token=new_refresh_token,
                    local_id=new_local_id,
                )
            else:
                updated = TokenBundle(
                    app_check_token=existing.app_check_token,
                    expiry=existing.expiry,
                    created_at=existing.created_at,
                    source=existing.source if existing.app_check_token else "securetoken",
                    headers_template=dict(existing.headers_template),
                    firebase_api_key=existing.firebase_api_key or clean_key,
                    firebase_gmpid=existing.firebase_gmpid,
                    android_package=existing.android_package or clean_pkg,
                    android_cert=existing.android_cert or clean_cert,
                    id_token=new_id_token,
                    refresh_token=new_refresh_token or existing.refresh_token,
                    local_id=new_local_id or existing.local_id,
                    app_check_is_error=existing.app_check_is_error,
                )
            self.save(updated)
            return updated

    # ------------------------------------------------------------------
    # Internal helpers (caller must obey lock ordering invariant)
    # ------------------------------------------------------------------

    def _get_cached_or_load_locked(self, *, ignore_corrupt: bool = False) -> Optional[TokenBundle]:
        if self._bundle is not None:
            return self._bundle
        if not self.token_file.exists():
            return None
        try:
            return self.load()
        except TokenSyncError:
            if ignore_corrupt:
                logger.warning("Ignoring unreadable or corrupt token file %s", self.token_file)
                return None
            raise

    def _try_parse_captured_profile(
        self,
        target: Path,
        *,
        fallback_bundle: Optional[TokenBundle],
    ) -> Optional[TokenBundle]:
        try:
            return self._parse_captured_profile(target, fallback_bundle=fallback_bundle)
        except TokenSyncError as exc:
            logger.warning("Unable to parse captured profile %s: %s", target, exc)
            return None

    def _is_usable_captured_candidate(
        self,
        candidate: Optional[TokenBundle],
        *,
        current: Optional[TokenBundle],
        invalidated_at: Mapping[str, float],
    ) -> bool:
        if candidate is None or not candidate.has_valid_app_check(self.refresh_margin_seconds):
            return False

        if candidate.app_check_token in invalidated_at:
            return False

        if current is None or not current.has_valid_app_check(self.refresh_margin_seconds):
            return True

        if not current.app_check_is_error and candidate.app_check_is_error:
            return False

        if current.app_check_is_error and not candidate.app_check_is_error:
            return True

        if (
            candidate.app_check_token != current.app_check_token
            and candidate.created_at >= current.created_at
        ):
            return True

        return candidate.created_at > current.created_at

    def _parse_captured_profile(
        self,
        target: Path,
        *,
        fallback_bundle: Optional[TokenBundle] = None,
    ) -> Optional[TokenBundle]:
        if not target.exists():
            return None

        try:
            raw_text = target.read_text(encoding="utf-8")
            raw = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise TokenSyncError(f"Invalid JSON in captured profile {target}: {exc}") from exc
        except OSError as exc:
            raise TokenSyncError(f"Failed to read captured profile {target}: {exc}") from exc

        if not isinstance(raw, Mapping):
            raise TokenSyncError(
                f"Captured profile {target} must contain a JSON object, got {type(raw).__name__}"
            )

        endpoints = raw.get("endpoints")
        endpoints_map: Mapping[str, Any] = endpoints if isinstance(endpoints, Mapping) else {}
        flows = raw.get("flows")
        flows_list: list[Mapping[str, Any]] = (
            [f for f in flows if isinstance(f, Mapping)] if isinstance(flows, list) else []
        )

        # Build headers_template: prefer explicit top-level headers_template,
        # otherwise synthesize from captured endpoints/flows (stripping hop/auth headers).
        headers_template = _normalize_headers(raw.get("headers_template"))
        if not headers_template:
            for ep in endpoints_map.values():
                if isinstance(ep, Mapping) and isinstance(ep.get("headers"), Mapping):
                    for k, v in _normalize_headers(ep["headers"]).items():
                        if k.lower() not in _PER_REQUEST_HEADERS:
                            _set_header_ci(headers_template, k, v)
            for flow in flows_list:
                if isinstance(flow.get("headers"), Mapping):
                    for k, v in _normalize_headers(flow["headers"]).items():
                        if k.lower() not in _PER_REQUEST_HEADERS:
                            _set_header_ci(headers_template, k, v)

        # Extract app_check_token across top-level, headers, endpoints, and flows,
        # preferring any real non-error JWT over a Firebase error-JSON fallback token.
        candidates: list[tuple[str, Optional[float], bool]] = []
        top_tok = _clean_str(raw.get("app_check_token")) or _clean_str(raw.get("token"))
        if top_tok:
            top_flag = bool(raw.get("app_check_is_error")) or is_error_app_check_token(top_tok)
            candidates.append((top_tok, None, top_flag))

        hdr_tok = _get_header_ci(headers_template, "X-Firebase-AppCheck")
        if hdr_tok:
            candidates.append((hdr_tok, None, is_error_app_check_token(hdr_tok)))

        appcheck_ttl_from_ep: Optional[float] = None
        appcheck_ep = endpoints_map.get("retrieveAppCheckToken")
        if isinstance(appcheck_ep, Mapping):
            tok, ttl_s = self._extract_appcheck_from_mapping(appcheck_ep.get("response_sample"))
            if ttl_s is not None:
                appcheck_ttl_from_ep = ttl_s
            if tok:
                candidates.append((tok, ttl_s, is_error_app_check_token(tok)))

        for ep in reversed(list(endpoints_map.values())):
            if not isinstance(ep, Mapping):
                continue
            ep_headers = _normalize_headers(ep.get("headers"))
            ep_hdr_tok = _get_header_ci(ep_headers, "X-Firebase-AppCheck")
            if ep_hdr_tok:
                candidates.append((ep_hdr_tok, None, is_error_app_check_token(ep_hdr_tok)))
            if "appcheck" in str(ep.get("url", "")).lower():
                tok, ttl_s = self._extract_appcheck_from_mapping(ep.get("response_sample"))
                if tok:
                    candidates.append((tok, ttl_s, is_error_app_check_token(tok)))

        for flow in reversed(flows_list):
            flow_headers = _normalize_headers(flow.get("headers"))
            flow_hdr_tok = _get_header_ci(flow_headers, "X-Firebase-AppCheck")
            if flow_hdr_tok:
                candidates.append((flow_hdr_tok, None, is_error_app_check_token(flow_hdr_tok)))
            resp_json = flow.get("response_json")
            if not isinstance(resp_json, Mapping):
                resp_json = flow.get("response")
            if "firebaseappcheck" in str(flow.get("url", "")).lower():
                tok, ttl_s = self._extract_appcheck_from_mapping(resp_json)
                if tok:
                    candidates.append((tok, ttl_s, is_error_app_check_token(tok)))

        if not candidates:
            return None

        non_error_jwts = [c for c in candidates if not c[2] and len(c[0].split(".")) == 3]
        non_error_any = [c for c in candidates if not c[2]]
        chosen_tok, chosen_ttl, chosen_is_error = (
            non_error_jwts[0]
            if non_error_jwts
            else non_error_any[0]
            if non_error_any
            else candidates[0]
        )
        app_check_token = chosen_tok
        if chosen_ttl is not None:
            appcheck_ttl_from_ep = chosen_ttl

        # Timestamp resolution: explicit created_at / captured_at / updated_at -> latest flow -> mtime -> now.
        created_raw = (
            raw.get("created_at")
            if raw.get("created_at") is not None
            else raw.get("captured_at")
            if raw.get("captured_at") is not None
            else raw.get("updated_at")
            if raw.get("updated_at") is not None
            else raw.get("timestamp")
        )
        created_at = _coerce_finite_float(created_raw, "created_at", default=0.0)
        if created_at <= 0.0:
            flow_timestamps = []
            for flow in flows_list:
                ts = flow.get("timestamp")
                if isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(float(ts)) and float(ts) > 0:
                    flow_timestamps.append(float(ts))
            if flow_timestamps:
                created_at = max(flow_timestamps)
        if created_at <= 0.0:
            try:
                created_at = target.stat().st_mtime
            except OSError:
                created_at = time.time()

        # Expiry resolution: explicit app_check_expiry / expiry -> ttl -> created_at + default_ttl_seconds.
        expiry_raw = (
            raw.get("app_check_expiry")
            if raw.get("app_check_expiry") is not None
            else raw.get("expiry")
        )
        expiry = _coerce_finite_float(expiry_raw, "app_check_expiry", default=0.0)
        if expiry <= 0.0:
            ttl_val = (
                _parse_ttl_seconds(raw.get("app_check_ttl"))
                or _parse_ttl_seconds(raw.get("ttl"))
                or appcheck_ttl_from_ep
                or self.default_ttl_seconds
            )
            expiry = created_at + ttl_val

        # Extract Firebase & Android identity fields from profile, headers, endpoints, or flows.
        firebase_api_key = _clean_str(raw.get("firebase_api_key") or raw.get("api_key"))
        if not firebase_api_key:
            firebase_api_key = _get_header_ci(headers_template, "x-goog-api-key")
        if not firebase_api_key:
            for ep in endpoints_map.values():
                if isinstance(ep, Mapping):
                    firebase_api_key = _extract_query_param(ep.get("url"), "key")
                    if not firebase_api_key and isinstance(ep.get("headers"), Mapping):
                        firebase_api_key = _get_header_ci(_normalize_headers(ep["headers"]), "x-goog-api-key")
                    if firebase_api_key:
                        break
        if not firebase_api_key:
            for flow in reversed(flows_list):
                firebase_api_key = _extract_query_param(flow.get("url"), "key")
                if not firebase_api_key and isinstance(flow.get("headers"), Mapping):
                    firebase_api_key = _get_header_ci(_normalize_headers(flow["headers"]), "x-goog-api-key")
                if firebase_api_key:
                    break

        firebase_gmpid = (
            _clean_str(raw.get("firebase_gmpid"))
            or _get_header_ci(headers_template, "X-Firebase-GMPID")
            or self._find_header_in_records("X-Firebase-GMPID", endpoints_map, flows_list)
        )
        android_package = (
            _clean_str(raw.get("android_package"))
            or _get_header_ci(headers_template, "X-Android-Package")
            or self._find_header_in_records("X-Android-Package", endpoints_map, flows_list)
            or (fallback_bundle.android_package if fallback_bundle else DEFAULT_ANDROID_PACKAGE)
            or DEFAULT_ANDROID_PACKAGE
        )
        android_cert = (
            _clean_str(raw.get("android_cert"))
            or _get_header_ci(headers_template, "X-Android-Cert")
            or self._find_header_in_records("X-Android-Cert", endpoints_map, flows_list)
        )

        if _get_header_ci(headers_template, "X-Firebase-AppCheck"):
            _set_header_ci(headers_template, "X-Firebase-AppCheck", app_check_token)

        extracted_id_token, extracted_refresh_token, extracted_local_id = self._extract_auth_tokens(
            raw, endpoints_map, flows_list
        )

        bundle = TokenBundle(
            app_check_token=app_check_token,
            expiry=expiry,
            created_at=created_at,
            source="captured_api",
            headers_template=headers_template,
            firebase_api_key=firebase_api_key,
            firebase_gmpid=firebase_gmpid,
            android_package=android_package,
            android_cert=android_cert,
            id_token=extracted_id_token,
            refresh_token=extracted_refresh_token,
            local_id=extracted_local_id,
            app_check_is_error=chosen_is_error,
        )
        return self._merge_preserved_fields(bundle, fallback_bundle)

    @staticmethod
    def _extract_jwt_expiry(token: str) -> Optional[float]:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        pad = "=" * ((4 - len(parts[1]) % 4) % 4)
        try:
            claims = json.loads(
                base64.urlsafe_b64decode((parts[1] + pad).encode("ascii")).decode("utf-8")
            )
        except Exception:
            return None
        if not isinstance(claims, Mapping):
            return None
        exp_val = claims.get("exp")
        if exp_val is None or isinstance(exp_val, bool):
            return None
        try:
            parsed = float(exp_val)
        except (TypeError, ValueError):
            return None
        return parsed if math.isfinite(parsed) and parsed > 0.0 else None

    @staticmethod
    def _extract_jwt_subject(token: str) -> str:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return ""
        pad = "=" * ((4 - len(parts[1]) % 4) % 4)
        try:
            claims = json.loads(
                base64.urlsafe_b64decode((parts[1] + pad).encode("ascii")).decode("utf-8")
            )
        except Exception:
            return ""
        if not isinstance(claims, Mapping):
            return ""
        return _clean_str(claims.get("user_id") or claims.get("sub"))

    @classmethod
    def _extract_auth_tokens(
        cls,
        raw: Mapping[str, Any],
        endpoints_map: Mapping[str, Any],
        flows_list: list[Mapping[str, Any]],
    ) -> tuple[str, str, str]:
        id_token = _clean_str(raw.get("id_token") or raw.get("idToken"))
        refresh_token = _clean_str(raw.get("refresh_token") or raw.get("refreshToken"))
        local_id = _clean_str(raw.get("local_id") or raw.get("localId") or raw.get("user_id"))

        def _pull_from_response(resp_obj: Any) -> None:
            nonlocal id_token, refresh_token, local_id
            if not isinstance(resp_obj, Mapping):
                return
            cand: Mapping[str, Any] = resp_obj
            if isinstance(resp_obj.get("result"), Mapping):
                cand = resp_obj["result"]
            elif isinstance(resp_obj.get("data"), Mapping):
                cand = resp_obj["data"]
            if not id_token:
                id_token = _clean_str(cand.get("idToken") or cand.get("id_token"))
            if not refresh_token:
                refresh_token = _clean_str(cand.get("refreshToken") or cand.get("refresh_token"))
            if not local_id:
                local_id = _clean_str(
                    cand.get("localId") or cand.get("local_id") or cand.get("user_id")
                )

        def _pull_bearer(headers_obj: Any) -> None:
            nonlocal id_token
            if id_token or not isinstance(headers_obj, Mapping):
                return
            auth_val = _get_header_ci(_normalize_headers(headers_obj), "Authorization")
            if auth_val.lower().startswith("bearer "):
                bearer_tok = auth_val[7:].strip()
                if bearer_tok:
                    id_token = bearer_tok

        for ep_name in ("verifyPassword", "signUp", "token"):
            ep = endpoints_map.get(ep_name)
            if isinstance(ep, Mapping):
                _pull_from_response(ep.get("response_sample"))

        for ep in reversed(list(endpoints_map.values())):
            if not isinstance(ep, Mapping):
                continue
            ep_url = str(ep.get("url", "")).lower()
            if any(marker in ep_url for marker in ("verifypassword", "signup", "securetoken")):
                _pull_from_response(ep.get("response_sample"))
            _pull_bearer(ep.get("headers"))

        for flow in reversed(flows_list):
            flow_url = str(flow.get("url", "")).lower()
            resp_obj = flow.get("response_json")
            if not isinstance(resp_obj, Mapping):
                resp_obj = flow.get("response")
            if any(marker in flow_url for marker in ("verifypassword", "signup", "securetoken")):
                _pull_from_response(resp_obj)
            _pull_bearer(flow.get("headers"))

        if id_token and not local_id:
            local_id = cls._extract_jwt_subject(id_token)

        return id_token, refresh_token, local_id

    @staticmethod
    def _extract_appcheck_from_mapping(resp_obj: Any) -> tuple[str, Optional[float]]:
        if not isinstance(resp_obj, Mapping):
            return "", None
        candidate: Mapping[str, Any] = resp_obj
        if isinstance(resp_obj.get("result"), Mapping):
            candidate = resp_obj["result"]
        elif isinstance(resp_obj.get("data"), Mapping):
            candidate = resp_obj["data"]
        tok = _clean_str(
            candidate.get("token")
            or candidate.get("appCheckToken")
            or candidate.get("attestationToken")
        )
        ttl_s = _parse_ttl_seconds(candidate.get("ttl"))
        return tok, ttl_s

    @staticmethod
    def _find_header_in_records(
        header_name: str,
        endpoints_map: Mapping[str, Any],
        flows_list: list[Mapping[str, Any]],
    ) -> str:
        for ep in reversed(list(endpoints_map.values())):
            if isinstance(ep, Mapping) and isinstance(ep.get("headers"), Mapping):
                hit = _get_header_ci(_normalize_headers(ep["headers"]), header_name)
                if hit:
                    return hit
        for flow in reversed(flows_list):
            if isinstance(flow.get("headers"), Mapping):
                hit = _get_header_ci(_normalize_headers(flow["headers"]), header_name)
                if hit:
                    return hit
        return ""

    @staticmethod
    def _merge_preserved_fields(
        bundle: TokenBundle,
        fallback: Optional[TokenBundle],
    ) -> TokenBundle:
        if fallback is None:
            return bundle
        merged_headers = dict(bundle.headers_template) if bundle.headers_template else dict(fallback.headers_template)
        if bundle.app_check_token and _get_header_ci(merged_headers, "X-Firebase-AppCheck"):
            _set_header_ci(merged_headers, "X-Firebase-AppCheck", bundle.app_check_token)

        return TokenBundle(
            app_check_token=bundle.app_check_token,
            expiry=bundle.expiry,
            created_at=bundle.created_at,
            source=bundle.source,
            headers_template=merged_headers,
            firebase_api_key=bundle.firebase_api_key or fallback.firebase_api_key,
            firebase_gmpid=bundle.firebase_gmpid or fallback.firebase_gmpid,
            android_package=bundle.android_package or fallback.android_package or DEFAULT_ANDROID_PACKAGE,
            android_cert=bundle.android_cert or fallback.android_cert,
            id_token=bundle.id_token or fallback.id_token,
            refresh_token=bundle.refresh_token or fallback.refresh_token,
            local_id=bundle.local_id or fallback.local_id,
            app_check_is_error=bundle.app_check_is_error,
        )

    def _coerce_callback_result(
        self,
        raw_result: Any,
        *,
        fallback_bundle: Optional[TokenBundle],
    ) -> TokenBundle:
        now = time.time()

        if isinstance(raw_result, TokenBundle):
            created_at = raw_result.created_at if raw_result.created_at > 0.0 else now
            expiry = raw_result.expiry if raw_result.expiry > 0.0 else (created_at + self.default_ttl_seconds)
            source = raw_result.source if raw_result.source and raw_result.source != "cache" else "mumu_sync"
            candidate = TokenBundle(
                app_check_token=raw_result.app_check_token,
                expiry=expiry,
                created_at=created_at,
                source=source,
                headers_template=dict(raw_result.headers_template),
                firebase_api_key=raw_result.firebase_api_key,
                firebase_gmpid=raw_result.firebase_gmpid,
                android_package=raw_result.android_package,
                android_cert=raw_result.android_cert,
                id_token=raw_result.id_token,
                refresh_token=raw_result.refresh_token,
                local_id=raw_result.local_id,
            )
        elif isinstance(raw_result, Mapping):
            parsed = TokenBundle.from_dict(raw_result)
            created_at = parsed.created_at if parsed.created_at > 0.0 else now
            expiry = parsed.expiry if parsed.expiry > 0.0 else (created_at + self.default_ttl_seconds)
            has_explicit_source = bool(_clean_str(raw_result.get("source")))
            source = parsed.source if has_explicit_source else "mumu_sync"
            candidate = TokenBundle(
                app_check_token=parsed.app_check_token,
                expiry=expiry,
                created_at=created_at,
                source=source,
                headers_template=dict(parsed.headers_template),
                firebase_api_key=parsed.firebase_api_key,
                firebase_gmpid=parsed.firebase_gmpid,
                android_package=parsed.android_package,
                android_cert=parsed.android_cert,
                id_token=parsed.id_token,
                refresh_token=parsed.refresh_token,
                local_id=parsed.local_id,
            )
        elif isinstance(raw_result, str):
            token = _clean_str(raw_result)
            if not token:
                raise TokenSyncError("sync_callback returned empty token string")
            candidate = TokenBundle(
                app_check_token=token,
                expiry=now + self.default_ttl_seconds,
                created_at=now,
                source="mumu_sync",
            )
        else:
            raise TokenSyncError(
                f"Unsupported sync_callback return type: {type(raw_result).__name__}"
            )

        if not candidate.app_check_token:
            raise TokenSyncError("sync_callback returned a bundle with empty app_check_token")

        return self._merge_preserved_fields(candidate, fallback_bundle)
