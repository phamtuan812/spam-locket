"""mitmdump capture addon for Locket & Firebase HTTP/HTTPS traffic."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import parse_qs, urlparse

DEFAULT_CAPTURE_HOSTS: tuple[str, ...] = (
    "api.locketcamera.com",
    "api.locketcamerabeta.com",
    "www.googleapis.com",
    "identitytoolkit.googleapis.com",
    "firebaseappcheck.googleapis.com",
    "securetoken.googleapis.com",
    "locket.cam",
    "locket.camera",
)

DEFAULT_CAPTURE_OUT = "captured_api.json"
DEFAULT_MAX_FLOWS = 500

CANONICAL_HEADER_MAP: dict[str, str] = {
    "user-agent": "User-Agent",
    "x-firebase-appcheck": "X-Firebase-AppCheck",
    "x-android-package": "X-Android-Package",
    "x-android-cert": "X-Android-Cert",
    "x-firebase-gmpid": "X-Firebase-GMPID",
    "x-firebase-client": "X-Firebase-Client",
    "firebase-instance-id-token": "Firebase-Instance-ID-Token",
    "accept-language": "Accept-Language",
    "content-type": "Content-Type",
    "x-client-version": "X-Client-Version",
    "x-goog-api-key": "X-Goog-Api-Key",
    "accept": "Accept",
    "x-ios-bundle-identifier": "X-Ios-Bundle-Identifier",
    "baggage": "baggage",
    "sentry-trace": "sentry-trace",
}

TEMPLATE_HEADER_KEYS: tuple[str, ...] = (
    "User-Agent",
    "X-Firebase-AppCheck",
    "X-Android-Package",
    "X-Android-Cert",
    "X-Ios-Bundle-Identifier",
    "X-Firebase-GMPID",
    "X-Firebase-Client",
    "Firebase-Instance-ID-Token",
    "Accept-Language",
    "Content-Type",
    "X-Client-Version",
    "Accept",
)

LOCKET_API_HOSTS: frozenset[str] = frozenset(
    {
        "api.locketcamera.com",
        "api.locketcamerabeta.com",
    }
)

_FIREBASE_CLIENT_UA_PREFIXES: tuple[str, ...] = (
    "firebaseauth.",
    "ios/firebasesdk",
    "android/firebasecore",
)

_TTL_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*s?\s*$", re.IGNORECASE)
_APP_HASH_SUFFIX_RE = re.compile(r":(?:android|ios|web)$", re.IGNORECASE)


def parse_capture_hosts(raw: Optional[str | Iterable[str]]) -> tuple[str, ...]:
    """Parse PVTA_CAPTURE_HOSTS value into normalized unique hostnames."""
    if raw is None:
        return DEFAULT_CAPTURE_HOSTS
    if isinstance(raw, str):
        tokens = re.split(r"[\s,;]+", raw.strip())
    else:
        tokens = [str(item).strip() for item in raw]

    hosts: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        cleaned = token.strip().lower().rstrip(".")
        if ":" in cleaned and not cleaned.startswith("["):
            cleaned = cleaned.split(":", 1)[0]
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            hosts.append(cleaned)
    return tuple(hosts) if hosts else DEFAULT_CAPTURE_HOSTS


def normalize_host(host: Optional[str]) -> str:
    if not host:
        return ""
    cleaned = host.strip().lower().rstrip(".")
    if ":" in cleaned and not cleaned.startswith("["):
        cleaned = cleaned.split(":", 1)[0]
    return cleaned


def host_matches(host: Optional[str], allowed_hosts: Iterable[str]) -> bool:
    """Return True if host matches an allowed host or is a subdomain of one."""
    norm = normalize_host(host)
    if not norm:
        return False
    for allowed in allowed_hosts:
        cand = normalize_host(allowed)
        if not cand:
            continue
        if norm == cand or norm.endswith(f".{cand}"):
            return True
    return False


def extract_operation_name(url_or_path: str, host: str = "") -> str:
    """Derive a clean endpoint/operation key from a Locket or Firebase URL."""
    parsed = urlparse(url_or_path)
    path = parsed.path or (url_or_path if url_or_path.startswith("/") else "")
    effective_host = normalize_host(parsed.netloc or host)
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return effective_host or "root"

    last_seg = segments[-1]
    if ":" in last_seg:
        head, tail = last_seg.rsplit(":", 1)
        if tail and not _APP_HASH_SUFFIX_RE.search(head):
            return tail

    if effective_host in ("locket.cam", "locket.camera") and segments[0] == "invites":
        return "invitePage"

    return last_seg


def parse_ttl_seconds(ttl_value: Any) -> Optional[float]:
    """Parse Firebase AppCheck TTL strings such as '3600s' or numeric seconds."""
    if ttl_value is None or isinstance(ttl_value, bool):
        return None
    if isinstance(ttl_value, (int, float)):
        val = float(ttl_value)
        return val if val >= 0 else None
    if isinstance(ttl_value, str):
        match = _TTL_RE.match(ttl_value)
        if match:
            return float(match.group(1))
    return None


def _decode_b64url_json(segment: str) -> Optional[dict[str, Any]]:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw_bytes = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
        parsed = json.loads(raw_bytes.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _is_jwt_token(token: Optional[str]) -> bool:
    """Return True when `token` is a 3-part dot-separated JWT with JSON header & claims."""
    if not token or not isinstance(token, str):
        return False
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return False
    return _decode_b64url_json(parts[0]) is not None and _decode_b64url_json(parts[1]) is not None


def _is_error_app_check_token(token: Optional[str]) -> bool:
    """Return True when `token` is a Firebase SDK error-JSON fallback (e.g. `{\"error\":\"UNKNOWN_ERROR\"}`)."""
    if not token or not isinstance(token, str):
        return False
    cleaned = token.strip()
    if not cleaned or _is_jwt_token(cleaned):
        return False
    if cleaned.startswith("{"):
        try:
            parsed = json.loads(cleaned)
            return isinstance(parsed, dict) and "error" in parsed
        except Exception:
            return False
    decoded = _decode_b64url_json(cleaned)
    return decoded is not None and "error" in decoded


def extract_jwt_expiry(token: Optional[str]) -> Optional[float]:
    """Extract numeric `exp` claim from a JWT without verifying signature."""
    if not token or not isinstance(token, str):
        return None
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    claims = _decode_b64url_json(parts[1])
    if not isinstance(claims, dict):
        return None
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp > 0:
        return float(exp)
    return None


def _headers_to_dict(headers: Any) -> dict[str, str]:
    """Normalize HTTP headers mapping/list/mitmproxy.Headers into a plain dict."""
    if headers is None:
        return {}
    result: dict[str, str] = {}
    items = headers.items() if hasattr(headers, "items") else list(headers)
    for raw_k, raw_v in items:
        key = raw_k.decode("utf-8", "replace") if isinstance(raw_k, (bytes, bytearray)) else str(raw_k)
        val = raw_v.decode("utf-8", "replace") if isinstance(raw_v, (bytes, bytearray)) else str(raw_v)
        canonical = CANONICAL_HEADER_MAP.get(key.lower(), key)
        result[canonical] = val
    return result


def _get_header_ci(headers: Mapping[str, str], target_name: str) -> str:
    lowered = target_name.lower()
    for k, v in headers.items():
        if k.lower() == lowered:
            return v
    return ""


def _decode_body(raw_body: Any, content_type: str = "") -> Any:
    """Decode request/response payload into parsed JSON when valid, else UTF-8 text."""
    if raw_body is None:
        return None
    if isinstance(raw_body, (dict, list)):
        return raw_body
    if isinstance(raw_body, (bytes, bytearray)):
        if not raw_body:
            return ""
        text = bytes(raw_body).decode("utf-8", "replace")
    else:
        text = str(raw_body)
        if not text:
            return ""

    stripped = text.strip()
    looks_json = (
        "json" in content_type.lower()
        or stripped.startswith("{")
        or stripped.startswith("[")
    )
    if looks_json:
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                return parsed
        except json.JSONDecodeError:
            pass
    return text


def extract_firebase_api_key(url: str, headers: Optional[Mapping[str, str]] = None) -> str:
    """Extract Firebase API key from `?key=` query parameter or `X-Goog-Api-Key` header."""
    if url:
        query = parse_qs(urlparse(url).query)
        key_vals = query.get("key")
        if key_vals and key_vals[0].strip():
            return key_vals[0].strip()
    if headers:
        hdr_key = _get_header_ci(headers, "X-Goog-Api-Key").strip()
        if hdr_key:
            return hdr_key
    return ""


def atomic_write_json(path: str | Path, payload: Mapping[str, Any]) -> Path:
    """Atomically write JSON payload using temp file + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


class LocketCaptureAddon:
    """mitmproxy/mitmdump addon capturing Locket & Firebase API traffic."""

    def __init__(
        self,
        output_path: Optional[str | Path] = None,
        capture_hosts: Optional[str | Iterable[str]] = None,
        *,
        max_flows: int = DEFAULT_MAX_FLOWS,
        auto_flush: bool = True,
    ) -> None:
        self._explicit_output = output_path is not None
        self._explicit_hosts = capture_hosts is not None
        self.output_path = Path(
            output_path
            if output_path is not None
            else (os.environ.get("PVTA_CAPTURE_OUT") or DEFAULT_CAPTURE_OUT)
        )
        self.capture_hosts = parse_capture_hosts(
            capture_hosts
            if capture_hosts is not None
            else os.environ.get("PVTA_CAPTURE_HOSTS")
        )
        self.max_flows = max(1, int(max_flows))
        self.auto_flush = bool(auto_flush)

        self._lock = threading.RLock()
        self._flows: list[dict[str, Any]] = []
        self._flow_index_by_id: dict[int, int] = {}
        self._endpoints: dict[str, dict[str, Any]] = {}
        self._headers_template: dict[str, str] = {}
        self._has_locket_user_agent = False
        self._app_check_token = ""
        self._app_check_expiry = 0.0
        self._firebase_api_key = ""
        self._id_token = ""
        self._refresh_token = ""
        self._local_id = ""
        self._updated_at = 0.0

    def reload_from_env(self) -> None:
        """Refresh configuration from environment variables when not explicitly pinned."""
        with self._lock:
            if not self._explicit_output:
                env_out = os.environ.get("PVTA_CAPTURE_OUT")
                if env_out:
                    self.output_path = Path(env_out)
            if not self._explicit_hosts:
                env_hosts = os.environ.get("PVTA_CAPTURE_HOSTS")
                if env_hosts is not None:
                    self.capture_hosts = parse_capture_hosts(env_hosts)

    def running(self) -> None:
        """mitmproxy lifecycle hook."""
        self.reload_from_env()

    def _matches_flow(self, flow: Any) -> tuple[bool, str, str]:
        req = getattr(flow, "request", None)
        if req is None:
            return False, "", ""
        headers = _headers_to_dict(getattr(req, "headers", None))
        url = str(getattr(req, "pretty_url", None) or getattr(req, "url", "") or "")
        parsed_host = urlparse(url).netloc if url else ""
        host = normalize_host(
            getattr(req, "pretty_host", None)
            or getattr(req, "host", None)
            or parsed_host
            or _get_header_ci(headers, "Host")
        )
        return host_matches(host, self.capture_hosts), host, url

    def _should_accept_app_check_token(self, new_token: str) -> bool:
        if not new_token:
            return False
        cur = self._app_check_token
        if not cur:
            return True
        if _is_error_app_check_token(new_token) and not _is_error_app_check_token(cur):
            return False
        if _is_jwt_token(cur) and not _is_jwt_token(new_token):
            return False
        return True

    def _set_app_check_token(
        self,
        raw_token: str,
        *,
        ttl_sec: Optional[float] = None,
        now: float = 0.0,
    ) -> bool:
        token = raw_token.strip()
        if not self._should_accept_app_check_token(token):
            return False
        token_changed = token != self._app_check_token
        self._app_check_token = token
        self._headers_template["X-Firebase-AppCheck"] = token
        jwt_exp = extract_jwt_expiry(token)
        if ttl_sec is not None and ttl_sec > 0:
            self._app_check_expiry = (now or time.time()) + ttl_sec
        elif jwt_exp is not None:
            self._app_check_expiry = jwt_exp
        elif token_changed:
            self._app_check_expiry = 0.0
        self._updated_at = now or time.time()
        return True

    def _update_headers_template(self, host: str, headers: dict[str, str], now: float) -> None:
        is_locket_host = host in LOCKET_API_HOSTS
        for key in TEMPLATE_HEADER_KEYS:
            val = _get_header_ci(headers, key)
            if not val:
                continue
            if key == "X-Firebase-AppCheck":
                self._set_app_check_token(val, now=now)
            elif key in ("User-Agent", "X-Client-Version"):
                if is_locket_host and not val.strip().lower().startswith(_FIREBASE_CLIENT_UA_PREFIXES):
                    self._headers_template[key] = val
                    if key == "User-Agent":
                        self._has_locket_user_agent = True
            else:
                self._headers_template[key] = val

        api_key = extract_firebase_api_key("", headers)
        if api_key:
            self._firebase_api_key = api_key

        auth_hdr = _get_header_ci(headers, "Authorization").strip()
        if auth_hdr.lower().startswith("bearer "):
            bearer = auth_hdr[7:].strip()
            if bearer:
                self._id_token = bearer
                if _is_jwt_token(bearer) and not self._local_id:
                    claims = _decode_b64url_json(bearer.split(".")[1])
                    if isinstance(claims, dict):
                        uid = str(claims.get("user_id") or claims.get("sub") or "").strip()
                        if uid:
                            self._local_id = uid
        self._updated_at = now

    def _extract_auth_from_response(
        self,
        host: str,
        op_name: str,
        resp_body: Any,
        now: float,
    ) -> None:
        if not isinstance(resp_body, dict):
            return
        candidates: list[dict[str, Any]] = [resp_body]
        for nested_key in ("result", "data"):
            nested = resp_body.get(nested_key)
            if isinstance(nested, dict):
                candidates.append(nested)
        users_list = resp_body.get("users")
        if isinstance(users_list, list) and users_list and isinstance(users_list[0], dict):
            candidates.append(users_list[0])

        is_securetoken = "securetoken" in host or op_name.lower() == "token"
        updated = False
        for cand in candidates:
            id_tok = cand.get("idToken") or cand.get("id_token") or (cand.get("access_token") if is_securetoken else "")
            if isinstance(id_tok, str) and id_tok.strip():
                self._id_token = id_tok.strip()
                updated = True
                if _is_jwt_token(self._id_token) and not self._local_id:
                    claims = _decode_b64url_json(self._id_token.split(".")[1])
                    if isinstance(claims, dict):
                        uid = str(claims.get("user_id") or claims.get("sub") or "").strip()
                        if uid:
                            self._local_id = uid
            ref_tok = cand.get("refreshToken") or cand.get("refresh_token")
            if isinstance(ref_tok, str) and ref_tok.strip():
                self._refresh_token = ref_tok.strip()
                updated = True
            loc_id = cand.get("localId") or cand.get("local_id") or cand.get("user_id")
            if isinstance(loc_id, str) and loc_id.strip():
                self._local_id = loc_id.strip()
                updated = True
        if updated:
            self._updated_at = now

    def _extract_app_check_from_response(
        self,
        host: str,
        op_name: str,
        resp_body: Any,
        now: float,
    ) -> None:
        if not isinstance(resp_body, dict):
            return
        is_appcheck_endpoint = (
            "firebaseappcheck" in host
            or "appcheck" in op_name.lower()
        )
        if not is_appcheck_endpoint:
            return

        candidate: Any = resp_body
        if isinstance(resp_body.get("result"), dict):
            candidate = resp_body["result"]
        elif isinstance(resp_body.get("data"), dict):
            candidate = resp_body["data"]

        token = (
            candidate.get("token")
            or candidate.get("appCheckToken")
            or candidate.get("attestationToken")
            or ""
        )
        if not isinstance(token, str) or not token.strip():
            return
        ttl_sec = parse_ttl_seconds(candidate.get("ttl"))
        self._set_app_check_token(token, ttl_sec=ttl_sec, now=now)

    def _record_flow_dict(
        self,
        *,
        flow_key: Optional[int],
        method: str,
        url: str,
        host: str,
        path: str,
        headers: dict[str, str],
        req_body: Any,
        status_code: Optional[int],
        resp_body: Any,
        timestamp: float,
    ) -> dict[str, Any]:
        op_name = extract_operation_name(url or path, host=host)
        with self._lock:
            self._update_headers_template(host, headers, timestamp)
            api_key = extract_firebase_api_key(url, headers)
            if api_key:
                self._firebase_api_key = api_key

            if status_code is not None:
                self._extract_app_check_from_response(host, op_name, resp_body, timestamp)
                self._extract_auth_from_response(host, op_name, resp_body, timestamp)

            entry = {
                "timestamp": timestamp,
                "method": method,
                "url": url,
                "host": host,
                "path": path,
                "operation": op_name,
                "headers": headers,
                "request": req_body,
                "status_code": status_code,
                "response": resp_body,
            }

            if flow_key is not None and flow_key in self._flow_index_by_id:
                idx = self._flow_index_by_id[flow_key]
                self._flows[idx] = entry
            else:
                if len(self._flows) >= self.max_flows:
                    self._flows.pop(0)
                    self._flow_index_by_id = {
                        k: v - 1 for k, v in self._flow_index_by_id.items() if v > 0
                    }
                self._flows.append(entry)
                if flow_key is not None:
                    self._flow_index_by_id[flow_key] = len(self._flows) - 1

            existing_ep = self._endpoints.get(op_name)
            if status_code is not None or existing_ep is None:
                self._endpoints[op_name] = {
                    "method": method,
                    "url": url,
                    "headers": dict(headers),
                    "body_sample": req_body,
                    "status_code": status_code,
                    "response_sample": resp_body,
                }

            self._updated_at = timestamp
            if self.auto_flush:
                self.flush()
            return entry

    def request(self, flow: Any) -> Optional[dict[str, Any]]:
        """mitmproxy request hook."""
        matched, host, url = self._matches_flow(flow)
        if not matched:
            return None
        req = flow.request
        headers = _headers_to_dict(getattr(req, "headers", None))
        req_ct = _get_header_ci(headers, "Content-Type")
        raw_content = getattr(req, "content", None)
        if raw_content is None:
            raw_content = getattr(req, "text", None)
        req_body = _decode_body(raw_content, req_ct)
        parsed = urlparse(url)
        path = str(getattr(req, "path", "") or parsed.path or "/")
        ts = float(getattr(req, "timestamp_start", None) or time.time())
        method = str(getattr(req, "method", "GET") or "GET").upper()

        return self._record_flow_dict(
            flow_key=id(flow),
            method=method,
            url=url,
            host=host,
            path=path,
            headers=headers,
            req_body=req_body,
            status_code=None,
            resp_body=None,
            timestamp=ts,
        )

    def response(self, flow: Any) -> Optional[dict[str, Any]]:
        """mitmproxy response hook."""
        matched, host, url = self._matches_flow(flow)
        if not matched:
            return None
        req = flow.request
        resp = getattr(flow, "response", None)
        headers = _headers_to_dict(getattr(req, "headers", None))
        req_ct = _get_header_ci(headers, "Content-Type")
        raw_req = getattr(req, "content", None)
        if raw_req is None:
            raw_req = getattr(req, "text", None)
        req_body = _decode_body(raw_req, req_ct)

        status_code: Optional[int] = None
        resp_body: Any = None
        if resp is not None:
            status_code = int(getattr(resp, "status_code", 0) or 0)
            resp_headers = _headers_to_dict(getattr(resp, "headers", None))
            resp_ct = _get_header_ci(resp_headers, "Content-Type")
            raw_resp = getattr(resp, "content", None)
            if raw_resp is None:
                raw_resp = getattr(resp, "text", None)
            resp_body = _decode_body(raw_resp, resp_ct)

        parsed = urlparse(url)
        path = str(getattr(req, "path", "") or parsed.path or "/")
        ts = float(
            (getattr(resp, "timestamp_end", None) if resp is not None else None)
            or getattr(req, "timestamp_start", None)
            or time.time()
        )
        method = str(getattr(req, "method", "GET") or "GET").upper()

        return self._record_flow_dict(
            flow_key=id(flow),
            method=method,
            url=url,
            host=host,
            path=path,
            headers=headers,
            req_body=req_body,
            status_code=status_code,
            resp_body=resp_body,
            timestamp=ts,
        )

    def error(self, flow: Any) -> Optional[dict[str, Any]]:
        """mitmproxy error hook (ensures request metadata is still persisted)."""
        matched, _, _ = self._matches_flow(flow)
        if not matched:
            return None
        if id(flow) not in self._flow_index_by_id:
            return self.request(flow)
        if self.auto_flush:
            self.flush()
        return None

    def record_frida_event(self, event: Mapping[str, Any]) -> None:
        """Ingest a structured event emitted by `frida_hooks.js`."""
        if not isinstance(event, Mapping):
            return
        evt_type = str(event.get("type") or "").strip().lower()
        now = float(event.get("timestamp") or time.time())

        with self._lock:
            if evt_type == "app_check":
                token = str(event.get("token") or "").strip()
                if token:
                    ttl_sec = parse_ttl_seconds(event.get("ttl"))
                    if self._set_app_check_token(token, ttl_sec=ttl_sec, now=now) and self.auto_flush:
                        self.flush()
                return

            if evt_type in ("http_request", "http_response"):
                url = str(event.get("url") or "").strip()
                if not url:
                    return
                parsed = urlparse(url)
                headers = _headers_to_dict(event.get("headers"))
                host = normalize_host(parsed.netloc or _get_header_ci(headers, "Host"))
                if not host_matches(host, self.capture_hosts):
                    return
                method = str(event.get("method") or "GET").upper()
                req_ct = _get_header_ci(headers, "Content-Type")
                req_body = _decode_body(event.get("body"), req_ct)
                status_raw = event.get("status_code")
                status_code = int(status_raw) if status_raw is not None else None
                resp_body = _decode_body(event.get("response"), "")
                self._record_flow_dict(
                    flow_key=None,
                    method=method,
                    url=url,
                    host=host,
                    path=parsed.path or "/",
                    headers=headers,
                    req_body=req_body,
                    status_code=status_code,
                    resp_body=resp_body,
                    timestamp=now,
                )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of all captured API artifacts."""
        with self._lock:
            return {
                "flows": [dict(item) for item in self._flows],
                "endpoints": {k: dict(v) for k, v in self._endpoints.items()},
                "headers_template": dict(self._headers_template),
                "app_check_token": self._app_check_token,
                "app_check_expiry": self._app_check_expiry,
                "app_check_is_error": _is_error_app_check_token(self._app_check_token),
                "firebase_api_key": self._firebase_api_key,
                "id_token": self._id_token,
                "refresh_token": self._refresh_token,
                "local_id": self._local_id,
                "updated_at": self._updated_at,
            }

    def flush(self) -> Path:
        """Atomically persist current capture state to `output_path`."""
        with self._lock:
            return atomic_write_json(self.output_path, self.to_dict())


addons = [LocketCaptureAddon()]

__all__ = [
    "CANONICAL_HEADER_MAP",
    "DEFAULT_CAPTURE_HOSTS",
    "DEFAULT_CAPTURE_OUT",
    "LocketCaptureAddon",
    "TEMPLATE_HEADER_KEYS",
    "_is_error_app_check_token",
    "_is_jwt_token",
    "addons",
    "atomic_write_json",
    "extract_firebase_api_key",
    "extract_jwt_expiry",
    "extract_operation_name",
    "host_matches",
    "normalize_host",
    "parse_capture_hosts",
    "parse_ttl_seconds",
]
