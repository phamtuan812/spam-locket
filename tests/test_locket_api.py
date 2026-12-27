"""Mocked unit tests for pvta_spamlocket.locket_api."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import threading
from typing import Any, Optional
from unittest.mock import MagicMock, patch

import httpx
import pytest
import requests

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pvta_spamlocket import locket_api
from pvta_spamlocket.config import SessionStats, ToolConfig
from pvta_spamlocket.locket_api import (
    ApiResult,
    AuthTokens,
    LocketApiClient,
    LocketApiError,
    _decode_jwt_uid,
)


def _mock_response(
    status_code: int = 200,
    json_data: Any = None,
    text: str = "",
    url: str = "https://locket.cam/test",
) -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.url = url
    if json_data is not None:
        resp.content = json.dumps(json_data).encode("utf-8")
        resp.json.return_value = json_data
        resp.text = json.dumps(json_data)
    else:
        resp.content = text.encode("utf-8")
        resp.text = text
        resp.json.side_effect = ValueError("No JSON")
    return resp


class _FakeTokenSync:
    def __init__(
        self,
        initial: str = "tok_initial",
        refreshed: str = "tok_refreshed",
        headers_template: Optional[dict[str, str]] = None,
    ) -> None:
        self.tokens = [initial, refreshed]
        self.current = initial
        self.invalidated_with: list[Optional[str]] = []
        self.refresh_calls = 0
        self.headers_template = headers_template or {}

    def get_app_check_token(self, force_refresh: bool = False) -> str:
        if force_refresh:
            self.refresh_calls += 1
            self.current = self.tokens[min(self.refresh_calls, len(self.tokens) - 1)]
        return self.current

    def invalidate_app_check(self, failed_token: Optional[str] = None) -> bool:
        self.invalidated_with.append(failed_token)
        return True

    def get_headers_template(
        self, base_headers: Optional[dict[str, str]] = None
    ) -> dict[str, str]:
        merged = dict(base_headers or {})
        merged.update(self.headers_template)
        return merged


# ---------------------------------------------------------------------------
# UID Resolution
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests isolated from any live captured_api.json/token.json in repo root."""
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def force_requests_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Disable curl_cffi and httpx so requests-patched tests cover the requests fallback."""
    monkeypatch.setattr(locket_api, "curl_requests", None)
    monkeypatch.setattr(locket_api, "httpx", None)


class TestResolveTargetUid:
    @pytest.fixture(autouse=True)
    def _use_requests(self, force_requests_fallback: None) -> None:
        return None
    def test_raw_uid_without_network(self) -> None:
        client = LocketApiClient(ToolConfig())
        uid = "AbCdEfGhIjKlMnOpQrStUvWxYz12"
        with patch("pvta_spamlocket.locket_api.requests.get") as mock_get:
            assert client.resolve_target_uid(uid) == uid
            mock_get.assert_not_called()

    def test_locket_camera_invite_url(self) -> None:
        client = LocketApiClient(ToolConfig())
        uid = "Z1y2X3w4V5u6T7s8R9q0P1o2N3m4"
        with patch("pvta_spamlocket.locket_api.requests.get") as mock_get:
            assert (
                client.resolve_target_uid(f"https://locket.camera/invites/{uid}?ref=sms")
                == uid
            )
            mock_get.assert_not_called()

    def test_locket_cam_redirect_and_html_patterns(self) -> None:
        client = LocketApiClient(ToolConfig())
        uid = "UidFromDynamicLink1234567890"

        # Case 1: HTTP redirect to locket.camera/invites/<uid>
        redirected_resp = _mock_response(
            200,
            text="<html></html>",
            url=f"https://locket.camera/invites/{uid}",
        )
        with patch("pvta_spamlocket.locket_api.requests.get", return_value=redirected_resp) as mget:
            assert client.resolve_target_uid("https://locket.cam/alice") == uid
            called_url = mget.call_args.args[0]
            assert called_url.startswith("https://locket.cam/")

        # Case 2: window.location.href with ?link=https://locket.camera/invites/<uid>
        html_dynamic = (
            '<script>window.location.href = '
            f'"https://locketcamera.page.link/?link=https%3A%2F%2Flocket.camera%2Finvites%2F{uid}&apn=com.locket.Locket";'
            "</script>"
        )
        with patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(200, text=html_dynamic, url="https://locket.cam/bob"),
        ):
            assert client.resolve_target_uid("@bob") == uid

        # Case 3: Direct invite URL embedded in HTML meta/anchor
        html_direct = f'<meta property="og:url" content="https://locket.camera/invites/{uid}">'
        with patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(200, text=html_direct, url="https://locket.cam/carol"),
        ):
            assert client.resolve_target_uid("carol") == uid

    @pytest.mark.parametrize(
        "target",
        ["", "   ", "https://evil.example/invites/123", "bad handle with spaces"],
    )
    def test_invalid_target_raises_locket_api_error(self, target: str) -> None:
        client = LocketApiClient(ToolConfig())
        with pytest.raises(LocketApiError):
            client.resolve_target_uid(target)

    def test_locket_cam_404_or_missing_uid_raises(self) -> None:
        client = LocketApiClient(ToolConfig())
        with patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(404, text="Not Found"),
        ):
            with pytest.raises(LocketApiError, match="404"):
                client.resolve_target_uid("unknown_user")

        with patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(200, text="<html>no invite</html>"),
        ):
            with pytest.raises(LocketApiError, match="Could not extract"):
                client.resolve_target_uid("https://locket.cam/no_invite")


# ---------------------------------------------------------------------------
# Headers & Captured Profile Merging
# ---------------------------------------------------------------------------


class TestHeaders:
    def test_headers_deduplicated_case_insensitively_and_no_host(self) -> None:
        captured = {
            "headers_template": {
                "Host": "stale.example.com",
                "x-firebase-gmpid": "1:641029076083:android:custom",
                "X-Android-Cert": "DEADBEEF",
                "User-Agent": "com.locket.Locket/2.6.2 Android/15",
            }
        }
        ts = _FakeTokenSync(
            initial="appcheck_123",
            headers_template={"X-Firebase-Client": "custom-client"},
        )
        client = LocketApiClient(ToolConfig(), token_sync=ts, captured_profile=captured)

        lh = client.headers_locket()
        lower_keys = [k.lower() for k in lh]
        assert len(lower_keys) == len(set(lower_keys))
        assert "host" not in lower_keys
        assert lh["X-Firebase-AppCheck"] == "appcheck_123"
        assert lh["X-Android-Cert"] == "DEADBEEF"
        assert lh["X-Firebase-Client"] == "custom-client"

        fh = client.firebase_headers()
        fb_lower = [k.lower() for k in fh]
        assert len(fb_lower) == len(set(fb_lower))
        assert "host" not in fb_lower
        assert fh["X-Firebase-AppCheck"] == "appcheck_123"
        assert fh["X-Firebase-GMPID"] == ToolConfig().firebase_gmpid
        assert fh["X-Android-Cert"] == "DEADBEEF"
        assert fh["X-Android-Package"] == ToolConfig().package_name

    def test_android_cert_and_package_defaults(self) -> None:
        cfg = ToolConfig()
        client = LocketApiClient(cfg, captured_profile={})
        lh = client.headers_locket()
        fh = client.firebase_headers()
        assert lh["X-Android-Package"] == "com.locket.Locket"
        assert lh["X-Android-Cert"] == "187A27D3D7364A044307F56E66230F973DCCD5B7"
        assert fh["X-Android-Package"] == "com.locket.Locket"
        assert fh["X-Android-Cert"] == "187A27D3D7364A044307F56E66230F973DCCD5B7"

    def test_ios_mode_headers_omit_android_headers_and_use_ios_key(self) -> None:
        cfg = ToolConfig()
        captured = {
            "headers_template": {
                "User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
                "X-Android-Package": "stale.android.pkg",
                "X-Android-Cert": "STALE_CERT",
            }
        }
        ts = _FakeTokenSync(initial="ios_jwt_tok")
        client = LocketApiClient(cfg, token_sync=ts, captured_profile=captured)

        lh = client.headers_locket()
        lh_lower = {k.lower(): v for k, v in lh.items()}
        assert "x-android-package" not in lh_lower
        assert "x-android-cert" not in lh_lower
        assert lh["X-Ios-Bundle-Identifier"] == "com.locket.Locket"
        assert lh["X-Firebase-GMPID"] == cfg.firebase_gmpid_ios
        assert lh["User-Agent"] == "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8"
        assert lh["X-Firebase-AppCheck"] == "ios_jwt_tok"

        fh = client.firebase_headers()
        fh_lower = {k.lower(): v for k, v in fh.items()}
        assert "x-android-package" not in fh_lower
        assert "x-android-cert" not in fh_lower
        assert fh["X-Ios-Bundle-Identifier"] == "com.locket.Locket"
        assert fh["X-Firebase-GMPID"] == cfg.firebase_gmpid_ios
        assert client._firebase_api_key() == cfg.firebase_api_key_ios

        # Also verify sign_in uses the iOS Firebase API key without Android headers
        with patch.object(locket_api, "curl_requests", None), patch.object(
            locket_api, "httpx", None
        ), patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(
                200, json_data={"idToken": "jwt", "localId": "uid"}
            ),
        ) as mock_post:
            client.sign_in("ios@example.com", "pw")
            called_url = mock_post.call_args.args[0]
            sent_headers = {k.lower() for k in mock_post.call_args.kwargs["headers"]}
            assert cfg.firebase_api_key_ios in called_url
            assert "x-android-package" not in sent_headers
            assert "x-android-cert" not in sent_headers
            assert "x-ios-bundle-identifier" in sent_headers

    def test_headers_locket_filters_firebase_auth_user_agent_and_client_version(self) -> None:
        cfg = ToolConfig()
        # Both captured_profile and token_sync polluted with Firebase SDK headers
        captured = {
            "headers_template": {
                "User-Agent": "FirebaseAuth.iOS/13.2.0 com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
                "X-Client-Version": "iOS/FirebaseSDK/13.2.0/FirebaseCore-iOS",
                "X-Ios-Bundle-Identifier": "com.locket.Locket",
            }
        }
        ts = _FakeTokenSync(
            initial="ios_jwt",
            headers_template={
                "User-Agent": "FirebaseAuth.iOS/13.2.0 com.locket.Locket",
                "X-Client-Version": "Android/FirebaseCore/21.0.0",
                "X-Firebase-Client": "ios-sdk-meta",
            },
        )
        client = LocketApiClient(cfg, token_sync=ts, captured_profile=captured)
        lh = client.headers_locket()
        lh_lower = {k.lower(): v for k, v in lh.items()}
        assert lh["User-Agent"] == "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8"
        assert "x-client-version" not in lh_lower
        assert lh["X-Firebase-Client"] == "ios-sdk-meta"
        assert lh["X-Ios-Bundle-Identifier"] == "com.locket.Locket"

        # Android polluted template falls back to Android Locket UA
        android_client = LocketApiClient(
            cfg,
            captured_profile={
                "headers_template": {
                    "User-Agent": "FirebaseAuth.Android/21.0.0 com.locket.Locket",
                    "X-Client-Version": "Android/FirebaseCore/21.0.0",
                }
            },
        )
        alh = android_client.headers_locket()
        assert alh["User-Agent"] == "com.locket.Locket/2.6.2 (Android 15)"
        assert "x-client-version" not in {k.lower() for k in alh}


# ---------------------------------------------------------------------------
# HTTP/2 Transports (curl_cffi, httpx, requests fallback, explicit session)
# ---------------------------------------------------------------------------


class TestHttpTransports:
    def test_curl_cffi_chrome_impersonation_and_error_mapping(self) -> None:
        from curl_cffi import requests as real_cr

        client = LocketApiClient(ToolConfig())
        mock_cr = MagicMock()
        mock_cr.exceptions = real_cr.exceptions
        mock_cr.post.return_value = _mock_response(200, json_data={"result": {"status": 200}})
        mock_cr.get.return_value = _mock_response(
            200,
            text="<html></html>",
            url="https://locket.camera/invites/UidViaCurlCffi123456789",
        )

        with patch.object(locket_api, "curl_requests", mock_cr):
            res = client.post_json("https://api.locketcamera.com/validateEmailAddress", {"a": 1})
            assert res.ok is True
            assert mock_cr.post.call_args.kwargs["impersonate"] == "chrome"

            uid = client.resolve_target_uid("https://locket.cam/alice")
            assert uid == "UidViaCurlCffi123456789"
            assert mock_cr.get.call_args.kwargs["impersonate"] == "chrome"

            mock_cr.post.side_effect = real_cr.exceptions.ProxyError("proxy tunnel closed")
            r_proxy = client.post_json(
                "https://api.locketcamera.com/x",
                {},
                proxies={"http": "http://1.2.3.4:8080", "https": "http://1.2.3.4:8080"},
            )
            assert r_proxy.ok is False
            assert r_proxy.proxy_dead is True

            mock_cr.post.side_effect = real_cr.exceptions.ConnectionError("reset by peer")
            r_conn = client.post_json("https://api.locketcamera.com/x", {})
            assert r_conn.ok is False
            assert r_conn.proxy_dead is False
            assert r_conn.error_code == "REQUEST_ERROR"

    def test_httpx_http2_fallback_and_error_mapping(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(locket_api, "curl_requests", None)
        client = LocketApiClient(ToolConfig())

        mock_http_client = MagicMock()
        mock_http_client.__enter__.return_value = mock_http_client
        mock_http_client.post.return_value = _mock_response(200, json_data={"ok": True})
        mock_http_client.get.return_value = _mock_response(
            200,
            text="<html></html>",
            url="https://locket.camera/invites/UidViaHttpx1234567890",
        )

        with patch.object(locket_api.httpx, "Client", return_value=mock_http_client) as mock_cls:
            res = client.post_json(
                "https://api.locketcamera.com/x",
                {"a": 1},
                proxies={"http": "http://10.0.0.1:8080", "https": "http://10.0.0.1:8080"},
            )
            assert res.ok is True
            assert mock_cls.call_args.kwargs["http2"] is True
            assert mock_cls.call_args.kwargs["proxy"] == "http://10.0.0.1:8080"

            uid = client.resolve_target_uid("https://locket.cam/bob")
            assert uid == "UidViaHttpx1234567890"

            mock_http_client.post.side_effect = httpx.ProxyError("bad gateway")
            r_proxy = client.post_json("https://api.locketcamera.com/x", {})
            assert r_proxy.ok is False
            assert r_proxy.proxy_dead is True

            mock_http_client.post.side_effect = httpx.ReadTimeout("timed out")
            r_err = client.post_json("https://api.locketcamera.com/x", {})
            assert r_err.ok is False
            assert r_err.proxy_dead is False
            assert r_err.error_code == "REQUEST_ERROR"

    def test_explicit_session_injection_bypasses_curl_and_httpx(self) -> None:
        session = MagicMock(spec=requests.Session)
        session.post.return_value = _mock_response(200, json_data={"ok": True})
        client = LocketApiClient(ToolConfig(), session=session)
        res = client.post_json("https://api.locketcamera.com/x", {"k": "v"})
        assert res.ok is True
        session.post.assert_called_once()

    def test_connection_scope_reuses_thread_local_session_nested_cleanup_and_errors(self) -> None:
        from curl_cffi import requests as real_cr

        created_sessions: list[MagicMock] = []

        def make_sess(*, impersonate: str = "") -> MagicMock:
            assert impersonate == "chrome"
            sess = MagicMock()
            sess.post.return_value = _mock_response(200, json_data={"result": {"status": 200}})
            sess.get.return_value = _mock_response(
                200,
                text="<html></html>",
                url="https://locket.camera/invites/UidScopedSession12345678",
            )
            created_sessions.append(sess)
            return sess

        mock_cr = MagicMock()
        mock_cr.exceptions = real_cr.exceptions
        mock_cr.Session.side_effect = make_sess

        client = LocketApiClient(ToolConfig())
        with patch.object(locket_api, "curl_requests", mock_cr):
            with client.connection_scope():
                assert len(created_sessions) == 1
                with client.connection_scope():
                    # Nested scope reuses the same thread-local session
                    assert len(created_sessions) == 1
                    r1 = client.post_json("https://api.locketcamera.com/a", {"n": 1})
                    assert r1.ok is True
                # Inner scope exit must NOT close outer session yet
                created_sessions[0].close.assert_not_called()
                uid = client.resolve_target_uid("https://locket.cam/alice")
                assert uid == "UidScopedSession12345678"
                r2 = client.post_json("https://api.locketcamera.com/b", {"n": 2})
                assert r2.ok is True

                # Error mapping inside connection_scope
                created_sessions[0].post.side_effect = real_cr.exceptions.ProxyError("scoped proxy dead")
                r_dead = client.post_json(
                    "https://api.locketcamera.com/c",
                    {},
                    proxies={"http": "http://1.2.3.4:8080", "https": "http://1.2.3.4:8080"},
                )
                assert r_dead.ok is False and r_dead.proxy_dead is True

                created_sessions[0].post.side_effect = real_cr.exceptions.ConnectionError("scoped conn err")
                r_err = client.post_json("https://api.locketcamera.com/d", {})
                assert r_err.ok is False and r_err.error_code == "REQUEST_ERROR"

            # Outer scope exit closes session cleanly
            created_sessions[0].close.assert_called_once()
            assert getattr(client._thread_local, "session", None) is None

            # Outside connection_scope falls back to stateless curl_requests.post
            mock_cr.post.return_value = _mock_response(200, json_data={"ok": True})
            r_outside = client.post_json("https://api.locketcamera.com/e", {})
            assert r_outside.ok is True
            mock_cr.post.assert_called_once()

            # Two worker threads get independent thread-local sessions
            thread_sessions: list[int] = []
            tl_lock = threading.Lock()
            barrier = threading.Barrier(2, timeout=3.0)

            def worker() -> None:
                with client.connection_scope():
                    barrier.wait()
                    with tl_lock:
                        thread_sessions.append(id(client._thread_local.session))

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            assert len(thread_sessions) == 2
            assert thread_sessions[0] != thread_sessions[1]
            assert len(created_sessions) == 3
            assert all(s.close.call_count == 1 for s in created_sessions)


# ---------------------------------------------------------------------------
# post_json: AppCheck retry, 429, ProxyError, Stats
# ---------------------------------------------------------------------------


class TestPostJson:
    @pytest.fixture(autouse=True)
    def _use_requests(self, force_requests_fallback: None) -> None:
        return None
    def test_401_triggers_single_appcheck_resync_and_retry(self) -> None:
        ts = _FakeTokenSync(initial="stale_tok", refreshed="fresh_tok")
        stats = SessionStats()
        client = LocketApiClient(ToolConfig(), token_sync=ts, stats=stats)

        captured_headers: list[dict[str, str]] = []

        def fake_post(url: str, headers: dict, json: Any, proxies: Any, timeout: float, verify: bool) -> MagicMock:
            captured_headers.append(dict(headers))
            if len(captured_headers) == 1:
                return _mock_response(401, json_data={"error": "INVALID_APPCHECK"})
            return _mock_response(200, json_data={"result": {"status": 200}})

        with patch("pvta_spamlocket.locket_api.requests.post", side_effect=fake_post):
            res = client.post_json("https://api.locketcamera.com/test", {"a": 1})

        assert res.ok is True
        assert res.status_code == 200
        assert len(captured_headers) == 2
        assert captured_headers[0]["X-Firebase-AppCheck"] == "stale_tok"
        assert captured_headers[1]["X-Firebase-AppCheck"] == "fresh_tok"
        assert ts.invalidated_with == ["stale_tok"]
        assert ts.refresh_calls == 1
        assert stats.requests_succeeded == 1
        assert stats.requests_failed == 0

    def test_403_stops_after_one_retry(self) -> None:
        ts = _FakeTokenSync(initial="tok1", refreshed="tok2")
        stats = SessionStats()
        client = LocketApiClient(ToolConfig(), token_sync=ts, stats=stats)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(403, json_data={"error": "FORBIDDEN"}),
        ) as mock_post:
            res = client.post_json("https://api.locketcamera.com/test", {"a": 1})

        assert mock_post.call_count == 2
        assert res.ok is False
        assert res.auth_invalid is True
        assert res.status_code == 403
        assert stats.requests_failed == 1

    def test_401_with_user_auth_and_non_appcheck_error_does_not_invalidate_appcheck(self) -> None:
        ts = _FakeTokenSync(initial="healthy_appcheck", refreshed="should_not_use")
        stats = SessionStats()
        client = LocketApiClient(ToolConfig(), token_sync=ts, stats=stats)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(
                401, json_data={"error": {"status": "UNAUTHENTICATED", "message": "User token expired"}}
            ),
        ) as mock_post:
            res = client.send_friend_request("expired_user_jwt", "TargetUid123456789012345")

        assert mock_post.call_count == 1
        assert res.ok is False
        assert res.auth_invalid is True
        assert ts.invalidated_with == []
        assert ts.refresh_calls == 0
        assert stats.requests_failed == 1

    def test_403_with_user_auth_and_appcheck_error_still_refreshes_appcheck(self) -> None:
        ts = _FakeTokenSync(initial="stale_appcheck", refreshed="fresh_appcheck")
        stats = SessionStats()
        client = LocketApiClient(ToolConfig(), token_sync=ts, stats=stats)

        responses = [
            _mock_response(403, json_data={"error": {"message": "Firebase App Check attestation failed"}}),
            _mock_response(200, json_data={"result": {"status": 200}}),
        ]
        with patch("pvta_spamlocket.locket_api.requests.post", side_effect=responses) as mock_post:
            res = client.send_friend_request("valid_user_jwt", "TargetUid123456789012345")

        assert mock_post.call_count == 2
        assert res.ok is True
        assert ts.invalidated_with == ["stale_appcheck"]
        assert ts.refresh_calls == 1
        assert stats.requests_succeeded == 1

    def test_429_and_proxy_error_handling(self) -> None:
        stats = SessionStats()
        client = LocketApiClient(ToolConfig(), stats=stats)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(429, json_data={"error": "RATE_LIMIT"}),
        ):
            r429 = client.post_json("https://api.locketcamera.com/x", {})
        assert r429.ok is False
        assert r429.rate_limited is True
        assert r429.status_code == 429

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            side_effect=requests.exceptions.ProxyError("tunnel down"),
        ):
            rproxy = client.post_json("https://api.locketcamera.com/x", {})
        assert rproxy.ok is False
        assert rproxy.proxy_dead is True
        assert rproxy.error_code == "PROXY_ERROR"
        assert stats.requests_failed == 2


# ---------------------------------------------------------------------------
# Endpoint Methods & Captured Overrides
# ---------------------------------------------------------------------------


class TestEndpoints:
    @pytest.fixture(autouse=True)
    def _use_requests(self, force_requests_fallback: None) -> None:
        return None
    def test_create_finalize_friend_request_delete_and_lookup(self) -> None:
        stats = SessionStats()
        ts = _FakeTokenSync(initial="app_tok")
        cfg = ToolConfig(verify_ssl=True)
        client = LocketApiClient(cfg, token_sync=ts, stats=stats)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(200, json_data={"result": {"status": 200}}),
        ) as mock_post:
            res_acc = client.create_account("a@example.com", "pw123456")
            assert res_acc.ok is True
            assert stats.accounts_created == 1
            assert mock_post.call_args.kwargs["verify"] is True
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/createAccountWithEmailPassword"

            res_fin = client.finalize_user("id_tok_1", username="alice123", use_emoji=False)
            assert res_fin.ok is True
            assert mock_post.call_args.kwargs["headers"]["Authorization"] == "Bearer id_tok_1"

            res_fr = client.send_friend_request("id_tok_1", "TargetUid123456789012345")
            assert res_fr.ok is True
            assert mock_post.call_args.kwargs["json"]["data"]["user_uid"] == "TargetUid123456789012345"

            res_del = client.delete_friend_request("id_tok_1", "TargetUid123456789012345")
            assert res_del.ok is True
            assert stats.requests_deleted == 1

            res_user = client.get_user_by_username("id_tok_1", "@bob")
            assert res_user.ok is True
            assert mock_post.call_args.kwargs["json"] == {"data": {"username": "bob"}}

    def test_sign_in_success_and_error_codes(self) -> None:
        client = LocketApiClient(ToolConfig())
        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(
                200,
                json_data={
                    "idToken": "jwt_123",
                    "localId": "uid_456",
                    "refreshToken": "ref_789",
                    "displayName": "Alice",
                    "email": "a@example.com",
                },
            ),
        ):
            tokens = client.sign_in("a@example.com", "secret")
        assert isinstance(tokens, AuthTokens)
        assert tokens.id_token == "jwt_123"
        assert tokens.local_id == "uid_456"
        assert tokens.refresh_token == "ref_789"
        assert tokens.display_name == "Alice"

        for fb_code in (
            "INVALID_EMAIL",
            "EMAIL_NOT_FOUND",
            "INVALID_PASSWORD",
            "TOO_MANY_ATTEMPTS_TRY_LATER",
        ):
            with patch(
                "pvta_spamlocket.locket_api.requests.post",
                return_value=_mock_response(
                    400,
                    json_data={"error": {"code": 400, "message": fb_code}},
                ),
            ):
                with pytest.raises(LocketApiError) as exc_info:
                    client.sign_in("a@example.com", "wrong")
                assert exc_info.value.error_code == fb_code

    def test_captured_profile_overrides_and_disk_load(self, tmp_path: Path) -> None:
        profile_path = tmp_path / "captured_api.json"
        profile_data = {
            "firebase_api_key": "AIzaCapturedKey123",
            "headers_template": {
                "User-Agent": "com.locket.Locket/2.6.2 Android/15",
                "X-Android-Cert": "CERT123",
            },
            "endpoints": {
                "createAccountWithEmailPasswordV2": {
                    "url": "https://api.locketcamerabeta.com/v2/createAccount",
                    "headers": {"X-Custom-Endpoint": "v2"},
                    "body_sample": {
                        "data": {
                            "recaptcha_token": "captured_rc_token",
                            "analytics": {
                                "platform": "android",
                                "android_version": "2.6.2",
                                "android_build": "688",
                                "amplitude": {
                                    "device_id": "dev-123",
                                    "session_id": {
                                        "value": "1000",
                                        "@type": "type.googleapis.com/google.protobuf.Int64Value",
                                    },
                                },
                            },
                        }
                    },
                },
                "sendFriendRequestV2": "https://api.locketcamerabeta.com/v2/sendFriendRequest",
                "verifyPassword": "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword",
            },
        }
        profile_path.write_text(json.dumps(profile_data), encoding="utf-8")

        cfg = ToolConfig(captured_api_file=str(profile_path))
        client = LocketApiClient(cfg)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(200, json_data={"idToken": "t", "localId": "u"}),
        ) as mock_post:
            client.create_account("x@example.com", "pw")
            assert mock_post.call_args.args[0] == "https://api.locketcamerabeta.com/v2/createAccount"
            assert mock_post.call_args.kwargs["headers"]["X-Custom-Endpoint"] == "v2"
            assert mock_post.call_args.kwargs["headers"]["X-Android-Cert"] == "CERT123"
            v2_data = mock_post.call_args.kwargs["json"]["data"]
            assert v2_data["recaptcha_token"] == "captured_rc_token"
            assert v2_data["analytics"]["android_version"] == "2.6.2"
            assert v2_data["analytics"]["amplitude"]["device_id"] == "dev-123"
            assert v2_data["analytics"]["amplitude"]["session_id"]["value"] != "1000"

            client.send_friend_request("t", "TargetUid123456789012345")
            assert mock_post.call_args.args[0] == "https://api.locketcamerabeta.com/v2/sendFriendRequest"

            client.sign_in("x@example.com", "pw")
            assert (
                mock_post.call_args.args[0]
                == "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIzaCapturedKey123"
            )

    def test_validate_email_address_and_v1_v2_create_account_modes(self) -> None:
        captured = {
            "endpoints": {
                "validateEmailAddress": {
                    "url": "https://api.locketcamera.com/validateEmailAddress",
                    "body_sample": {
                        "data": {
                            "email": "old@example.com",
                            "operation": "create_account",
                            "analytics": {
                                "platform": "android",
                                "android_version": "2.6.2",
                                "android_build": "688",
                                "amplitude": {
                                    "device_id": "cap-dev",
                                    "session_id": {"value": "111"},
                                },
                            },
                        }
                    },
                },
                "createAccountWithEmailPasswordV2": {
                    "url": "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
                    "body_sample": {"data": {"email": "old@example.com"}},
                },
            }
        }
        client = LocketApiClient(ToolConfig(), captured_profile=captured)

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(
                200, json_data={"result": {"needs_registration": True, "status": 200}}
            ),
        ) as mock_post:
            res_val = client.validate_email_address("new@example.com")
            assert res_val.ok is True
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/validateEmailAddress"
            val_body = mock_post.call_args.kwargs["json"]["data"]
            assert val_body["email"] == "new@example.com"
            assert val_body["operation"] == "create_account"
            assert val_body["analytics"]["amplitude"]["device_id"] == "cap-dev"
            assert val_body["analytics"]["amplitude"]["session_id"]["value"] != "111"

            # V2 captured without recaptcha_token + default use_v1_fallback=True -> clean V1 payload & V1 endpoint
            client.create_account("u1@example.com", "pw1")
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/createAccountWithEmailPassword"
            v1_body = mock_post.call_args.kwargs["json"]["data"]
            assert set(v1_body.keys()) == {
                "email",
                "password",
                "client_email_verif",
                "client_token",
                "platform",
            }
            assert v1_body["client_email_verif"] is True
            assert v1_body["platform"] == "android"

            # Explicit use_v1_fallback=False or explicit recaptcha_token -> V2 payload & V2 endpoint
            client.create_account("u2@example.com", "pw2", use_v1_fallback=False)
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/createAccountWithEmailPasswordV2"
            v2_body = mock_post.call_args.kwargs["json"]["data"]
            assert set(v2_body.keys()) == {"email", "password", "recaptcha_token", "analytics"}
            assert v2_body["recaptcha_token"] == ""

            client.create_account("u3@example.com", "pw3", recaptcha_token="explicit_rc")
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/createAccountWithEmailPasswordV2"
            assert mock_post.call_args.kwargs["json"]["data"]["recaptcha_token"] == "explicit_rc"

    def test_fetch_incoming_friend_requests(self) -> None:
        client = LocketApiClient(ToolConfig())
        with pytest.raises(LocketApiError):
            client.fetch_incoming_friend_requests("")

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(
                200,
                json_data={
                    "result": {
                        "requests": [
                            {"userId": "u1", "fullname": "User One"},
                            {"user_uid": "u2", "fullname": "User Two"},
                        ]
                    }
                },
            ),
        ) as mock_post:
            items = client.fetch_incoming_friend_requests("id_tok", local_id="me_1")

        assert len(items) == 2
        assert items[0]["user_uid"] == "u1"
        assert items[1]["user_uid"] == "u2"
        assert mock_post.call_args.args[0].startswith("https://api.locketcamera.com/")

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(401, json_data={"error": "UNAUTHENTICATED"}),
        ):
            with pytest.raises(LocketApiError):
                client.fetch_incoming_friend_requests("bad_tok")

    def test_fetch_incoming_friend_requests_firestore_404_fallback(self) -> None:
        client = LocketApiClient(ToolConfig())

        # Construct fake JWT carrying user_id without passing local_id explicitly
        claims = base64.urlsafe_b64encode(
            json.dumps({"user_id": "DemoUid123456789012345678901"}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        fake_jwt = f"hdr.{claims}.sig"
        assert _decode_jwt_uid(fake_jwt) == "DemoUid123456789012345678901"
        assert _decode_jwt_uid("not-a-jwt") == ""

        page1 = _mock_response(
            200,
            json_data={
                "documents": [
                    {
                        "name": "projects/locket-4252a/databases/(default)/documents/users/DemoUid123456789012345678901/incoming_friend_requests/uid_a",
                        "fields": {
                            "requesting_user": {"stringValue": "uid_a"},
                            "created_at": {"timestampValue": "2026-12-27T08:00:00Z"},
                        },
                    }
                ],
                "nextPageToken": "page_2_tok",
            },
        )
        page2 = _mock_response(
            200,
            json_data={
                "documents": [
                    {
                        "name": "projects/locket-4252a/databases/(default)/documents/users/DemoUid123456789012345678901/incoming_friend_requests/uid_b",
                        "createTime": "2026-12-27T08:01:00Z",
                    }
                ]
            },
        )

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(404, text="Not Found"),
        ), patch(
            "pvta_spamlocket.locket_api.requests.get",
            side_effect=[page1, page2],
        ) as mock_get:
            items = client.fetch_incoming_friend_requests(fake_jwt)

        assert mock_get.call_count == 2
        first_url = mock_get.call_args_list[0].args[0]
        second_url = mock_get.call_args_list[1].args[0]
        assert "/users/DemoUid123456789012345678901/incoming_friend_requests" in first_url
        assert "pageSize=100" in first_url
        assert "pageToken=page_2_tok" in second_url
        assert items == [
            {
                "user_uid": "uid_a",
                "name": "projects/locket-4252a/databases/(default)/documents/users/DemoUid123456789012345678901/incoming_friend_requests/uid_a",
                "created_at": "2026-12-27T08:00:00Z",
            },
            {
                "user_uid": "uid_b",
                "name": "projects/locket-4252a/databases/(default)/documents/users/DemoUid123456789012345678901/incoming_friend_requests/uid_b",
                "created_at": "2026-12-27T08:01:00Z",
            },
        ]

        # Empty Firestore response -> []
        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(404, text="Not Found"),
        ), patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(200, json_data={}),
        ):
            assert client.fetch_incoming_friend_requests(fake_jwt) == []

        # Firestore HTTP 404/403 also fails -> raises LocketApiError
        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(404, text="Not Found"),
        ), patch(
            "pvta_spamlocket.locket_api.requests.get",
            return_value=_mock_response(403, json_data={"error": {"message": "PERMISSION_DENIED"}}),
        ):
            with pytest.raises(LocketApiError, match="PERMISSION_DENIED"):
                client.fetch_incoming_friend_requests(fake_jwt)

        # 404 without local_id and non-JWT token -> raises LocketApiError cleanly
        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(404, text="Not Found"),
        ):
            with pytest.raises(LocketApiError):
                client.fetch_incoming_friend_requests("opaque_non_jwt_token")

    def test_fetch_user_v2_and_fetch_users(self) -> None:
        client = LocketApiClient(ToolConfig())

        empty_v2 = client.fetch_user_v2("", "uid_1")
        assert empty_v2.ok is False and empty_v2.auth_invalid is True
        empty_batch = client.fetch_users("", ["uid_1"])
        assert empty_batch.ok is False and empty_batch.auth_invalid is True

        with patch(
            "pvta_spamlocket.locket_api.requests.post",
            return_value=_mock_response(200, json_data={"result": {"uid": "uid_1"}}),
        ) as mock_post:
            res_v2 = client.fetch_user_v2("jwt_tok", "uid_1")
            assert res_v2.ok is True
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/fetchUserV2"
            assert mock_post.call_args.kwargs["json"] == {"data": {"user_uid": "uid_1"}}
            assert mock_post.call_args.kwargs["headers"]["Authorization"] == "Bearer jwt_tok"

            res_batch = client.fetch_users("jwt_tok", ["uid_1", "uid_2"])
            assert res_batch.ok is True
            assert mock_post.call_args.args[0] == "https://api.locketcamera.com/fetchUsers"
            assert mock_post.call_args.kwargs["json"] == {
                "data": {"user_uids": ["uid_1", "uid_2"]}
            }
            assert mock_post.call_args.kwargs["headers"]["Authorization"] == "Bearer jwt_tok"
