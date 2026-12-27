"""Unit tests for pvta_spamlocket.mitm_addon, pvta_spamlocket.frida_hooks.js, and pvta_spamlocket.capture.

All MuMu ADB, mitmdump subprocess, and Frida interactions are mocked so tests
never mutate live MuMu app state or send live network traffic.
"""

from __future__ import annotations

import base64
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mitmproxy import connection, http as mitm_http
import pytest

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from pvta_spamlocket.adb_mumu import AdbError, AdbMumuClient
from pvta_spamlocket.capture import (
    DEFAULT_FRIDA_FALLBACK_PATH,
    DEFAULT_PACKAGE_NAME,
    FRIDA_HOOKS_PATH,
    MITM_ADDON_PATH,
    CaptureError,
    MuMuApiCapturer,
    allocate_free_port,
    compute_android_cert_hash,
    detect_lan_ip,
    drive_login_ui,
    drive_signup_ui,
    ensure_mitmproxy_ca,
    find_ui_node,
    install_mitm_ca_android15,
    load_captured_profile,
    parse_ui_nodes,
    save_captured_profile,
)
from pvta_spamlocket.mitm_addon import (
    DEFAULT_CAPTURE_HOSTS,
    LocketCaptureAddon,
    _is_error_app_check_token,
    _is_jwt_token,
    extract_firebase_api_key,
    extract_jwt_expiry,
    extract_operation_name,
    host_matches,
    parse_capture_hosts,
    parse_ttl_seconds,
)


def _make_fake_jwt(exp: int) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "1:641029076083:android:eac8183b796b856d4fa606", "exp": exp}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"{hdr}.{payload}.signature"


def _make_mitm_flow(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    req_body: bytes | str = b"",
    status_code: int = 200,
    resp_headers: dict[str, str] | None = None,
    resp_body: bytes | str = b"{}",
) -> mitm_http.HTTPFlow:
    client = connection.Client(peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8080))
    server = connection.Server(address=("api.locketcamera.com", 443))
    flow = mitm_http.HTTPFlow(client, server)
    raw_req = req_body.encode("utf-8") if isinstance(req_body, str) else req_body
    raw_resp = resp_body.encode("utf-8") if isinstance(resp_body, str) else resp_body
    flow.request = mitm_http.Request.make(method, url, raw_req, headers or {})
    flow.response = mitm_http.Response.make(status_code, raw_resp, resp_headers or {})
    return flow


def _create_self_signed_pem(dest: Path, common_name: str = "Test CA") -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PVTA Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    dest.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return dest


# ---------------------------------------------------------------------------
# 1. UI XML parsing & onboarding driver
# ---------------------------------------------------------------------------

SAMPLE_LOCKET_COMPOSE_XML = """UI hierchary dumped to: /data/local/tmp/window_dump.xml
<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="" resource-id="androidx.compose.ui.platform.ComposeView" class="android.view.View" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
      <node index="0" text="Locket" resource-id="onboarding-title" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[360,340][720,440]" />
      <node index="1" text="" resource-id="account-continue" class="android.view.View" package="com.locket.Locket" content-desc="Create an account" clickable="true" bounds="[72,1720][1008,1860]">
        <node index="0" text="Create an account" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[300,1760][780,1820]" />
      </node>
      <node index="2" text="Sign in" resource-id="com.locket.Locket:id/sign-in-button" class="android.widget.Button" package="com.locket.Locket" content-desc="" clickable="true" bounds="[200,1900][880,2000]" />
    </node>
  </node>
</hierarchy>
"""


def test_parse_ui_nodes_and_find_ui_node_compose_hierarchy() -> None:
    nodes = parse_ui_nodes(SAMPLE_LOCKET_COMPOSE_XML)
    assert len(nodes) == 6

    continue_btn = find_ui_node(nodes, resource_id="account-continue")
    assert continue_btn is not None
    assert continue_btn["clickable"] is True
    assert continue_btn["bounds"] == (72, 1720, 1008, 1860)
    assert continue_btn["center_x"] == 540
    assert continue_btn["center_y"] == 1790

    create_text = find_ui_node(nodes, text_contains="create an account")
    assert create_text is not None
    # Clickable parent with content_desc="Create an account" ranks above non-clickable inner text.
    assert create_text["resource_id"] == "account-continue"
    assert create_text["center_x"] == 540

    sign_in = find_ui_node(nodes, resource_id="sign-in-button", clickable_only=True)
    assert sign_in is not None
    assert sign_in["text"] == "Sign in"
    assert sign_in["center_x"] == 540
    assert sign_in["center_y"] == 1950

    assert find_ui_node(nodes, resource_id="nonexistent") is None
    assert parse_ui_nodes("   ") == []
    with pytest.raises(ValueError):
        parse_ui_nodes("<hierarchy><unclosed></hierarchy>")


SAMPLE_LOCKET_EMAIL_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="androidx.compose.ui.platform.ComposeView" class="android.view.View" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="What’s your email?" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[80,300][1000,400]" />
    <node index="1" text="" resource-id="auth-email" class="android.widget.EditText" package="com.locket.Locket" content-desc="Email address" clickable="true" bounds="[72,620][1008,760]" />
    <node index="2" text="" resource-id="auth-continue" class="android.view.View" package="com.locket.Locket" content-desc="Continue" clickable="true" bounds="[72,1820][1008,1960]">
      <node index="0" text="Continue" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[420,1860][660,1920]" />
    </node>
  </node>
</hierarchy>
"""

SAMPLE_LOCKET_PASSWORD_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="onboarding-page-password" class="android.view.View" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Choose a password" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[80,300][1000,400]" />
    <node index="1" text="" resource-id="auth-new-password" class="android.widget.EditText" package="com.locket.Locket" content-desc="New password" clickable="true" bounds="[72,620][1008,760]" />
    <node index="2" text="" resource-id="auth-continue" class="android.view.View" package="com.locket.Locket" content-desc="Continue" clickable="true" bounds="[72,1820][1008,1960]">
      <node index="0" text="Continue" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[420,1860][660,1920]" />
    </node>
  </node>
</hierarchy>
"""


def test_drive_signup_ui_taps_onboarding_without_wiping_data() -> None:
    adb = MagicMock(spec=AdbMumuClient)
    adb.dump_ui_xml.return_value = SAMPLE_LOCKET_COMPOSE_XML

    res = drive_signup_ui(adb, step_delay=0.0)

    assert res["onboarding_active"] is True
    assert res["tapped"] == ["account-continue"]
    adb.tap.assert_called_once_with(540, 1790)
    for call_obj in adb.run_shell.call_args_list:
        assert "pm clear" not in str(call_obj)


def test_drive_signup_ui_handles_welcome_to_auth_email_and_password_screens() -> None:
    adb = MagicMock(spec=AdbMumuClient)
    adb.dump_ui_xml.side_effect = [
        SAMPLE_LOCKET_COMPOSE_XML,
        SAMPLE_LOCKET_EMAIL_XML,
        SAMPLE_LOCKET_PASSWORD_XML,
    ]

    res = drive_signup_ui(
        adb,
        step_delay=0.0,
        email="probe.1234@example.com",
        password="ZlProbe!abcd",
    )

    assert res["onboarding_active"] is True
    assert res["tapped"] == [
        "account-continue",
        "auth-email",
        "auth-continue",
        "auth-new-password",
        "auth-continue",
    ]
    assert res["completed_steps"] == ["email", "password", "welcome"]
    assert adb.tap.call_args_list[0].args == (540, 1790)
    assert adb.tap.call_args_list[1].args == (540, 690)
    assert adb.tap.call_args_list[2].args == (540, 1890)
    assert adb.tap.call_args_list[3].args == (540, 690)
    assert adb.tap.call_args_list[4].args == (540, 1890)
    assert adb.input_text.call_args_list[0].args == ("probe.1234@example.com",)
    assert adb.input_text.call_args_list[1].args == ("ZlProbe!abcd",)

    # Starting directly on auth-email -> auth-new-password
    adb2 = MagicMock(spec=AdbMumuClient)
    adb2.dump_ui_xml.side_effect = [SAMPLE_LOCKET_EMAIL_XML, SAMPLE_LOCKET_PASSWORD_XML]
    res2 = drive_signup_ui(adb2, step_delay=0.0, email="direct@example.com", password="ZlProbe!xyz")
    assert res2["onboarding_active"] is True
    assert res2["tapped"] == ["auth-email", "auth-continue", "auth-new-password", "auth-continue"]
    assert res2["completed_steps"] == ["email", "password"]

    # Starting directly on onboarding-page-password with completed_steps tracking
    adb3 = MagicMock(spec=AdbMumuClient)
    adb3.dump_ui_xml.return_value = SAMPLE_LOCKET_PASSWORD_XML
    steps = {"welcome", "email"}
    res3 = drive_signup_ui(
        adb3,
        step_delay=0.0,
        email="direct@example.com",
        password="ZlProbe!onlypw",
        completed_steps=steps,
    )
    assert res3["tapped"] == ["auth-new-password", "auth-continue"]
    assert res3["completed_steps"] == ["email", "password", "welcome"]
    adb3.input_text.assert_called_once_with("ZlProbe!onlypw")


SAMPLE_LOCKET_LOGIN_WELCOME_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="androidx.compose.ui.platform.ComposeView" class="android.view.View" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="" resource-id="account-continue" class="android.view.View" package="com.locket.Locket" content-desc="Create an account" clickable="true" bounds="[72,1720][1008,1860]" />
    <node index="1" text="" resource-id="account-sign-in" class="android.view.View" package="com.locket.Locket" content-desc="Sign in" clickable="true" bounds="[72,1900][1008,2040]">
      <node index="0" text="Sign in" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[450,1940][630,2000]" />
    </node>
  </node>
</hierarchy>
"""

SAMPLE_LOCKET_LOGIN_PASSWORD_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="onboarding-page-login-password" class="android.view.View" package="com.locket.Locket" content-desc="" clickable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Enter your password" resource-id="" class="android.widget.TextView" package="com.locket.Locket" content-desc="" clickable="false" bounds="[80,300][1000,400]" />
    <node index="1" text="" resource-id="auth-password" class="android.widget.EditText" package="com.locket.Locket" content-desc="Password" clickable="true" bounds="[72,620][1008,760]" />
    <node index="2" text="" resource-id="auth-continue" class="android.view.View" package="com.locket.Locket" content-desc="Continue" clickable="true" bounds="[72,1820][1008,1960]" />
  </node>
</hierarchy>
"""

SAMPLE_LOCKET_HOME_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="home-friends-filter" class="android.view.View" package="com.locket.Locket" content-desc="Everyone" clickable="true" bounds="[400,120][680,200]" />
  <node index="1" text="" resource-id="home-profile" class="android.view.View" package="com.locket.Locket" content-desc="Profile" clickable="true" bounds="[80,120][180,200]" />
</hierarchy>
"""


def test_drive_login_ui_handles_sign_in_and_already_logged_in() -> None:
    adb = MagicMock(spec=AdbMumuClient)
    adb.dump_ui_xml.side_effect = [
        SAMPLE_LOCKET_LOGIN_WELCOME_XML,
        SAMPLE_LOCKET_EMAIL_XML,
        SAMPLE_LOCKET_LOGIN_PASSWORD_XML,
    ]

    res = drive_login_ui(adb, "user@example.com", "SecretPass123", step_delay=0.0)
    assert res["logged_in"] is False
    assert res["tapped"] == ["account-sign-in", "auth-email", "auth-continue", "auth-password", "auth-continue"]
    assert res["completed_steps"] == ["email", "password", "welcome"]
    assert adb.tap.call_args_list[0].args == (540, 1970)
    assert adb.tap.call_args_list[1].args == (540, 690)
    assert adb.tap.call_args_list[2].args == (540, 1890)
    assert adb.tap.call_args_list[3].args == (540, 690)
    assert adb.tap.call_args_list[4].args == (540, 1890)
    assert adb.input_text.call_args_list[0].args == ("user@example.com",)
    assert adb.input_text.call_args_list[1].args == ("SecretPass123",)

    # Already logged in via home-friends-filter / home-profile
    adb_home = MagicMock(spec=AdbMumuClient)
    adb_home.dump_ui_xml.return_value = SAMPLE_LOCKET_HOME_XML
    res_home = drive_login_ui(adb_home, "user@example.com", "SecretPass123", step_delay=0.0)
    assert res_home["logged_in"] is True
    assert res_home["tapped"] == []
    assert "home" in res_home["completed_steps"]
    adb_home.tap.assert_not_called()


# ---------------------------------------------------------------------------
# 2. mitm_addon extraction, filtering, and atomic persistence
# ---------------------------------------------------------------------------


def test_mitm_addon_helpers_hosts_operations_and_ttl() -> None:
    assert parse_capture_hosts(None) == DEFAULT_CAPTURE_HOSTS
    assert parse_capture_hosts("api.locketcamera.com, firebaseappcheck.googleapis.com") == (
        "api.locketcamera.com",
        "firebaseappcheck.googleapis.com",
    )
    assert host_matches("api.locketcamera.com", DEFAULT_CAPTURE_HOSTS) is True
    assert host_matches("sub.locket.cam:443", DEFAULT_CAPTURE_HOSTS) is True
    assert host_matches("evil-locket.com", DEFAULT_CAPTURE_HOSTS) is False

    assert (
        extract_operation_name("https://api.locketcamera.com/createAccountWithEmailPassword")
        == "createAccountWithEmailPassword"
    )
    assert (
        extract_operation_name("https://api.locketcamera.com/createAccountWithEmailPasswordV2")
        == "createAccountWithEmailPasswordV2"
    )
    assert (
        extract_operation_name("https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=K")
        == "verifyPassword"
    )
    assert (
        extract_operation_name("https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=K")
        == "signUp"
    )
    assert (
        extract_operation_name(
            "https://firebaseappcheck.googleapis.com/v1/projects/641029076083/apps/1:641029076083:android:eac8183b796b856d4fa606:exchangePlayIntegrityToken?key=AIzaKey"
        )
        == "exchangePlayIntegrityToken"
    )
    assert (
        extract_operation_name("https://api.locketcamera.com/retrieveAppCheckToken")
        == "retrieveAppCheckToken"
    )

    assert parse_ttl_seconds("3600s") == 3600.0
    assert parse_ttl_seconds("1740.5s") == 1740.5
    assert parse_ttl_seconds(1800) == 1800.0
    assert parse_ttl_seconds(None) is None

    jwt_tok = _make_fake_jwt(1900000000)
    assert extract_jwt_expiry(jwt_tok) == 1900000000.0
    assert extract_jwt_expiry("not-a-jwt") is None
    assert extract_firebase_api_key("https://example.com/v1/a?key=AIzaTest123") == "AIzaTest123"
    assert extract_firebase_api_key("https://example.com/v1/a", {"X-Goog-Api-Key": "AIzaHdr"}) == "AIzaHdr"


def test_mitm_addon_captures_flows_endpoints_headers_and_appcheck(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "captured_api.json"
    monkeypatch.setenv("PVTA_CAPTURE_OUT", str(out_file))
    monkeypatch.delenv("PVTA_CAPTURE_HOSTS", raising=False)

    addon = LocketCaptureAddon()
    jwt_token = _make_fake_jwt(1899999999)

    # Non-matching host must be ignored
    noise_flow = _make_mitm_flow("GET", "https://analytics.example.com/ping", resp_body=b"ok")
    assert addon.response(noise_flow) is None
    assert not out_file.exists()

    # 1. Firebase AppCheck exchange flow
    appcheck_flow = _make_mitm_flow(
        "POST",
        "https://firebaseappcheck.googleapis.com/v1/projects/641029076083/apps/1:641029076083:android:eac8183b796b856d4fa606:exchangePlayIntegrityToken?key=AIzaSyB5dTd-Test",
        headers={
            "user-agent": "Dalvik/2.1.0 (Linux; U; Android 15)",
            "x-android-package": "com.locket.Locket",
            "x-android-cert": "ABCDEF123456",
            "x-firebase-gmpid": "1:641029076083:android:eac8183b796b856d4fa606",
            "x-firebase-client": "android-client-blob",
            "content-type": "application/json",
        },
        req_body=json.dumps({"playIntegrityToken": "pi_tok"}),
        status_code=200,
        resp_headers={"content-type": "application/json"},
        resp_body=json.dumps({"token": jwt_token, "ttl": "1800s"}),
    )
    addon.request(appcheck_flow)
    addon.response(appcheck_flow)

    # 2. Locket API request (updates Locket User-Agent + HTTP/2 lowercase headers)
    create_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
        headers={
            "user-agent": "com.locket.Locket/2.6.2 (Android 15)",
            "x-firebase-appcheck": jwt_token,
            "firebase-instance-id-token": "iid-token-xyz",
            "accept-language": "vi-VN,vi;q=0.9",
            "content-type": "application/json",
        },
        req_body=json.dumps({"data": {"email": "a@example.com", "password": "pw"}}),
        status_code=200,
        resp_headers={"content-type": "application/json"},
        resp_body=json.dumps({"result": {"status": 200}}),
    )
    addon.request(create_flow)
    addon.response(create_flow)

    # 3. Friend request endpoint
    friend_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/sendFriendRequestV2",
        headers={
            "user-agent": "com.locket.Locket/2.6.2 (Android 15)",
            "x-firebase-appcheck": jwt_token,
            "content-type": "application/json",
        },
        req_body=json.dumps({"data": {"user_uid": "target123"}}),
        status_code=200,
        resp_headers={"content-type": "application/json"},
        resp_body=json.dumps({"result": {"status": 200}}),
    )
    addon.response(friend_flow)

    assert out_file.is_file()
    leftover_tmps = [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]
    assert leftover_tmps == []

    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(saved["flows"]) == 3
    assert saved["app_check_token"] == jwt_token
    assert saved["app_check_expiry"] > 1000000000.0
    assert saved["firebase_api_key"] == "AIzaSyB5dTd-Test"

    tmpl = saved["headers_template"]
    assert tmpl["User-Agent"] == "com.locket.Locket/2.6.2 (Android 15)"
    assert tmpl["X-Firebase-AppCheck"] == jwt_token
    assert tmpl["X-Android-Package"] == "com.locket.Locket"
    assert tmpl["X-Android-Cert"] == "ABCDEF123456"
    assert tmpl["X-Firebase-GMPID"] == "1:641029076083:android:eac8183b796b856d4fa606"
    assert tmpl["X-Firebase-Client"] == "android-client-blob"
    assert tmpl["Firebase-Instance-ID-Token"] == "iid-token-xyz"
    assert tmpl["Accept-Language"] == "vi-VN,vi;q=0.9"
    assert tmpl["Content-Type"] == "application/json"

    assert "exchangePlayIntegrityToken" in saved["endpoints"]
    ep = saved["endpoints"]["createAccountWithEmailPasswordV2"]
    assert ep["method"] == "POST"
    assert ep["status_code"] == 200
    assert ep["body_sample"] == {"data": {"email": "a@example.com", "password": "pw"}}
    assert ep["response_sample"] == {"result": {"status": 200}}
    assert "sendFriendRequestV2" in saved["endpoints"]


def test_mitm_addon_maps_all_expected_operations_and_error_hook(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "ops.json"
    monkeypatch.setenv("PVTA_CAPTURE_OUT", str(out_file))
    addon = LocketCaptureAddon()
    addon.running()

    expected_urls = {
        "createAccountWithEmailPassword": "https://api.locketcamera.com/createAccountWithEmailPassword",
        "createAccountWithEmailPasswordV2": "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
        "verifyPassword": "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaK",
        "signUp": "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaK",
        "finalizeTemporaryUser": "https://api.locketcamera.com/finalizeTemporaryUser",
        "sendFriendRequest": "https://api.locketcamera.com/sendFriendRequest",
        "sendFriendRequestV2": "https://api.locketcamera.com/sendFriendRequestV2",
        "deleteFriendRequest": "https://api.locketcamera.com/deleteFriendRequest",
        "getUserByUsername": "https://api.locketcamera.com/getUserByUsername",
        "fetchUserForInviteToken": "https://api.locketcamera.com/fetchUserForInviteToken",
        "retrieveAppCheckToken": "https://api.locketcamera.com/retrieveAppCheckToken",
    }
    for op, url in expected_urls.items():
        flow = _make_mitm_flow("POST", url, req_body=b"{}", status_code=200, resp_body=b'{"ok":true}')
        addon.response(flow)
        assert op in addon.to_dict()["endpoints"]

    # Error hook on an unfinished request still persists request metadata
    err_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/customPending",
        headers={"X-Firebase-AppCheck": "raw-pending-token"},
        req_body=b'{"pending":1}',
    )
    err_flow.response = None
    addon.error(err_flow)
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert "customPending" in saved["endpoints"]
    assert saved["app_check_token"] == "raw-pending-token"
    assert saved["app_check_is_error"] is False


def test_mitm_addon_prefers_real_jwt_over_firebase_error_json_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "jwt_pref.json"
    monkeypatch.setenv("PVTA_CAPTURE_OUT", str(out_file))
    addon = LocketCaptureAddon()

    err_json_b64 = base64.urlsafe_b64encode(b'{"error":"UNKNOWN_ERROR"}').decode("ascii").rstrip("=")
    real_jwt = _make_fake_jwt(1950000000)

    assert _is_error_app_check_token(err_json_b64) is True
    assert _is_jwt_token(err_json_b64) is False
    assert _is_jwt_token(real_jwt) is True
    assert _is_error_app_check_token(real_jwt) is False

    # 1. Error fallback token seen first -> stored with app_check_is_error=True
    err_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/validateEmailAddress",
        headers={"X-Firebase-AppCheck": err_json_b64},
        req_body=b"{}",
        status_code=200,
        resp_body=b'{"result":{"status":200}}',
    )
    addon.response(err_flow)
    snap1 = addon.to_dict()
    assert snap1["app_check_token"] == err_json_b64
    assert snap1["app_check_is_error"] is True

    # 2. Real 3-part JWT arrives -> overwrites error token cleanly
    jwt_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
        headers={"X-Firebase-AppCheck": real_jwt},
        req_body=b"{}",
        status_code=200,
        resp_body=b'{"result":{"status":200}}',
    )
    addon.response(jwt_flow)
    snap2 = addon.to_dict()
    assert snap2["app_check_token"] == real_jwt
    assert snap2["app_check_is_error"] is False
    assert snap2["app_check_expiry"] == 1950000000.0
    assert snap2["headers_template"]["X-Firebase-AppCheck"] == real_jwt

    # 3. Another error fallback token arrives later -> MUST NOT overwrite real JWT!
    err_flow2 = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/validateEmailAddress",
        headers={"X-Firebase-AppCheck": err_json_b64},
        req_body=b"{}",
        status_code=200,
        resp_body=b'{"result":{"status":200}}',
    )
    addon.response(err_flow2)
    snap3 = addon.to_dict()
    assert snap3["app_check_token"] == real_jwt
    assert snap3["app_check_is_error"] is False
    assert snap3["headers_template"]["X-Firebase-AppCheck"] == real_jwt


# ---------------------------------------------------------------------------
# 3. Android certificate hash & Android 15 Conscrypt installation
# ---------------------------------------------------------------------------


def test_compute_android_cert_hash_and_mitm_ca_generation(tmp_path: Path) -> None:
    generated_ca = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    assert generated_ca.is_file()
    assert compute_android_cert_hash(generated_ca) == "c8750f0d"

    custom_ca = _create_self_signed_pem(tmp_path / "custom.pem", common_name="Custom Bench CA")
    custom_hash = compute_android_cert_hash(custom_ca)
    assert len(custom_hash) == 8
    assert all(ch in "0123456789abcdef" for ch in custom_hash)

    with pytest.raises(FileNotFoundError):
        compute_android_cert_hash(tmp_path / "missing.pem")


def test_compute_android_cert_hash_falls_back_to_openssl_cli(tmp_path: Path) -> None:
    bad_pem = tmp_path / "fallback.pem"
    bad_pem.write_text("not-valid-x509", encoding="utf-8")

    fake_proc = subprocess.CompletedProcess(args=["openssl"], returncode=0, stdout="a1b2c3d4\n", stderr="")
    with (
        patch("pvta_spamlocket.capture.shutil.which", return_value="openssl"),
        patch("pvta_spamlocket.capture.subprocess.run", return_value=fake_proc) as mock_run,
    ):
        assert compute_android_cert_hash(bad_pem) == "a1b2c3d4"
    mock_run.assert_called_once()


def test_install_mitm_ca_android15_pushes_cert_and_nsenter_binds(tmp_path: Path) -> None:
    ca_pem = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    adb = MagicMock(spec=AdbMumuClient)
    adb.run_shell.return_value = "APEX_MOUNTED=0\nCA_INSTALLED=c8750f0d.0\n"

    result = install_mitm_ca_android15(adb, cert_path=ca_pem, package_name="com.locket.Locket")

    assert result["cert_hash"] == "c8750f0d"
    assert result["cert_filename"] == "c8750f0d.0"
    assert result["apex_mounted"] is False
    adb.push_file.assert_called_once_with(str(ca_pem), "/data/local/tmp/c8750f0d.0")
    adb.run_shell.assert_called_once()
    shell_cmd = adb.run_shell.call_args.args[0]
    assert adb.run_shell.call_args.kwargs["root"] is True
    assert "mount -t tmpfs tmpfs" in shell_cmd
    assert "/system/etc/security/cacerts" in shell_cmd
    assert "nsenter --mount=/proc/$p/ns/mnt -- mount --bind" in shell_cmd
    assert "/apex/com.android.conscrypt/cacerts" in shell_cmd
    assert "zygote64 zygote system_server com.locket.Locket" in shell_cmd
    assert DEFAULT_FRIDA_FALLBACK_PATH == Path(r"D:\python\bypass ssl\frida-server")

    adb.run_shell.return_value = "APEX_MOUNTED=1\nCA_INSTALLED=c8750f0d.0\n"
    res2 = install_mitm_ca_android15(adb, cert_path=ca_pem)
    assert res2["apex_mounted"] is True


# ---------------------------------------------------------------------------
# 4. Frida hooks script & message parsing
# ---------------------------------------------------------------------------


def test_frida_hooks_js_contains_required_hooks() -> None:
    assert FRIDA_HOOKS_PATH.is_file()
    js = FRIDA_HOOKS_PATH.read_text(encoding="utf-8")
    for expected in (
        "Java.perform",
        "com.android.org.conscrypt.TrustManagerImpl",
        "javax.net.ssl.SSLContext",
        "okhttp3.CertificatePinner",
        "getDeclaredMethods()",
        "CertificatePinnerCls.DEFAULT",
        "okhttp3.internal.connection.RealCall",
        "getResponseWithInterceptorChain$okhttp",
        "java.net.HttpURLConnection",
        "com.google.firebase.appcheck.internal.DefaultAppCheckToken",
        "com.google.firebase.appcheck.internal.DefaultFirebaseAppCheck",
        '"skipped"',
        "http_request",
        "http_response",
        "app_check",
        "send(",
    ):
        assert expected in js


def test_capturer_parse_frida_message_records_requests_and_appcheck(tmp_path: Path) -> None:
    adb = MagicMock(spec=AdbMumuClient)
    capturer = MuMuApiCapturer(adb, output_path=tmp_path / "captured.json", mode="frida")
    jwt_tok = _make_fake_jwt(1950000000)

    status_res = capturer.parse_frida_message(
        {
            "type": "send",
            "payload": {"type": "hook_status", "hook": "TrustManagerImpl", "ok": True},
        }
    )
    assert status_res is not None
    assert len(capturer.hook_statuses) == 1

    capturer.parse_frida_message(
        {
            "type": "send",
            "payload": {
                "type": "app_check",
                "token": jwt_tok,
                "ttl": 1740,
            },
        }
    )
    capturer.parse_frida_message(
        {
            "type": "send",
            "payload": {
                "type": "http_request",
                "url": "https://api.locketcamera.com/createAccountWithEmailPassword?key=AIzaFridaKey",
                "method": "POST",
                "headers": {
                    "User-Agent": "Locket/2.6.2",
                    "X-Android-Package": "com.locket.Locket",
                    "Content-Type": "application/json",
                },
                "body": json.dumps({"data": {"email": "u@example.com"}}),
            },
        }
    )

    profile = capturer.build_merged_profile()
    assert profile["app_check_token"] == jwt_tok
    assert profile["app_check_expiry"] > 0
    assert profile["firebase_api_key"] == "AIzaFridaKey"
    assert "createAccountWithEmailPassword" in profile["endpoints"]
    assert profile["headers_template"]["X-Android-Package"] == "com.locket.Locket"
    assert len(profile["flows"]) == 1


# ---------------------------------------------------------------------------
# 5. Full mocked MuMuApiCapturer lifecycle (hybrid, mitm, frida, error cleanup)
# ---------------------------------------------------------------------------


def _mock_open_tcp_cm(*_args: object, **_kwargs: object) -> MagicMock:
    cm = MagicMock()
    cm.__enter__.return_value = MagicMock()
    cm.__exit__.return_value = False
    return cm


def test_capturer_hybrid_lifecycle_allocates_port_drives_ui_and_cleans_up(tmp_path: Path) -> None:
    out_file = tmp_path / "captured_api.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    fake_frida_srv = tmp_path / "frida-server-16.7.19"
    fake_frida_srv.write_bytes(b"\x7fELF")

    adb = MagicMock(spec=AdbMumuClient)
    adb.adb_path = "adb.exe"
    adb.serial = "127.0.0.1:16384"
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.get_pid.return_value = 4242
    adb.dump_ui_xml.side_effect = [
        SAMPLE_LOCKET_COMPOSE_XML,
        SAMPLE_LOCKET_EMAIL_XML,
        SAMPLE_LOCKET_PASSWORD_XML,
    ]

    def fake_run_shell(cmd: str, *, root: bool = False, check: bool = True, timeout: float | None = None) -> str:
        if cmd == "pidof frida-server":
            # Not running at first check, running after launch
            calls = [c for c in adb.run_shell.call_args_list if c.args and c.args[0] == "pidof frida-server"]
            return "9001\n" if len(calls) > 1 else ""
        return "APEX_MOUNTED=0\nCA_INSTALLED=c8750f0d.0\n"

    adb.run_shell.side_effect = fake_run_shell

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    events: list[str] = []
    fake_script = MagicMock()
    fake_session = MagicMock()
    fake_session.create_script.return_value = fake_script
    fake_device = MagicMock()
    fake_device.spawn.return_value = 4242
    fake_device.attach.return_value = fake_session
    fake_device.resume.side_effect = lambda pid: events.append(f"resume:{pid}")
    fake_manager = MagicMock()
    fake_manager.add_remote_device.return_value = fake_device
    fake_frida = MagicMock()
    fake_frida.get_device_manager.return_value = fake_manager

    capturer = MuMuApiCapturer(
        adb,
        output_path=out_file,
        mode="hybrid",
        mitm_port=0,
        cert_path=ca_file,
        frida_server_path=fake_frida_srv,
        mitmdump_path="mitmdump.exe",
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
        poll_interval=0.05,
    )

    jwt_tok = _make_fake_jwt(1955555555)

    def emit_on_load() -> None:
        events.append("load")
        # Simulate mitmdump writing captured_api.json + Frida sending AppCheck event
        save_captured_profile(
            out_file,
            {
                "flows": [
                    {
                        "method": "POST",
                        "url": "https://api.locketcamera.com/createAccountWithEmailPassword",
                        "host": "api.locketcamera.com",
                        "path": "/createAccountWithEmailPassword",
                        "status_code": 200,
                    }
                ],
                "endpoints": {
                    "createAccountWithEmailPassword": {
                        "method": "POST",
                        "url": "https://api.locketcamera.com/createAccountWithEmailPassword",
                        "headers": {"User-Agent": "Locket/2.6.2"},
                        "body_sample": {"data": {}},
                        "status_code": 200,
                        "response_sample": {"result": {"status": 200}},
                    }
                },
                "headers_template": {"User-Agent": "Locket/2.6.2"},
                "app_check_token": "",
                "app_check_expiry": 0.0,
                "firebase_api_key": "AIzaHybridKey",
            },
        )
        cb = fake_script.on.call_args.args[1]
        cb({"type": "send", "payload": {"type": "app_check", "token": jwt_tok, "ttl": 1740}}, None)

    fake_script.load.side_effect = emit_on_load

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc) as mock_popen,
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.frida", fake_frida),
    ):
        result = capturer.capture(timeout=5.0)

    assert result["app_check_token"] == jwt_tok
    assert result["firebase_api_key"] == "AIzaHybridKey"
    assert "createAccountWithEmailPassword" in result["endpoints"]

    popen_cmd = mock_popen.call_args.args[0]
    assert str(MITM_ADDON_PATH) in popen_cmd
    port_idx = popen_cmd.index("--listen-port") + 1
    chosen_port = int(popen_cmd[port_idx])
    assert 1 <= chosen_port <= 65535

    # Verify separate chmod + detached </dev/null >/dev/null 2>&1 & frida-server launch (no && hang)
    shell_cmds = [c.args[0] for c in adb.run_shell.call_args_list if c.args]
    assert "chmod 755 /data/local/tmp/frida-server" in shell_cmds
    nohup_cmds = [c for c in shell_cmds if "nohup /data/local/tmp/frida-server" in c]
    assert len(nohup_cmds) == 1
    assert "</dev/null >/dev/null 2>&1 &" in nohup_cmds[0]
    assert "&&" not in nohup_cmds[0]

    # Verify cold-start spawn -> attach -> script.load -> resume sequence
    assert events == ["load", "resume:4242"]
    fake_device.spawn.assert_called_once_with([DEFAULT_PACKAGE_NAME])
    fake_device.attach.assert_called_once_with(4242)
    fake_device.resume.assert_called_once_with(4242)
    adb.launch_app.assert_not_called()

    adb.set_http_proxy.assert_called_once_with("127.0.0.1", chosen_port)
    adb.clear_http_proxy.assert_called_once()
    adb._run_device_adb.assert_any_call(["forward", "tcp:27042", "tcp:27042"], check=True)
    adb._run_device_adb.assert_any_call(["forward", "--remove", "tcp:27042"], check=False)
    adb.force_stop.assert_called_once_with(DEFAULT_PACKAGE_NAME)
    assert adb.tap.call_args_list[0].args == (540, 1790)
    assert adb.tap.call_args_list[1].args == (540, 690)
    assert adb.tap.call_args_list[2].args == (540, 1890)
    assert adb.tap.call_args_list[3].args == (540, 690)
    assert adb.tap.call_args_list[4].args == (540, 1890)
    assert adb.input_text.call_args_list[0].args[0].endswith("@example.com")
    assert adb.input_text.call_args_list[1].args[0].startswith("ZlProbe!")
    fake_script.unload.assert_called_once()
    fake_session.detach.assert_called_once()
    fake_proc.terminate.assert_called_once()
    assert out_file.is_file()


def test_capturer_falls_back_to_launch_when_spawn_fails_and_retries_ui(tmp_path: Path) -> None:
    out_file = tmp_path / "fallback.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    fake_frida_srv = tmp_path / "frida-server-16.7.19"
    fake_frida_srv.write_bytes(b"\x7fELF")

    adb = MagicMock(spec=AdbMumuClient)
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.run_shell.return_value = "1234\n"
    adb.get_pid.return_value = 7777
    # First UI dump is empty launcher (Compose still loading); retry sees welcome -> email -> password
    adb.dump_ui_xml.side_effect = [
        "<hierarchy rotation='0'></hierarchy>",
        SAMPLE_LOCKET_COMPOSE_XML,
        SAMPLE_LOCKET_EMAIL_XML,
        SAMPLE_LOCKET_PASSWORD_XML,
    ]

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    fake_script = MagicMock()
    fake_session = MagicMock()
    fake_session.create_script.return_value = fake_script
    fake_device = MagicMock()
    fake_device.spawn.side_effect = RuntimeError("spawn unsupported on emulator")
    fake_device.attach.return_value = fake_session
    fake_manager = MagicMock()
    fake_manager.add_remote_device.return_value = fake_device
    fake_frida = MagicMock()
    fake_frida.get_device_manager.return_value = fake_manager

    capturer = MuMuApiCapturer(
        adb,
        output_path=out_file,
        mode="hybrid",
        mitm_port=18082,
        cert_path=ca_file,
        frida_server_path=fake_frida_srv,
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
        poll_interval=0.05,
    )

    clock = {"t": 0.0}

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(dt: float) -> None:
        clock["t"] += max(float(dt), 0.5)

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.frida", fake_frida),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=fake_monotonic),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep),
    ):
        capturer.capture(timeout=2.5, email="retry@example.com", password="ZlProbe!retry")

    adb.launch_app.assert_called_once_with(DEFAULT_PACKAGE_NAME)
    fake_device.attach.assert_called_once_with(7777)
    assert adb.input_text.call_args_list[0].args == ("retry@example.com",)
    assert adb.input_text.call_args_list[1].args == ("ZlProbe!retry",)
    adb.clear_http_proxy.assert_called_once()


def test_capturer_cleans_up_proxy_mitmdump_and_forward_on_error(tmp_path: Path) -> None:
    out_file = tmp_path / "captured_api.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    fake_frida_srv = tmp_path / "frida-server-16.7.19"
    fake_frida_srv.write_bytes(b"\x7fELF")

    adb = MagicMock(spec=AdbMumuClient)
    adb.adb_path = "adb.exe"
    adb.serial = "127.0.0.1:16384"
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.run_shell.return_value = "1234\n"
    adb.launch_app.side_effect = AdbError("Activity launch failed")

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    fake_device = MagicMock()
    fake_device.spawn.side_effect = RuntimeError("spawn unsupported")
    fake_manager = MagicMock()
    fake_manager.add_remote_device.return_value = fake_device
    fake_frida = MagicMock()
    fake_frida.get_device_manager.return_value = fake_manager

    capturer = MuMuApiCapturer(
        adb,
        output_path=out_file,
        mode="hybrid",
        mitm_port=18080,
        cert_path=ca_file,
        frida_server_path=fake_frida_srv,
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
    )

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.frida", fake_frida),
    ):
        with pytest.raises(AdbError, match="Activity launch failed"):
            capturer.capture(timeout=2.0)

    # Cleanup MUST run even when launch_app raises mid-flight
    adb.set_http_proxy.assert_called_once_with("127.0.0.1", 18080)
    adb.clear_http_proxy.assert_called_once()
    adb._run_device_adb.assert_any_call(["forward", "--remove", "tcp:27042"], check=False)
    fake_proc.terminate.assert_called_once()


def test_capturer_cleans_up_when_frida_attach_fails(tmp_path: Path) -> None:
    out_file = tmp_path / "captured_err.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    fake_frida_srv = tmp_path / "frida-server-16.7.19"
    fake_frida_srv.write_bytes(b"\x7fELF")

    adb = MagicMock(spec=AdbMumuClient)
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.run_shell.return_value = "1234\n"
    adb.get_pid.return_value = 5678

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    fake_device = MagicMock()
    fake_device.spawn.return_value = 5678
    fake_device.attach.side_effect = RuntimeError("Frida attach refused")
    fake_manager = MagicMock()
    fake_manager.add_remote_device.return_value = fake_device
    fake_frida = MagicMock()
    fake_frida.get_device_manager.return_value = fake_manager

    capturer = MuMuApiCapturer(
        adb,
        output_path=out_file,
        mode="hybrid",
        mitm_port=18081,
        cert_path=ca_file,
        frida_server_path=fake_frida_srv,
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
    )

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.frida", fake_frida),
    ):
        with pytest.raises(RuntimeError, match="Frida attach refused"):
            capturer.capture(timeout=2.0)

    adb.clear_http_proxy.assert_called_once()
    adb._run_device_adb.assert_any_call(["forward", "--remove", "tcp:27042"], check=False)
    fake_proc.terminate.assert_called_once()


def test_capturer_mitm_only_and_frida_only_modes(tmp_path: Path) -> None:
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    adb = MagicMock(spec=AdbMumuClient)
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.run_shell.return_value = "CA_INSTALLED=c8750f0d.0\n"
    adb.dump_ui_xml.return_value = "<hierarchy rotation='0'></hierarchy>"

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    mitm_out = tmp_path / "mitm_only.json"

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.frida") as mock_frida,
    ):
        mitm_cap = MuMuApiCapturer(
            adb,
            output_path=mitm_out,
            mode="mitm",
            mitm_port=18888,
            cert_path=ca_file,
            ui_step_delay=0.0,
            ui_settle_delay=0.0,
            poll_interval=0.05,
        )
        mitm_cap.capture(timeout=0.15)
        mock_frida.get_device_manager.assert_not_called()
        adb.clear_http_proxy.assert_called_once()

    # Pure frida mode must NOT touch mitmdump or ADB global HTTP proxy
    adb2 = MagicMock(spec=AdbMumuClient)
    adb2.ensure_connected.return_value = "127.0.0.1:16384"
    adb2.run_shell.return_value = "999\n"
    adb2.get_pid.return_value = 3333

    fake_script = MagicMock()
    fake_session = MagicMock()
    fake_session.create_script.return_value = fake_script
    fake_device = MagicMock()
    fake_device.spawn.return_value = 3333
    fake_device.attach.return_value = fake_session
    fake_manager = MagicMock()
    fake_manager.add_remote_device.return_value = fake_device
    fake_frida2 = MagicMock()
    fake_frida2.get_device_manager.return_value = fake_manager

    frida_out = tmp_path / "frida_only.json"
    with patch("pvta_spamlocket.capture.frida", fake_frida2):
        frida_cap = MuMuApiCapturer(
            adb2,
            output_path=frida_out,
            mode="frida",
            drive_ui=False,
            ui_step_delay=0.0,
            ui_settle_delay=0.0,
            poll_interval=0.05,
        )
        frida_cap.capture(timeout=0.15)

    adb2.set_http_proxy.assert_not_called()
    adb2.clear_http_proxy.assert_not_called()
    fake_script.unload.assert_called_once()
    fake_session.detach.assert_called_once()
    assert frida_out.is_file()

    # Verify capture_from_mumu alias delegates cleanly with output_path override
    alias_out = tmp_path / "alias_out.json"
    with patch("pvta_spamlocket.capture.frida", fake_frida2):
        frida_cap.capture_from_mumu(timeout=0.1, output_path=alias_out, drive_ui=False)
    assert alias_out.is_file()


def test_load_and_save_captured_profile_validation(tmp_path: Path) -> None:
    missing = load_captured_profile(tmp_path / "nope.json")
    assert missing["app_check_token"] == ""
    assert missing["endpoints"] == {}

    profile_path = tmp_path / "profile.json"
    save_captured_profile(
        profile_path,
        {
            "app_check_token": "tok123",
            "app_check_expiry": 1790000000.0,
            "firebase_api_key": "AIzaABC",
            "endpoints": {"verifyPassword": {"method": "POST", "url": "https://example.com"}},
        },
    )
    loaded = load_captured_profile(profile_path)
    assert loaded["app_check_token"] == "tok123"
    assert loaded["app_check_expiry"] == 1790000000.0
    assert loaded["firebase_api_key"] == "AIzaABC"
    assert "verifyPassword" in loaded["endpoints"]

    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    with pytest.raises(CaptureError):
        load_captured_profile(bad)

    with pytest.raises(ValueError):
        MuMuApiCapturer(MagicMock(spec=AdbMumuClient), mode="invalid_mode")


def test_has_capture_goal_waits_for_http_response_in_mitm_modes(tmp_path: Path) -> None:
    adb = MagicMock(spec=AdbMumuClient)
    hybrid = MuMuApiCapturer(adb, output_path=tmp_path / "h.json", mode="hybrid", response_grace_seconds=3.0)
    frida_only = MuMuApiCapturer(adb, output_path=tmp_path / "f.json", mode="frida")

    pending_profile = {
        "app_check_token": "tok123",
        "endpoints": {
            "createAccountWithEmailPasswordV2": {
                "method": "POST",
                "url": "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
                "status_code": None,
            }
        },
    }
    completed_profile = {
        "app_check_token": "tok123",
        "endpoints": {
            "createAccountWithEmailPasswordV2": {
                "method": "POST",
                "url": "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
                "status_code": 200,
                "response_sample": {"result": {"status": 200}},
            }
        },
    }

    # In mitm/hybrid mode, status_code=None is not enough yet; frida mode accepts it.
    assert hybrid._has_capture_goal(pending_profile) is False
    assert hybrid._has_capture_goal(pending_profile, use_mitm=False) is True
    assert frida_only._has_capture_goal(pending_profile) is True
    assert hybrid._has_capture_goal(completed_profile) is True

    # End-to-end poll waits briefly while status_code=None, then exits once status_code=200 arrives
    out_file = tmp_path / "grace.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")
    adb_live = MagicMock(spec=AdbMumuClient)
    adb_live.ensure_connected.return_value = "127.0.0.1:16384"
    adb_live.run_shell.return_value = "CA_INSTALLED=c8750f0d.0\n"
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    cap = MuMuApiCapturer(
        adb_live,
        output_path=out_file,
        mode="mitm",
        mitm_port=18999,
        cert_path=ca_file,
        drive_ui=False,
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
        poll_interval=0.05,
        response_grace_seconds=3.0,
    )
    save_captured_profile(out_file, pending_profile)

    clock = {"t": 0.0, "polls": 0}

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(dt: float) -> None:
        clock["polls"] += 1
        clock["t"] += 0.2
        if clock["polls"] == 2:
            save_captured_profile(out_file, completed_profile)

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=fake_monotonic),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep),
    ):
        final_prof = cap.capture(timeout=10.0)

    assert clock["polls"] == 2
    assert final_prof["endpoints"]["createAccountWithEmailPasswordV2"]["status_code"] == 200


def test_mitm_addon_extracts_auth_tokens_from_responses_and_bearer_headers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "auth_capture.json"
    monkeypatch.setenv("PVTA_CAPTURE_OUT", str(out_file))
    addon = LocketCaptureAddon()

    id_jwt = _make_fake_jwt(1960000000)

    # 1. verifyPassword response
    vp_flow = _make_mitm_flow(
        "POST",
        "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaAuthKey",
        headers={"X-Android-Package": "com.locket.Locket", "X-Android-Cert": "CERT123"},
        req_body=json.dumps({"email": "u@example.com", "password": "pw", "returnSecureToken": True}),
        status_code=200,
        resp_headers={"content-type": "application/json"},
        resp_body=json.dumps(
            {
                "idToken": id_jwt,
                "refreshToken": "refresh_tok_vp",
                "localId": "uid_from_vp",
            }
        ),
    )
    addon.response(vp_flow)
    snap1 = addon.to_dict()
    assert snap1["id_token"] == id_jwt
    assert snap1["refresh_token"] == "refresh_tok_vp"
    assert snap1["local_id"] == "uid_from_vp"

    # 2. securetoken refresh response updates id_token / refresh_token / local_id
    st_jwt = _make_fake_jwt(1960003600)
    st_flow = _make_mitm_flow(
        "POST",
        "https://securetoken.googleapis.com/v1/token?key=AIzaAuthKey",
        req_body="grant_type=refresh_token&refresh_token=refresh_tok_vp",
        status_code=200,
        resp_headers={"content-type": "application/json"},
        resp_body=json.dumps(
            {
                "id_token": st_jwt,
                "refresh_token": "refresh_tok_2",
                "user_id": "uid_from_st",
            }
        ),
    )
    addon.response(st_flow)
    snap2 = addon.to_dict()
    assert snap2["id_token"] == st_jwt
    assert snap2["refresh_token"] == "refresh_tok_2"
    assert snap2["local_id"] == "uid_from_st"

    # 3. Authorization: Bearer header updates id_token without leaking Authorization into headers_template
    bearer_jwt = _make_fake_jwt(1960007200)
    grp_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/getGroupsState",
        headers={
            "Authorization": f"Bearer {bearer_jwt}",
            "X-Firebase-AppCheck": "appcheck-jwt-placeholder",
            "User-Agent": "okhttp/4.12.0",
        },
        req_body=b"{}",
        status_code=200,
        resp_body=b'{"result":{"status":200}}',
    )
    addon.response(grp_flow)
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["id_token"] == bearer_jwt
    assert saved["refresh_token"] == "refresh_tok_2"
    assert saved["local_id"] == "uid_from_st"
    assert "Authorization" not in saved["headers_template"]


def test_capturer_allow_hosts_regex_and_login_flow_capture(tmp_path: Path) -> None:
    import re

    allow_rx = MuMuApiCapturer._build_allow_hosts_regex(DEFAULT_CAPTURE_HOSTS)
    assert re.match(allow_rx, "api.locketcamera.com:443")
    assert re.match(allow_rx, "firebaseappcheck.googleapis.com:443")
    assert re.match(allow_rx, "identitytoolkit.googleapis.com:443")
    assert not re.match(allow_rx, "play.googleapis.com:443")
    assert not re.match(allow_rx, "android.clients.google.com:443")

    out_file = tmp_path / "login_capture.json"
    ca_file = ensure_mitmproxy_ca(tmp_path / "mitmproxy-ca-cert.pem")

    adb = MagicMock(spec=AdbMumuClient)
    adb.ensure_connected.return_value = "127.0.0.1:16384"
    adb.run_shell.return_value = "CA_INSTALLED=c8750f0d.0\n"
    adb.dump_ui_xml.side_effect = [
        SAMPLE_LOCKET_LOGIN_WELCOME_XML,
        SAMPLE_LOCKET_EMAIL_XML,
        SAMPLE_LOCKET_LOGIN_PASSWORD_XML,
    ]

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    login_jwt = _make_fake_jwt(1960000000)
    appcheck_jwt = _make_fake_jwt(1960001800)

    # First poll already has startup exchangePlayIntegrityToken BEFORE login completes;
    # capturer must wait until login UI + verifyPassword/getAccountInfo complete!
    save_captured_profile(
        out_file,
        {
            "app_check_token": appcheck_jwt,
            "endpoints": {
                "exchangePlayIntegrityToken": {"method": "POST", "status_code": 200},
            },
        },
    )

    cap = MuMuApiCapturer(
        adb,
        output_path=out_file,
        mode="mitm",
        mitm_port=18777,
        cert_path=ca_file,
        login_email="realuser@example.com",
        login_password="RealPassword!1",
        flow_mode="login",
        ui_step_delay=0.0,
        ui_settle_delay=0.0,
        poll_interval=0.05,
    )

    clock = {"t": 0.0, "polls": 0}

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(dt: float) -> None:
        clock["polls"] += 1
        clock["t"] += 0.1
        if clock["polls"] == 1:
            save_captured_profile(
                out_file,
                {
                    "app_check_token": appcheck_jwt,
                    "id_token": login_jwt,
                    "refresh_token": "ref_login_1",
                    "local_id": "uid_login_1",
                    "endpoints": {
                        "exchangePlayIntegrityToken": {"method": "POST", "status_code": 200},
                        "verifyPassword": {"method": "POST", "status_code": 200},
                        "getAccountInfo": {"method": "POST", "status_code": 200},
                    },
                },
            )

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc) as mock_popen,
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=fake_monotonic),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep),
    ):
        prof = cap.capture(timeout=5.0)

    popen_cmd = mock_popen.call_args.args[0]
    assert "--allow-hosts" in popen_cmd
    allow_arg = popen_cmd[popen_cmd.index("--allow-hosts") + 1]
    assert re.match(allow_arg, "api.locketcamera.com:443")
    assert not re.match(allow_arg, "play.googleapis.com:443")

    assert adb.tap.call_args_list[0].args == (540, 1970)  # account-sign-in
    assert adb.input_text.call_args_list[0].args == ("realuser@example.com",)
    assert adb.input_text.call_args_list[1].args == ("RealPassword!1",)
    assert prof["id_token"] == login_jwt
    assert prof["refresh_token"] == "ref_login_1"
    assert prof["local_id"] == "uid_login_1"
    assert "verifyPassword" in prof["endpoints"]

    with pytest.raises(ValueError):
        cap.capture(flow_mode="bad_flow")
    with pytest.raises(ValueError):
        MuMuApiCapturer(adb, mode="mitm", flow_mode="login").capture()


def test_detect_lan_ip_primary_and_fallbacks() -> None:
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False
    fake_sock.getsockname.return_value = ("192.168.1.42", 54321)

    with patch("pvta_spamlocket.capture.socket.socket", return_value=fake_sock):
        assert detect_lan_ip() == "192.168.1.42"

    # UDP connect fails -> falls back to gethostbyname
    failing_sock = MagicMock()
    failing_sock.__enter__.return_value = failing_sock
    failing_sock.__exit__.return_value = False
    failing_sock.connect.side_effect = OSError("network unreachable")

    with (
        patch("pvta_spamlocket.capture.socket.socket", return_value=failing_sock),
        patch("pvta_spamlocket.capture.socket.gethostbyname", return_value="10.0.0.15"),
    ):
        assert detect_lan_ip() == "10.0.0.15"

    # Both fail -> returns 127.0.0.1
    with (
        patch("pvta_spamlocket.capture.socket.socket", return_value=failing_sock),
        patch("pvta_spamlocket.capture.socket.gethostbyname", side_effect=OSError("no dns")),
    ):
        assert detect_lan_ip() == "127.0.0.1"


def test_capture_from_lan_mitm_and_ios_mitm_mode(tmp_path: Path) -> None:
    import re

    out_file = tmp_path / "ios_capture.json"
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None

    err_b64 = base64.urlsafe_b64encode(b'{"error":"UNKNOWN_ERROR"}').decode("ascii").rstrip("=")
    real_ios_jwt = _make_fake_jwt(1980000000)

    ready_calls: list[tuple[str, int]] = []
    clock = {"t": 0.0, "polls": 0}

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(dt: float) -> None:
        clock["polls"] += 1
        clock["t"] += 0.2
        if clock["polls"] == 1:
            # First write is error fallback token -> should keep waiting when require_non_error_token=True
            save_captured_profile(out_file, {"app_check_token": err_b64, "app_check_is_error": True})
        elif clock["polls"] == 2:
            # Second write is real signed iOS AppCheck JWT -> capture succeeds!
            save_captured_profile(
                out_file,
                {
                    "app_check_token": real_ios_jwt,
                    "app_check_is_error": False,
                    "headers_template": {"User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8"},
                },
            )

    cap = MuMuApiCapturer(
        output_path=out_file,
        mode="ios-mitm",
        mitm_port=8888,
        poll_interval=0.05,
    )
    assert cap.adb_client is None

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc) as mock_popen,
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.detect_lan_ip", return_value="192.168.1.99"),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=fake_monotonic),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep),
    ):
        prof = cap.capture_from_lan_mitm(
            listen_host="0.0.0.0",
            listen_port=8888,
            timeout=10.0,
            require_non_error_token=True,
            on_ready=lambda ip, p: ready_calls.append((ip, p)),
        )

    assert ready_calls == [("192.168.1.99", 8888)]
    assert clock["polls"] == 2
    assert prof["app_check_token"] == real_ios_jwt
    assert prof["app_check_is_error"] is False
    fake_proc.terminate.assert_called_once()

    popen_cmd = mock_popen.call_args.args[0]
    assert popen_cmd[popen_cmd.index("--listen-host") + 1] == "0.0.0.0"
    assert popen_cmd[popen_cmd.index("--listen-port") + 1] == "8888"
    allow_rx = popen_cmd[popen_cmd.index("--allow-hosts") + 1]
    assert re.match(allow_rx, "mitm.it:80")
    assert re.match(allow_rx, "api.locketcamera.com:443")

    # Verify mode="ios-mitm" capture() delegates cleanly to capture_from_lan_mitm
    fake_proc2 = MagicMock()
    fake_proc2.poll.return_value = None
    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc2),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.detect_lan_ip", return_value="192.168.1.99"),
    ):
        prof2 = cap.capture(timeout=1.0)
    assert prof2["app_check_token"] == real_ios_jwt
    fake_proc2.terminate.assert_called_once()


def test_capture_from_lan_mitm_ignores_expired_jwt_and_supports_require_new_and_watch(
    tmp_path: Path,
) -> None:
    import threading
    import time

    # (a) Expired JWT on disk must be ignored until a fresh valid JWT arrives
    out_expired = tmp_path / "expired.json"
    expired_jwt = _make_fake_jwt(int(time.time()) - 120)
    fresh_jwt = _make_fake_jwt(int(time.time()) + 3600)
    save_captured_profile(out_expired, {"app_check_token": expired_jwt, "app_check_expiry": float(int(time.time()) - 120)})

    cap_a = MuMuApiCapturer(output_path=out_expired, mode="ios-mitm", poll_interval=0.05)
    fake_proc_a = MagicMock()
    fake_proc_a.poll.return_value = None
    clock_a = {"t": 0.0, "polls": 0}

    def fake_sleep_a(_dt: float) -> None:
        clock_a["polls"] += 1
        clock_a["t"] += 0.2
        if clock_a["polls"] == 2:
            save_captured_profile(out_expired, {"app_check_token": fresh_jwt, "updated_at": 100.0})

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc_a),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.detect_lan_ip", return_value="192.168.1.50"),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=lambda: clock_a["t"]),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep_a),
    ):
        prof_a = cap_a.capture_from_lan_mitm(timeout=5.0, min_ttl_seconds=60.0)

    assert clock_a["polls"] == 2
    assert prof_a["app_check_token"] == fresh_jwt

    # (b) require_new=True waits for a fresh token even when a valid old one is already on disk
    out_new = tmp_path / "require_new.json"
    old_valid_jwt = _make_fake_jwt(int(time.time()) + 1800)
    newer_valid_jwt = _make_fake_jwt(int(time.time()) + 3600)
    save_captured_profile(out_new, {"app_check_token": old_valid_jwt, "updated_at": 50.0})

    cap_b = MuMuApiCapturer(output_path=out_new, mode="ios-mitm", poll_interval=0.05)
    fake_proc_b = MagicMock()
    fake_proc_b.poll.return_value = None
    clock_b = {"t": 0.0, "polls": 0}

    def fake_sleep_b(_dt: float) -> None:
        clock_b["polls"] += 1
        clock_b["t"] += 0.2
        if clock_b["polls"] == 2:
            save_captured_profile(out_new, {"app_check_token": newer_valid_jwt, "updated_at": 100.0})

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc_b),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.detect_lan_ip", return_value="192.168.1.50"),
        patch("pvta_spamlocket.capture.time.monotonic", side_effect=lambda: clock_b["t"]),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep_b),
    ):
        prof_b = cap_b.capture_from_lan_mitm(timeout=5.0, require_new=True)

    assert clock_b["polls"] == 2
    assert prof_b["app_check_token"] == newer_valid_jwt

    # (c) watch=True keeps mitmdump alive across multiple token rotations until stop_event.set()
    out_watch = tmp_path / "watch.json"
    jwt_1 = _make_fake_jwt(int(time.time()) + 1800)
    jwt_2 = _make_fake_jwt(int(time.time()) + 3600)
    save_captured_profile(out_watch, {"app_check_token": old_valid_jwt, "updated_at": 10.0})

    cap_c = MuMuApiCapturer(output_path=out_watch, mode="ios-mitm", poll_interval=0.05)
    fake_proc_c = MagicMock()
    fake_proc_c.poll.return_value = None
    stop_ev = threading.Event()
    emitted_tokens: list[str] = []
    polls_c = {"n": 0}

    def on_token_cb(prof: dict) -> None:
        emitted_tokens.append(prof["app_check_token"])
        if len(emitted_tokens) == 1:
            # Verify callback exceptions don't kill the watcher on subsequent rotations
            raise RuntimeError("transient callback error")

    def fake_sleep_c(_dt: float) -> None:
        polls_c["n"] += 1
        if polls_c["n"] == 1:
            save_captured_profile(out_watch, {"app_check_token": jwt_1, "updated_at": 20.0})
        elif polls_c["n"] == 2:
            # Duplicate poll with same (token, updated_at) should NOT re-emit
            pass
        elif polls_c["n"] == 3:
            save_captured_profile(out_watch, {"app_check_token": jwt_2, "updated_at": 30.0})
        elif polls_c["n"] == 4:
            stop_ev.set()

    with (
        patch("pvta_spamlocket.capture.find_mitmdump_binary", return_value="mitmdump.exe"),
        patch("pvta_spamlocket.capture.subprocess.Popen", return_value=fake_proc_c),
        patch("pvta_spamlocket.capture.socket.create_connection", side_effect=_mock_open_tcp_cm),
        patch("pvta_spamlocket.capture.detect_lan_ip", return_value="192.168.1.50"),
        patch("pvta_spamlocket.capture.time.sleep", side_effect=fake_sleep_c),
    ):
        prof_c = cap_c.capture_from_lan_mitm(
            timeout=0.0,
            require_new=True,
            watch=True,
            on_token=on_token_cb,
            stop_event=stop_ev,
        )

    assert emitted_tokens == [jwt_1, jwt_2]
    assert prof_c["app_check_token"] == jwt_2
    fake_proc_c.terminate.assert_called_once()


def test_mitm_addon_does_not_pollute_headers_template_with_firebase_ua_or_client_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "no_ua_pollute.json"
    monkeypatch.setenv("PVTA_CAPTURE_OUT", str(out_file))
    addon = LocketCaptureAddon()

    appcheck_jwt = _make_fake_jwt(1985000000)

    # 1. securetoken.googleapis.com arrives first with FirebaseAuth.iOS UA & iOS/FirebaseSDK version
    st_flow = _make_mitm_flow(
        "POST",
        "https://securetoken.googleapis.com/v1/token?key=AIzaKey",
        headers={
            "User-Agent": "FirebaseAuth.iOS/13.2.0 com.locket.Locket/2.78.0 iPhone/27.3",
            "X-Client-Version": "iOS/FirebaseSDK/13.2.0/FirebaseCore-iOS",
            "X-Firebase-AppCheck": appcheck_jwt,
            "X-Ios-Bundle-Identifier": "com.locket.Locket",
            "X-Firebase-GMPID": "1:641029076083:ios:cc8eb46290d69b234fa606",
        },
        req_body=b"grant_type=refresh_token&refresh_token=r1",
        status_code=200,
        resp_body=b'{"id_token":"id1","refresh_token":"r2","user_id":"u1"}',
    )
    addon.response(st_flow)
    tmpl1 = addon.to_dict()["headers_template"]
    assert tmpl1["X-Firebase-AppCheck"] == appcheck_jwt
    assert tmpl1["X-Ios-Bundle-Identifier"] == "com.locket.Locket"
    assert tmpl1["X-Firebase-GMPID"] == "1:641029076083:ios:cc8eb46290d69b234fa606"
    assert "User-Agent" not in tmpl1
    assert "X-Client-Version" not in tmpl1

    # 2. api.locketcamera.com sets the real Locket User-Agent
    locket_flow = _make_mitm_flow(
        "POST",
        "https://api.locketcamera.com/getLatestMomentV2",
        headers={
            "User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
            "X-Firebase-AppCheck": appcheck_jwt,
        },
        req_body=b"{}",
        status_code=200,
        resp_body=b'{"result":{"status":200}}',
    )
    addon.response(locket_flow)
    tmpl2 = addon.to_dict()["headers_template"]
    assert tmpl2["User-Agent"] == "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8"

    # 3. Subsequent Firebase host request must NOT overwrite Locket User-Agent or set X-Client-Version
    id_flow = _make_mitm_flow(
        "POST",
        "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=AIzaKey",
        headers={
            "User-Agent": "FirebaseAuth.iOS/13.2.0 com.locket.Locket/2.78.0",
            "X-Client-Version": "Android/FirebaseCore/21.0.0",
            "X-Firebase-AppCheck": appcheck_jwt,
        },
        req_body=b"{}",
        status_code=200,
        resp_body=b"{}",
    )
    addon.response(id_flow)
    tmpl3 = addon.to_dict()["headers_template"]
    assert tmpl3["User-Agent"] == "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8"
    assert "X-Client-Version" not in tmpl3
