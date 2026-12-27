"""Comprehensive unit and CLI tests for pvta_spamlocket.__init__, pvta_spamlocket.cli, and PVTA-SpamLocket.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pvta_spamlocket
from pvta_spamlocket.adb_mumu import DeviceInfo, MuMuInstance, PackageInfo
from pvta_spamlocket.cli import (
    _prompt,
    build_parser,
    build_proxy_pool,
    load_runtime_config,
    main,
    parse_credentials_from_txt,
    resolve_login_credentials,
)
from pvta_spamlocket.config import SessionStats, ToolConfig, xColor
from pvta_spamlocket.token_sync import TokenBundle


@pytest.fixture(autouse=True)
def _restore_xcolor_state() -> Any:
    prev = xColor.is_no_color()
    try:
        yield
    finally:
        xColor.set_no_color(prev)


def _write_test_config(tmp_path: Path, **overrides: Any) -> Path:
    cfg_path = tmp_path / "pvta_spamlocket_config.json"
    cfg = ToolConfig(
        token_file=str(tmp_path / "token.json"),
        captured_api_file=str(tmp_path / "captured_api.json"),
        proxy_file=str(tmp_path / "proxy.txt"),
        config_file=str(cfg_path),
        **overrides,
    )
    cfg.save(cfg_path)
    return cfg_path


# ---------------------------------------------------------------------------
# Package exports & PVTA-SpamLocket.py entrypoint checks
# ---------------------------------------------------------------------------


class TestPackageAndEntrypoint:
    def test_pvta_spamlocket_init_exports_public_api(self) -> None:
        expected = (
            "__version__",
            "ToolConfig",
            "SessionStats",
            "xColor",
            "sfprint",
            "AdbMumuClient",
            "discover_mumu_instances",
            "ProxyPool",
            "ProxyEntry",
            "MuMuApiCapturer",
            "TokenBundle",
            "TokenSyncManager",
            "LocketApiClient",
            "LocketRunner",
        )
        for name in expected:
            assert hasattr(pvta_spamlocket, name), f"Missing export {name} in pvta_spamlocket"

    def test_entrypoint_import_and_help_subprocess(self) -> None:
        entrypoint_path = _REPO_ROOT / "PVTA-SpamLocket.py"
        spec = importlib.util.spec_from_file_location("pvta_spamlocket_entrypoint", entrypoint_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert callable(getattr(mod, "main", None))

        proc = subprocess.run(
            [sys.executable, str(entrypoint_path), "--help"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
            check=False,
        )
        assert proc.returncode == 0
        assert "PVTA-SpamLocket.py" in proc.stdout
        assert "--get-token" in proc.stdout
        assert "--auto" in proc.stdout
        assert "--verify-adb" in proc.stdout
        assert "--capture-api" in proc.stdout
        assert "--sync-token" in proc.stdout
        assert "--delete-incoming" in proc.stdout

    def test_get_token_unified_cli_routing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        ios_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxOjY0MTAyOTA3NjA4Mzppb3M6Z2V0dG9rIiwiZXhwIjo5OTk5OTk5OTk5fQ."
            "sig_gettok"
        )

        # 1) Default --get-token routes to iPhone LAN MITM (non-watch)
        seen_lan: list[dict[str, Any]] = []

        def fake_lan(**kwargs: Any) -> dict[str, Any]:
            seen_lan.append(dict(kwargs))
            return {
                "flows": [],
                "endpoints": {},
                "app_check_token": ios_jwt,
                "app_check_expiry": 9_999_999_999.0,
            }

        mock_lan_capturer = MagicMock()
        mock_lan_capturer.capture_from_lan_mitm.side_effect = fake_lan
        with patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_lan_capturer):
            rc_default = main(["--config", str(cfg_path), "--get-token", "--json"])
        assert rc_default == 0
        assert json.loads(capsys.readouterr().out)["action"] == "ios-mitm"
        assert len(seen_lan) == 1
        assert "watch" not in seen_lan[0]

        # 2) --get-token --watch routes to iPhone LAN MITM watch mode
        def fake_lan_watch(**kwargs: Any) -> dict[str, Any]:
            seen_lan.append(dict(kwargs))
            prof = {"app_check_token": ios_jwt, "app_check_expiry": 9_999_999_999.0}
            (tmp_path / "captured_api.json").write_text(json.dumps(prof), encoding="utf-8")
            kwargs["on_token"](prof)
            raise KeyboardInterrupt

        mock_lan_capturer.capture_from_lan_mitm.side_effect = fake_lan_watch
        with patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_lan_capturer):
            rc_watch = main(["--config", str(cfg_path), "--get-token", "--watch", "--json"])
        assert rc_watch == 0
        watch_out = json.loads(capsys.readouterr().out)
        assert watch_out["action"] == "ios-mitm"
        assert watch_out["watch"] is True
        assert seen_lan[1]["watch"] is True

        # 3) --get-token --manual-token / --token-url / --from-captured routes to sync-token
        rc_man = main(["--config", str(cfg_path), "--get-token", "--manual-token", ios_jwt, "--json"])
        assert rc_man == 0
        man_out = json.loads(capsys.readouterr().out)
        assert man_out["action"] == "sync-token"
        assert man_out["source"] == "manual"

        mock_resp = MagicMock(status_code=200, ok=True, text=ios_jwt)
        mock_resp.json.return_value = {"token": ios_jwt}
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=mock_resp):
            rc_url = main(
                [
                    "--config",
                    str(cfg_path),
                    "--get-token",
                    "--token-url",
                    "https://tokens.example.com/appcheck",
                    "--json",
                ]
            )
        assert rc_url == 0
        assert json.loads(capsys.readouterr().out)["source"] == "token_url"

        cap_in = tmp_path / "custom_captured.json"
        cap_in.write_text(
            json.dumps({"app_check_token": ios_jwt, "app_check_expiry": 9_999_999_999.0}),
            encoding="utf-8",
        )
        rc_file = main(
            ["--config", str(cfg_path), "--get-token", "--from-captured", str(cap_in), "--json"]
        )
        assert rc_file == 0
        assert json.loads(capsys.readouterr().out)["source"] == "captured_api"

        # 4) --get-token --capture-mode mitm --serial ... routes to MuMu capture
        def fake_mumu(**kwargs: Any) -> dict[str, Any]:
            prof = {"app_check_token": ios_jwt, "app_check_expiry": 9_999_999_999.0, "endpoints": {}}
            Path(kwargs["output_path"]).write_text(json.dumps(prof), encoding="utf-8")
            return prof

        mock_mumu_cap = MagicMock()
        mock_mumu_cap.capture_from_mumu.side_effect = fake_mumu
        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_mumu_cap) as cap_cls,
        ):
            rc_mumu = main(
                [
                    "--config",
                    str(cfg_path),
                    "--get-token",
                    "--capture-mode",
                    "mitm",
                    "--serial",
                    "127.0.0.1:16384",
                    "--json",
                ]
            )
        assert rc_mumu == 0
        assert cap_cls.call_args.kwargs["mode"] == "mitm"
        assert json.loads(capsys.readouterr().out)["action"] == "capture-api"


# ---------------------------------------------------------------------------
# Headless CLI flags & --json output
# ---------------------------------------------------------------------------


class TestHeadlessCliFlags:
    def test_verify_adb_json_and_text(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        cfg_path = _write_test_config(tmp_path)

        mock_adb = MagicMock()
        mock_adb.ensure_connected.return_value = "127.0.0.1:16384"
        mock_adb.device_info.return_value = DeviceInfo(
            serial="127.0.0.1:16384",
            android_version="15",
            sdk_int=35,
            abis=["x86_64", "arm64-v8a"],
            model="SM-G9980",
            is_rooted=True,
            root_method="mumumanager",
            uid=2000,
        )
        mock_adb.get_package_info.return_value = PackageInfo(
            package="com.locket.Locket",
            installed=True,
            version_name="2.6.2",
            version_code=688,
            primary_cpu_abi="x86_64",
            pid=4321,
        )
        mock_inst = MuMuInstance(
            index=0,
            name="Android Device",
            adb_host="127.0.0.1",
            adb_port=16384,
            is_android_started=True,
            player_state="start_finished",
        )

        with (
            patch("pvta_spamlocket.cli.discover_mumu_instances", return_value=[mock_inst]),
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=mock_adb),
        ):
            rc = main(["--config", str(cfg_path), "--verify-adb", "--json"])

        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["action"] == "verify-adb"
        assert out["serial"] == "127.0.0.1:16384"
        assert out["device"]["android_version"] == "15"
        assert out["package"]["version_name"] == "2.6.2"

        # Text mode with --no-color
        with (
            patch("pvta_spamlocket.cli.discover_mumu_instances", return_value=[mock_inst]),
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=mock_adb),
        ):
            rc_text = main(["--config", str(cfg_path), "--verify-adb", "--no-color"])
        assert rc_text == 0
        text_out = capsys.readouterr().out
        assert "127.0.0.1:16384" in text_out
        assert "v2.6.2" in text_out

    def test_capture_api_syncs_token_and_outputs_json(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        captured_file = tmp_path / "captured_api.json"

        def fake_capture_from_mumu(**kwargs: Any) -> dict[str, Any]:
            profile = {
                "flows": [{"method": "POST", "url": "https://api.locketcamera.com/createAccountWithEmailPassword"}],
                "endpoints": {
                    "createAccountWithEmailPassword": {
                        "method": "POST",
                        "url": "https://api.locketcamera.com/createAccountWithEmailPassword",
                    }
                },
                "headers_template": {
                    "User-Agent": "com.locket.Locket/2.6.2 (Android 15)",
                    "X-Firebase-AppCheck": "eyJCapturedAppCheckToken_1234567890abcdef",
                },
                "app_check_token": "eyJCapturedAppCheckToken_1234567890abcdef",
                "app_check_expiry": 9_999_999_999.0,
            }
            Path(kwargs["output_path"]).write_text(json.dumps(profile), encoding="utf-8")
            return profile

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture_from_mumu

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer) as capturer_cls,
        ):
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--capture-api",
                    "--capture-mode",
                    "mitm",
                    "--no-drive-ui",
                    "--capture-timeout",
                    "12",
                    "--capture-email",
                    "probe@locket.local",
                    "--json",
                ]
            )

        assert rc == 0
        capturer_cls.assert_called_once()
        assert capturer_cls.call_args.kwargs["mode"] == "mitm"
        assert capturer_cls.call_args.kwargs["drive_ui"] is False
        assert mock_capturer.capture_from_mumu.call_args.kwargs["timeout"] == 12.0
        assert mock_capturer.capture_from_mumu.call_args.kwargs["drive_ui"] is False
        assert mock_capturer.capture_from_mumu.call_args.kwargs["email"] == "probe@locket.local"
        assert captured_file.is_file()
        assert (tmp_path / "token.json").is_file()

        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["action"] == "capture-api"
        assert out["token_synced"] is True
        assert out["endpoints"] == ["createAccountWithEmailPassword"]

    def test_sync_token_manual_and_force_capture_callback(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)

        rc1 = main(
            [
                "--config",
                str(cfg_path),
                "--sync-token",
                "--manual-token",
                "manual_appcheck_token_ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "--json",
            ]
        )
        assert rc1 == 0
        out1 = json.loads(capsys.readouterr().out)
        assert out1["ok"] is True
        assert out1["source"] == "manual"
        assert out1["masked_token"].startswith("manual_app")

        # Now test --sync-token --force-capture invokes MuMuApiCapturer.capture_from_mumu + sync_from_captured_profile
        def fake_capture(**kwargs: Any) -> dict[str, Any]:
            prof = {
                "app_check_token": "mumu_recaptured_token_9876543210_abcdefgh",
                "app_check_expiry": 9_999_999_999.0,
                "created_at": 9_999_998_000.0,
            }
            Path(kwargs["output_path"]).write_text(json.dumps(prof), encoding="utf-8")
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
        ):
            rc2 = main(["--config", str(cfg_path), "--sync-token", "--force-capture", "--json"])

        assert rc2 == 0
        mock_capturer.capture_from_mumu.assert_called_once()
        out2 = json.loads(capsys.readouterr().out)
        assert out2["ok"] is True
        assert out2["source"] == "captured_api"
        assert out2["masked_token"].startswith("mumu_recap")

    def test_auto_mode_runs_with_less_than_200_proxies_and_json_report(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        proxy_path = tmp_path / "proxy.txt"
        proxy_path.write_text("127.0.0.1:8080\n127.0.0.2:8081\n", encoding="utf-8")
        cfg_path = _write_test_config(tmp_path)
        captured_file = tmp_path / "captured_api.json"

        captured_calls = 0

        def fake_capture(**kwargs: Any) -> dict[str, Any]:
            nonlocal captured_calls
            captured_calls += 1
            prof = {
                "app_check_token": "auto_captured_appcheck_token_xyz123456789",
                "app_check_expiry": 9_999_999_999.0,
                "headers_template": {"User-Agent": "Locket/2.6.2"},
            }
            Path(kwargs.get("output_path") or captured_file).write_text(
                json.dumps(prof), encoding="utf-8"
            )
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture

        def fake_run_friend_requests(
            self: Any,
            target: str,
            *,
            max_accounts: int | None = None,
            max_requests: int | None = None,
            duration_seconds: float | None = None,
        ) -> SessionStats:
            assert target == "@friend_user"
            assert max_accounts == 2
            assert max_requests == 5
            assert duration_seconds == 30.0
            self.stats.record_account_created(2)
            self.stats.record_request_success(5)
            return self.stats

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", new=fake_run_friend_requests),
        ):
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--auto",
                    "--target",
                    "@friend_user",
                    "--threads",
                    "4",
                    "--max-accounts",
                    "2",
                    "--max-requests",
                    "5",
                    "--duration",
                    "30",
                    "--display-name",
                    "Tester",
                    "--no-emoji",
                    "--direct",
                    "--json",
                ]
            )

        assert rc == 0
        assert captured_calls == 1
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["action"] == "auto"
        assert out["proxy_stats"]["total"] == 2
        assert out["proxy_stats"]["direct_mode"] is True
        assert out["stats"]["accounts_created"] == 2
        assert out["stats"]["requests_succeeded"] == 5

    def test_auto_missing_target_returns_error(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        rc = main(["--config", str(cfg_path), "--auto", "--json"])
        assert rc == 2
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is False
        assert "--target" in out["error"]

    def test_delete_incoming_headless_json(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)

        with patch("pvta_spamlocket.cli.LocketRunner.run_delete_incoming", return_value=7) as mock_del:
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--delete-incoming",
                    "--email",
                    "me@example.com",
                    "--password",
                    "secret123",
                    "--limit",
                    "10",
                    "--threads",
                    "3",
                    "--no-proxy",
                    "--json",
                ]
            )

        assert rc == 0
        mock_del.assert_called_once_with(
            "me@example.com",
            "secret123",
            limit=10,
            num_threads=3,
        )
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["action"] == "delete-incoming"
        assert out["deleted"] == 7

    def test_delete_incoming_accepts_login_account_and_preloads_token(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
                    "expiry": 9_999_999_999.0,
                    "created_at": 1_750_000_000.0,
                }
            ),
            encoding="utf-8",
        )

        captured_bundle_tok: dict[str, str] = {}

        def fake_delete(self: Any, email: str, password: str, *, limit: int | None = None, num_threads: int | None = None) -> int:
            assert email == "me@example.com"
            assert password == "secret123"
            captured_bundle_tok["tok"] = self.token_sync.get_app_check_token(force_refresh=False)
            return 2

        with patch("pvta_spamlocket.cli.LocketRunner.run_delete_incoming", new=fake_delete):
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--delete-incoming",
                    "--login-account",
                    "me@example.com:secret123",
                    "--no-proxy",
                    "--json",
                ]
            )
        assert rc == 0
        assert captured_bundle_tok["tok"] == "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln"
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["deleted"] == 2

        # Malformed --login-account fails cleanly with exit 2
        rc_bad = main(
            [
                "--config",
                str(cfg_path),
                "--delete-incoming",
                "--login-account",
                "badformat",
                "--json",
            ]
        )
        assert rc_bad == 2
        assert json.loads(capsys.readouterr().out)["ok"] is False

        # --login-email + --login-password also supported
        with patch("pvta_spamlocket.cli.LocketRunner.run_delete_incoming", return_value=1) as mock_del2:
            rc_pair = main(
                [
                    "--config",
                    str(cfg_path),
                    "--delete-incoming",
                    "--login-email",
                    "pair@example.com",
                    "--login-password",
                    "pw!",
                    "--no-proxy",
                    "--json",
                ]
            )
        assert rc_pair == 0
        mock_del2.assert_called_once_with("pair@example.com", "pw!", limit=None, num_threads=None)
        capsys.readouterr()


# ---------------------------------------------------------------------------
# Interactive menu & KeyboardInterrupt handling
# ---------------------------------------------------------------------------


class TestInteractiveMenu:
    def test_interactive_menu_routes_3_modes_rejects_04_to_07_and_exits(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)

        # Scripted inputs: invalid/removed options (99, 04..07), 01->0 back, 01->3 MuMu capture, 02 spam, 03 delete, 00 exit
        answers = iter(
            [
                "99",            # invalid choice
                "04",            # removed option -> invalid
                "05",            # removed option -> invalid
                "06",            # removed option -> invalid
                "07",            # removed option -> invalid
                "01",            # Tự Lấy Token
                "0",             # Quay lại main menu
                "01",            # Tự Lấy Token
                "3",             # [3] Tự kết nối MuMuPlayer & bắt API/Token
                "02",            # Spam Kết Bạn
                "@target_user",  # target
                "CustomTool",    # display name
                "n",             # emoji off
                "3",             # threads
                "1",             # max accounts
                "",              # proxy.txt default (Enter)
                "03",            # Hủy Kết Bạn
                "me@example.com",
                "pw123",
                "5",             # limit
                "00",            # exit
            ]
        )

        def fake_capture(**kwargs: Any) -> dict[str, Any]:
            prof = {
                "app_check_token": "interactive_captured_token_1234567890abcd",
                "app_check_expiry": 9_999_999_999.0,
                "endpoints": {"verifyPassword": {"method": "POST", "url": "https://www.googleapis.com/..."}},
            }
            Path(kwargs["output_path"]).write_text(json.dumps(prof), encoding="utf-8")
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture

        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", return_value=SessionStats()) as mock_fr,
            patch("pvta_spamlocket.cli.LocketRunner.run_delete_incoming", return_value=3) as mock_del,
        ):
            rc = main(["--config", str(cfg_path), "--no-color"])

        assert rc == 0
        mock_capturer.capture_from_mumu.assert_called_once()
        mock_fr.assert_called_once()
        assert mock_fr.call_args.args[0] == "@target_user"
        assert mock_fr.call_args.kwargs["max_accounts"] == 1
        mock_del.assert_called_once_with("me@example.com", "pw123", limit=5, num_threads=None)
        output = capsys.readouterr().out
        assert "PVTA SPAMLOCKET v2.0.0" in output
        assert "Tự Lấy Token • Spam Kết Bạn • Hủy Kết Bạn" in output
        assert "[01] Tự Lấy Token" in output
        assert "[02] Spam Kết Bạn" in output
        assert "[03] Hủy Kết Bạn" in output
        assert "[00] Thoát Tool" in output
        for removed in ("[04]", "[05]", "[06]", "[07]"):
            assert removed not in output
        for rejected in ("'99'", "'04'", "'05'", "'06'", "'07'"):
            assert f"Lựa chọn không hợp lệ: {rejected}" in output
        assert "Đã thoát PVTA spamlocket." in output

    def test_interactive_menu_option_01_suboptions_url_manual_and_invalid(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        url_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJvcHQwMV91cmwiLCJleHAiOjk5OTk5OTk5OTl9."
            "sig_url"
        )
        manual_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJvcHQwMV9tYW4iLCJleHAiOjk5OTk5OTk5OTl9."
            "sig_man"
        )
        mock_resp = MagicMock(status_code=200, ok=True, text=url_jwt)
        mock_resp.json.return_value = {"token": url_jwt}

        answers = iter(
            [
                "01",
                "4",
                "https://tokens.example.com/appcheck",
                "01",
                "4",
                manual_jwt,
                "01",
                "9",  # invalid sub-option inside [01]
                "00",
            ]
        )

        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.token_sync.requests.get", return_value=mock_resp) as mock_get,
        ):
            rc = main(["--config", str(cfg_path), "--no-color"])

        assert rc == 0
        mock_get.assert_called_once()
        saved = json.loads((tmp_path / "token.json").read_text(encoding="utf-8"))
        assert saved["app_check_token"] == manual_jwt
        assert saved["source"] == "manual"
        out = capsys.readouterr().out
        assert "Token AppCheck đã lưu (token_url)" in out
        assert "Token AppCheck đã lưu (manual)" in out
        assert "Lựa chọn không hợp lệ: '9'" in out

    def test_keyboard_interrupt_returns_130_cleanly(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            rc = main(["--config", str(cfg_path), "--no-color"])
        assert rc == 130
        assert "Đã dừng" in capsys.readouterr().out

    def test_corrupt_config_and_invalid_env_return_clean_error(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        corrupt_cfg = tmp_path / "corrupt.json"
        corrupt_cfg.write_text("{not valid json", encoding="utf-8")

        rc_json = main(["--config", str(corrupt_cfg), "--json"])
        assert rc_json == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert err_payload["error_type"] == "ValueError"

        valid_cfg = _write_test_config(tmp_path)
        monkeypatch.setenv("PVTA_NUM_THREADS", "not_an_int")
        rc_env = main(["--config", str(valid_cfg), "--verify-adb"])
        assert rc_env == 1
        assert "Invalid integer value" in capsys.readouterr().out

    def test_xcolor_class_state_preserved_after_json_and_no_color(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        xColor.set_no_color(False)
        before_yellow = xColor.YELLOW
        assert before_yellow.startswith("\033[38;2;")

        cfg_path = _write_test_config(tmp_path)
        rc = main(["--config", str(cfg_path), "--auto", "--json"])
        assert rc == 2
        capsys.readouterr()

        assert xColor.is_no_color() is False
        assert xColor.YELLOW == before_yellow

    def test_prompt_handles_eof_and_auto_forwards_capture_email(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("builtins.input", side_effect=EOFError):
            assert _prompt("Label", default="fallback", no_color=True) == "fallback"
            assert _prompt("Label", no_color=True) == ""

        # Sub-prompt EOF inside interactive menu exits cleanly with code 0 (no infinite loop)
        cfg_path = _write_test_config(tmp_path)
        answers = iter(["01"])  # choose option 01, then subsequent _prompt hits EOFError
        with patch("builtins.input", side_effect=lambda *_: next(answers, None) or (_ for _ in ()).throw(EOFError())):
            rc_menu = main(["--config", str(cfg_path), "--no-color"])
        assert rc_menu == 0

        # --auto forwards --capture-email and --no-drive-ui into MuMuApiCapturer.capture_from_mumu
        captured_file = tmp_path / "captured_api.json"
        seen_kwargs: dict[str, Any] = {}

        def fake_capture(**kwargs: Any) -> dict[str, Any]:
            seen_kwargs.update(kwargs)
            prof = {
                "app_check_token": "email_forwarded_token_1234567890",
                "app_check_expiry": 9_999_999_999.0,
            }
            Path(kwargs.get("output_path") or captured_file).write_text(
                json.dumps(prof), encoding="utf-8"
            )
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", return_value=SessionStats()),
        ):
            rc_auto = main(
                [
                    "--config",
                    str(cfg_path),
                    "--auto",
                    "--target",
                    "target_uid_1234567890123456",
                    "--no-drive-ui",
                    "--capture-email",
                    "auto.probe@locket.local",
                    "--no-proxy",
                    "--json",
                ]
            )
        assert rc_auto == 0
        assert seen_kwargs["drive_ui"] is False
        assert seen_kwargs["email"] == "auto.probe@locket.local"
        capsys.readouterr()

    def test_error_appcheck_token_flags_json_and_warns_in_cli_and_menu(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        err_tok = "eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ=="

        # 1) --sync-token --manual-token with error token emits app_check_is_error=True in JSON & warning in text
        rc_json = main(
            ["--config", str(cfg_path), "--sync-token", "--manual-token", err_tok, "--json"]
        )
        assert rc_json == 0
        out_json = json.loads(capsys.readouterr().out)
        assert out_json["app_check_is_error"] is True

        rc_text = main(["--config", str(cfg_path), "--sync-token", "--no-color"])
        assert rc_text == 0
        out_text = capsys.readouterr().out
        assert "fallback error từ Play Integrity" in out_text
        assert "--manual-token" in out_text

        # 2) --capture-api & menu [01]->[3] / [01]->[4] also surface app_check_is_error and warning
        def fake_err_capture(**kwargs: Any) -> dict[str, Any]:
            prof = {
                "app_check_token": err_tok,
                "app_check_expiry": 0.0,
                "app_check_is_error": True,
                "endpoints": {"validateEmailAddress": {"method": "POST", "url": "https://api.locketcamera.com/validateEmailAddress"}},
            }
            Path(kwargs.get("output_path") or (tmp_path / "captured_api.json")).write_text(
                json.dumps(prof), encoding="utf-8"
            )
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_err_capture

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
        ):
            rc_cap_json = main(["--config", str(cfg_path), "--capture-api", "--json"])
        assert rc_cap_json == 0
        cap_json = json.loads(capsys.readouterr().out)
        assert cap_json["app_check_is_error"] is True

        answers = iter(["01", "3", "01", "4", err_tok, "00"])
        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
        ):
            rc_menu = main(["--config", str(cfg_path), "--no-color"])
        assert rc_menu == 0
        menu_out = capsys.readouterr().out
        assert menu_out.count("fallback error từ Play Integrity") >= 2

    def test_parse_credentials_from_txt_and_resolve_login_flags(self, tmp_path: Path) -> None:
        txt_file = tmp_path / "txt.txt"
        txt_file.write_text(
            "# comment\ndemo@example.com:DemoPass123 acc đây tự login vào mà lấy token\n",
            encoding="utf-8",
        )
        assert parse_credentials_from_txt(txt_file) == ("demo@example.com", "DemoPass123")
        assert parse_credentials_from_txt(tmp_path / "missing.txt") is None

        prose_only = tmp_path / "prose.txt"
        prose_only.write_text("just some instructions without credentials\n", encoding="utf-8")
        assert parse_credentials_from_txt(prose_only) is None

        parser = build_parser()
        # Fallback to txt.txt when no CLI login flags passed
        args_txt = parser.parse_args(["--config", str(tmp_path / "pvta_spamlocket_config.json")])
        assert resolve_login_credentials(args_txt) == ("demo@example.com", "DemoPass123")

        # --login-account overrides txt.txt
        args_acct = parser.parse_args(
            ["--config", str(tmp_path / "pvta_spamlocket_config.json"), "--login-account", "u@ex.com:Pass:123"]
        )
        assert resolve_login_credentials(args_acct) == ("u@ex.com", "Pass:123")

        # --login-email + --login-password overrides --login-account
        args_pair = parser.parse_args(
            ["--login-email", "a@b.com", "--login-password", "P@ss!"]
        )
        assert resolve_login_credentials(args_pair) == ("a@b.com", "P@ss!")

        # Invalid --login-account or unpaired --login-email raises ValueError
        with pytest.raises(ValueError, match="Invalid --login-account"):
            resolve_login_credentials(parser.parse_args(["--login-account", "badformat"]))
        with pytest.raises(ValueError, match="--login-password"):
            resolve_login_credentials(parser.parse_args(["--login-email", "a@b.com"]))

    def test_capture_api_and_sync_token_login_flow_and_firebase_fallback(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        (tmp_path / "txt.txt").write_text(
            "demo@example.com:Pass123! auto login\n",
            encoding="utf-8",
        )

        # Capture returns AppCheck token without id_token -> triggers login_with_credentials fallback
        def fake_capture(**kwargs: Any) -> dict[str, Any]:
            prof = {
                "app_check_token": "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
                "app_check_expiry": 9_999_999_999.0,
                "firebase_api_key": "AIzaSyTestKey",
                "endpoints": {"validateEmailAddress": {"method": "POST", "url": "https://api.locketcamera.com/validateEmailAddress"}},
            }
            Path(kwargs.get("output_path") or (tmp_path / "captured_api.json")).write_text(
                json.dumps(prof), encoding="utf-8"
            )
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_mumu.side_effect = fake_capture

        fallback_bundle = TokenBundle(
            app_check_token="eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
            expiry=9_999_999_999.0,
            created_at=1_750_000_000.0,
            source="captured_api",
            firebase_api_key="AIzaSyTestKey",
            id_token="fallback_id_tok",
            refresh_token="fallback_rt_tok",
            local_id="uid_fallback_1",
        )

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", return_value=MagicMock()),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer) as capturer_cls,
            patch("pvta_spamlocket.cli.TokenSyncManager.login_with_credentials", return_value=fallback_bundle) as mock_login,
        ):
            rc_cap = main(["--config", str(cfg_path), "--capture-api", "--json"])

        assert rc_cap == 0
        assert capturer_cls.call_args.kwargs["login_email"] == "demo@example.com"
        assert capturer_cls.call_args.kwargs["login_password"] == "Pass123!"
        assert capturer_cls.call_args.kwargs["flow_mode"] == "login"
        assert mock_capturer.capture_from_mumu.call_args.kwargs["login_email"] == "demo@example.com"
        mock_login.assert_called_once()
        assert mock_login.call_args.args == ("demo@example.com", "Pass123!")
        cap_out = json.loads(capsys.readouterr().out)
        assert cap_out["has_id_token"] is True
        assert cap_out["local_id"] == "uid_fallback_1"

        # --sync-token with explicit --login-account populates has_id_token via fallback when token lacks id_token
        with patch("pvta_spamlocket.cli.TokenSyncManager.login_with_credentials", return_value=fallback_bundle) as mock_sync_login:
            rc_sync = main(
                [
                    "--config",
                    str(cfg_path),
                    "--sync-token",
                    "--login-account",
                    "other@example.com:OtherPw!",
                    "--json",
                ]
            )
        assert rc_sync == 0
        mock_sync_login.assert_called_once()
        assert mock_sync_login.call_args.args == ("other@example.com", "OtherPw!")
        sync_out = json.loads(capsys.readouterr().out)
        assert sync_out["has_id_token"] is True
        assert sync_out["local_id"] == "uid_fallback_1"

        # When token.json already has Bearer id_token WITHOUT refresh_token, --sync-token still populates refresh_token
        bearer_only = TokenBundle(
            app_check_token="eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
            expiry=9_999_999_999.0,
            created_at=1_750_000_000.0,
            source="captured_api",
            firebase_api_key="AIzaSyTestKey",
            id_token="bearer_only_id_tok",
            refresh_token="",
            local_id="uid_bearer_only",
        )
        from pvta_spamlocket.token_sync import TokenSyncManager

        TokenSyncManager(token_file=tmp_path / "token.json").save(bearer_only)
        with patch("pvta_spamlocket.cli.TokenSyncManager.login_with_credentials", return_value=fallback_bundle) as mock_rt_fill:
            rc_sync2 = main(["--config", str(cfg_path), "--sync-token", "--json"])
        assert rc_sync2 == 0
        mock_rt_fill.assert_called_once()
        capsys.readouterr()

    def test_ios_mitm_and_sync_from_captured_and_menu_06(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        ios_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxOjY0MTAyOTA3NjA4Mzppb3M6Y2M4ZWI0NjI5MGQ2OWIyMzRmYTYwNiJ9.c2ln"

        # 1) --sync-token --from-captured <path> imports an existing captured_api_ios.json directly into token.json
        ios_capture_path = tmp_path / "captured_api_ios.json"
        ios_capture_path.write_text(
            json.dumps(
                {
                    "app_check_token": ios_jwt,
                    "app_check_expiry": 9_999_999_999.0,
                    "firebase_api_key": "AIzaSyCQngaaXQIfJaH0aS2l7REgIjD7nL431So",
                    "firebase_gmpid": "1:641029076083:ios:cc8eb46290d69b234fa606",
                    "headers_template": {
                        "User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
                        "X-Firebase-AppCheck": ios_jwt,
                    },
                }
            ),
            encoding="utf-8",
        )
        rc_imp = main(
            [
                "--config",
                str(cfg_path),
                "--sync-token",
                "--from-captured",
                str(ios_capture_path),
                "--json",
            ]
        )
        assert rc_imp == 0
        imp_out = json.loads(capsys.readouterr().out)
        assert imp_out["ok"] is True
        assert imp_out["source"] == "captured_api"
        assert imp_out["app_check_is_error"] is False
        assert (tmp_path / "token.json").is_file()

        # Missing --from-captured file exits cleanly with code 1
        rc_missing = main(
            [
                "--config",
                str(cfg_path),
                "--sync-token",
                "--from-captured",
                str(tmp_path / "nope.json"),
                "--json",
            ]
        )
        assert rc_missing == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

        # 2) --ios-mitm --lan-port 8899 --json runs LAN MITM capture, calls on_ready, and syncs token.json
        def fake_lan_mitm(**kwargs: Any) -> dict[str, Any]:
            assert kwargs["listen_host"] == "0.0.0.0"
            assert kwargs["listen_port"] == 8899
            assert kwargs["timeout"] == 180.0
            assert kwargs["require_non_error_token"] is True
            on_ready = kwargs.get("on_ready")
            if callable(on_ready):
                on_ready("192.168.1.42", 8899)
            prof = {
                "flows": [{"method": "POST", "url": "https://api.locketcamera.com/sendFriendRequest"}],
                "endpoints": {"sendFriendRequest": {"method": "POST", "url": "https://api.locketcamera.com/sendFriendRequest"}},
                "headers_template": {
                    "User-Agent": "com.locket.Locket/2.78.0 iPhone/27.3 hw/iPhone14_8",
                    "X-Firebase-AppCheck": ios_jwt,
                },
                "app_check_token": ios_jwt,
                "app_check_expiry": 9_999_999_999.0,
            }
            (tmp_path / "captured_api.json").write_text(json.dumps(prof), encoding="utf-8")
            return prof

        mock_capturer = MagicMock()
        mock_capturer.capture_from_lan_mitm.side_effect = fake_lan_mitm

        with patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer):
            rc_ios = main(["--config", str(cfg_path), "--ios-mitm", "--lan-port", "8899", "--json"])
        assert rc_ios == 0
        ios_out = json.loads(capsys.readouterr().out)
        assert ios_out["ok"] is True
        assert ios_out["action"] == "ios-mitm"
        assert ios_out["lan_ip"] == "192.168.1.42"
        assert ios_out["lan_port"] == 8899
        assert ios_out["token_synced"] is True
        assert ios_out["app_check_is_error"] is False

        # 3) Interactive menu option [01] -> [1] prints Wi-Fi Proxy setup instructions & exits cleanly
        answers = iter(["01", "1", "8899", "60", "00"])
        seen_menu_kwargs: dict[str, Any] = {}

        def fake_lan_menu(**kwargs: Any) -> dict[str, Any]:
            seen_menu_kwargs.update(kwargs)
            if callable(kwargs.get("on_ready")):
                kwargs["on_ready"]("192.168.1.42", kwargs["listen_port"])
            return {"flows": [], "endpoints": {}, "app_check_token": ios_jwt, "app_check_expiry": 9_999_999_999.0}

        mock_capturer.capture_from_lan_mitm.side_effect = fake_lan_menu
        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
        ):
            rc_menu = main(["--config", str(cfg_path), "--no-color"])
        assert rc_menu == 0
        assert seen_menu_kwargs["listen_port"] == 8899
        assert seen_menu_kwargs["timeout"] == 60.0
        assert "watch" not in seen_menu_kwargs
        menu_out = capsys.readouterr().out
        assert "192.168.1.42:8899" in menu_out
        assert "http://mitm.it" in menu_out


class TestExplicitProxyFlags:
    def test_explicit_rotating_strict_proxy_flags_and_friend_requests(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        proxy_file = tmp_path / "proxy.txt"
        proxy_file.write_text("9.9.9.9:9999\n", encoding="utf-8")
        cfg_path = _write_test_config(tmp_path, allow_direct_fallback=True)
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "explicit_proxy_appcheck_token_1234567890",
                    "expiry": 9_999_999_999.0,
                    "source": "cache",
                }
            ),
            encoding="utf-8",
        )

        observed_pools: list[Any] = []

        def fake_run_friend_requests(
            self: Any,
            target: str,
            *,
            max_accounts: int | None = None,
            max_requests: int | None = None,
            duration_seconds: float | None = None,
        ) -> SessionStats:
            observed_pools.append(self.proxy_pool)
            self.stats.record_request_success(1)
            return self.stats

        proxy_spec = "rotating.example.com:6969:proxyuser:proxypass"
        with patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", new=fake_run_friend_requests):
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--target",
                    "@target_user",
                    "--proxy",
                    proxy_spec,
                    "--rotating-proxy",
                    "--strict-proxy",
                    "--json",
                ]
            )

        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["proxy_stats"]["total"] == 1
        assert out["proxy_stats"]["alive"] == 1
        assert out["proxy_stats"]["direct_mode"] is False

        assert len(observed_pools) == 1
        pool = observed_pools[0]
        assert pool.has_rotating() is True
        assert len(pool._entries) == 1
        entry = pool._entries[0]
        assert entry.host == "rotating.example.com"
        assert entry.port == 6969
        assert entry.username == "proxyuser"
        assert entry.password == "proxypass"
        assert entry.rotating is True
        assert entry.max_concurrent >= 50
        # Must not alter proxy.txt on disk
        assert proxy_file.read_text(encoding="utf-8") == "9.9.9.9:9999\n"

    def test_proxy_cli_direct_fallback_precedence_and_delete_incoming(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        proxy_file = tmp_path / "proxy.txt"
        proxy_file.write_text("8.8.8.8:8080\n", encoding="utf-8")
        cfg_path = _write_test_config(tmp_path, allow_direct_fallback=True)
        parser = build_parser()

        # --proxy alone disables direct fallback automatically
        args_proxy_only = parser.parse_args(
            ["--config", str(cfg_path), "--proxy", "rotating.example.com:6969:proxyuser:proxypass"]
        )
        cfg_proxy_only = load_runtime_config(args_proxy_only)
        assert cfg_proxy_only.allow_direct_fallback is False

        # --proxy + --direct re-enables direct fallback unless --strict-proxy is set
        args_proxy_direct = parser.parse_args(
            ["--config", str(cfg_path), "--proxy", "rotating.example.com:6969:proxyuser:proxypass", "--direct"]
        )
        cfg_proxy_direct = load_runtime_config(args_proxy_direct)
        assert cfg_proxy_direct.allow_direct_fallback is True

        # --strict-proxy overrides even when loading proxy.txt
        args_strict_file = parser.parse_args(["--config", str(cfg_path), "--strict-proxy"])
        cfg_strict_file = load_runtime_config(args_strict_file)
        assert cfg_strict_file.allow_direct_fallback is False
        pool_file = build_proxy_pool(
            cfg_strict_file,
            cli_proxies=args_strict_file.proxy,
            rotating=True,
        )
        assert pool_file.stats()["direct_mode"] is False
        assert pool_file.stats()["total"] == 1
        assert pool_file.has_rotating() is True

        # Wire --proxy --rotating-proxy --strict-proxy into --delete-incoming as well
        observed_del_pools: list[Any] = []

        def fake_delete_incoming(
            self: Any,
            email: str,
            password: str,
            *,
            limit: int | None = None,
            num_threads: int | None = None,
        ) -> int:
            observed_del_pools.append(self.proxy_pool)
            return 2

        with patch("pvta_spamlocket.cli.LocketRunner.run_delete_incoming", new=fake_delete_incoming):
            rc_del = main(
                [
                    "--config",
                    str(cfg_path),
                    "--delete-incoming",
                    "--email",
                    "me@example.com",
                    "--password",
                    "pw123",
                    "--proxy",
                    "rotating.example.com:6969:proxyuser:proxypass",
                    "--rotating-proxy",
                    "--strict-proxy",
                    "--json",
                ]
            )
        assert rc_del == 0
        assert json.loads(capsys.readouterr().out)["deleted"] == 2
        assert len(observed_del_pools) == 1
        assert observed_del_pools[0].stats()["direct_mode"] is False
        assert observed_del_pools[0].has_rotating() is True

    def test_build_proxy_pool_backward_compat_without_rotating_kwarg(
        self, tmp_path: Path
    ) -> None:
        cfg_path = _write_test_config(tmp_path, allow_direct_fallback=False)
        cfg = ToolConfig.load(cfg_path)

        class LegacyPool:
            def __init__(self, allow_direct: bool = False) -> None:
                self.allow_direct = allow_direct
                self._entries: list[Any] = []

            def add_proxies(self, items: Any) -> int:
                for item in items:
                    e = type("E", (), {"raw": item, "rotating": False})()
                    self._entries.append(e)
                return len(self._entries)

            def load_from_file(self, path: Any) -> int:
                return 0

        with patch("pvta_spamlocket.cli.ProxyPool", LegacyPool):
            pool = build_proxy_pool(
                cfg,
                cli_proxies=["rotating.example.com:6969:proxyuser:proxypass"],
                rotating=True,
            )
        assert isinstance(pool, LegacyPool)
        assert pool.allow_direct is False
        assert len(pool._entries) == 1
        assert pool._entries[0].rotating is True

    def test_interactive_menu_option_02_custom_rotating_strict_proxy(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        proxy_file = tmp_path / "proxy.txt"
        proxy_file.write_text("9.9.9.9:9999\n", encoding="utf-8")
        cfg_path = _write_test_config(tmp_path, allow_direct_fallback=True)
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "interactive_opt02_proxy_token_1234567890",
                    "expiry": 9_999_999_999.0,
                    "source": "cache",
                }
            ),
            encoding="utf-8",
        )

        answers = iter(
            [
                "02",
                "@target_user",
                "",      # default display name
                "n",     # emoji off
                "10",    # threads
                "2",     # max accounts
                "rotating.example.com:6969:proxyuser:proxypass",
                "y",     # strict proxy (disable real IP fallback)
                "y",     # rotating proxy
                "00",    # exit
            ]
        )
        observed_pools: list[Any] = []

        def fake_run_fr(
            self: Any,
            target: str,
            *,
            max_accounts: int | None = None,
            max_requests: int | None = None,
            duration_seconds: float | None = None,
        ) -> SessionStats:
            observed_pools.append(self.proxy_pool)
            return self.stats

        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", new=fake_run_fr),
        ):
            rc = main(["--config", str(cfg_path), "--no-color"])

        assert rc == 0
        assert len(observed_pools) == 1
        pool = observed_pools[0]
        assert pool.stats()["total"] == 1
        assert pool.stats()["direct_mode"] is False
        assert pool.has_rotating() is True
        assert pool._entries[0].host == "rotating.example.com"
        assert pool._entries[0].max_concurrent >= 50
        assert proxy_file.read_text(encoding="utf-8") == "9.9.9.9:9999\n"
        out = capsys.readouterr().out
        assert "Rotating: YES" in out


class TestPureHttpTokenUrlAndMenu02:
    def test_target_never_invokes_mumu_when_token_missing_or_expired(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path, auto_mumu_capture=True)

        # 1) Missing token.json
        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", side_effect=AssertionError("AdbMumuClient must not be called")) as mock_adb,
            patch("pvta_spamlocket.cli.MuMuApiCapturer", side_effect=AssertionError("MuMuApiCapturer must not be called")) as mock_cap,
        ):
            rc_missing = main(["--config", str(cfg_path), "--target", "@user", "--no-proxy", "--json"])

        assert rc_missing == 1
        mock_adb.assert_not_called()
        mock_cap.assert_not_called()
        out_missing = json.loads(capsys.readouterr().out)
        assert out_missing["ok"] is False
        assert "Pure HTTP mode" in out_missing["error"]
        assert "No MuMuPlayer ADB instance" not in out_missing["error"]

        # 2) Expired token.json
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "expired_jwt_token_1234567890",
                    "expiry": 1_000.0,
                    "created_at": 500.0,
                    "source": "cache",
                }
            ),
            encoding="utf-8",
        )

        with (
            patch("pvta_spamlocket.cli.AdbMumuClient", side_effect=AssertionError("AdbMumuClient must not be called")) as mock_adb2,
            patch("pvta_spamlocket.cli.MuMuApiCapturer", side_effect=AssertionError("MuMuApiCapturer must not be called")) as mock_cap2,
        ):
            rc = main(["--config", str(cfg_path), "--target", "@user", "--no-proxy", "--json"])

        assert rc == 1
        mock_adb2.assert_not_called()
        mock_cap2.assert_not_called()
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is False
        assert "No MuMuPlayer ADB instance" not in out["error"]
        assert "Pure HTTP mode" in out["error"]

    def test_sync_token_from_token_url_pure_http(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        valid_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxOjY0MTAyOTA3NjA4Mzppb3M6Y2M4ZWI0NjI5MGQ2OWIyMzRmYTYwNiIsImV4cCI6OTk5OTk5OTk5OX0."
            "sig_abc123"
        )
        mock_resp = MagicMock(status_code=200, ok=True, text=valid_jwt)
        mock_resp.json.return_value = {"app_check_token": valid_jwt, "expiry": 9_999_999_999.0}

        with patch("pvta_spamlocket.token_sync.requests.get", return_value=mock_resp) as mock_get:
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--sync-token",
                    "--token-url",
                    "https://tokens.example.com/appcheck",
                    "--json",
                ]
            )
        assert rc == 0
        mock_get.assert_called_once()
        assert mock_get.call_args.args[0] == "https://tokens.example.com/appcheck"

        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["action"] == "sync-token"
        assert out["source"] == "token_url"
        assert out["app_check_is_error"] is False
        assert out["masked_token"].startswith("eyJhbGciOi")

        # Invalid --token-url rejected cleanly
        rc_bad = main(
            [
                "--config",
                str(cfg_path),
                "--sync-token",
                "--token-url",
                "ftp://invalid.example.com/tok",
                "--json",
            ]
        )
        assert rc_bad == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

    def test_interactive_menu_02_expired_token_upfront_prompt_and_manual_jwt(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "expired_jwt_1234567890",
                    "expiry": 1_000.0,
                    "created_at": 500.0,
                    "source": "cache",
                }
            ),
            encoding="utf-8",
        )
        manual_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ0ZXN0IiwiZXhwIjo5OTk5OTk5OTk5fQ."
            "manual_sig"
        )

        # First select 02 -> upfront token check offers [1]/[2]/[3]/[0]; choose [0] to verify
        # we return straight to main menu without asking target/6 prompts;
        # then select 02 -> choose [1] manual JWT -> proceed through 6 prompts -> run_friend_requests -> 00 exit.
        answers = iter(
            [
                "02",
                "0",                # back to menu before target prompt
                "02",
                "1",                # enter manual JWT upfront
                manual_jwt,
                "@target_user",     # target
                "",                 # default display name
                "n",                # emoji off
                "4",                # threads
                "1",                # max_accounts
                "",                 # proxy.txt default
                "00",               # exit
            ]
        )

        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.AdbMumuClient", side_effect=AssertionError("MuMu must not run in menu 02")),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", side_effect=AssertionError("MuMu must not run in menu 02")),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", return_value=SessionStats()) as mock_fr,
        ):
            rc = main(["--config", str(cfg_path), "--no-color"])

        assert rc == 0
        mock_fr.assert_called_once()
        assert mock_fr.call_args.args[0] == "@target_user"
        saved_tok = json.loads((tmp_path / "token.json").read_text(encoding="utf-8"))
        assert saved_tok["app_check_token"] == manual_jwt
        assert saved_tok["source"] == "manual"
        out = capsys.readouterr().out
        assert "Pure HTTP Requests" in out
        assert "ADMIN_ONLY_OPERATION" in out
        assert "Nhập JWT X-Firebase-AppCheck trực tiếp" in out

    def test_interactive_menu_02_upfront_token_url_option(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        url_jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1cmxfdGVzdCIsImV4cCI6OTk5OTk5OTk5OX0."
            "url_sig"
        )
        mock_resp = MagicMock(status_code=200, ok=True, text=url_jwt)
        mock_resp.json.return_value = {"token": url_jwt}

        answers = iter(
            [
                "02",
                "2",
                "https://tokens.example.com/appcheck",
                "@target_url",
                "",
                "y",
                "2",
                "1",
                "",
                "00",
            ]
        )

        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.token_sync.requests.get", return_value=mock_resp) as mock_get,
            patch("pvta_spamlocket.cli.AdbMumuClient", side_effect=AssertionError("MuMu must not run in menu 02")),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", return_value=SessionStats()) as mock_fr,
        ):
            rc = main(["--config", str(cfg_path), "--no-color"])

        assert rc == 0
        mock_get.assert_called_once()
        mock_fr.assert_called_once()
        assert mock_fr.call_args.args[0] == "@target_url"
        saved_tok = json.loads((tmp_path / "token.json").read_text(encoding="utf-8"))
        assert saved_tok["app_check_token"] == url_jwt
        assert saved_tok["source"] == "token_url"
        capsys.readouterr()

    def test_ios_mitm_watch_mode_and_menu_07(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path)
        jwt1 = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ3YXRjaDEiLCJleHAiOjk5OTk5OTk5OTl9."
            "sig_watch_1"
        )
        jwt2 = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ3YXRjaDIiLCJleHAiOjk5OTk5OTk5OTl9."
            "sig_watch_2"
        )

        # 1) --ios-mitm --watch passes watch=True, require_new=True, timeout=0.0, syncs token on each on_token,
        # and returns clean exit code 0 on KeyboardInterrupt.
        seen_kwargs: dict[str, Any] = {}
        seen_tokens_on_disk: list[str] = []

        def fake_watch_lan(**kwargs: Any) -> dict[str, Any]:
            seen_kwargs.update(kwargs)
            on_ready = kwargs.get("on_ready")
            if callable(on_ready):
                on_ready("192.168.102.126", kwargs["listen_port"])
            on_token = kwargs.get("on_token")
            assert callable(on_token)
            for tok in (jwt1, jwt2):
                prof = {
                    "app_check_token": tok,
                    "app_check_expiry": 9_999_999_999.0,
                    "endpoints": {"sendFriendRequest": {"method": "POST", "url": "https://api.locketcamera.com/sendFriendRequest"}},
                }
                (tmp_path / "captured_api.json").write_text(json.dumps(prof), encoding="utf-8")
                on_token(prof)
                saved = json.loads((tmp_path / "token.json").read_text(encoding="utf-8"))
                seen_tokens_on_disk.append(saved["app_check_token"])
            raise KeyboardInterrupt

        mock_capturer = MagicMock()
        mock_capturer.capture_from_lan_mitm.side_effect = fake_watch_lan

        with patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer):
            rc_watch = main(["--config", str(cfg_path), "--ios-mitm", "--watch", "--no-color"])

        assert rc_watch == 0
        assert seen_kwargs["watch"] is True
        assert seen_kwargs["require_new"] is True
        assert seen_kwargs["timeout"] == 0.0
        assert seen_tokens_on_disk == [jwt1, jwt2]
        watch_out = capsys.readouterr().out
        assert "Token mới đã tự đồng bộ" in watch_out
        assert "đã tự đồng bộ 2 lần" in watch_out

        # 2) Interactive Menu [01] -> [2] prompts only LAN port and invokes watch mode with timeout=0.0
        menu_kwargs: dict[str, Any] = {}

        def fake_menu_watch_lan(**kwargs: Any) -> dict[str, Any]:
            menu_kwargs.update(kwargs)
            prof = {"app_check_token": jwt2, "app_check_expiry": 9_999_999_999.0}
            (tmp_path / "captured_api.json").write_text(json.dumps(prof), encoding="utf-8")
            kwargs["on_token"](prof)
            raise KeyboardInterrupt

        mock_capturer.capture_from_lan_mitm.side_effect = fake_menu_watch_lan
        answers = iter(["01", "2", "8891", "00"])
        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.MuMuApiCapturer", return_value=mock_capturer),
        ):
            rc_01_2 = main(["--config", str(cfg_path), "--no-color"])

        assert rc_01_2 == 0
        assert menu_kwargs["listen_port"] == 8891
        assert menu_kwargs["watch"] is True
        assert menu_kwargs["require_new"] is True
        assert menu_kwargs["timeout"] == 0.0
        menu01_2_out = capsys.readouterr().out
        assert "Giữ MITM iPhone tự gia hạn liên tục (--watch)" in menu01_2_out
        assert "đã tự đồng bộ 1 lần" in menu01_2_out

    def test_requests_per_account_and_rate_limit_backoff_forwarding(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_path = _write_test_config(tmp_path, requests_per_account=16)
        (tmp_path / "token.json").write_text(
            json.dumps(
                {
                    "app_check_token": "tuning_appcheck_token_1234567890",
                    "expiry": 9_999_999_999.0,
                    "source": "cache",
                }
            ),
            encoding="utf-8",
        )

        parser = build_parser()
        parsed = parser.parse_args(
            [
                "--config",
                str(cfg_path),
                "--target",
                "@target_fast",
                "--requests-per-account",
                "1",
                "--rate-limit-backoff",
                "0.5",
                "--no-proxy",
                "--json",
            ]
        )
        loaded_cfg = load_runtime_config(parsed)
        assert loaded_cfg.requests_per_account == 1

        observed_runners: list[Any] = []

        def fake_run_fr(
            self: Any,
            target: str,
            *,
            max_accounts: int | None = None,
            max_requests: int | None = None,
            duration_seconds: float | None = None,
        ) -> SessionStats:
            observed_runners.append(self)
            return self.stats

        with patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", new=fake_run_fr):
            rc = main(
                [
                    "--config",
                    str(cfg_path),
                    "--target",
                    "@target_fast",
                    "--requests-per-account",
                    "1",
                    "--rate-limit-backoff",
                    "0.5",
                    "--no-proxy",
                    "--json",
                ]
            )

        assert rc == 0
        assert len(observed_runners) == 1
        runner = observed_runners[0]
        assert runner.config.requests_per_account == 1
        if hasattr(runner, "rate_limit_backoff"):
            assert runner.rate_limit_backoff == 0.5
        capsys.readouterr()

        # Verify Menu [02] prints speed tip when requests_per_account > 1 without adding extra prompts
        answers = iter(["02", "@target_tip", "", "n", "2", "1", "", "00"])
        with (
            patch("builtins.input", side_effect=lambda *_: next(answers)),
            patch("pvta_spamlocket.cli.LocketRunner.run_friend_requests", return_value=SessionStats()),
        ):
            rc_tip = main(["--config", str(cfg_path), "--no-color"])
        assert rc_tip == 0
        assert "Mẹo tốc độ: đang gửi 16 req/acc" in capsys.readouterr().out
