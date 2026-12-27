"""Unit tests for pvta_spamlocket.config."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import threading
from unittest.mock import patch
import warnings

import pytest
import urllib3

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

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


# ---------------------------------------------------------------------------
# xColor & console I/O helpers
# ---------------------------------------------------------------------------


class TestXColor:
    LEGACY_COLORS = (
        "YELLOW",
        "GREEN",
        "RED",
        "BLUE",
        "PURPLE",
        "PINK",
        "MAGENTA",
        "ORANGE",
        "CYAN",
        "PASTEL_YELLOW",
        "PASTEL_GREEN",
        "PASTEL_BLUE",
        "PASTEL_PINK",
        "PASTEL_PURPLE",
        "DARK_RED",
        "DARK_GREEN",
        "DARK_BLUE",
        "DARK_PURPLE",
        "GOLD",
        "SILVER",
        "BRONZE",
        "NEON_GREEN",
        "NEON_PINK",
        "NEON_BLUE",
        "WHITE",
        "RESET",
    )

    def test_all_legacy_colors_present_and_24bit_ansi(self) -> None:
        for attr in self.LEGACY_COLORS:
            val = getattr(xColor, attr)
            assert isinstance(val, str)
            assert val.startswith("\033[")
            if attr != "RESET":
                assert val.startswith("\033[38;2;")
        assert xColor.RESET == "\033[0m"
        assert xColor.YELLOW == "\033[38;2;255;223;15m"
        assert xColor.NEON_PINK == "\033[38;2;255;20;147m"

    def test_instance_no_color_does_not_mutate_class(self) -> None:
        plain = xColor(no_color=True)
        colored = xColor(no_color=False)

        for attr in self.LEGACY_COLORS:
            assert getattr(plain, attr) == ""
            assert getattr(colored, attr).startswith("\033[")
            assert getattr(xColor, attr).startswith("\033[")

        assert plain.colorize("alert", "RED") == "alert"
        assert plain.colorize(f"{xColor.RED}alert{xColor.RESET}", "RED") == "alert"
        assert colored.colorize("ok", "GREEN") == f"{xColor.GREEN}ok{xColor.RESET}"

    def test_class_no_color_context_manager_restores_state(self) -> None:
        original = xColor.is_no_color()
        try:
            xColor.set_no_color(False)
            with xColor.no_color_mode(True):
                assert xColor.is_no_color() is True
                assert xColor.CYAN == ""
                assert xColor.RESET == ""
                assert xColor.colorize("line", "CYAN") == "line"
            assert xColor.is_no_color() is False
            assert xColor.CYAN == "\033[38;2;0;255;255m"
        finally:
            xColor.set_no_color(original)

    def test_strip_ansi(self) -> None:
        styled = f"{xColor.CYAN}[INFO]{xColor.RESET} {xColor.GREEN}ready{xColor.RESET}"
        assert xColor.strip_ansi(styled) == "[INFO] ready"


class TestConsoleHelpers:
    def test_print_lock_is_reentrant_rlock(self) -> None:
        assert type(PRINT_LOCK) is type(threading.RLock())
        with PRINT_LOCK:
            with PRINT_LOCK:
                buf = io.StringIO()
                sfprint("nested", file=buf)
        assert buf.getvalue() == "nested\n"

    def test_sfprint_concurrent_lines_stay_intact(self) -> None:
        buf = io.StringIO()
        errors: list[BaseException] = []

        def worker(tid: int) -> None:
            try:
                for i in range(40):
                    sfprint(f"T{tid:02d}-{i:02d}", file=buf)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        lines = buf.getvalue().splitlines()
        assert len(lines) == 320
        assert all(len(line) == 6 and line.startswith("T") for line in lines)

    def test_sfprint_handles_unicode_encode_error_gracefully(self) -> None:
        raw_bytes = io.BytesIO()
        ascii_stream = io.TextIOWrapper(
            raw_bytes, encoding="ascii", errors="strict", newline="\n"
        )
        sfprint("status", "✓", "🚀", file=ascii_stream)
        output = raw_bytes.getvalue().decode("ascii")
        assert output == "status ? ?\n"

    def test_enable_windows_ansi_safe_in_pytest(self) -> None:
        assert isinstance(xColor.enable_windows_ansi(), bool)

    def test_safe_console_utf8_on_pytest_pipes_and_failing_streams(self) -> None:
        # Must never raise under pytest capture or redirected streams
        assert isinstance(safe_console_utf8(), bool)

        class BrokenStream:
            closed = False

            def reconfigure(self, **_kwargs: object) -> None:
                raise OSError("not a tty")

        raw = io.BytesIO()
        latin_wrapper = io.TextIOWrapper(raw, encoding="latin-1", errors="strict")

        with patch.object(sys, "stdout", latin_wrapper), patch.object(sys, "stderr", BrokenStream()):
            res = safe_console_utf8()
        assert res is False
        assert latin_wrapper.encoding.lower() == "utf-8"

        with patch.object(sys, "stdout", None), patch.object(sys, "stderr", None):
            assert safe_console_utf8() is True


# ---------------------------------------------------------------------------
# ToolConfig defaults, validation, persistence, env overrides
# ---------------------------------------------------------------------------


class TestToolConfig:
    def test_defaults_match_spec(self) -> None:
        cfg = ToolConfig()
        assert cfg.package_name == "com.locket.Locket"
        assert cfg.android_cert == "187A27D3D7364A044307F56E66230F973DCCD5B7"
        assert cfg.api_base_url == "https://api.locketcamera.com"
        assert cfg.firebase_auth_url == "https://www.googleapis.com/identitytoolkit/v3/relyingparty"
        assert cfg.firebase_securetoken_url == "https://securetoken.googleapis.com/v1/token"
        assert cfg.firebase_api_key == "AIzaSyB5dTd-xiLD5dEfWq5OpptnQtnMpE0W0u8"
        assert cfg.firebase_api_key_ios == "AIzaSyCQngaaXQIfJaH0aS2l7REgIjD7nL431So"
        assert cfg.firebase_gmpid == "1:641029076083:android:eac8183b796b856d4fa606"
        assert cfg.firebase_gmpid_ios == "1:641029076083:ios:cc8eb46290d69b234fa606"

        assert cfg.token_file == "token.json"
        assert cfg.captured_api_file == "captured_api.json"
        assert cfg.proxy_file == "proxy.txt"
        assert cfg.config_file == "pvta_spamlocket_config.json"
        assert cfg.token_api_url == ""

        assert cfg.token_ttl_seconds == 1740
        assert cfg.request_timeout == 15.0
        assert cfg.num_threads == 10
        assert cfg.accounts_per_proxy == 8
        assert cfg.requests_per_account == 16
        assert cfg.allow_direct_fallback is True
        assert cfg.fetch_remote_proxies is False
        assert cfg.auto_mumu_capture is True
        assert cfg.capture_timeout == 45.0
        assert cfg.use_emoji is True
        assert cfg.display_name == "PVTA spamlocket"
        assert cfg.version == "2.0.0"
        assert cfg.verify_ssl is True
        assert cfg.no_color is False
        assert cfg.proxy_sources == DEFAULT_PROXY_SOURCES
        assert len(DEFAULT_PROXY_SOURCES) == 4

        assert cfg.firebase_credentials("android") == (
            cfg.firebase_api_key,
            cfg.firebase_gmpid,
        )
        assert cfg.firebase_credentials("ios") == (
            cfg.firebase_api_key_ios,
            cfg.firebase_gmpid_ios,
        )

    def test_clamping_and_normalization(self) -> None:
        cfg_low = ToolConfig(
            num_threads=-10,
            token_ttl_seconds=0,
            request_timeout=-3.0,
            accounts_per_proxy=0,
            requests_per_account=-5,
            capture_timeout=0.0,
            api_base_url="https://api.locketcamera.com/",
        )
        assert cfg_low.num_threads == 1
        assert cfg_low.token_ttl_seconds == 1
        assert cfg_low.request_timeout == pytest.approx(0.1)
        assert cfg_low.accounts_per_proxy == 1
        assert cfg_low.requests_per_account == 1
        assert cfg_low.capture_timeout == pytest.approx(0.5)
        assert cfg_low.api_base_url == "https://api.locketcamera.com"

        cfg_high = ToolConfig(
            num_threads=999,
            token_ttl_seconds=500_000,
            request_timeout=9999.0,
            accounts_per_proxy=9999,
            requests_per_account=9999,
            capture_timeout=9999.0,
        )
        assert cfg_high.num_threads == 200
        assert cfg_high.token_ttl_seconds == 86400
        assert cfg_high.request_timeout == pytest.approx(300.0)
        assert cfg_high.accounts_per_proxy == 1000
        assert cfg_high.requests_per_account == 1000
        assert cfg_high.capture_timeout == pytest.approx(600.0)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"package_name": "invalid_pkg"},
            {"package_name": ""},
            {"android_cert": "   "},
            {"api_base_url": "ftp://api.locketcamera.com"},
            {"token_api_url": "ftp://tokens.example.com/appcheck"},
            {"token_api_url": "not-a-url"},
            {"firebase_auth_url": "not a url"},
            {"firebase_api_key": "   "},
            {"token_file": ""},
            {"num_threads": True},
            {"request_timeout": float("nan")},
            {"verify_ssl": "maybe"},
            {"proxy_sources": ["notaurl"]},
        ],
    )
    def test_validation_rejects_invalid_values(self, kwargs: dict) -> None:
        with pytest.raises(ValueError):
            ToolConfig(**kwargs)

    def test_json_round_trip_and_missing_file(self, tmp_path: Path) -> None:
        missing_path = tmp_path / "does_not_exist.json"
        assert ToolConfig.load(missing_path) == ToolConfig()

        cfg = ToolConfig(
            num_threads=42,
            request_timeout=22.5,
            allow_direct_fallback=False,
            fetch_remote_proxies=True,
            verify_ssl=False,
            no_color=True,
            proxy_sources=("https://example.com/proxies.txt",),
            display_name="Custom Locket",
        )
        target = tmp_path / "nested" / "pvta_spamlocket_config.json"
        saved_path = cfg.save(target)
        assert saved_path == target
        assert target.is_file()

        loaded = ToolConfig.load(target)
        assert loaded == cfg
        assert isinstance(loaded.proxy_sources, tuple)

    def test_load_ignores_unknown_fields_and_rejects_corrupt_json(self, tmp_path: Path) -> None:
        cfg_path = tmp_path / "extra.json"
        cfg_path.write_text(
            json.dumps({"num_threads": 300, "future_flag": "ignored"}),
            encoding="utf-8",
        )
        loaded = ToolConfig.load(cfg_path)
        assert loaded.num_threads == 200

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid JSON"):
            ToolConfig.load(bad_json)

        list_json = tmp_path / "list.json"
        list_json.write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(ValueError, match="JSON object"):
            ToolConfig.load(list_json)

    def test_from_env_overrides_and_validation(self) -> None:
        env = {
            "PVTA_NUM_THREADS": "55",
            "PVTA_VERIFY_SSL": "false",
            "PVTA_ALLOW_DIRECT_FALLBACK": "0",
            "PVTA_FETCH_REMOTE_PROXIES": "yes",
            "PVTA_REQUEST_TIMEOUT": "12.5",
            "PVTA_API_BASE_URL": "https://staging.locketcamera.com/",
            "PVTA_PROXY_SOURCES": "https://a.example/p.txt, https://b.example/p.txt",
            "NO_COLOR": "1",
        }
        cfg = ToolConfig.from_env(environ=env)
        assert cfg.num_threads == 55
        assert cfg.verify_ssl is False
        assert cfg.allow_direct_fallback is False
        assert cfg.fetch_remote_proxies is True
        assert cfg.request_timeout == pytest.approx(12.5)
        assert cfg.api_base_url == "https://staging.locketcamera.com"
        assert cfg.proxy_sources == (
            "https://a.example/p.txt",
            "https://b.example/p.txt",
        )
        assert cfg.no_color is True

        # Layering with_env preserves existing values not overridden
        base = ToolConfig(display_name="Preserved", accounts_per_proxy=12)
        layered = base.with_env(environ={"PVTA_NUM_THREADS": "500"})
        assert layered.display_name == "Preserved"
        assert layered.accounts_per_proxy == 12
        assert layered.num_threads == 200

        with pytest.raises(ValueError, match="PVTA_NUM_THREADS"):
            ToolConfig.from_env(environ={"PVTA_NUM_THREADS": "abc"})

    def test_token_api_url_normalization_and_env_aliases(self, tmp_path: Path) -> None:
        assert ToolConfig(token_api_url="   ").token_api_url == ""

        cfg = ToolConfig(token_api_url="  https://tokens.example.com/appcheck/  ")
        assert cfg.token_api_url == "https://tokens.example.com/appcheck"

        saved = cfg.save(tmp_path / "cfg.json")
        assert ToolConfig.load(saved).token_api_url == "https://tokens.example.com/appcheck"

        alias_cfg = ToolConfig.from_env(
            environ={"PVTA_TOKEN_URL": "http://127.0.0.1:9000/token/"}
        )
        assert alias_cfg.token_api_url == "http://127.0.0.1:9000/token"

        primary_cfg = ToolConfig.from_env(
            environ={
                "PVTA_TOKEN_URL": "http://ignored.example/token",
                "PVTA_TOKEN_API_URL": "https://primary.example/token/",
            }
        )
        assert primary_cfg.token_api_url == "https://primary.example/token"

    def test_ssl_warnings_suppressed_only_when_explicitly_disabled(self) -> None:
        with patch.object(urllib3, "disable_warnings") as mock_disable:
            assert configure_ssl_warnings(True) is False
            mock_disable.assert_not_called()

            cfg_secure = ToolConfig(verify_ssl=True)
            assert cfg_secure.apply_ssl_policy() is False
            mock_disable.assert_not_called()

            cfg_insecure = ToolConfig(verify_ssl=False)
            mock_disable.assert_not_called()  # construction itself has no global side effect
            assert cfg_insecure.apply_ssl_policy() is True
            mock_disable.assert_called_once_with(
                urllib3.exceptions.InsecureRequestWarning
            )

    def test_apply_runtime_and_json_env_proxy_sources(self) -> None:
        cfg = ToolConfig.from_env(
            environ={
                "PVTA_PROXY_SOURCES": '["https://p1.example/list.txt", "https://p2.example/list.txt"]',
                "PVTA_NO_COLOR": "true",
                "PVTA_VERIFY_SSL": "false",
            }
        )
        assert cfg.proxy_sources == (
            "https://p1.example/list.txt",
            "https://p2.example/list.txt",
        )
        with pytest.raises(ValueError, match="Unsupported platform"):
            cfg.firebase_credentials("windows")

        original_no_color = xColor.is_no_color()
        try:
            with patch.object(urllib3, "disable_warnings") as mock_disable:
                cfg.apply_runtime()
            assert xColor.is_no_color() is True
            mock_disable.assert_called_once_with(
                urllib3.exceptions.InsecureRequestWarning
            )
        finally:
            xColor.set_no_color(original_no_color)


# ---------------------------------------------------------------------------
# SessionStats
# ---------------------------------------------------------------------------


class TestSessionStats:
    def test_initial_snapshot_and_summary(self) -> None:
        stats = SessionStats(start_time=1000.0)
        with patch("pvta_spamlocket.config.time.time", return_value=1125.0):
            snap = stats.snapshot()
            summary = stats.format_summary(no_color=True)

        assert snap["start_time"] == 1000.0
        assert snap["elapsed_seconds"] == pytest.approx(125.0)
        assert snap["elapsed_formatted"] == "00:02:05"
        assert snap["total_requests"] == 0
        assert snap["success_rate"] == 0.0
        assert "\033[" not in summary
        assert "00:02:05" in summary
        assert "SESSION STATISTICS" in summary

    def test_counters_and_colored_summary(self) -> None:
        stats = SessionStats(start_time=100.0)
        stats.record_account_created(3)
        stats.record_request_success(7)
        stats.record_request_failure(3)
        stats.record_request_deleted(2)
        stats.record_token_resync()
        stats.record_proxy_rotation(4)

        with stats.track_thread():
            assert stats.active_threads == 1
        assert stats.active_threads == 0

        with patch("pvta_spamlocket.config.time.time", return_value=110.0):
            snap = stats.snapshot()
            summary = stats.format_summary(no_color=False)

        assert snap["accounts_created"] == 3
        assert snap["requests_succeeded"] == 7
        assert snap["requests_failed"] == 3
        assert snap["requests_deleted"] == 2
        assert snap["token_resyncs"] == 1
        assert snap["proxy_rotations"] == 4
        assert snap["total_requests"] == 10
        assert snap["success_rate"] == pytest.approx(70.0)
        assert snap["requests_per_second"] == pytest.approx(1.0)
        assert "\033[" in summary
        assert summary.endswith(xColor.RESET)
        assert "70.0%" in xColor.strip_ansi(summary)

        stats.reset()
        snap_after = stats.snapshot()
        assert snap_after["accounts_created"] == 0
        assert snap_after["total_requests"] == 0
        assert snap_after["active_threads"] == 0

    def test_thread_safety_under_concurrent_updates(self) -> None:
        stats = SessionStats()
        workers = 12
        iters = 250
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                barrier.wait(timeout=5.0)
                with stats.track_thread():
                    for _ in range(iters):
                        stats.record_account_created()
                        stats.record_request_success(2)
                        stats.record_request_failure()
                        stats.record_request_deleted()
                        stats.record_token_resync()
                        stats.record_proxy_rotation()
                        _ = stats.snapshot()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert not errors
        snap = stats.snapshot()
        assert snap["active_threads"] == 0
        assert snap["accounts_created"] == workers * iters
        assert snap["requests_succeeded"] == workers * iters * 2
        assert snap["requests_failed"] == workers * iters
        assert snap["requests_deleted"] == workers * iters
        assert snap["token_resyncs"] == workers * iters
        assert snap["proxy_rotations"] == workers * iters

    def test_session_stats_bounds_and_validation(self) -> None:
        stats = SessionStats()
        stats.thread_finished(5)
        assert stats.active_threads == 0
        with pytest.raises(ValueError):
            stats.record_request_success(-1)
        with pytest.raises(ValueError):
            stats.increment("nonexistent")
        stats.accounts_created = 4
        assert stats.accounts_created == 4
