"""Unit tests for pvta_spamlocket.runner."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
import sys
import threading
import time
from typing import Any, Optional
from unittest.mock import MagicMock

import pytest

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pvta_spamlocket.config import SessionStats, ToolConfig
from pvta_spamlocket.locket_api import ApiResult, AuthTokens, LocketApiClient
from pvta_spamlocket.proxy_pool import ProxyPool
from pvta_spamlocket.token_sync import TokenBundle, TokenSyncManager
from pvta_spamlocket.runner import (
    LocketRunner,
    RunnerError,
    RunnerEvent,
    random_email,
    random_password,
    random_username,
)


def _make_api_mock(
    *,
    target_uid: str = "TargetUid123456789012345",
    create_side_effect: Any = None,
    friend_side_effect: Any = None,
    incoming_items: Optional[list[dict[str, Any]]] = None,
    delete_side_effect: Any = None,
    stats: Optional[SessionStats] = None,
) -> MagicMock:
    api = MagicMock(spec=LocketApiClient)
    api.stats = stats
    api.token_sync = None
    api.captured_profile = {}
    api.resolve_target_uid.return_value = target_uid

    if create_side_effect is not None:
        api.create_account.side_effect = create_side_effect
    else:
        api.create_account.return_value = ApiResult(ok=True, status_code=200)

    api.sign_in.return_value = AuthTokens(
        id_token="jwt_tok",
        local_id="local_uid",
        refresh_token="ref_tok",
    )
    api.finalize_user.return_value = ApiResult(ok=True, status_code=200)

    if friend_side_effect is not None:
        api.send_friend_request.side_effect = friend_side_effect
    else:
        api.send_friend_request.return_value = ApiResult(ok=True, status_code=200)

    api.fetch_incoming_friend_requests.return_value = (
        incoming_items if incoming_items is not None else []
    )
    if delete_side_effect is not None:
        api.delete_friend_request.side_effect = delete_side_effect
    else:
        api.delete_friend_request.return_value = ApiResult(ok=True, status_code=200)
    return api


# ---------------------------------------------------------------------------
# Identity generators
# ---------------------------------------------------------------------------


def test_identity_generators() -> None:
    user = random_username()
    assert len(user) == 8
    assert user.isalpha() and user.islower()

    email = random_email(domain="example.test")
    assert email.endswith("@example.test")
    local_part = email.split("@", 1)[0]
    assert len(local_part) == 12
    assert local_part.isalnum()

    pw = random_password()
    assert len(pw) >= 8
    assert any(ch.isupper() for ch in pw)
    assert any(ch.islower() for ch in pw)
    assert any(ch.isdigit() for ch in pw)


# ---------------------------------------------------------------------------
# ensure_ready & auto-capture / token sync fallback
# ---------------------------------------------------------------------------


class TestEnsureReady:
    def test_ensure_ready_uses_cached_token_without_capture(self) -> None:
        cfg = ToolConfig(no_color=True)
        api = _make_api_mock()
        pool = ProxyPool(allow_direct=True)
        token_sync = MagicMock()
        token_sync.get_app_check_token.return_value = "cached_appcheck_tok"
        capturer = MagicMock()

        runner = LocketRunner(cfg, api, pool, token_sync=token_sync, capturer=capturer, quiet=True)
        assert runner.ensure_ready() == "cached_appcheck_tok"
        capturer.capture_from_mumu.assert_not_called()

    def test_ensure_ready_falls_back_to_captured_profile(self, tmp_path: Path) -> None:
        profile_path = tmp_path / "captured_api.json"
        profile_path.write_text(
            json.dumps(
                {
                    "app_check_token": "profile_tok",
                    "endpoints": {"sendFriendRequest": "https://api.locketcamera.com/sendFriendRequest"},
                }
            ),
            encoding="utf-8",
        )
        cfg = ToolConfig(captured_api_file=str(profile_path), no_color=True)
        api = _make_api_mock()
        pool = ProxyPool(allow_direct=True)
        stats = SessionStats()

        bundle = MagicMock()
        bundle.app_check_token = "profile_tok"
        bundle.has_valid_app_check.return_value = True

        token_sync = MagicMock()
        token_sync.get_app_check_token.side_effect = RuntimeError("cache empty")
        token_sync.sync_from_captured_profile.return_value = bundle
        capturer = MagicMock()

        runner = LocketRunner(
            cfg, api, pool, token_sync=token_sync, capturer=capturer, stats=stats, quiet=True
        )
        assert runner.ensure_ready() == "profile_tok"
        capturer.capture_from_mumu.assert_not_called()
        assert api.captured_profile["app_check_token"] == "profile_tok"
        assert stats.token_resyncs == 1

    def test_ensure_ready_triggers_mumu_capture_and_reloads_profile(self, tmp_path: Path) -> None:
        profile_path = tmp_path / "captured_api.json"
        cfg = ToolConfig(
            captured_api_file=str(profile_path),
            auto_mumu_capture=True,
            capture_timeout=12.0,
            no_color=True,
        )
        api = _make_api_mock()
        pool = ProxyPool(allow_direct=True)
        stats = SessionStats()

        def fake_capture(timeout: float = 45.0, output_path: str = "") -> dict[str, Any]:
            captured = {
                "app_check_token": "fresh_mumu_tok",
                "endpoints": {"createAccountWithEmailPasswordV2": "https://api.locketcamera.com/v2"},
            }
            Path(output_path or profile_path).write_text(json.dumps(captured), encoding="utf-8")
            return captured

        capturer = MagicMock()
        capturer.capture_from_mumu.side_effect = fake_capture

        token_sync = MagicMock()
        token_sync.get_app_check_token.side_effect = RuntimeError("expired")
        synced_bundle = MagicMock()
        synced_bundle.app_check_token = "fresh_mumu_tok"
        synced_bundle.has_valid_app_check.return_value = True
        token_sync.sync_from_captured_profile.side_effect = [None, synced_bundle]

        runner = LocketRunner(
            cfg, api, pool, token_sync=token_sync, capturer=capturer, stats=stats, quiet=True
        )
        assert runner.ensure_ready(force_capture=True) == "fresh_mumu_tok"
        capturer.capture_from_mumu.assert_called_once()
        token_sync.sync_now.assert_not_called()
        assert api.captured_profile["app_check_token"] == "fresh_mumu_tok"
        assert stats.token_resyncs == 1

    def test_ensure_ready_does_not_double_capture_when_first_capture_has_no_token(self, tmp_path: Path) -> None:
        profile_path = tmp_path / "captured_api.json"
        cfg = ToolConfig(
            captured_api_file=str(profile_path),
            auto_mumu_capture=True,
            no_color=True,
        )
        api = _make_api_mock()
        pool = ProxyPool(allow_direct=True)
        capturer = MagicMock()
        capturer.capture_from_mumu.return_value = {"flows": [], "endpoints": {}, "app_check_token": ""}

        token_sync = MagicMock()
        token_sync.get_app_check_token.side_effect = RuntimeError("expired")
        token_sync.sync_from_captured_profile.return_value = None

        runner = LocketRunner(
            cfg, api, pool, token_sync=token_sync, capturer=capturer, quiet=True
        )
        with pytest.raises(RunnerError, match="without obtaining an AppCheck token"):
            runner.ensure_ready(force_capture=True)

        capturer.capture_from_mumu.assert_called_once()
        token_sync.sync_now.assert_not_called()

    def test_ensure_ready_raises_when_unavailable(self) -> None:
        cfg = ToolConfig(auto_mumu_capture=False, no_color=True)
        runner = LocketRunner(cfg, _make_api_mock(), ProxyPool(allow_direct=True), quiet=True)
        with pytest.raises(RunnerError):
            runner.ensure_ready()

    def test_ensure_ready_supports_mumu_capturer_capture_method(self, tmp_path: Path) -> None:
        profile_path = tmp_path / "captured_api.json"
        cfg = ToolConfig(
            captured_api_file=str(profile_path),
            auto_mumu_capture=True,
            capture_timeout=18.0,
            no_color=True,
        )

        class _RealShapeCapturer:
            def __init__(self) -> None:
                self.seen_timeout: Optional[float] = None

            def capture(self, *, timeout: float = 45.0, drive_ui: Optional[bool] = None) -> dict[str, Any]:
                self.seen_timeout = timeout
                return {
                    "app_check_token": "tok_via_capture_method",
                    "headers_template": {"User-Agent": "Locket/2.6.2"},
                }

        capturer = _RealShapeCapturer()
        api = _make_api_mock()
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), capturer=capturer, quiet=True)
        tok = runner.ensure_ready(force_capture=True)
        assert tok == "tok_via_capture_method"
        assert capturer.seen_timeout == 18.0
        assert api.captured_profile["app_check_token"] == "tok_via_capture_method"


# ---------------------------------------------------------------------------
# Pipeline, failure reset, proxy lease/release, and bounded execution
# ---------------------------------------------------------------------------


class TestRunFriendRequests:
    def test_run_account_pipeline_returns_actual_count(self) -> None:
        cfg = ToolConfig(requests_per_account=4, no_color=True)
        events: list[RunnerEvent] = []
        api = _make_api_mock()
        runner = LocketRunner(
            cfg, api, ProxyPool(allow_direct=True), on_event=events, quiet=True
        )

        sent = runner.run_account_pipeline(
            worker_id=1,
            target_uid="TargetUid123456789012345",
            stop_event=threading.Event(),
        )
        assert sent == 4
        assert api.send_friend_request.call_count == 4
        assert all("101 total" not in ev.message for ev in events)

    def test_bounded_execution_max_accounts_and_max_requests(self) -> None:
        cfg = ToolConfig(num_threads=8, requests_per_account=5, no_color=True)
        api = _make_api_mock()
        pool = ProxyPool(allow_direct=True)
        stats = SessionStats()
        runner = LocketRunner(cfg, api, pool, stats=stats, quiet=True)

        runner.run_friend_requests("@target_user", max_accounts=3)
        assert api.create_account.call_count == 3
        assert api.send_friend_request.call_count == 15
        assert stats.active_threads == 0

        api2 = _make_api_mock()
        runner2 = LocketRunner(cfg, api2, ProxyPool(allow_direct=True), quiet=True)
        runner2.run_friend_requests("@target_user", max_requests=7)
        assert api2.send_friend_request.call_count == 7
        assert runner2.stats.active_threads == 0

    def test_duration_seconds_and_stop_event_clean_join(self) -> None:
        cfg = ToolConfig(num_threads=4, requests_per_account=2, no_color=True)

        def slow_create(*_args: Any, **_kwargs: Any) -> ApiResult:
            time.sleep(0.05)
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=slow_create)
        pool = ProxyPool(allow_direct=True)
        runner = LocketRunner(cfg, api, pool, quiet=True)

        start = time.monotonic()
        stats = runner.run_friend_requests("TargetUid123456789012345", duration_seconds=0.15)
        elapsed = time.monotonic() - start

        assert elapsed < 1.5
        assert stats.active_threads == 0

        # External stop_event stops immediately before work
        preset_stop = threading.Event()
        preset_stop.set()
        api_stopped = _make_api_mock()
        runner_stopped = LocketRunner(cfg, api_stopped, ProxyPool(allow_direct=True), quiet=True)
        runner_stopped.run_friend_requests("TargetUid123456789012345", stop_event=preset_stop)
        api_stopped.create_account.assert_not_called()

    def test_consecutive_failure_counter_resets_on_success(self) -> None:
        # 5 successes interspersed with single failures would stop at 10 without reset,
        # but with reset a worker continues through 12 accounts when max_consecutive_failures=2.
        cfg = ToolConfig(
            num_threads=1,
            accounts_per_proxy=1,
            requests_per_account=1,
            no_color=True,
        )
        call_idx = 0

        def alternating_create(*_args: Any, **_kwargs: Any) -> ApiResult:
            nonlocal call_idx
            call_idx += 1
            if call_idx % 2 == 0:
                return ApiResult(ok=False, status_code=500, error_code="TEMP_FAIL")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=alternating_create)
        pool = ProxyPool(allow_direct=True)
        runner = LocketRunner(
            cfg, api, pool, max_consecutive_failures=2, quiet=True
        )

        runner.run_friend_requests("TargetUid123456789012345", max_accounts=4)
        # 4 succeeded accounts + 3 interleaved failures = 7 create_account calls
        assert api.create_account.call_count == 7
        assert api.send_friend_request.call_count == 4

    def test_proxy_lease_release_on_dead_and_rate_limited(self) -> None:
        cfg = ToolConfig(
            num_threads=1,
            accounts_per_proxy=4,
            requests_per_account=1,
            no_color=True,
        )
        pool = ProxyPool(
            ["1.1.1.1:8080", "2.2.2.2:8080", "3.3.3.3:8080"],
            allow_direct=False,
            cooldown_seconds=60.0,
            max_consecutive_failures=1,
        )

        def create_by_proxy(_email: str, _pw: str, proxies: Optional[dict[str, str]] = None) -> ApiResult:
            proxy_url = (proxies or {}).get("http", "")
            if "1.1.1.1" in proxy_url:
                return ApiResult(ok=False, proxy_dead=True, error_code="PROXY_ERROR")
            if "2.2.2.2" in proxy_url:
                return ApiResult(ok=False, status_code=429, rate_limited=True, error_code="RATE_LIMIT")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=create_by_proxy)
        stats = SessionStats()
        runner = LocketRunner(cfg, api, pool, stats=stats, max_consecutive_failures=10, quiet=True)

        runner.run_friend_requests("TargetUid123456789012345", max_accounts=1)

        pstats = pool.stats()
        assert pstats["dead"] == 1
        assert pstats["cooldown"] == 1
        assert pstats["alive"] == 1
        assert stats.proxy_rotations == 3
        assert api.send_friend_request.call_count == 1

    def test_thread_join_guaranteed_no_os_exit(self) -> None:
        cfg = ToolConfig(num_threads=3, requests_per_account=1, no_color=True)
        joined_flags: list[bool] = []
        flag_lock = threading.Lock()

        def tracked_create(*_args: Any, **_kwargs: Any) -> ApiResult:
            time.sleep(0.03)
            with flag_lock:
                joined_flags.append(True)
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=tracked_create)
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), quiet=True)

        runner.run_friend_requests("TargetUid123456789012345", max_accounts=3)
        assert len(joined_flags) == 3
        assert runner.stats.active_threads == 0

    def test_rotating_proxy_pool_concurrent_workers_no_direct_leak(self) -> None:
        cfg = ToolConfig(
            num_threads=4,
            accounts_per_proxy=1,
            requests_per_account=1,
            allow_direct_fallback=False,
            no_color=True,
        )
        pool = ProxyPool(
            ["rotating.example.com:6969:proxyuser:proxypass"],
            rotating=True,
            rotating_concurrency=8,
            allow_direct=False,
        )
        barrier = threading.Barrier(4, timeout=3.0)
        seen_proxies: list[Optional[dict[str, str]]] = []
        seen_lock = threading.Lock()

        def concurrent_create(
            _email: str, _pw: str, proxies: Optional[dict[str, str]] = None
        ) -> ApiResult:
            with seen_lock:
                seen_proxies.append(proxies)
            barrier.wait()
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=concurrent_create)
        stats = SessionStats()
        runner = LocketRunner(cfg, api, pool, stats=stats, quiet=True)

        runner.run_friend_requests(
            "TargetUid123456789012345",
            max_accounts=4,
            max_requests=4,
        )

        assert len(seen_proxies) == 4
        assert all(
            p == {
                "http": "http://proxyuser:proxypass@rotating.example.com:6969",
                "https": "http://proxyuser:proxypass@rotating.example.com:6969",
            }
            for p in seen_proxies
        )
        assert api.send_friend_request.call_count == 4
        assert pool.stats()["dead"] == 0
        assert stats.active_threads == 0

    def test_rotating_proxy_single_peer_drop_does_not_kill_gateway(self) -> None:
        cfg = ToolConfig(
            num_threads=1,
            accounts_per_proxy=1,
            requests_per_account=1,
            no_color=True,
        )
        pool = ProxyPool(
            ["rotating.example.com:6969:proxyuser:proxypass"],
            rotating=True,
            rotating_concurrency=4,
            allow_direct=False,
            max_consecutive_failures=2,
        )
        calls = 0

        def flaky_create(
            _email: str, _pw: str, proxies: Optional[dict[str, str]] = None
        ) -> ApiResult:
            nonlocal calls
            calls += 1
            assert proxies is not None
            if calls == 1:
                return ApiResult(ok=False, proxy_dead=True, error_code="PROXY_ERROR")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=flaky_create)
        runner = LocketRunner(
            cfg, api, pool, max_consecutive_failures=1, quiet=True
        )
        runner.run_friend_requests("TargetUid123456789012345", max_accounts=1)

        assert calls == 2
        assert api.send_friend_request.call_count == 1
        assert pool.stats()["dead"] == 0
        assert pool.stats()["alive"] == 1

    def test_resolve_target_uid_uses_leased_proxy_when_non_direct(self) -> None:
        cfg = ToolConfig(num_threads=1, requests_per_account=1, no_color=True)
        pool = ProxyPool(
            ["rotating.example.com:6969:u:p"],
            rotating=True,
            rotating_concurrency=4,
            allow_direct=False,
        )
        api = _make_api_mock()
        runner = LocketRunner(cfg, api, pool, quiet=True)

        runner.run_friend_requests("@sample_target", max_accounts=1, max_requests=1)

        api.resolve_target_uid.assert_called_once_with(
            "@sample_target",
            proxies={
                "http": "http://u:p@rotating.example.com:6969",
                "https": "http://u:p@rotating.example.com:6969",
            },
        )
        assert pool.stats()["alive"] == 1

    def test_connection_scope_entered_and_exited_once_per_account_pipeline(self) -> None:
        cfg = ToolConfig(requests_per_account=3, no_color=True)
        scope_events: list[str] = []

        @contextlib.contextmanager
        def fake_scope() -> Any:
            scope_events.append("enter")
            try:
                yield
            finally:
                scope_events.append("exit")

        api = _make_api_mock()
        api.connection_scope = fake_scope
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), quiet=True)

        sent = runner.run_account_pipeline(
            worker_id=0,
            target_uid="TargetUid123456789012345",
            stop_event=threading.Event(),
        )
        assert sent == 3
        assert scope_events == ["enter", "exit"]

        scope_events.clear()
        api_fail = _make_api_mock(
            create_side_effect=lambda *_a, **_kw: ApiResult(
                ok=False, status_code=429, rate_limited=True
            )
        )
        api_fail.connection_scope = fake_scope
        runner_fail = LocketRunner(cfg, api_fail, ProxyPool(allow_direct=True), quiet=True)
        sent_fail = runner_fail.run_account_pipeline(
            worker_id=0,
            target_uid="TargetUid123456789012345",
            stop_event=threading.Event(),
        )
        assert sent_fail == 0
        assert scope_events == ["enter", "exit"]

        # Verify real LocketApiClient.connection_scope() works cleanly via runner
        real_client = LocketApiClient(cfg)
        scope_calls = 0
        orig_scope = real_client.connection_scope

        @contextlib.contextmanager
        def spy_scope() -> Any:
            nonlocal scope_calls
            scope_calls += 1
            with orig_scope():
                yield

        real_client.connection_scope = spy_scope  # type: ignore[method-assign]
        real_client.create_account = MagicMock(return_value=ApiResult(ok=False, status_code=400))  # type: ignore[method-assign]
        runner_real = LocketRunner(cfg, real_client, ProxyPool(allow_direct=True), quiet=True)
        assert (
            runner_real.run_account_pipeline(
                worker_id=0,
                target_uid="TargetUid123456789012345",
                stop_event=threading.Event(),
            )
            == 0
        )
        assert scope_calls == 1

    def test_rate_limit_backoff_waits_exponentially_and_aborts_promptly_on_stop(self) -> None:
        cfg = ToolConfig(num_threads=1, requests_per_account=1, no_color=True)
        call_times: list[float] = []

        def rate_limited_then_ok(*_args: Any, **_kwargs: Any) -> ApiResult:
            call_times.append(time.monotonic())
            if len(call_times) <= 2:
                return ApiResult(ok=False, status_code=429, rate_limited=True, error_code="429")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=rate_limited_then_ok)
        runner = LocketRunner(
            cfg,
            api,
            ProxyPool(allow_direct=True),
            max_consecutive_failures=5,
            rate_limit_backoff=0.05,
            quiet=True,
        )
        assert runner.rate_limit_backoff == pytest.approx(0.05)

        runner.run_friend_requests("TargetUid123456789012345", max_accounts=1)
        assert len(call_times) == 3
        # 1st 429 waits ~0.05s, 2nd 429 waits ~0.10s (total >= ~0.12s)
        assert (call_times[1] - call_times[0]) >= 0.03
        assert (call_times[2] - call_times[1]) >= 0.07

        # Aborts promptly on stop_event instead of sleeping full backoff.
        stop_ev = threading.Event()
        api_abort = _make_api_mock(
            create_side_effect=lambda *_a, **_kw: ApiResult(
                ok=False, status_code=429, rate_limited=True, error_code="429"
            )
        )
        runner_abort = LocketRunner(
            cfg,
            api_abort,
            ProxyPool(allow_direct=True),
            max_consecutive_failures=5,
            rate_limit_backoff=5.0,
            quiet=True,
        )
        stopper = threading.Timer(0.08, stop_ev.set)
        stopper.daemon = True
        stopper.start()
        start = time.monotonic()
        try:
            runner_abort.run_friend_requests("TargetUid123456789012345", stop_event=stop_ev)
        finally:
            stopper.cancel()
        assert (time.monotonic() - start) < 1.0

    def test_run_friend_requests_reloads_rotated_appcheck_token_on_disk_after_429s(
        self, tmp_path: Path
    ) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": "stale_tok_111",
                    "app_check_expiry": 9_999_999_999.0,
                    "endpoints": {"createAccountWithEmailPassword": "https://api.locketcamera.com/createAccountWithEmailPassword"},
                }
            ),
            encoding="utf-8",
        )
        cfg = ToolConfig(
            token_file=str(token_path),
            captured_api_file=str(captured_path),
            num_threads=1,
            requests_per_account=1,
            no_color=True,
        )
        ts = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            default_ttl_seconds=1800,
        )
        ts.save(
            TokenBundle(
                app_check_token="stale_tok_111",
                expiry=9_999_999_999.0,
                source="captured_api",
            )
        )

        seen_tokens: list[str] = []

        def fake_create(*_args: Any, **_kwargs: Any) -> ApiResult:
            active_tok = ts.get_app_check_token(force_refresh=False)
            seen_tokens.append(active_tok)
            if len(seen_tokens) == 2:
                # Simulate external `--ios-mitm --watch` rotating captured_api.json & token.json on disk.
                captured_path.write_text(
                    json.dumps(
                        {
                            "app_check_token": "fresh_tok_222",
                            "app_check_expiry": 9_999_999_999.0,
                            "endpoints": {"createAccountWithEmailPassword": "https://api.locketcamera.com/createAccountWithEmailPassword"},
                        }
                    ),
                    encoding="utf-8",
                )
                token_path.write_text(
                    json.dumps(
                        TokenBundle(
                            app_check_token="fresh_tok_222",
                            expiry=9_999_999_999.0,
                            source="captured_api",
                        ).to_dict()
                    ),
                    encoding="utf-8",
                )
            if active_tok == "stale_tok_111":
                return ApiResult(ok=False, status_code=429, rate_limited=True, error_code="429")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(create_side_effect=fake_create)
        api.token_sync = ts
        api.captured_profile = json.loads(captured_path.read_text(encoding="utf-8"))
        stats = SessionStats()
        runner = LocketRunner(
            cfg,
            api,
            ProxyPool(allow_direct=True),
            token_sync=ts,
            stats=stats,
            max_consecutive_failures=5,
            rate_limit_backoff=0.0,
            quiet=True,
        )

        runner.run_friend_requests("TargetUid123456789012345", max_accounts=1)

        assert seen_tokens == ["stale_tok_111", "stale_tok_111", "fresh_tok_222"]
        assert api.captured_profile["app_check_token"] == "fresh_tok_222"
        assert api.send_friend_request.call_count == 1
        assert stats.token_resyncs >= 1

        # Also verify updating ONLY captured_api.json on disk (without pre-writing token.json) syncs via sync_from_captured_profile.
        seen_tokens.clear()

        def fake_create_profile_only(*_args: Any, **_kwargs: Any) -> ApiResult:
            active_tok = ts.get_app_check_token(force_refresh=False)
            seen_tokens.append(active_tok)
            if len(seen_tokens) == 2:
                captured_path.write_text(
                    json.dumps(
                        {
                            "app_check_token": "profile_only_tok_333",
                            "app_check_expiry": 9_999_999_999.0,
                            "endpoints": {"createAccountWithEmailPassword": "https://api.locketcamera.com/createAccountWithEmailPassword"},
                        }
                    ),
                    encoding="utf-8",
                )
            if active_tok == "fresh_tok_222":
                return ApiResult(ok=False, status_code=429, rate_limited=True, error_code="429")
            return ApiResult(ok=True, status_code=200)

        api2 = _make_api_mock(create_side_effect=fake_create_profile_only)
        api2.token_sync = ts
        api2.captured_profile = json.loads(captured_path.read_text(encoding="utf-8"))
        runner2 = LocketRunner(
            cfg,
            api2,
            ProxyPool(allow_direct=True),
            token_sync=ts,
            stats=stats,
            max_consecutive_failures=5,
            rate_limit_backoff=0.0,
            quiet=True,
        )
        runner2.run_friend_requests("TargetUid123456789012345", max_accounts=1)
        assert seen_tokens == ["fresh_tok_222", "fresh_tok_222", "profile_only_tok_333"]
        assert api2.captured_profile["app_check_token"] == "profile_only_tok_333"


# ---------------------------------------------------------------------------
# run_delete_incoming
# ---------------------------------------------------------------------------


class TestRunDeleteIncoming:
    def test_empty_incoming_list_returns_zero(self) -> None:
        cfg = ToolConfig(no_color=True)
        api = _make_api_mock(incoming_items=[])
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), quiet=True)

        deleted = runner.run_delete_incoming("me@example.com", "secret")
        assert deleted == 0
        api.delete_friend_request.assert_not_called()

    def test_exact_limit_enforced_across_concurrent_threads(self) -> None:
        cfg = ToolConfig(num_threads=10, no_color=True)
        items = [{"user_uid": f"uid_{i:03d}"} for i in range(25)]

        def slow_delete(*_args: Any, **_kwargs: Any) -> ApiResult:
            time.sleep(0.01)
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(incoming_items=items, delete_side_effect=slow_delete)
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), quiet=True)

        deleted = runner.run_delete_incoming("me@example.com", "secret", limit=7, num_threads=6)
        assert deleted == 7
        assert api.delete_friend_request.call_count == 7
        assert runner.stats.active_threads == 0

    def test_delete_retries_remaining_items_if_one_fails(self) -> None:
        cfg = ToolConfig(num_threads=2, no_color=True)
        items = [{"user_uid": f"uid_{i}"} for i in range(5)]

        def partial_fail(_id_tok: str, uid: str, **_kwargs: Any) -> ApiResult:
            if uid == "uid_0":
                return ApiResult(ok=False, status_code=404, error_code="NOT_FOUND")
            return ApiResult(ok=True, status_code=200)

        api = _make_api_mock(incoming_items=items, delete_side_effect=partial_fail)
        runner = LocketRunner(cfg, api, ProxyPool(allow_direct=True), quiet=True)

        deleted = runner.run_delete_incoming("me@example.com", "secret", limit=3, num_threads=2)
        assert deleted == 3
