from __future__ import annotations

from pathlib import Path
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import requests

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pvta_spamlocket.proxy_pool import ProxyEntry, ProxyPool, parse_proxy_line


class TestParseProxyLine:
    @pytest.mark.parametrize(
        ("line", "expected"),
        [
            ("1.2.3.4:8080", ("http", "1.2.3.4", 8080, None, None)),
            ("proxy.example.com:3128", ("http", "proxy.example.com", 3128, None, None)),
            ("http://10.0.0.1:8080", ("http", "10.0.0.1", 8080, None, None)),
            ("HTTPS://Proxy.Local:8443/", ("https", "proxy.local", 8443, None, None)),
            ("socks4://184.178.172.5:15303", ("socks4", "184.178.172.5", 15303, None, None)),
            ("socks5://192.111.137.34:18765", ("socks5", "192.111.137.34", 18765, None, None)),
            (
                "http://alice:secret@1.2.3.4:8080",
                ("http", "1.2.3.4", 8080, "alice", "secret"),
            ),
            (
                "socks5://bob:p%40ss%3A1@proxy.host:1080",
                ("socks5", "proxy.host", 1080, "bob", "p@ss:1"),
            ),
            (
                "14.225.42.221:42887:yfuo7q8r:yFUO7q8r",
                ("http", "14.225.42.221", 42887, "yfuo7q8r", "yFUO7q8r"),
            ),
            (
                "proxy.ufpr.br:3128:ieda.schleger@ufpr.br:Ied@_2018",
                ("http", "proxy.ufpr.br", 3128, "ieda.schleger@ufpr.br", "Ied@_2018"),
            ),
            (
                "user1:pass1@198.51.100.10:9090",
                ("http", "198.51.100.10", 9090, "user1", "pass1"),
            ),
            (
                "(Socks4)184.178.172.5:15303",
                ("socks4", "184.178.172.5", 15303, None, None),
            ),
            (
                "(Socks5)208.65.90.21:4145",
                ("socks5", "208.65.90.21", 4145, None, None),
            ),
            ("1.2.3.4:8080 # fast node", ("http", "1.2.3.4", 8080, None, None)),
            (
                "socks5://user:pass@[2001:db8::1]:1080",
                ("socks5", "2001:db8::1", 1080, "user", "pass"),
            ),
            (
                "(rotating)rotating.example.com:6969:proxyuser:proxypass",
                ("http", "rotating.example.com", 6969, "proxyuser", "proxypass"),
            ),
            (
                "(rotating+socks5)rotating.example.com:6969:proxyuser:proxypass",
                ("socks5", "rotating.example.com", 6969, "proxyuser", "proxypass"),
            ),
            (
                "rotating.example.com:6969:proxyuser:proxypass # rotating",
                ("http", "rotating.example.com", 6969, "proxyuser", "proxypass"),
            ),
        ],
    )
    def test_valid_formats(self, line: str, expected: tuple) -> None:
        entry = parse_proxy_line(line)
        assert entry is not None
        assert (entry.scheme, entry.host, entry.port, entry.username, entry.password) == expected

    @pytest.mark.parametrize(
        "line",
        [
            "",
            "   ",
            "\n",
            "# comment line",
            "   # indented comment",
            "1.2.3.4:0",
            "1.2.3.4:65536",
            "1.2.3.4:-80",
            "1.2.3.4:notaport",
            "1.2.3.4",
            ":8080",
            "999.999.999.999:8080",
            "1.2.3:8080",
            "ftp://1.2.3.4:21",
            "http://1.2.3.4:8080/bad/path",
            "1.2.3.4:8080:onlyuser",
            "Cheapluxury, [5/27/2025 12:41 AM]",
        ],
    )
    def test_invalid_and_ignored_lines(self, line: str) -> None:
        assert parse_proxy_line(line) is None

    def test_as_requests_proxies_encodes_credentials_and_schemes(self) -> None:
        entry = parse_proxy_line("proxy.ufpr.br:3128:ieda.schleger@ufpr.br:Ied@_2018")
        assert entry is not None
        expected_url = "http://ieda.schleger%40ufpr.br:Ied%40_2018@proxy.ufpr.br:3128"
        assert entry.as_requests_proxies() == {"http": expected_url, "https": expected_url}

        socks_entry = parse_proxy_line("socks5://user:pass@127.0.0.1:1080")
        assert socks_entry is not None
        assert socks_entry.as_requests_proxies() == {
            "http": "socks5://user:pass@127.0.0.1:1080",
            "https": "socks5://user:pass@127.0.0.1:1080",
        }

    def test_parses_workspace_proxy_txt_without_crashing(self) -> None:
        repo_proxy = Path(__file__).resolve().parents[1] / "proxy.txt"
        if not repo_proxy.exists():
            pytest.skip("proxy.txt not present")
        pool = ProxyPool()
        loaded = pool.load_from_file(repo_proxy)
        assert loaded >= 1
        assert len(pool) >= 1
        assert pool.has_rotating() is True
        assert pool.effective_concurrency() >= 50

    def test_parses_1200_entry_mixed_format_stress(self) -> None:
        mixed_lines: list[str] = []
        for idx in range(1200):
            a = 10 + (idx // 250)
            b = idx % 250
            port = 10000 + idx
            mode = idx % 6
            if mode == 0:
                mixed_lines.append(f"{a}.1.{b}.1:{port}")
            elif mode == 1:
                mixed_lines.append(f"node{idx}.example.com:{port}:u{idx}:p{idx}")
            elif mode == 2:
                mixed_lines.append(f"(Socks4){a}.2.{b}.2:{port}")
            elif mode == 3:
                mixed_lines.append(f"(Socks5){a}.3.{b}.3:{port}")
            elif mode == 4:
                mixed_lines.append(f"https://user{idx}:pass{idx}@{a}.4.{b}.4:{port}")
            else:
                mixed_lines.append(f"(rotating+socks5){a}.5.{b}.5:{port}:rw{idx}:rp{idx}")
        mixed_lines.extend(["", "# comment", "not-a-proxy"])

        pool = ProxyPool(mixed_lines)
        assert len(pool) == 1200
        assert pool.stats()["alive"] == 1200


class TestLoadingAndFetching:
    def test_load_from_file_missing_and_deduplication(self, tmp_path: Path) -> None:
        pool = ProxyPool()
        assert pool.load_from_file(tmp_path / "does_not_exist.txt") == 0
        assert len(pool) == 0

        proxy_file = tmp_path / "proxies.txt"
        proxy_file.write_text(
            "# header comment\n"
            "\n"
            "1.2.3.4:8080\n"
            "http://1.2.3.4:8080\n"
            "1.2.3.4:8080 # duplicate with comment\n"
            "socks5://1.2.3.4:8080\n"
            "5.6.7.8:3128:user:pass\n"
            "5.6.7.8:3128:user:pass\n"
            "bad_line_here\n",
            encoding="utf-8",
        )
        added = pool.load_from_file(proxy_file)
        assert added == 3
        assert len(pool) == 3

    def test_load_from_file_latin1_fallback(self, tmp_path: Path) -> None:
        proxy_file = tmp_path / "latin1.txt"
        proxy_file.write_bytes(b"# caf\xe9\n10.1.2.3:8080\n")
        pool = ProxyPool()
        assert pool.load_from_file(proxy_file) == 1

    def test_fetch_from_urls_handles_failures_and_latin1(self) -> None:
        ok_utf8 = MagicMock(spec=requests.Response)
        ok_utf8.content = b"1.1.1.1:8080\n2.2.2.2:8080\n"
        ok_utf8.raise_for_status.return_value = None

        ok_latin1 = MagicMock(spec=requests.Response)
        ok_latin1.content = b"# caf\xff\n2.2.2.2:8080\n3.3.3.3:8080\n"
        ok_latin1.raise_for_status.return_value = None

        def fake_get(url: str, timeout: float = 10.0) -> MagicMock:
            if "fail" in url:
                raise requests.exceptions.ConnectionError("boom")
            if "latin1" in url:
                return ok_latin1
            return ok_utf8

        pool = ProxyPool()
        with patch("pvta_spamlocket.proxy_pool.requests.get", side_effect=fake_get):
            added = pool.fetch_from_urls(
                [
                    "https://example.com/fail.txt",
                    "https://example.com/utf8.txt",
                    "https://example.com/latin1.txt",
                ],
                timeout=3.0,
            )

        assert added == 3
        assert pool.stats()["total"] == 3


class TestPoolModesAndSizes:
    @pytest.mark.parametrize("count", [1, 5, 50, 5000])
    def test_no_arbitrary_minimum_200_limit(self, count: int) -> None:
        lines = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}:{1000 + (i % 50000)}" for i in range(1, count + 1)]
        pool = ProxyPool(lines)
        assert len(pool) == count
        assert pool.stats()["alive"] == count

        entry = pool.acquire_entry(timeout=1.0)
        assert entry is not None
        pool.release(entry, success=True)

    def test_allow_direct_empty_and_busy_does_not_starve(self) -> None:
        empty_direct = ProxyPool(allow_direct=True)
        assert empty_direct.stats()["direct_mode"] is True
        start = time.monotonic()
        assert empty_direct.acquire(timeout=2.0) is None
        assert time.monotonic() - start < 0.2

        pool = ProxyPool(["1.2.3.4:8080"], allow_direct=True)
        entry = pool.acquire_entry(timeout=1.0)
        assert entry is not None
        # While sole proxy is checked out, another acquire immediately yields None (direct slot).
        start = time.monotonic()
        assert pool.acquire(timeout=2.0) is None
        assert time.monotonic() - start < 0.2

        pool.release(entry, success=True)
        reacquired = pool.acquire_entry(timeout=1.0)
        assert reacquired is entry

    def test_strict_mode_empty_or_all_dead_returns_none_fast(self) -> None:
        pool = ProxyPool(allow_direct=False)
        start = time.monotonic()
        assert pool.acquire(timeout=2.0) is None
        assert time.monotonic() - start < 0.2


class TestRotationCooldownAndFailures:
    def test_requeues_healthy_proxy_instead_of_discarding(self) -> None:
        pool = ProxyPool(["1.2.3.4:8080"], max_uses_per_proxy=0)
        for i in range(15):
            entry = pool.acquire_entry(timeout=0.5)
            assert entry is not None
            assert entry.uses == i + 1
            pool.release(entry, success=True)
        assert pool.stats() == {"total": 1, "alive": 1, "cooldown": 0, "dead": 0, "direct_mode": False}

    def test_cooldown_on_rate_limit_429_and_recovery(self) -> None:
        pool = ProxyPool(
            ["1.1.1.1:8080", "2.2.2.2:8080"],
            cooldown_seconds=0.15,
            max_consecutive_failures=2,
        )
        p1 = pool.acquire_entry(timeout=0.5)
        assert p1 is not None and p1.host == "1.1.1.1"
        pool.release(p1, success=False, rate_limited=True)

        stats = pool.stats()
        assert stats["cooldown"] == 1
        assert stats["alive"] == 1
        assert stats["dead"] == 0

        # Healthy proxy 2.2.2.2 is chosen while 1.1.1.1 is cooling down.
        p2 = pool.acquire_entry(timeout=0.5)
        assert p2 is not None and p2.host == "2.2.2.2"
        pool.release(p2, success=False, rate_limited=True)

        # Both in cooldown: short timeout returns None, longer timeout waits for cooldown expiry.
        assert pool.acquire_entry(timeout=0.02) is None
        recovered = pool.acquire_entry(timeout=1.0)
        assert recovered is not None
        assert recovered.dead is False
        assert recovered.failures == 0

    def test_max_uses_per_proxy_triggers_rotation_cooldown_and_resets(self) -> None:
        pool = ProxyPool(
            ["1.1.1.1:8080", "2.2.2.2:8080"],
            max_uses_per_proxy=2,
            cooldown_seconds=0.15,
        )
        # Round-robin: p1(1), p2(1), p1(2 -> cooldown), p2(2 -> cooldown)
        for expected_host in ("1.1.1.1", "2.2.2.2", "1.1.1.1", "2.2.2.2"):
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None and e.host == expected_host
            pool.release(e, success=True)

        assert pool.stats()["cooldown"] == 2
        assert pool.acquire_entry(timeout=0.02) is None

        reused = pool.acquire_entry(timeout=1.0)
        assert reused is not None
        assert reused.uses == 1

    def test_permanent_drop_after_max_consecutive_failures(self) -> None:
        pool = ProxyPool(
            ["1.1.1.1:8080", "2.2.2.2:8080"],
            max_consecutive_failures=3,
        )
        # 2 failures then 1 success resets streak on 1.1.1.1
        for _ in range(2):
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None
            if e.host == "1.1.1.1":
                pool.release(e, success=False)
            else:
                pool.release(e, success=True)
                e = pool.acquire_entry(timeout=0.5)
                assert e is not None and e.host == "1.1.1.1"
                pool.release(e, success=False)

        # Acquire 1.1.1.1 and succeed -> failures resets to 0
        while True:
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None
            if e.host == "1.1.1.1":
                pool.release(e, success=True)
                assert e.failures == 0
                assert e.dead is False
                break
            pool.release(e, success=True)

        # Now fail 1.1.1.1 three times consecutively -> dead=True
        failures_applied = 0
        while failures_applied < 3:
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None
            if e.host == "1.1.1.1":
                failures_applied += 1
                pool.release(e, success=False)
            else:
                pool.release(e, success=True)

        stats = pool.stats()
        assert stats["dead"] == 1
        assert stats["alive"] == 1

        # Remaining acquisitions always return 2.2.2.2
        for _ in range(4):
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None and e.host == "2.2.2.2"
            pool.release(e, success=True)

        # Explicit dead=True drops 2.2.2.2 immediately
        e2 = pool.acquire_entry(timeout=0.5)
        assert e2 is not None
        pool.release(e2, dead=True)
        assert pool.stats() == {"total": 2, "alive": 0, "cooldown": 0, "dead": 2, "direct_mode": False}
        assert pool.acquire_entry(timeout=0.5) is None

    def test_acquire_dict_and_release_dict_and_lease_context(self) -> None:
        pool = ProxyPool(["1.2.3.4:8080"])
        proxies = pool.acquire(timeout=0.5)
        assert proxies == {"http": "http://1.2.3.4:8080", "https": "http://1.2.3.4:8080"}
        pool.release(proxies, success=True)

        with pool.lease(timeout=0.5) as entry:
            assert entry is not None and entry.host == "1.2.3.4"

        with pytest.raises(requests.exceptions.ProxyError):
            with pool.lease(timeout=0.5) as entry:
                assert entry is not None
                raise requests.exceptions.ProxyError("tunnel closed")

        assert pool.stats()["dead"] == 1


class TestLiveValidation:
    def test_validate_proxies_filters_live_concurrently(self) -> None:
        pool = ProxyPool(
            [
                "1.1.1.1:8080",
                "2.2.2.2:8080",
                "3.3.3.3:8080",
                "4.4.4.4:8080",
            ]
        )

        def fake_get(url: str, proxies: dict[str, str], timeout: float) -> MagicMock:
            proxy_url = proxies["http"]
            resp = MagicMock(spec=requests.Response)
            if "1.1.1.1" in proxy_url:
                resp.status_code = 204
                return resp
            if "3.3.3.3" in proxy_url:
                resp.status_code = 200
                return resp
            if "2.2.2.2" in proxy_url:
                resp.status_code = 407
                return resp
            raise requests.exceptions.ProxyError("dead proxy")

        with patch("pvta_spamlocket.proxy_pool.requests.get", side_effect=fake_get):
            live = pool.validate_proxies(
                test_url="https://www.google.com/generate_204",
                max_workers=4,
                timeout=1.0,
            )

        assert {p.host for p in live} == {"1.1.1.1", "3.3.3.3"}
        assert pool.stats() == {"total": 2, "alive": 2, "cooldown": 0, "dead": 0, "direct_mode": False}

    def test_validate_proxies_can_retain_dead_when_requested(self) -> None:
        pool = ProxyPool(["1.1.1.1:8080", "2.2.2.2:8080"])

        def fake_get(url: str, proxies: dict[str, str], timeout: float) -> MagicMock:
            if "1.1.1.1" in proxies["http"]:
                resp = MagicMock(spec=requests.Response)
                resp.status_code = 200
                return resp
            raise requests.exceptions.ConnectTimeout("timeout")

        with patch("pvta_spamlocket.proxy_pool.requests.get", side_effect=fake_get):
            live = pool.validate_proxies(max_workers=2, timeout=0.5, remove_dead=False)

        assert len(live) == 1
        assert pool.stats() == {"total": 2, "alive": 1, "cooldown": 0, "dead": 1, "direct_mode": False}


class TestConcurrency:
    def test_condition_wakes_waiter_when_proxy_released(self) -> None:
        pool = ProxyPool(["1.2.3.4:8080"])
        first = pool.acquire_entry(timeout=0.5)
        assert first is not None

        acquired: list[ProxyEntry] = []

        def waiter() -> None:
            e = pool.acquire_entry(timeout=2.0)
            if e is not None:
                acquired.append(e)
                pool.release(e, success=True)

        t = threading.Thread(target=waiter)
        t.start()
        time.sleep(0.05)
        pool.release(first, success=True)
        t.join(timeout=2.0)

        assert not t.is_alive()
        assert len(acquired) == 1
        assert acquired[0] is first

    def test_multithreaded_acquire_release_no_double_lease_or_starvation(self) -> None:
        pool = ProxyPool(
            ["10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.3:8080", "10.0.0.4:8080"],
            max_uses_per_proxy=0,
            cooldown_seconds=0.05,
            max_consecutive_failures=10,
        )
        active_hosts: set[str] = set()
        check_lock = threading.Lock()
        errors: list[str] = []
        completed = 0

        def worker(worker_id: int) -> None:
            nonlocal completed
            for step in range(15):
                entry = pool.acquire_entry(timeout=3.0)
                if entry is None:
                    errors.append(f"worker-{worker_id} timed out at step {step}")
                    return
                with check_lock:
                    if entry.host in active_hosts:
                        errors.append(f"concurrent duplicate lease for {entry.host}")
                    active_hosts.add(entry.host)
                time.sleep(0.002)
                with check_lock:
                    active_hosts.discard(entry.host)
                    completed += 1
                if (worker_id + step) % 11 == 0:
                    pool.release(entry, success=False, rate_limited=True)
                else:
                    pool.release(entry, success=True)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert not errors
        assert completed == 180
        stats = pool.stats()
        assert stats["total"] == 4
        assert stats["dead"] == 0
        assert stats["alive"] + stats["cooldown"] + stats["dead"] == stats["total"]


class TestRotatingProxies:
    def test_rotating_prefix_and_inline_comment_tags(self) -> None:
        e1 = parse_proxy_line("(rotating)rotating.example.com:6969:proxyuser:proxypass")
        assert e1 is not None
        assert e1.rotating is True
        assert e1.scheme == "http"
        assert e1.raw == "(rotating)rotating.example.com:6969:proxyuser:proxypass"

        e2 = parse_proxy_line("(ROTATING+SOCKS5)rotating.example.com:6969:proxyuser:proxypass")
        assert e2 is not None
        assert e2.rotating is True
        assert e2.scheme == "socks5"

        e3 = parse_proxy_line("rotating.example.com:6969:proxyuser:proxypass # rotating")
        assert e3 is not None
        assert e3.rotating is True
        assert e3.raw == "rotating.example.com:6969:proxyuser:proxypass # rotating"

        e4 = parse_proxy_line("1.2.3.4:8080 # fast node")
        assert e4 is not None
        assert e4.rotating is False

        e5 = parse_proxy_line("(rotating)socks5://alice:pw@1.2.3.4:1080")
        assert e5 is not None
        assert e5.rotating is True
        assert e5.scheme == "socks5"
        assert e5.username == "alice"

    def test_duplicate_threshold_promotes_to_rotating_without_breaking_small_dedup(self) -> None:
        small_pool = ProxyPool(["1.2.3.4:8080"] * 4)
        assert len(small_pool) == 1
        assert small_pool.has_rotating() is False
        assert small_pool.effective_concurrency() == 1

        line = "rotating.example.com:6969:proxyuser:proxypass"
        promoted_pool = ProxyPool([line] * 100)
        assert len(promoted_pool) == 1
        assert promoted_pool.has_rotating() is True
        assert promoted_pool.effective_concurrency() == 100
        assert set(promoted_pool.stats().keys()) == {"total", "alive", "cooldown", "dead", "direct_mode"}
        assert promoted_pool.stats() == {
            "total": 1,
            "alive": 1,
            "cooldown": 0,
            "dead": 0,
            "direct_mode": False,
        }

        explicit_pool = ProxyPool([line], rotating=True, rotating_concurrency=25)
        assert explicit_pool.has_rotating() is True
        assert explicit_pool.effective_concurrency() == 25

    def test_single_rotating_gateway_serves_concurrent_threads_without_starving(self) -> None:
        pool = ProxyPool(
            ["rotating.example.com:6969:proxyuser:proxypass"],
            allow_direct=False,
            rotating=True,
            rotating_concurrency=12,
        )
        barrier = threading.Barrier(12, timeout=3.0)
        leased_hosts: list[str] = []
        lock = threading.Lock()
        errors: list[str] = []

        def worker() -> None:
            entry = pool.acquire_entry(timeout=2.0)
            if entry is None:
                errors.append("got None in strict rotating mode")
                return
            try:
                barrier.wait()
                with lock:
                    leased_hosts.append(entry.host)
            except threading.BrokenBarrierError:
                errors.append("threads could not hold rotating entry concurrently")
            finally:
                pool.release(entry, success=True)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        assert not errors
        assert len(leased_hosts) == 12

        # Concurrency cap is respected when rotating_concurrency is smaller than demand.
        capped = ProxyPool(["1.2.3.4:8080"], allow_direct=False, rotating=True, rotating_concurrency=2)
        a1 = capped.acquire_entry(timeout=0.5)
        a2 = capped.acquire_entry(timeout=0.5)
        assert a1 is not None and a2 is not None
        assert capped.acquire_entry(timeout=0.04) is None
        capped.release(a1, success=True)
        a3 = capped.acquire_entry(timeout=0.5)
        assert a3 is a1
        capped.release(a2, success=True)
        capped.release(a3, success=True)

    def test_rotating_gateway_survives_transient_peer_errors_and_zero_cooldown(self) -> None:
        pool = ProxyPool(
            ["rotating.example.com:6969:proxyuser:proxypass"],
            allow_direct=False,
            rotating=True,
            rotating_concurrency=10,
            max_uses_per_proxy=3,
            cooldown_seconds=30.0,
            rotating_cooldown_seconds=0.0,
            max_consecutive_failures=3,
        )

        # Single dead=True or failed peer does NOT kill the rotating gateway.
        for _ in range(5):
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None
            pool.release(e, success=False, dead=True)
        assert pool.stats()["dead"] == 0
        assert pool.stats()["alive"] == 1

        # A healthy completion resets failure streak to 0.
        e = pool.acquire_entry(timeout=0.5)
        assert e is not None
        pool.release(e, success=True)
        assert e.failures == 0

        # 429 rate_limited=True with rotating_cooldown_seconds=0.0 and >max_uses_per_proxy does not block.
        for _ in range(6):
            e = pool.acquire_entry(timeout=0.2)
            assert e is not None
            pool.release(e, success=False, rate_limited=True)
            e_ok = pool.acquire_entry(timeout=0.2)
            assert e_ok is not None
            pool.release(e_ok, success=True)
        assert pool.stats()["cooldown"] == 0
        assert pool.stats()["alive"] == 1

        # Threshold max(20, 3*5) = 20 consecutive failures permanently marks rotating gateway dead.
        for _ in range(20):
            e = pool.acquire_entry(timeout=0.5)
            assert e is not None
            pool.release(e, success=False, dead=True)
        assert pool.stats()["dead"] == 1
        assert pool.effective_concurrency() == 0
        assert pool.acquire_entry(timeout=0.1) is None

    def test_validate_proxies_retries_transient_errors_for_rotating_entry(self) -> None:
        pool = ProxyPool(
            ["(rotating)rotating.example.com:6969:proxyuser:proxypass", "9.9.9.9:8080"],
            rotating_concurrency=20,
        )
        attempts: dict[str, int] = {}

        def fake_get(url: str, proxies: dict[str, str], timeout: float) -> MagicMock:
            proxy_url = proxies["http"]
            attempts[proxy_url] = attempts.get(proxy_url, 0) + 1
            if "rotating.example.com" in proxy_url:
                if attempts[proxy_url] < 3:
                    raise requests.exceptions.ProxyError("transient exit peer drop")
                resp = MagicMock(spec=requests.Response)
                resp.status_code = 204
                return resp
            raise requests.exceptions.ProxyError("static dead")

        with patch("pvta_spamlocket.proxy_pool.requests.get", side_effect=fake_get):
            live = pool.validate_proxies(max_workers=2, timeout=1.0)

        assert len(live) == 1
        assert live[0].host == "rotating.example.com"
        assert pool.has_rotating() is True
        assert pool.effective_concurrency() == 20
