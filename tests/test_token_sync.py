"""Comprehensive unit and concurrency tests for pvta_spamlocket.token_sync."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from pvta_spamlocket.token_sync import (
    DEFAULT_ANDROID_CERT,
    DEFAULT_ANDROID_PACKAGE,
    DEFAULT_SECURETOKEN_URL,
    DEFAULT_VERIFY_PASSWORD_URL,
    TokenBundle,
    TokenSyncError,
    TokenSyncManager,
    is_error_app_check_token,
)


# ---------------------------------------------------------------------------
# TokenBundle & legacy token.json migration
# ---------------------------------------------------------------------------


class TestTokenBundle:
    def test_defaults_and_ttl_expiry_helpers(self) -> None:
        now = 1_750_000_000.0
        bundle = TokenBundle(
            app_check_token="eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.payload_data_1234567890.signature_xyz",
            expiry=now + 120.0,
            created_at=now - 60.0,
        )
        assert bundle.source == "cache"
        assert bundle.android_package == DEFAULT_ANDROID_PACKAGE
        assert bundle.ttl_seconds(now=now) == pytest.approx(120.0)
        assert bundle.is_expired(margin_seconds=60.0, now=now) is False
        assert bundle.has_valid_app_check(margin_seconds=60.0, now=now) is True

        # Within margin window (remaining 50s <= 60s margin)
        assert bundle.is_expired(margin_seconds=60.0, now=now + 70.0) is True
        assert bundle.has_valid_app_check(margin_seconds=60.0, now=now + 70.0) is False
        assert bundle.is_expired(margin_seconds=30.0, now=now + 70.0) is False

        # Empty token is invalid even with future expiry
        empty_bundle = TokenBundle(app_check_token="", expiry=now + 1000.0)
        assert empty_bundle.has_valid_app_check(now=now) is False
        assert empty_bundle.masked_token() == ""

    def test_masked_token_handles_long_medium_short_and_override(self) -> None:
        long_tok = "ABCDEFGHIJ_middle_secret_part_1234567890"
        bundle = TokenBundle(app_check_token=long_tok)
        assert bundle.masked_token() == "ABCDEFGHIJ...1234567890"
        assert bundle.masked_token("short") == "*****"
        assert bundle.masked_token("123456789012") == "123...012"

    def test_from_dict_migrates_legacy_token_json_and_round_trips(self) -> None:
        now = time.time()
        legacy_payload = {
            "token": "legacy_appcheck_token_ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "expiry": now + 1740.0,
            "created_at": now,
        }
        bundle = TokenBundle.from_dict(legacy_payload)
        assert bundle.app_check_token == legacy_payload["token"]
        assert bundle.expiry == pytest.approx(legacy_payload["expiry"])
        assert bundle.created_at == pytest.approx(legacy_payload["created_at"])
        assert bundle.source == "cache"
        assert bundle.android_package == "com.locket.Locket"
        assert bundle.has_valid_app_check() is True

        exported = bundle.to_dict()
        assert exported["app_check_token"] == legacy_payload["token"]
        assert "token" not in exported
        reloaded = TokenBundle.from_dict(exported)
        assert reloaded == bundle

    def test_from_dict_rejects_invalid_inputs(self) -> None:
        with pytest.raises(TokenSyncError):
            TokenBundle.from_dict(["not", "a", "mapping"])  # type: ignore[arg-type]
        with pytest.raises(TokenSyncError):
            TokenBundle.from_dict({"app_check_token": "abc", "expiry": "not-a-number"})
        with pytest.raises(TokenSyncError):
            TokenBundle.from_dict({"app_check_token": "abc", "expiry": float("nan")})

    def test_error_app_check_token_detection_and_serialization(self) -> None:
        err_tok = "eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ=="
        assert is_error_app_check_token(err_tok) is True
        assert is_error_app_check_token("eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ") is True
        assert is_error_app_check_token("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig") is False
        assert is_error_app_check_token("not-base64-at-all") is False
        assert is_error_app_check_token("") is False

        err_bundle = TokenBundle(app_check_token=err_tok, expiry=time.time() + 100.0)
        assert err_bundle.app_check_is_error is True
        dumped = err_bundle.to_dict()
        assert dumped["app_check_is_error"] is True
        assert TokenBundle.from_dict(dumped).app_check_is_error is True
        # Legacy dict without explicit app_check_is_error still auto-detects it
        assert TokenBundle.from_dict({"token": err_tok, "expiry": time.time() + 100.0}).app_check_is_error is True

        real_bundle = TokenBundle(
            app_check_token="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
            expiry=time.time() + 100.0,
        )
        assert real_bundle.app_check_is_error is False


# ---------------------------------------------------------------------------
# Persistence, legacy token.json loading & atomic save
# ---------------------------------------------------------------------------


class TestPersistenceAndAtomicSave:
    def test_load_legacy_token_json_and_save_migrated_atomically(self, tmp_path: Path) -> None:
        token_path = tmp_path / "nested" / "token.json"
        token_path.parent.mkdir(parents=True)
        now = time.time()
        token_path.write_text(
            json.dumps(
                {
                    "token": "old_token_0123456789_abcdefghijklmnop",
                    "expiry": now + 900.0,
                    "created_at": now - 100.0,
                }
            ),
            encoding="utf-8",
        )

        mgr = TokenSyncManager(token_file=token_path, captured_api_file=tmp_path / "captured_api.json")
        loaded = mgr.load()
        assert loaded is not None
        assert loaded.app_check_token == "old_token_0123456789_abcdefghijklmnop"
        assert loaded.has_valid_app_check() is True
        assert mgr.get_app_check_token() == "old_token_0123456789_abcdefghijklmnop"

        # Save updated bundle and verify atomic replace leaves no temp files behind
        updated = TokenBundle(
            app_check_token="new_token_9876543210_zyxwvutsrqponml",
            expiry=now + 1740.0,
            created_at=now,
            source="manual",
            headers_template={"User-Agent": "com.locket.Locket/2.6.2"},
            firebase_api_key="AIzaSyTestKey",
        )
        saved_path = mgr.save(updated)
        assert saved_path == token_path
        tmp_leftovers = [p for p in token_path.parent.iterdir() if p.name.endswith(".tmp")]
        assert tmp_leftovers == []

        persisted = json.loads(token_path.read_text(encoding="utf-8"))
        assert persisted["app_check_token"] == updated.app_check_token
        assert persisted["source"] == "manual"
        assert persisted["firebase_api_key"] == "AIzaSyTestKey"

    def test_atomic_save_failure_cleans_up_temp_file_and_preserves_existing(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        mgr = TokenSyncManager(token_file=token_path)
        first = mgr.set_manual_token("stable_token_value_1234567890")

        second = TokenBundle(
            app_check_token="broken_replacement_token",
            expiry=time.time() + 1000.0,
            created_at=time.time(),
        )
        with patch("pvta_spamlocket.token_sync.os.replace", side_effect=OSError("disk full")):
            with pytest.raises(TokenSyncError, match="Failed to save token cache"):
                mgr.save(second)

        leftover_tmps = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
        assert leftover_tmps == []
        reloaded = mgr.load()
        assert reloaded is not None
        assert reloaded.app_check_token == first.app_check_token

    def test_load_missing_returns_none_and_corrupt_raises(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        mgr = TokenSyncManager(token_file=token_path)
        assert mgr.load() is None

        token_path.write_text("{broken json", encoding="utf-8")
        with pytest.raises(TokenSyncError, match="Invalid JSON"):
            mgr.load()


# ---------------------------------------------------------------------------
# Extraction from captured_api.json
# ---------------------------------------------------------------------------


class TestCapturedProfileSync:
    def test_sync_from_captured_profile_extracts_full_metadata_and_saves(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        now = time.time()

        captured_payload = {
            "app_check_token": "eyJAppCheckLiveTokenFromMuMu_1234567890",
            "app_check_expiry": now + 1800.0,
            "created_at": now - 10.0,
            "firebase_api_key": "AIzaSyB5dTd-xiLD5dEfWq5OpptnQtnMpE0W0u8",
            "firebase_gmpid": "1:641029076083:android:eac8183b796b856d4fa606",
            "android_package": "com.locket.Locket",
            "android_cert": "A1B2C3D4E5F60718293A",
            "headers_template": {
                "User-Agent": "com.locket.Locket/2.6.2 (Android 15)",
                "X-Firebase-AppCheck": "eyJAppCheckLiveTokenFromMuMu_1234567890",
                "X-Android-Package": "com.locket.Locket",
                "X-Android-Cert": "A1B2C3D4E5F60718293A",
                "X-Firebase-GMPID": "1:641029076083:android:eac8183b796b856d4fa606",
                "Accept-Language": "vi-VN,vi;q=0.9",
            },
            "endpoints": {
                "createAccountWithEmailPasswordV2": {
                    "method": "POST",
                    "url": "https://api.locketcamera.com/createAccountWithEmailPasswordV2",
                }
            },
        }
        captured_path.write_text(json.dumps(captured_payload), encoding="utf-8")

        mgr = TokenSyncManager(token_file=token_path, captured_api_file=captured_path)
        bundle = mgr.sync_from_captured_profile()
        assert bundle is not None
        assert bundle.app_check_token == captured_payload["app_check_token"]
        assert bundle.expiry == pytest.approx(captured_payload["app_check_expiry"])
        assert bundle.created_at == pytest.approx(captured_payload["created_at"])
        assert bundle.source == "captured_api"
        assert bundle.firebase_api_key == captured_payload["firebase_api_key"]
        assert bundle.firebase_gmpid == captured_payload["firebase_gmpid"]
        assert bundle.android_package == "com.locket.Locket"
        assert bundle.android_cert == "A1B2C3D4E5F60718293A"
        assert bundle.headers_template["User-Agent"] == "com.locket.Locket/2.6.2 (Android 15)"
        assert token_path.is_file()

    def test_sync_from_captured_profile_extracts_from_endpoints_and_default_ttl(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        created = time.time() - 5.0

        # Minimal profile without top-level app_check_token, expiry, or firebase_api_key
        captured_payload = {
            "created_at": created,
            "endpoints": {
                "verifyPassword": {
                    "method": "POST",
                    "url": "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaSyFromQueryKey",
                    "headers": {
                        "Host": "www.googleapis.com",
                        "Authorization": "Bearer should-not-leak",
                        "User-Agent": "FirebaseAuth-Android/22.3.1",
                        "X-Firebase-AppCheck": "tok_extracted_from_endpoint_headers",
                        "X-Android-Package": "com.locket.Locket",
                        "X-Android-Cert": "DEADBEEF1234",
                        "X-Firebase-GMPID": "1:641029076083:android:eac8183b796b856d4fa606",
                    },
                }
            },
        }
        captured_path.write_text(json.dumps(captured_payload), encoding="utf-8")

        mgr = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            default_ttl_seconds=1740,
        )
        bundle = mgr.sync_from_captured_profile()
        assert bundle is not None
        assert bundle.app_check_token == "tok_extracted_from_endpoint_headers"
        assert bundle.expiry == pytest.approx(created + 1740)
        assert bundle.firebase_api_key == "AIzaSyFromQueryKey"
        assert bundle.firebase_gmpid == "1:641029076083:android:eac8183b796b856d4fa606"
        assert bundle.android_cert == "DEADBEEF1234"
        assert "Authorization" not in bundle.headers_template
        assert "Host" not in bundle.headers_template

    def test_sync_from_captured_profile_returns_none_when_missing_or_empty(self, tmp_path: Path) -> None:
        mgr = TokenSyncManager(
            token_file=tmp_path / "token.json",
            captured_api_file=tmp_path / "missing.json",
        )
        assert mgr.sync_from_captured_profile() is None

        empty_profile = tmp_path / "empty_captured.json"
        empty_profile.write_text(json.dumps({"flows": []}), encoding="utf-8")
        assert mgr.sync_from_captured_profile(empty_profile) is None

    def test_sync_from_captured_profile_extracts_from_appcheck_flow_ttl(self, tmp_path: Path) -> None:
        captured_path = tmp_path / "captured_api.json"
        ts = time.time() - 20.0
        captured_path.write_text(
            json.dumps(
                {
                    "flows": [
                        {
                            "method": "POST",
                            "url": "https://firebaseappcheck.googleapis.com/v1/projects/641029076083/apps/app:exchangePlayIntegrityToken?key=AIzaFlowKey123",
                            "headers": {
                                "User-Agent": "okhttp/4.12.0",
                                "X-Android-Package": "com.locket.Locket",
                                "X-Android-Cert": "CERT1234",
                            },
                            "response_json": {
                                "token": "flow_appcheck_jwt_token",
                                "ttl": "3600s",
                            },
                            "timestamp": ts,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        mgr = TokenSyncManager(token_file=tmp_path / "token.json", captured_api_file=captured_path)
        bundle = mgr.sync_from_captured_profile()
        assert bundle is not None
        assert bundle.app_check_token == "flow_appcheck_jwt_token"
        assert bundle.firebase_api_key == "AIzaFlowKey123"
        assert bundle.android_cert == "CERT1234"
        assert bundle.created_at == pytest.approx(ts)
        assert bundle.expiry == pytest.approx(ts + 3600.0)

    def test_sync_from_mitm_addon_snapshot_format(self, tmp_path: Path) -> None:
        captured_path = tmp_path / "captured_api.json"
        updated_at = time.time() - 5.0
        captured_path.write_text(
            json.dumps(
                {
                    "flows": [
                        {
                            "timestamp": updated_at,
                            "method": "POST",
                            "url": "https://firebaseappcheck.googleapis.com/v1/projects/641029076083/apps/1:641029076083:android:eac8183b796b856d4fa606:exchangePlayIntegrityToken?key=AIzaMitmFlowKey",
                            "host": "firebaseappcheck.googleapis.com",
                            "path": "/v1/projects/641029076083/apps/app:exchangePlayIntegrityToken",
                            "operation": "exchangePlayIntegrityToken",
                            "headers": {
                                "User-Agent": "okhttp/4.12.0",
                                "X-Android-Package": "com.locket.Locket",
                                "X-Android-Cert": "MITM_CERT_SHA1",
                            },
                            "request": {"playIntegrityToken": "..."},
                            "status_code": 200,
                            "response": {"token": "mitm_flow_appcheck_jwt", "ttl": "1800s"},
                        }
                    ],
                    "endpoints": {},
                    "headers_template": {},
                    "app_check_token": "",
                    "app_check_expiry": 0.0,
                    "firebase_api_key": "",
                    "updated_at": updated_at,
                }
            ),
            encoding="utf-8",
        )

        mgr = TokenSyncManager(token_file=tmp_path / "token.json", captured_api_file=captured_path)
        bundle = mgr.sync_from_captured_profile()
        assert bundle is not None
        assert bundle.app_check_token == "mitm_flow_appcheck_jwt"
        assert bundle.firebase_api_key == "AIzaMitmFlowKey"
        assert bundle.android_cert == "MITM_CERT_SHA1"
        assert bundle.created_at == pytest.approx(updated_at)
        assert bundle.expiry == pytest.approx(updated_at + 1800.0)
        assert bundle.app_check_is_error is False

    def test_captured_profile_prefers_real_jwt_over_error_fallback_and_blocks_downgrade(
        self, tmp_path: Path
    ) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        err_tok = "eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ=="
        real_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhcHBjaGVjayJ9.c2ln"
        now = time.time()

        # Error token on top-level, real JWT inside retrieveAppCheckToken endpoint -> chooses real JWT
        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": err_tok,
                    "app_check_is_error": True,
                    "created_at": now,
                    "endpoints": {
                        "retrieveAppCheckToken": {
                            "url": "https://firebaseappcheck.googleapis.com/v1/projects/p/apps/a:exchangePlayIntegrityToken",
                            "response_sample": {"token": real_jwt, "ttl": "1800s"},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        mgr = TokenSyncManager(token_file=token_path, captured_api_file=captured_path)
        synced = mgr.sync_from_captured_profile()
        assert synced is not None
        assert synced.app_check_token == real_jwt
        assert synced.app_check_is_error is False

        # Subsequent captured_api containing ONLY an error token must NOT downgrade active real JWT
        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": err_tok,
                    "app_check_is_error": True,
                    "created_at": now + 10.0,
                    "app_check_expiry": now + 1800.0,
                }
            ),
            encoding="utf-8",
        )
        mgr.register_sync_callback(lambda: "eyJhbGciOiJSUzI1NiJ9.eyJmcmVzaCI6dHJ1ZX0.bmV3")
        kept_or_cb = mgr.sync_now(force=True)
        assert kept_or_cb.app_check_is_error is False
        assert kept_or_cb.app_check_token != err_tok

    def test_sync_from_captured_profile_extracts_auth_tokens_from_verify_password_and_bearer(
        self, tmp_path: Path
    ) -> None:
        import base64

        captured_path = tmp_path / "captured_api.json"
        token_path = tmp_path / "token.json"
        now = time.time()

        # 1) verifyPassword response_sample extraction
        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
                    "created_at": now,
                    "endpoints": {
                        "verifyPassword": {
                            "url": "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaVerifyKey",
                            "response_sample": {
                                "idToken": "vp_id_token_123",
                                "refreshToken": "vp_refresh_token_456",
                                "localId": "vp_local_uid_789",
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        mgr = TokenSyncManager(token_file=token_path, captured_api_file=captured_path)
        bundle = mgr.sync_from_captured_profile()
        assert bundle is not None
        assert bundle.id_token == "vp_id_token_123"
        assert bundle.refresh_token == "vp_refresh_token_456"
        assert bundle.local_id == "vp_local_uid_789"
        assert bundle.firebase_api_key == "AIzaVerifyKey"

        # 2) Authorization: Bearer <jwt> fallback + JWT sub/user_id extraction when verifyPassword absent
        jwt_claims = base64.urlsafe_b64encode(json.dumps({"user_id": "jwt_uid_999"}).encode("utf-8")).decode("ascii").rstrip("=")
        bearer_jwt = f"eyJhbGciOiJSUzI1NiJ9.{jwt_claims}.c2ln"
        captured_path2 = tmp_path / "captured_bearer.json"
        captured_path2.write_text(
            json.dumps(
                {
                    "app_check_token": "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
                    "created_at": now + 5.0,
                    "flows": [
                        {
                            "url": "https://api.locketcamera.com/getAccountInfo",
                            "headers": {"Authorization": f"Bearer {bearer_jwt}"},
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        mgr2 = TokenSyncManager(token_file=tmp_path / "token2.json", captured_api_file=captured_path2)
        bundle2 = mgr2.sync_from_captured_profile()
        assert bundle2 is not None
        assert bundle2.id_token == bearer_jwt
        assert bundle2.local_id == "jwt_uid_999"


# ---------------------------------------------------------------------------
# Concurrency & Single-Flight Refresh Locking
# ---------------------------------------------------------------------------


class TestSingleFlightConcurrency:
    def test_sync_callback_variants_and_lock_release_on_error(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        mgr = TokenSyncManager(token_file=token_path, captured_api_file=captured_path)

        # Missing callback / token_api_url raises clear Pure HTTP TokenSyncError
        with pytest.raises(TokenSyncError, match="Pure HTTP mode"):
            mgr.sync_now(force=True)

        # Failing callback wraps error and releases lock cleanly
        def boom() -> str:
            raise RuntimeError("adb disconnected")

        mgr.register_sync_callback(boom)
        with pytest.raises(TokenSyncError, match="adb disconnected"):
            mgr.sync_now(force=True)

        # Callback returning TokenBundle succeeds right after failure
        now = time.time()
        mgr.register_sync_callback(
            lambda: TokenBundle(
                app_check_token="bundle_cb_token",
                created_at=now,
                expiry=now + 900.0,
                source="mumu_sync",
                firebase_gmpid="1:641029076083:android:eac8183b796b856d4fa606",
            )
        )
        res = mgr.sync_now(force=True)
        assert res.app_check_token == "bundle_cb_token"
        assert res.firebase_gmpid == "1:641029076083:android:eac8183b796b856d4fa606"

        # Callback returning None after writing captured_api.json picks up captured file
        def write_profile_and_return_none() -> None:
            t = time.time() + 2.0
            captured_path.write_text(
                json.dumps(
                    {
                        "app_check_token": "written_by_callback_capture",
                        "app_check_expiry": t + 1740.0,
                        "created_at": t,
                    }
                ),
                encoding="utf-8",
            )
            return None

        mgr.register_sync_callback(write_profile_and_return_none)
        res2 = mgr.sync_now(force=True)
        assert res2.app_check_token == "written_by_callback_capture"
        assert res2.source == "captured_api"
    def test_concurrent_sync_now_runs_callback_only_once_across_16_threads(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"

        callback_count = 0
        count_lock = threading.Lock()
        barrier = threading.Barrier(16)

        def fake_mumu_capture() -> dict[str, Any]:
            nonlocal callback_count
            with count_lock:
                callback_count += 1
                seq = callback_count
            time.sleep(0.08)  # Simulate MuMu capture latency while other threads contend on lock
            now = time.time()
            return {
                "app_check_token": f"mumu_synced_token_{seq}_0123456789abcdef",
                "created_at": now,
                "expiry": now + 1740.0,
                "headers_template": {"User-Agent": "Locket/2.6.2"},
            }

        mgr = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            sync_callback=fake_mumu_capture,
        )

        def worker(_idx: int) -> str:
            barrier.wait(timeout=5.0)
            return mgr.sync_now(force=True).app_check_token

        with ThreadPoolExecutor(max_workers=16) as pool:
            tokens = list(pool.map(worker, range(16)))

        assert callback_count == 1
        assert len(set(tokens)) == 1
        assert tokens[0] == "mumu_synced_token_1_0123456789abcdef"

    def test_concurrent_get_app_check_token_on_expired_cache_runs_callback_only_once(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"

        # Seed an expired token on disk
        past = time.time() - 500.0
        token_path.write_text(
            json.dumps({"token": "expired_legacy_token", "expiry": past, "created_at": past - 1740}),
            encoding="utf-8",
        )

        callback_count = 0
        count_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def fake_mumu_capture() -> str:
            nonlocal callback_count
            with count_lock:
                callback_count += 1
                seq = callback_count
            time.sleep(0.06)
            return f"fresh_mumu_token_{seq}"

        mgr = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            sync_callback=fake_mumu_capture,
        )

        def worker(_idx: int) -> str:
            barrier.wait(timeout=5.0)
            return mgr.get_app_check_token(force_refresh=False)

        with ThreadPoolExecutor(max_workers=20) as pool:
            tokens = list(pool.map(worker, range(20)))

        assert callback_count == 1
        assert set(tokens) == {"fresh_mumu_token_1"}
        loaded = mgr.load()
        assert loaded is not None
        assert loaded.source == "mumu_sync"
        assert loaded.app_check_token == "fresh_mumu_token_1"

    def test_sync_now_prefers_newer_captured_profile_and_avoids_stale_recapture(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        now = time.time()

        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": "captured_token_v1",
                    "app_check_expiry": now + 1740.0,
                    "created_at": now,
                }
            ),
            encoding="utf-8",
        )

        cb_calls: list[str] = []

        def callback() -> str:
            cb_calls.append("called")
            return f"callback_token_{len(cb_calls)}"

        mgr = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            sync_callback=callback,
        )

        # First sync uses fresh captured_api.json without invoking callback
        b1 = mgr.sync_now(force=True)
        assert b1.app_check_token == "captured_token_v1"
        assert b1.source == "captured_api"
        assert cb_calls == []

        # Second forced sync sees captured_api.json is unchanged -> invokes callback
        b2 = mgr.sync_now(force=True)
        assert b2.app_check_token == "callback_token_1"
        assert b2.source == "mumu_sync"
        assert cb_calls == ["called"]

        # External re-capture writes a newer captured_api.json -> picked up without callback
        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": "captured_token_v2",
                    "app_check_expiry": now + 3600.0,
                    "created_at": time.time() + 1.0,
                }
            ),
            encoding="utf-8",
        )
        b3 = mgr.sync_now(force=True)
        assert b3.app_check_token == "captured_token_v2"
        assert b3.source == "captured_api"
        assert cb_calls == ["called"]


# ---------------------------------------------------------------------------
# Stale-token invalidation guard & manual headers template
# ---------------------------------------------------------------------------


class TestInvalidationAndHeaders:
    def test_invalidate_app_check_stale_token_guard(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        captured_path = tmp_path / "captured_api.json"
        now = time.time()

        captured_path.write_text(
            json.dumps(
                {
                    "app_check_token": "tok_v1",
                    "app_check_expiry": now + 1800.0,
                    "created_at": now,
                    "headers_template": {"User-Agent": "Locket/2.6.2"},
                }
            ),
            encoding="utf-8",
        )

        mgr = TokenSyncManager(
            token_file=token_path,
            captured_api_file=captured_path,
            sync_callback=lambda: "tok_v2",
        )
        assert mgr.get_app_check_token() == "tok_v1"

        # Mismatched stale token does NOT invalidate tok_v1
        assert mgr.invalidate_app_check("tok_older") is False
        assert mgr.get_app_check_token() == "tok_v1"

        # Matching token invalidates tok_v1 and prevents stale captured_api.json resurrection
        assert mgr.invalidate_app_check("tok_v1") is True
        assert mgr.invalidate_app_check("tok_v1") is False

        # Headers should not expose invalidated X-Firebase-AppCheck
        hdrs_while_invalid = mgr.get_headers_template({"X-Firebase-AppCheck": "tok_v1", "Accept": "*/*"})
        assert "X-Firebase-AppCheck" not in hdrs_while_invalid
        assert hdrs_while_invalid["User-Agent"] == "Locket/2.6.2"
        assert hdrs_while_invalid["Accept"] == "*/*"

        # Next get_app_check_token skips invalidated tok_v1 in captured_api.json and calls MuMu callback
        assert mgr.get_app_check_token() == "tok_v2"

        # None invalidates unconditionally
        assert mgr.invalidate_app_check(None) is True
        assert mgr.invalidate_app_check(None) is False

    def test_concurrent_invalidation_only_one_thread_succeeds(self, tmp_path: Path) -> None:
        mgr = TokenSyncManager(token_file=tmp_path / "token.json")
        mgr.set_manual_token("shared_bad_token_xyz")
        barrier = threading.Barrier(12)

        def worker(_idx: int) -> bool:
            barrier.wait(timeout=5.0)
            return mgr.invalidate_app_check("shared_bad_token_xyz")

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(worker, range(12)))

        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 11

    def test_set_manual_token_and_get_headers_template_precedence(self, tmp_path: Path) -> None:
        mgr = TokenSyncManager(token_file=tmp_path / "token.json")
        bundle = mgr.set_manual_token(
            "manual_tok_abcdef1234567890",
            ttl_seconds=600.0,
            headers_template={"User-Agent": "Locket/2.6.2", "Accept-Language": "vi-VN"},
        )
        assert bundle.source == "manual"
        assert 590.0 <= bundle.ttl_seconds() <= 600.0

        headers = mgr.get_headers_template(
            base_headers={
                "User-Agent": "FallbackUA",
                "Authorization": "Bearer user_id_token",
                "x-firebase-appcheck": "stale_header",
            }
        )
        assert headers["User-Agent"] == "Locket/2.6.2"
        assert headers["Accept-Language"] == "vi-VN"
        assert headers["Authorization"] == "Bearer user_id_token"
        assert headers["X-Firebase-AppCheck"] == "manual_tok_abcdef1234567890"
        assert "x-firebase-appcheck" not in headers

        with pytest.raises(TokenSyncError):
            mgr.set_manual_token("   ")
        with pytest.raises(TokenSyncError):
            mgr.set_manual_token("ok_token", ttl_seconds=0)


# ---------------------------------------------------------------------------
# Firebase SecureToken refresh
# ---------------------------------------------------------------------------


class TestFirebaseSecureTokenRefresh:
    def test_refresh_firebase_id_token_success_and_persists_bundle(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        mgr = TokenSyncManager(token_file=token_path)
        mgr.set_manual_token(
            "existing_appcheck_token",
            ttl_seconds=1200.0,
            headers_template={"User-Agent": "Locket/2.6.2"},
        )

        mock_resp = MagicMock()
        mock_resp.ok = True
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "id_token": "new_firebase_id_token",
            "refresh_token": "rotated_refresh_token",
            "user_id": "uid_12345",
            "expires_in": "3600",
            "token_type": "Bearer",
        }

        proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
        with patch("pvta_spamlocket.token_sync.requests.post", return_value=mock_resp) as mock_post:
            result = mgr.refresh_firebase_id_token(
                refresh_token="initial_refresh_token",
                api_key="AIzaSyAndroidKey",
                timeout=12.5,
                proxies=proxies,
            )

        assert result["id_token"] == "new_firebase_id_token"
        mock_post.assert_called_once()
        call_args, call_kwargs = mock_post.call_args
        assert call_args[0] == f"{DEFAULT_SECURETOKEN_URL}?key=AIzaSyAndroidKey"
        assert call_kwargs["data"] == {
            "grant_type": "refresh_token",
            "refresh_token": "initial_refresh_token",
        }
        assert call_kwargs["timeout"] == 12.5
        assert call_kwargs["proxies"] == proxies
        assert call_kwargs["verify"] is True

        reloaded = mgr.load()
        assert reloaded is not None
        assert reloaded.id_token == "new_firebase_id_token"
        assert reloaded.refresh_token == "rotated_refresh_token"
        assert reloaded.local_id == "uid_12345"
        assert reloaded.source == "securetoken"
        assert reloaded.firebase_api_key == "AIzaSyAndroidKey"
        # Existing App Check token and headers remain preserved
        assert reloaded.app_check_token == "existing_appcheck_token"
        assert reloaded.headers_template["User-Agent"] == "Locket/2.6.2"

    def test_refresh_firebase_id_token_errors(self, tmp_path: Path) -> None:
        mgr = TokenSyncManager(token_file=tmp_path / "token.json")

        with pytest.raises(TokenSyncError, match="refresh_token"):
            mgr.refresh_firebase_id_token("", "AIzaKey")
        with pytest.raises(TokenSyncError, match="api_key"):
            mgr.refresh_firebase_id_token("rt_123", "")

        # HTTP 400 error from Google SecureToken
        bad_resp = MagicMock()
        bad_resp.ok = False
        bad_resp.status_code = 400
        bad_resp.json.return_value = {"error": {"code": 400, "message": "TOKEN_EXPIRED"}}
        with patch("pvta_spamlocket.token_sync.requests.post", return_value=bad_resp):
            with pytest.raises(TokenSyncError, match="TOKEN_EXPIRED") as exc_info:
                mgr.refresh_firebase_id_token("rt_expired", "AIzaKey")
            assert exc_info.value.status_code == 400
            assert exc_info.value.error_code == "TOKEN_EXPIRED"

        # Network exception
        with patch("pvta_spamlocket.token_sync.requests.post", side_effect=requests.Timeout("timed out")):
            with pytest.raises(TokenSyncError, match="Firebase securetoken request failed"):
                mgr.refresh_firebase_id_token("rt_123", "AIzaKey")

        # 200 OK missing id_token
        incomplete_resp = MagicMock()
        incomplete_resp.ok = True
        incomplete_resp.status_code = 200
        incomplete_resp.json.return_value = {"expires_in": "3600"}
        with patch("pvta_spamlocket.token_sync.requests.post", return_value=incomplete_resp):
            with pytest.raises(TokenSyncError, match="missing id_token"):
                mgr.refresh_firebase_id_token("rt_123", "AIzaKey")

    def test_login_with_credentials_success_and_errors(self, tmp_path: Path) -> None:
        token_path = tmp_path / "token.json"
        mgr = TokenSyncManager(token_file=token_path)
        mgr.set_manual_token(
            "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln",
            ttl_seconds=1200.0,
            headers_template={"User-Agent": "okhttp/4.12.0"},
        )

        ok_resp = MagicMock()
        ok_resp.ok = True
        ok_resp.status_code = 200
        ok_resp.json.return_value = {
            "idToken": "login_id_token_abc",
            "refreshToken": "login_refresh_token_def",
            "localId": "login_uid_ghi",
            "email": "user@example.com",
        }

        with patch("pvta_spamlocket.token_sync.requests.post", return_value=ok_resp) as mock_post:
            updated = mgr.login_with_credentials(
                "user@example.com",
                "Secret123@",
                api_key="AIzaSyB5dTd-xiLD5dEfWq5OpptnQtnMpE0W0u8",
            )

        assert updated.id_token == "login_id_token_abc"
        assert updated.refresh_token == "login_refresh_token_def"
        assert updated.local_id == "login_uid_ghi"
        assert updated.android_package == DEFAULT_ANDROID_PACKAGE
        assert updated.android_cert == DEFAULT_ANDROID_CERT
        assert updated.app_check_token == "eyJhbGciOiJSUzI1NiJ9.eyJhcHAiOnRydWV9.c2ln"
        assert updated.headers_template["User-Agent"] == "okhttp/4.12.0"

        call_args, call_kwargs = mock_post.call_args
        assert call_args[0] == f"{DEFAULT_VERIFY_PASSWORD_URL}?key=AIzaSyB5dTd-xiLD5dEfWq5OpptnQtnMpE0W0u8"
        assert call_kwargs["headers"]["X-Android-Package"] == DEFAULT_ANDROID_PACKAGE
        assert call_kwargs["headers"]["X-Android-Cert"] == DEFAULT_ANDROID_CERT
        assert call_kwargs["json"]["email"] == "user@example.com"
        assert call_kwargs["json"]["clientType"] == "CLIENT_TYPE_ANDROID"
        assert call_kwargs["json"]["returnSecureToken"] is True

        reloaded = mgr.load()
        assert reloaded is not None
        assert reloaded.id_token == "login_id_token_abc"
        assert reloaded.local_id == "login_uid_ghi"

        with pytest.raises(TokenSyncError, match="email"):
            mgr.login_with_credentials("", "pw", api_key="AIza")
        with pytest.raises(TokenSyncError, match="password"):
            mgr.login_with_credentials("a@b.com", "", api_key="AIza")
        with pytest.raises(TokenSyncError, match="api_key"):
            mgr.login_with_credentials("a@b.com", "pw", api_key="")

        err_resp = MagicMock()
        err_resp.ok = False
        err_resp.status_code = 403
        err_resp.json.return_value = {"error": {"message": "PERMISSION_DENIED"}}
        with patch("pvta_spamlocket.token_sync.requests.post", return_value=err_resp):
            with pytest.raises(TokenSyncError, match="PERMISSION_DENIED") as exc_info:
                mgr.login_with_credentials("a@b.com", "pw", api_key="AIzaKey")
            assert exc_info.value.status_code == 403
            assert exc_info.value.error_code == "PERMISSION_DENIED"


# ---------------------------------------------------------------------------
# Pure HTTP Token URL fetching & error diagnostics
# ---------------------------------------------------------------------------


def _make_fake_jwt(claims: dict[str, Any]) -> str:
    import base64

    def _b64u(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64u({'alg': 'RS256', 'typ': 'JWT'})}.{_b64u(claims)}.c2lnbmF0dXJl"


class TestPureHttpTokenUrlFetching:
    def test_fetch_from_token_url_flat_json_and_preserves_existing_auth(
        self, tmp_path: Path
    ) -> None:
        token_path = tmp_path / "token.json"
        mgr = TokenSyncManager(token_file=token_path)
        mgr.save(
            TokenBundle(
                app_check_token="old_tok",
                expiry=1.0,
                source="cache",
                id_token="preserved_id_tok",
                refresh_token="preserved_rt_tok",
                local_id="preserved_uid_123",
            )
        )

        fresh_jwt = _make_fake_jwt({"sub": "1:123:android:abc", "exp": int(time.time()) + 3600})
        mock_resp = MagicMock()
        mock_resp.ok = True
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "app_check_token": fresh_jwt,
            "ttl_seconds": 900,
            "headers_template": {"User-Agent": "Locket/2.78.0 iPhone/17.0"},
        }

        with patch("pvta_spamlocket.token_sync.requests.get", return_value=mock_resp) as mock_get:
            bundle = mgr.fetch_from_token_url(
                "https://tokens.example.com/api/appcheck",
                timeout=8.5,
                headers={"X-Api-Key": "secret"},
            )

        mock_get.assert_called_once()
        assert mock_get.call_args.args[0] == "https://tokens.example.com/api/appcheck"
        assert mock_get.call_args.kwargs["timeout"] == 8.5
        assert mock_get.call_args.kwargs["headers"]["X-Api-Key"] == "secret"
        assert mock_get.call_args.kwargs["verify"] is True

        assert bundle.app_check_token == fresh_jwt
        assert bundle.source == "token_url"
        assert 890.0 <= bundle.ttl_seconds() <= 905.0
        assert bundle.headers_template["User-Agent"] == "Locket/2.78.0 iPhone/17.0"
        assert bundle.id_token == "preserved_id_tok"
        assert bundle.refresh_token == "preserved_rt_tok"
        assert bundle.local_id == "preserved_uid_123"

        reloaded = mgr.load()
        assert reloaded is not None
        assert reloaded.app_check_token == fresh_jwt
        assert reloaded.source == "token_url"
        assert reloaded.id_token == "preserved_id_tok"

    def test_fetch_from_token_url_nested_data_token_and_jwt_exp(
        self, tmp_path: Path
    ) -> None:
        mgr = TokenSyncManager(token_file=tmp_path / "token.json", default_ttl_seconds=1200)
        exp_ts = int(time.time()) + 2400
        jwt_with_exp = _make_fake_jwt({"aud": "locket", "exp": exp_ts})

        nested_resp = MagicMock()
        nested_resp.ok = True
        nested_resp.status_code = 200
        nested_resp.json.return_value = {"ok": True, "data": {"token": jwt_with_exp}}

        with patch("pvta_spamlocket.token_sync.requests.get", return_value=nested_resp):
            b1 = mgr.fetch_from_token_url("https://tokens.example.com/v1/token")

        assert b1.app_check_token == jwt_with_exp
        assert b1.expiry == pytest.approx(float(exp_ts), abs=1.0)
        assert b1.source == "token_url"

        # Nested result.jwt without exp falls back to default_ttl_seconds
        no_exp_jwt = _make_fake_jwt({"aud": "locket"})
        result_resp = MagicMock()
        result_resp.ok = True
        result_resp.status_code = 200
        result_resp.json.return_value = {"result": {"jwt": no_exp_jwt}}

        with patch("pvta_spamlocket.token_sync.requests.get", return_value=result_resp):
            b2 = mgr.fetch_from_token_url("https://tokens.example.com/v1/result")

        assert b2.app_check_token == no_exp_jwt
        assert 1190.0 <= b2.ttl_seconds() <= 1205.0

    def test_fetch_from_token_url_plain_text_jwt(self, tmp_path: Path) -> None:
        mgr = TokenSyncManager(token_file=tmp_path / "token.json")
        exp_ts = int(time.time()) + 3000
        plain_jwt = _make_fake_jwt({"sub": "plain", "exp": exp_ts})

        txt_resp = MagicMock()
        txt_resp.ok = True
        txt_resp.status_code = 200
        txt_resp.json.side_effect = ValueError("not json")
        txt_resp.text = f"  {plain_jwt}\n"

        with patch("pvta_spamlocket.token_sync.requests.get", return_value=txt_resp):
            bundle = mgr.fetch_from_token_url("https://tokens.example.com/raw")

        assert bundle.app_check_token == plain_jwt
        assert bundle.expiry == pytest.approx(float(exp_ts), abs=1.0)
        assert bundle.source == "token_url"

    def test_fetch_from_token_url_rejects_error_tokens_and_http_errors(
        self, tmp_path: Path
    ) -> None:
        import base64

        mgr = TokenSyncManager(token_file=tmp_path / "token.json")

        with pytest.raises(TokenSyncError, match="HTTP/HTTPS"):
            mgr.fetch_from_token_url("ftp://bad.example.com/token")

        err_b64 = base64.urlsafe_b64encode(b'{"error":"UNKNOWN_ERROR"}').decode("ascii").rstrip("=")

        # Firebase error fallback token inside JSON
        err_json_resp = MagicMock()
        err_json_resp.ok = True
        err_json_resp.status_code = 200
        err_json_resp.json.return_value = {"token": err_b64}
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=err_json_resp):
            with pytest.raises(TokenSyncError, match="error fallback token"):
                mgr.fetch_from_token_url("https://tokens.example.com/err-json")

        # Firebase error fallback token in plain text
        err_txt_resp = MagicMock()
        err_txt_resp.ok = True
        err_txt_resp.status_code = 200
        err_txt_resp.json.side_effect = ValueError("not json")
        err_txt_resp.text = err_b64
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=err_txt_resp):
            with pytest.raises(TokenSyncError, match="error fallback token"):
                mgr.fetch_from_token_url("https://tokens.example.com/err-txt")

        # Empty / HTML body rejection
        html_resp = MagicMock()
        html_resp.ok = True
        html_resp.status_code = 200
        html_resp.json.side_effect = ValueError("not json")
        html_resp.text = "<html><body>Bad Gateway</body></html>"
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=html_resp):
            with pytest.raises(TokenSyncError, match="non-JWT"):
                mgr.fetch_from_token_url("https://tokens.example.com/html")

        # HTTP >= 400 rejection (even if mock does not explicitly set ok=False)
        http_err_resp = MagicMock(status_code=503, text="Service Unavailable")
        http_err_resp.json.side_effect = ValueError("not json")
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=http_err_resp):
            with pytest.raises(TokenSyncError, match="503") as exc_info:
                mgr.fetch_from_token_url("https://tokens.example.com/503")
            assert exc_info.value.status_code == 503

        # Transport exception
        with patch("pvta_spamlocket.token_sync.requests.get", side_effect=requests.Timeout("timed out")):
            with pytest.raises(TokenSyncError, match="Failed to fetch App Check token"):
                mgr.fetch_from_token_url("https://tokens.example.com/timeout")

    def test_sync_now_uses_token_api_url_and_clear_pure_http_error(
        self, tmp_path: Path
    ) -> None:
        # 1) Pure HTTP error message when no cache, captured_api, token_api_url, or callback exists
        mgr_no_url = TokenSyncManager(
            token_file=tmp_path / "missing_token.json",
            captured_api_file=tmp_path / "missing_captured.json",
        )
        with pytest.raises(TokenSyncError) as exc_info:
            mgr_no_url.sync_now(force=True)
        err_msg = str(exc_info.value)
        assert "Pure HTTP mode" in err_msg
        assert "--manual-token <jwt>" in err_msg
        assert "--token-url <url>" in err_msg
        assert "[06] --ios-mitm" in err_msg
        assert "[01] --auto" in err_msg

        # 2) token_api_url triggers single-flight HTTP fetch inside sync_now/get_app_check_token
        jwt_tok = _make_fake_jwt({"aud": "locket", "exp": int(time.time()) + 3600})
        ok_resp = MagicMock()
        ok_resp.ok = True
        ok_resp.status_code = 200
        ok_resp.json.return_value = {"firebase_app_check": jwt_tok}

        mgr_with_url = TokenSyncManager(
            token_file=tmp_path / "url_token.json",
            captured_api_file=tmp_path / "missing_captured.json",
            token_api_url="https://tokens.example.com/appcheck",
        )
        assert mgr_with_url.token_api_url == "https://tokens.example.com/appcheck"

        barrier = threading.Barrier(10)

        def slow_get(*_args: Any, **_kwargs: Any) -> MagicMock:
            time.sleep(0.05)
            return ok_resp

        with patch("pvta_spamlocket.token_sync.requests.get", side_effect=slow_get) as mock_get:
            def worker(_i: int) -> str:
                barrier.wait(timeout=5.0)
                return mgr_with_url.get_app_check_token(force_refresh=False)

            with ThreadPoolExecutor(max_workers=10) as pool:
                tokens = list(pool.map(worker, range(10)))

        assert mock_get.call_count == 1
        assert set(tokens) == {jwt_tok}
        saved = mgr_with_url.load()
        assert saved is not None
        assert saved.source == "token_url"

        # 3) When token_api_url fails AND sync_callback exists, falls back to sync_callback
        cb_fallback_mgr = TokenSyncManager(
            token_file=tmp_path / "fallback_token.json",
            captured_api_file=tmp_path / "missing_captured.json",
            token_api_url="https://tokens.example.com/fail",
            sync_callback=lambda: jwt_tok,
        )
        fail_resp = MagicMock(ok=False, status_code=502, text="Bad Gateway")
        fail_resp.json.side_effect = ValueError("not json")
        with patch("pvta_spamlocket.token_sync.requests.get", return_value=fail_resp):
            b_cb = cb_fallback_mgr.sync_now(force=True)
        assert b_cb.app_check_token == jwt_tok
        assert b_cb.source == "mumu_sync"
