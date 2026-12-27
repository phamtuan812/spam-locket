"""Bounded, thread-safe execution engine orchestrating Locket workflows."""

from __future__ import annotations

from collections import deque
import contextlib
from dataclasses import dataclass, field
import datetime
import inspect
import json
import logging
from pathlib import Path
import re
import secrets
import string
import threading
import time
from typing import Any, Callable, Mapping, Optional

from pvta_spamlocket.config import SessionStats, ToolConfig, sfprint, xColor
from pvta_spamlocket.locket_api import ApiResult, LocketApiClient, LocketApiError
from pvta_spamlocket.proxy_pool import ProxyEntry, ProxyPool

logger = logging.getLogger(__name__)

__all__ = [
    "LocketRunner",
    "RunnerError",
    "RunnerEvent",
    "random_email",
    "random_password",
    "random_username",
]


_OFFLINE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{20,40}$")


class RunnerError(RuntimeError):
    """Raised when runner initialization or workflow orchestration fails."""


def random_username(length: int = 8) -> str:
    """Generate a random lowercase Locket username."""
    size = max(3, int(length))
    return "".join(secrets.choice(string.ascii_lowercase) for _ in range(size))


def random_email(domain: str = "locket.local", length: int = 12) -> str:
    """Generate a random synthetic email address using a configurable domain."""
    clean_domain = domain.strip().lstrip("@") or "locket.local"
    size = max(4, int(length))
    alphabet = string.ascii_lowercase + string.digits
    head = secrets.choice(string.ascii_lowercase)
    tail = "".join(secrets.choice(alphabet) for _ in range(size - 1))
    return f"{head}{tail}@{clean_domain}"


def random_password(length: int = 14) -> str:
    """Generate a random password meeting mixed-character requirements."""
    size = max(8, int(length))
    pool = string.ascii_letters + string.digits
    prefix = (
        "zl"
        + secrets.choice(string.ascii_uppercase)
        + secrets.choice(string.ascii_lowercase)
        + secrets.choice(string.digits)
    )
    remaining = max(0, size - len(prefix))
    return prefix + "".join(secrets.choice(pool) for _ in range(remaining))


@dataclass(slots=True)
class RunnerEvent:
    """Structured telemetry/log event emitted by LocketRunner."""

    timestamp: float
    worker_id: Optional[int]
    step: str
    level: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class _PipelineOutcome:
    sent_count: int = 0
    account_created: bool = False
    proxy_dead: bool = False
    rate_limited: bool = False


class _ExecutionBudget:
    """Thread-safe shared quota tracker for max_accounts and max_requests."""

    def __init__(
        self,
        max_accounts: Optional[int],
        max_requests: Optional[int],
    ) -> None:
        self._lock = threading.Lock()
        self.max_accounts = None if max_accounts is None else max(0, int(max_accounts))
        self.max_requests = None if max_requests is None else max(0, int(max_requests))
        self._accounts_committed = 0
        self._accounts_in_flight = 0
        self._requests_committed = 0
        self._requests_in_flight = 0

    def has_capacity(self) -> bool:
        with self._lock:
            if (
                self.max_accounts is not None
                and (self._accounts_committed + self._accounts_in_flight) >= self.max_accounts
            ):
                return False
            if (
                self.max_requests is not None
                and (self._requests_committed + self._requests_in_flight) >= self.max_requests
            ):
                return False
            return True

    def reserve_account(self) -> bool:
        with self._lock:
            if (
                self.max_requests is not None
                and (self._requests_committed + self._requests_in_flight) >= self.max_requests
            ):
                return False
            if (
                self.max_accounts is not None
                and (self._accounts_committed + self._accounts_in_flight) >= self.max_accounts
            ):
                return False
            self._accounts_in_flight += 1
            return True

    def finish_account(self, *, committed: bool) -> None:
        with self._lock:
            if self._accounts_in_flight > 0:
                self._accounts_in_flight -= 1
            if committed:
                self._accounts_committed += 1

    def reserve_request(self) -> bool:
        with self._lock:
            if (
                self.max_requests is not None
                and (self._requests_committed + self._requests_in_flight) >= self.max_requests
            ):
                return False
            self._requests_in_flight += 1
            return True

    def finish_request(self, *, committed: bool) -> None:
        with self._lock:
            if self._requests_in_flight > 0:
                self._requests_in_flight -= 1
            if committed:
                self._requests_committed += 1


class LocketRunner:
    """Bounded multi-threaded workflow runner for PVTA spamlocket."""

    def __init__(
        self,
        config: ToolConfig,
        api_client: LocketApiClient,
        proxy_pool: ProxyPool,
        token_sync: Optional[Any] = None,
        capturer: Optional[Any] = None,
        stats: Optional[SessionStats] = None,
        on_event: Optional[Callable[[RunnerEvent], None]] = None,
        *,
        email_domain: str = "locket.local",
        quiet: bool = False,
        max_consecutive_failures: int = 10,
        rate_limit_backoff: float = 0.0,
    ) -> None:
        self.config = config
        self.api_client = api_client
        self.proxy_pool = proxy_pool
        self.token_sync = token_sync if token_sync is not None else api_client.token_sync
        self.capturer = capturer
        if stats is not None:
            self.stats = stats
        elif api_client.stats is not None:
            self.stats = api_client.stats
        else:
            self.stats = SessionStats()
        self.on_event = on_event
        self.email_domain = email_domain
        self.quiet = bool(quiet)
        self.max_consecutive_failures = max(1, int(max_consecutive_failures))
        self.rate_limit_backoff = max(0.0, float(rate_limit_backoff))
        self._color = xColor(no_color=self.config.no_color)
        self._token_reload_lock = threading.Lock()
        init_prof = getattr(self.api_client, "captured_profile", None)
        self._last_profile_token: str = (
            str(init_prof.get("app_check_token") or "").strip()
            if isinstance(init_prof, Mapping)
            else ""
        )

    def _emit(
        self,
        worker_id: Optional[int],
        step: str,
        level: str,
        message: str,
        **details: Any,
    ) -> RunnerEvent:
        event = RunnerEvent(
            timestamp=time.time(),
            worker_id=worker_id,
            step=step,
            level=level,
            message=message,
            details=dict(details),
        )
        if not self.quiet:
            c = self._color
            ts_str = datetime.datetime.fromtimestamp(event.timestamp).strftime("%H:%M:%S")
            worker_tag = (
                f"[{c.CYAN}Worker-{worker_id:03d}{c.RESET} | {c.MAGENTA}{step}{c.RESET}] "
                if worker_id is not None
                else f"[{c.MAGENTA}{step}{c.RESET}] "
            )
            level_map = {
                "success": (c.GREEN, "[+]"),
                "warning": (c.YELLOW, "[!]"),
                "error": (c.RED, "[x]"),
                "info": (c.CYAN, "[*]"),
            }
            lvl_color, tag = level_map.get(level.lower(), (c.WHITE, "[*]"))
            sfprint(
                f"{c.CYAN}[{ts_str}]{c.RESET} {worker_tag}{lvl_color}{tag} {message}{c.RESET}"
            )

        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception as exc:
                logger.debug("on_event callback raised error: %s", exc)
        return event

    def _reload_captured_profile(self, captured_data: Any = None) -> None:
        if isinstance(captured_data, Mapping) and (
            "endpoints" in captured_data
            or "headers_template" in captured_data
            or "app_check_token" in captured_data
            or "firebase_api_key" in captured_data
        ):
            self.api_client.captured_profile = dict(captured_data)
            return

        profile_path = Path(self.config.captured_api_file)
        if profile_path.is_file():
            try:
                parsed = json.loads(profile_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    self.api_client.captured_profile = parsed
            except Exception as exc:
                logger.warning("Failed reloading %s: %s", profile_path, exc)

    def _invoke_capturer(self) -> Any:
        inst_dict = getattr(self.capturer, "__dict__", {})
        if "capture" in inst_dict and "capture_from_mumu" not in inst_dict:
            capture_fn = getattr(self.capturer, "capture", None)
        else:
            capture_fn = getattr(self.capturer, "capture_from_mumu", None)
            if not callable(capture_fn):
                capture_fn = getattr(self.capturer, "capture", None)
        if not callable(capture_fn):
            raise RunnerError(
                "Configured capturer has neither capture_from_mumu nor capture method."
            )
        kwargs: dict[str, Any] = {}
        try:
            sig = inspect.signature(capture_fn)
            params = sig.parameters
            accepts_varkw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if accepts_varkw or "timeout" in params:
                kwargs["timeout"] = self.config.capture_timeout
            if "output_path" in params:
                kwargs["output_path"] = self.config.captured_api_file
            elif "captured_api_file" in params:
                kwargs["captured_api_file"] = self.config.captured_api_file
        except (TypeError, ValueError):
            pass
        return capture_fn(**kwargs)

    @staticmethod
    def _extract_token_from_bundle(bundle: Any) -> str:
        if bundle is None:
            return ""
        if isinstance(bundle, str):
            return bundle.strip()
        if isinstance(bundle, Mapping):
            return str(bundle.get("app_check_token") or bundle.get("token") or "").strip()
        has_valid = getattr(bundle, "has_valid_app_check", None)
        if callable(has_valid) and not has_valid():
            return ""
        return str(getattr(bundle, "app_check_token", "") or "").strip()

    @staticmethod
    def _extract_raw_token(bundle: Any) -> str:
        if bundle is None:
            return ""
        if isinstance(bundle, str):
            return bundle.strip()
        if isinstance(bundle, Mapping):
            val = bundle.get("app_check_token") or bundle.get("token")
            return val.strip() if isinstance(val, str) else ""
        val = getattr(bundle, "app_check_token", None)
        return val.strip() if isinstance(val, str) else ""

    def _current_active_token(self) -> str:
        if self.token_sync is not None:
            cur = getattr(self.token_sync, "current_bundle", None)
            tok = self._extract_raw_token(cur)
            if tok:
                return tok
        prof = getattr(self.api_client, "captured_profile", None)
        return self._extract_raw_token(prof)

    def _try_reload_rotated_token(self, worker_id: Optional[int]) -> bool:
        with self._token_reload_lock:
            prev_tok = self._current_active_token()
            self._reload_captured_profile()
            prof = getattr(self.api_client, "captured_profile", None)
            prof_tok = self._extract_raw_token(prof)

            if self.token_sync is None:
                if prof_tok and prof_tok != prev_tok:
                    self._last_profile_token = prof_tok
                    self.stats.record_token_resync(1)
                    self._emit(
                        worker_id,
                        "TokenSync",
                        "info",
                        "Reloaded updated AppCheck token from captured profile.",
                    )
                    return True
                return False

            loaded_tok = ""
            load_fn = getattr(self.token_sync, "load", None)
            if callable(load_fn):
                try:
                    loaded = load_fn()
                    loaded_tok = self._extract_raw_token(loaded)
                except Exception as exc:
                    logger.debug("token_sync.load() skipped during rate-limit check: %s", exc)
            if loaded_tok and loaded_tok != prev_tok:
                if prof_tok:
                    self._last_profile_token = prof_tok
                self.stats.record_token_resync(1)
                self._emit(
                    worker_id,
                    "TokenSync",
                    "info",
                    "Reloaded updated AppCheck token from token cache.",
                )
                return True

            sync_prof = getattr(self.token_sync, "sync_from_captured_profile", None)
            profile_changed = bool(prof_tok and prof_tok != self._last_profile_token)
            if callable(sync_prof) and (profile_changed or not loaded_tok):
                try:
                    synced = sync_prof(self.config.captured_api_file)
                    synced_tok = self._extract_raw_token(synced)
                    if synced_tok and synced_tok != prev_tok:
                        self._reload_captured_profile()
                        self._last_profile_token = synced_tok
                        self.stats.record_token_resync(1)
                        self._emit(
                            worker_id,
                            "TokenSync",
                            "info",
                            "Synced rotated AppCheck token from captured profile.",
                        )
                        return True
                except Exception as exc:
                    logger.debug(
                        "token_sync.sync_from_captured_profile() skipped during rate-limit check: %s",
                        exc,
                    )

            if prof_tok:
                self._last_profile_token = prof_tok
            return False

    def ensure_ready(self, force_capture: bool = False) -> str:
        """Ensure a valid AppCheck token and captured profile are loaded before execution."""
        if self.token_sync is None:
            if not force_capture:
                prof = self.api_client.captured_profile
                tok = str(prof.get("app_check_token") or "").strip()
                if tok:
                    return tok
            if self.config.auto_mumu_capture and self.capturer is not None:
                self._emit(None, "Capture", "info", "Running MuMu API capture...")
                captured = self._invoke_capturer()
                self._reload_captured_profile(captured)
                tok = str(self.api_client.captured_profile.get("app_check_token") or "").strip()
                if tok:
                    self.stats.record_token_resync(1)
                    return tok
            raise RunnerError("No token_sync manager or valid AppCheck token configured.")

        if not force_capture:
            get_tok = getattr(self.token_sync, "get_app_check_token", None)
            if callable(get_tok):
                try:
                    token = str(get_tok(force_refresh=False) or "").strip()
                    if token:
                        if not self.api_client.captured_profile:
                            self._reload_captured_profile()
                        return token
                except Exception as exc:
                    logger.debug("Cached AppCheck lookup fell back: %s", exc)

            sync_prof = getattr(self.token_sync, "sync_from_captured_profile", None)
            if callable(sync_prof):
                try:
                    bundle = sync_prof(self.config.captured_api_file)
                    token = self._extract_token_from_bundle(bundle)
                    if token:
                        self._reload_captured_profile()
                        self.stats.record_token_resync(1)
                        self._emit(None, "TokenSync", "success", "Synced AppCheck token from captured profile.")
                        return token
                except Exception as exc:
                    logger.debug("sync_from_captured_profile fell back: %s", exc)

        if self.config.auto_mumu_capture and self.capturer is not None:
            self._emit(None, "Capture", "info", "Capturing Locket API & AppCheck token from MuMu...")
            try:
                captured_result = self._invoke_capturer()
            except Exception as exc:
                raise RunnerError(f"MuMu API capture failed: {exc}") from exc
            self._reload_captured_profile(captured_result)

            sync_prof = getattr(self.token_sync, "sync_from_captured_profile", None)
            if callable(sync_prof):
                try:
                    bundle = sync_prof(self.config.captured_api_file)
                    token = self._extract_token_from_bundle(bundle)
                    if token:
                        self.stats.record_token_resync(1)
                        self._emit(None, "TokenSync", "success", "Loaded AppCheck token after MuMu capture.")
                        return token
                except Exception as exc:
                    logger.debug("Post-capture sync_from_captured_profile skipped: %s", exc)

            # Persist in-memory captured token directly if capturer returned one without disk sync;
            # never fall through to sync_now(force=True) which could invoke capturer a second time.
            mem_tok = ""
            headers_tmpl: Any = None
            if isinstance(captured_result, Mapping):
                mem_tok = str(captured_result.get("app_check_token") or "").strip()
                headers_tmpl = captured_result.get("headers_template")
            if not mem_tok:
                mem_tok = str(self.api_client.captured_profile.get("app_check_token") or "").strip()
                if not isinstance(headers_tmpl, Mapping):
                    headers_tmpl = self.api_client.captured_profile.get("headers_template")

            if mem_tok:
                set_manual = getattr(self.token_sync, "set_manual_token", None)
                if callable(set_manual):
                    set_manual(
                        mem_tok,
                        headers_template=dict(headers_tmpl)
                        if isinstance(headers_tmpl, Mapping)
                        else None,
                    )
                self.stats.record_token_resync(1)
                self._emit(None, "TokenSync", "success", "Loaded AppCheck token after MuMu capture.")
                return mem_tok

            raise RunnerError("MuMu capture completed without obtaining an AppCheck token.")

        sync_now = getattr(self.token_sync, "sync_now", None)
        if callable(sync_now):
            try:
                bundle = sync_now(force=True)
                token = str(getattr(bundle, "app_check_token", "") or bundle or "").strip()
                if token:
                    self._reload_captured_profile()
                    self.stats.record_token_resync(1)
                    self._emit(None, "TokenSync", "success", "Synchronized AppCheck token.")
                    return token
            except Exception as exc:
                raise RunnerError(f"Failed to synchronize AppCheck token: {exc}") from exc

        raise RunnerError("Unable to obtain a valid AppCheck token.")

    def _execute_account_pipeline(
        self,
        worker_id: int,
        target_uid: str,
        stop_event: threading.Event,
        proxies: Optional[dict[str, str]] = None,
        budget: Optional[_ExecutionBudget] = None,
    ) -> _PipelineOutcome:
        outcome = _PipelineOutcome()
        if stop_event.is_set():
            return outcome

        conn_scope = getattr(self.api_client, "connection_scope", None)
        ctx = conn_scope() if callable(conn_scope) else contextlib.nullcontext()
        with ctx:
            email = random_email(self.email_domain)
            password = random_password()
            self._emit(worker_id, "Register", "info", f"Creating account {email}")

            create_res: ApiResult = self.api_client.create_account(
                email, password, proxies=proxies
            )
            if not create_res.ok:
                outcome.proxy_dead = create_res.proxy_dead
                outcome.rate_limited = create_res.rate_limited
                self._emit(
                    worker_id,
                    "Register",
                    "warning" if (create_res.proxy_dead or create_res.rate_limited) else "error",
                    f"Account creation failed: {create_res.error_code or create_res.error_message}",
                    status_code=create_res.status_code,
                )
                return outcome

            outcome.account_created = True
            self._emit(worker_id, "Register", "success", f"Created account {email}")
            if stop_event.is_set():
                return outcome

            try:
                tokens = self.api_client.sign_in(email, password, proxies=proxies)
            except LocketApiError as exc:
                if exc.result is not None:
                    outcome.proxy_dead = exc.result.proxy_dead
                    outcome.rate_limited = exc.result.rate_limited
                self._emit(worker_id, "Auth", "error", f"Sign-in failed: {exc}")
                return outcome

            if stop_event.is_set():
                return outcome

            fin_res = self.api_client.finalize_user(
                tokens.id_token,
                first_name=self.config.display_name,
                use_emoji=self.config.use_emoji,
                proxies=proxies,
            )
            if not fin_res.ok:
                outcome.proxy_dead = fin_res.proxy_dead
                outcome.rate_limited = fin_res.rate_limited
                self._emit(
                    worker_id,
                    "Profile",
                    "error",
                    f"Profile finalization failed: {fin_res.error_code or fin_res.error_message}",
                )
                return outcome

            for _ in range(self.config.requests_per_account):
                if stop_event.is_set():
                    break
                if budget is not None and not budget.reserve_request():
                    break

                req_ok = False
                try:
                    fr_res = self.api_client.send_friend_request(
                        tokens.id_token,
                        target_uid,
                        proxies=proxies,
                    )
                    req_ok = bool(fr_res.ok)
                finally:
                    if budget is not None:
                        budget.finish_request(committed=req_ok)

                if req_ok:
                    outcome.sent_count += 1
                    self._emit(
                        worker_id,
                        "Friend",
                        "success",
                        f"Sent friend request {outcome.sent_count}/{self.config.requests_per_account}",
                    )
                else:
                    outcome.proxy_dead = fr_res.proxy_dead
                    outcome.rate_limited = fr_res.rate_limited
                    self._emit(
                        worker_id,
                        "Friend",
                        "warning" if (fr_res.proxy_dead or fr_res.rate_limited) else "error",
                        f"Friend request failed: {fr_res.error_code or fr_res.error_message}",
                    )
                    if fr_res.proxy_dead or fr_res.rate_limited:
                        break

        return outcome

    def run_account_pipeline(
        self,
        worker_id: int,
        target_uid: str,
        stop_event: threading.Event,
        proxies: Optional[dict[str, str]] = None,
    ) -> int:
        """Run create_account -> sign_in -> finalize_user -> send_friend_request pipeline."""
        outcome = self._execute_account_pipeline(
            worker_id=worker_id,
            target_uid=target_uid,
            stop_event=stop_event,
            proxies=proxies,
        )
        return outcome.sent_count

    def run_friend_requests(
        self,
        target: str,
        *,
        max_accounts: Optional[int] = None,
        max_requests: Optional[int] = None,
        duration_seconds: Optional[float] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> SessionStats:
        """Run bounded worker threads for friend-request workflow and wait for clean join."""
        if (max_accounts is not None and max_accounts <= 0) or (
            max_requests is not None and max_requests <= 0
        ):
            return self.stats

        active_stop = stop_event if stop_event is not None else threading.Event()

        pool_stats = self.proxy_pool.stats()
        proxy_alive = int(pool_stats.get("alive", 0))
        proxy_cooldown = int(pool_stats.get("cooldown", 0))
        direct_mode = bool(pool_stats.get("direct_mode", False))

        eff_fn = getattr(self.proxy_pool, "effective_concurrency", None)
        effective_alive = int(eff_fn()) if callable(eff_fn) else proxy_alive

        if not direct_mode and (proxy_alive + proxy_cooldown) == 0:
            self._emit(
                None,
                "Runner",
                "error",
                "No live proxies available and allow_direct is disabled.",
            )
            return self.stats

        stripped_target = target.strip() if isinstance(target, str) else ""
        needs_network_resolve = not (
            _OFFLINE_UID_RE.fullmatch(stripped_target)
            or stripped_target.startswith(
                (
                    "https://locket.camera/invites/",
                    "http://locket.camera/invites/",
                    "locket.camera/invites/",
                )
            )
        )
        resolve_entry: Optional[ProxyEntry] = None
        if needs_network_resolve and (not direct_mode or proxy_alive > 0):
            resolve_entry = self.proxy_pool.acquire_entry(
                timeout=min(1.0, self.config.request_timeout)
            )

        if resolve_entry is not None:
            resolve_ok = True
            resolve_dead = False
            try:
                target_uid = self.api_client.resolve_target_uid(
                    target, proxies=resolve_entry.as_requests_proxies()
                )
            except LocketApiError as exc:
                resolve_ok = False
                if "proxy" in str(exc).lower() and not getattr(resolve_entry, "rotating", False):
                    resolve_dead = True
                raise
            except Exception:
                resolve_ok = False
                raise
            finally:
                self.proxy_pool.release(
                    resolve_entry, success=resolve_ok, dead=resolve_dead
                )
        else:
            target_uid = self.api_client.resolve_target_uid(target)

        if direct_mode:
            worker_count = self.config.num_threads
        else:
            worker_count = min(self.config.num_threads, max(1, effective_alive))

        if max_accounts is not None:
            worker_count = min(worker_count, max_accounts)
        if max_requests is not None:
            worker_count = min(worker_count, max_requests)
        worker_count = max(1, worker_count)

        budget = _ExecutionBudget(max_accounts=max_accounts, max_requests=max_requests)
        deadline = (
            time.monotonic() + max(0.0, float(duration_seconds))
            if duration_seconds is not None
            else None
        )
        timer: Optional[threading.Timer] = None
        if duration_seconds is not None:
            timer = threading.Timer(
                max(0.0, float(duration_seconds)), active_stop.set
            )
            timer.daemon = True
            timer.start()

        self._emit(
            None,
            "Runner",
            "info",
            f"Starting {worker_count} worker(s) targeting UID {target_uid}",
        )

        def _worker(worker_id: int) -> None:
            consecutive_failures = 0
            rotating_drops = 0
            rl_streak = 0
            with self.stats.track_thread():
                while not active_stop.is_set():
                    if deadline is not None and time.monotonic() >= deadline:
                        active_stop.set()
                        break
                    if not budget.has_capacity():
                        break
                    if consecutive_failures >= self.max_consecutive_failures:
                        self._emit(
                            worker_id,
                            "Runner",
                            "warning",
                            f"Stopping worker after {consecutive_failures} consecutive failures.",
                        )
                        break

                    acquire_timeout = min(0.5, self.config.request_timeout)
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            active_stop.set()
                            break
                        acquire_timeout = min(acquire_timeout, rem)

                    entry: Optional[ProxyEntry] = self.proxy_pool.acquire_entry(
                        timeout=acquire_timeout
                    )
                    if entry is None:
                        if not self.proxy_pool.allow_direct:
                            p_stats = self.proxy_pool.stats()
                            if (
                                int(p_stats.get("alive", 0)) == 0
                                and int(p_stats.get("cooldown", 0)) == 0
                            ):
                                self._emit(
                                    worker_id,
                                    "Proxy",
                                    "warning",
                                    "Proxy pool exhausted; worker stopping.",
                                )
                                break
                            continue
                        proxies_dict = None
                    else:
                        proxies_dict = entry.as_requests_proxies()
                        self.stats.record_proxy_rotation(1)

                    is_rotating = bool(
                        entry is not None and getattr(entry, "rotating", False)
                    )
                    lease_success = True
                    lease_rate_limited = False
                    lease_dead = False
                    last_outcome_rate_limited = False
                    accounts_on_lease = 0
                    try:
                        while (
                            not active_stop.is_set()
                            and accounts_on_lease < self.config.accounts_per_proxy
                            and consecutive_failures < self.max_consecutive_failures
                        ):
                            if deadline is not None and time.monotonic() >= deadline:
                                active_stop.set()
                                break
                            if not budget.reserve_account():
                                break

                            account_committed = False
                            outcome = _PipelineOutcome()
                            try:
                                outcome = self._execute_account_pipeline(
                                    worker_id=worker_id,
                                    target_uid=target_uid,
                                    stop_event=active_stop,
                                    proxies=proxies_dict,
                                    budget=budget,
                                )
                                account_committed = outcome.account_created
                            finally:
                                budget.finish_account(committed=account_committed)

                            if outcome.proxy_dead:
                                lease_success = False
                                lease_dead = not is_rotating
                                if is_rotating:
                                    rotating_drops += 1
                                    if rotating_drops >= 2:
                                        consecutive_failures += 1
                                else:
                                    consecutive_failures += 1
                                break
                            if outcome.rate_limited:
                                lease_success = False
                                lease_rate_limited = True
                                last_outcome_rate_limited = True
                                consecutive_failures += 1
                                rl_streak += 1
                                break
                            if outcome.account_created or outcome.sent_count > 0:
                                consecutive_failures = 0
                                rotating_drops = 0
                                rl_streak = 0
                                accounts_on_lease += 1
                            else:
                                lease_success = False
                                consecutive_failures += 1
                                break
                    finally:
                        if entry is not None:
                            self.proxy_pool.release(
                                entry,
                                success=lease_success,
                                rate_limited=lease_rate_limited,
                                dead=lease_dead,
                            )

                    if last_outcome_rate_limited:
                        if rl_streak >= 2:
                            self._try_reload_rotated_token(worker_id)
                        if (
                            self.rate_limit_backoff > 0.0
                            and not active_stop.is_set()
                            and consecutive_failures < self.max_consecutive_failures
                            and budget.has_capacity()
                        ):
                            delay = min(
                                10.0,
                                self.rate_limit_backoff * (2 ** min(3, max(0, rl_streak - 1))),
                            )
                            if deadline is not None:
                                rem_dl = deadline - time.monotonic()
                                if rem_dl <= 0:
                                    active_stop.set()
                                    break
                                delay = min(delay, rem_dl)
                            if delay > 0.0:
                                active_stop.wait(delay)

        threads = [
            threading.Thread(target=_worker, args=(idx,), name=f"pvta-worker-{idx}")
            for idx in range(worker_count)
        ]
        for t in threads:
            t.start()

        try:
            for t in threads:
                t.join()
        except KeyboardInterrupt:
            active_stop.set()
            self._emit(None, "Runner", "warning", "Interrupt received; waiting for workers...")
            for t in threads:
                t.join()
            raise
        finally:
            if timer is not None:
                timer.cancel()

        return self.stats

    def run_delete_incoming(
        self,
        email: str,
        password: str,
        *,
        limit: Optional[int] = None,
        num_threads: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        """Sign in, fetch incoming friend requests, and delete up to `limit` safely."""
        if limit is not None and int(limit) <= 0:
            return 0

        active_stop = stop_event if stop_event is not None else threading.Event()
        tokens = self.api_client.sign_in(email, password)
        requests_list = self.api_client.fetch_incoming_friend_requests(
            tokens.id_token,
            local_id=tokens.local_id,
        )
        if not requests_list:
            self._emit(None, "Delete", "info", "No incoming friend requests found.")
            return 0

        target_limit = (
            len(requests_list)
            if limit is None
            else min(int(limit), len(requests_list))
        )
        if target_limit <= 0:
            return 0

        requested_threads = (
            self.config.num_threads
            if num_threads is None
            else max(1, min(200, int(num_threads)))
        )
        worker_count = max(1, min(requested_threads, target_limit))

        item_queue: deque[dict[str, Any]] = deque(requests_list)
        state_lock = threading.Lock()
        deleted_count = 0
        in_flight = 0

        def _delete_worker(worker_id: int) -> None:
            nonlocal deleted_count, in_flight
            with self.stats.track_thread():
                while not active_stop.is_set():
                    with state_lock:
                        if deleted_count + in_flight >= target_limit or not item_queue:
                            break
                        item = item_queue.popleft()
                        in_flight += 1

                    uid = str(
                        item.get("user_uid")
                        or item.get("userId")
                        or item.get("uid")
                        or ""
                    ).strip()
                    deleted = False
                    try:
                        if uid:
                            res = self.api_client.delete_friend_request(
                                tokens.id_token,
                                uid,
                                direction="incoming",
                            )
                            deleted = bool(res.ok)
                            if deleted:
                                self._emit(
                                    worker_id,
                                    "Delete",
                                    "success",
                                    f"Deleted incoming request from {uid}",
                                )
                    except Exception as exc:
                        self._emit(
                            worker_id,
                            "Delete",
                            "error",
                            f"Error deleting request for {uid}: {exc}",
                        )
                    finally:
                        with state_lock:
                            in_flight -= 1
                            if deleted:
                                deleted_count += 1

        threads = [
            threading.Thread(target=_delete_worker, args=(idx,), name=f"pvta-del-{idx}")
            for idx in range(worker_count)
        ]
        for t in threads:
            t.start()

        try:
            for t in threads:
                t.join()
        except KeyboardInterrupt:
            active_stop.set()
            for t in threads:
                t.join()
            raise

        return deleted_count
