from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
import ipaddress
import logging
import os
from pathlib import Path
import random
import re
import threading
import time
from typing import Iterable, Iterator, Optional, Union
from urllib.parse import quote, unquote

import requests

logger = logging.getLogger(__name__)

SUPPORTED_SCHEMES = frozenset({"http", "https", "socks4", "socks5", "socks4a", "socks5h"})
DEFAULT_TEST_URL = "https://www.google.com/generate_204"
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PAREN_SCHEME_RE = re.compile(r"^\(([A-Za-z0-9+_-]+)\)\s*(.+)$")
_ROTATING_TAG_RE = re.compile(r"(?:^|\b)rotating(?:\b|$)", re.IGNORECASE)


@dataclass
class ProxyEntry:
    raw: str
    scheme: str = "http"
    host: str = ""
    port: int = 0
    username: Optional[str] = None
    password: Optional[str] = None
    uses: int = 0
    failures: int = 0
    cooldown_until: float = 0.0
    dead: bool = False
    rotating: bool = False
    max_concurrent: int = 1

    def dedup_key(self) -> tuple[str, str, int, Optional[str], Optional[str]]:
        return (self.scheme.lower(), self.host.lower(), self.port, self.username, self.password)

    def as_url(self) -> str:
        host_part = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        auth = ""
        if self.username:
            u = quote(self.username, safe="")
            if self.password is not None:
                p = quote(self.password, safe="")
                auth = f"{u}:{p}@"
            else:
                auth = f"{u}@"
        return f"{self.scheme}://{auth}{host_part}:{self.port}"

    def as_requests_proxies(self) -> dict[str, str]:
        url = self.as_url()
        return {"http": url, "https": url}


def _validate_host(host: str) -> Optional[str]:
    if not host or any(ch.isspace() for ch in host):
        return None
    if host.startswith("[") and host.endswith("]"):
        try:
            addr = ipaddress.IPv6Address(host[1:-1])
            return str(addr)
        except ValueError:
            return None
    parts = host.split(".")
    if all(part.isdigit() for part in parts):
        try:
            ipaddress.IPv4Address(host)
            return host
        except ValueError:
            return None
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        return None
    return host.lower()


def _parse_host_port(target: str) -> Optional[tuple[str, int]]:
    if target.startswith("["):
        end_bracket = target.find("]:")
        if end_bracket == -1:
            return None
        host_str = target[: end_bracket + 1]
        port_str = target[end_bracket + 2 :]
    else:
        if target.count(":") != 1:
            return None
        host_str, port_str = target.split(":", 1)

    if not port_str.isascii() or not port_str.isdigit():
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None

    host = _validate_host(host_str)
    if host is None:
        return None
    return host, port


def parse_proxy_line(line: str) -> Optional[ProxyEntry]:
    if not isinstance(line, str):
        return None
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    # Strip inline comments preceded by whitespace without breaking '#' inside passwords.
    comment_parts = re.split(r"\s+#", raw, maxsplit=1)
    cleaned = comment_parts[0].strip()
    comment_tag = comment_parts[1].strip() if len(comment_parts) > 1 else ""
    if not cleaned:
        return None

    scheme = "http"
    from_url = False
    rotating = bool(comment_tag and _ROTATING_TAG_RE.search(comment_tag))
    rest = cleaned
    scheme_from_paren = False

    paren_match = _PAREN_SCHEME_RE.match(cleaned)
    if paren_match:
        tag = paren_match.group(1).lower()
        rest = paren_match.group(2).strip()
        tag_parts = [part for part in tag.split("+") if part]
        if "rotating" in tag_parts:
            rotating = True
            non_rot = [part for part in tag_parts if part != "rotating"]
            if len(non_rot) > 1:
                return None
            if len(non_rot) == 1:
                if non_rot[0] not in SUPPORTED_SCHEMES:
                    return None
                scheme = non_rot[0]
                scheme_from_paren = True
        elif tag in SUPPORTED_SCHEMES:
            scheme = tag
            scheme_from_paren = True
        else:
            return None

    if "://" in rest:
        scheme_part, rest_part = rest.split("://", 1)
        candidate_scheme = scheme_part.lower()
        if candidate_scheme not in SUPPORTED_SCHEMES:
            return None
        if not scheme_from_paren:
            scheme = candidate_scheme
        from_url = True
        rest = rest_part.rstrip("/")
        if "/" in rest:
            return None

    if not rest:
        return None

    username: Optional[str] = None
    password: Optional[str] = None

    if "@" in rest:
        first_at = rest.find("@")
        prefix = rest[:first_at]
        # Disambiguate host:port:user@domain:pass from user:pass@host:port.
        if prefix.count(":") >= 2 and not rest.startswith("["):
            parts = rest.split(":", 3)
            if len(parts) == 4:
                hp = _parse_host_port(f"{parts[0]}:{parts[1]}")
                if hp is not None and parts[2]:
                    host, port = hp
                    return ProxyEntry(
                        raw=raw,
                        scheme=scheme,
                        host=host,
                        port=port,
                        username=parts[2],
                        password=parts[3],
                        rotating=rotating,
                    )

        auth_part, target_part = rest.rsplit("@", 1)
        hp = _parse_host_port(target_part)
        if hp is None:
            return None
        host, port = hp
        if ":" in auth_part:
            user_part, pass_part = auth_part.split(":", 1)
        else:
            user_part, pass_part = auth_part, None
        if not user_part:
            return None
        if from_url:
            username = unquote(user_part)
            password = unquote(pass_part) if pass_part is not None else None
        else:
            username = user_part
            password = pass_part
        return ProxyEntry(
            raw=raw,
            scheme=scheme,
            host=host,
            port=port,
            username=username,
            password=password,
            rotating=rotating,
        )

    hp = _parse_host_port(rest)
    if hp is not None:
        host, port = hp
        return ProxyEntry(raw=raw, scheme=scheme, host=host, port=port, rotating=rotating)

    if rest.startswith("["):
        end_bracket = rest.find("]:")
        if end_bracket == -1:
            return None
        host_part = rest[: end_bracket + 1]
        tail = rest[end_bracket + 2 :]
        tail_parts = tail.split(":", 2)
        if len(tail_parts) != 3:
            return None
        hp = _parse_host_port(f"{host_part}:{tail_parts[0]}")
        if hp is None or not tail_parts[1]:
            return None
        host, port = hp
        return ProxyEntry(
            raw=raw,
            scheme=scheme,
            host=host,
            port=port,
            username=tail_parts[1],
            password=tail_parts[2],
            rotating=rotating,
        )

    if rest.count(":") >= 3:
        host_s, port_s, user_s, pass_s = rest.split(":", 3)
        hp = _parse_host_port(f"{host_s}:{port_s}")
        if hp is not None and user_s:
            host, port = hp
            return ProxyEntry(
                raw=raw,
                scheme=scheme,
                host=host,
                port=port,
                username=user_s,
                password=pass_s,
                rotating=rotating,
            )

    return None


class ProxyPool:
    def __init__(
        self,
        proxies: Optional[Iterable[Union[str, ProxyEntry]]] = None,
        allow_direct: bool = False,
        max_uses_per_proxy: Optional[int] = 10,
        cooldown_seconds: float = 30.0,
        rotation_cooldown_seconds: Optional[float] = None,
        max_consecutive_failures: int = 3,
        shuffle: bool = False,
        rotating: bool = False,
        rotating_concurrency: int = 50,
        rotating_cooldown_seconds: float = 0.0,
        duplicate_rotating_threshold: int = 5,
    ) -> None:
        if max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be >= 1")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be >= 0")
        if rotation_cooldown_seconds is not None and rotation_cooldown_seconds < 0:
            raise ValueError("rotation_cooldown_seconds must be >= 0")
        if max_uses_per_proxy is not None and max_uses_per_proxy < 0:
            raise ValueError("max_uses_per_proxy must be >= 0")
        if rotating_concurrency < 1:
            raise ValueError("rotating_concurrency must be >= 1")
        if rotating_cooldown_seconds < 0:
            raise ValueError("rotating_cooldown_seconds must be >= 0")
        if duplicate_rotating_threshold < 2:
            raise ValueError("duplicate_rotating_threshold must be >= 2")

        self.allow_direct = bool(allow_direct)
        self.max_uses_per_proxy = max_uses_per_proxy
        self.cooldown_seconds = float(cooldown_seconds)
        self.rotation_cooldown_seconds = (
            float(rotation_cooldown_seconds) if rotation_cooldown_seconds is not None else None
        )
        self.max_consecutive_failures = int(max_consecutive_failures)
        self.rotating = bool(rotating)
        self.rotating_concurrency = int(rotating_concurrency)
        self.rotating_cooldown_seconds = float(rotating_cooldown_seconds)
        self.duplicate_rotating_threshold = int(duplicate_rotating_threshold)

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._entries: list[ProxyEntry] = []
        self._entry_ids: set[int] = set()
        self._entries_by_key: dict[tuple[str, str, int, Optional[str], Optional[str]], ProxyEntry] = {}
        self._seen_keys: set[tuple[str, str, int, Optional[str], Optional[str]]] = set()
        self._queue: deque[ProxyEntry] = deque()
        self._queued_ids: set[int] = set()
        self._in_use: set[int] = set()
        self._in_use_counts: dict[int, int] = {}

        if proxies is not None:
            self.add_proxies(proxies)
            if shuffle:
                self.shuffle()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _apply_rotating_flags(
        self, entry: ProxyEntry, rotating: Optional[bool] = None
    ) -> None:
        if rotating is False:
            is_rotating = False
        elif rotating is True or self.rotating or entry.rotating:
            is_rotating = True
        else:
            is_rotating = False
        if is_rotating:
            entry.rotating = True
            entry.max_concurrent = max(entry.max_concurrent, self.rotating_concurrency)

    def add_proxy(
        self,
        item: Union[str, ProxyEntry],
        *,
        rotating: Optional[bool] = None,
    ) -> Optional[ProxyEntry]:
        entry = parse_proxy_line(item) if isinstance(item, str) else item
        if entry is None:
            return None
        self._apply_rotating_flags(entry, rotating=rotating)
        key = entry.dedup_key()
        with self._cond:
            if key in self._seen_keys:
                return None
            self._seen_keys.add(key)
            self._entries_by_key[key] = entry
            self._entries.append(entry)
            self._entry_ids.add(id(entry))
            if not entry.dead:
                self._queue.append(entry)
                self._queued_ids.add(id(entry))
                self._cond.notify_all()
            return entry

    def add_proxies(
        self,
        items: Iterable[Union[str, ProxyEntry]],
        *,
        rotating: Optional[bool] = None,
    ) -> int:
        added = 0
        promoted = False
        batch_counts: dict[tuple[str, str, int, Optional[str], Optional[str]], int] = {}
        with self._cond:
            for item in items:
                entry = parse_proxy_line(item) if isinstance(item, str) else item
                if entry is None:
                    continue
                self._apply_rotating_flags(entry, rotating=rotating)
                key = entry.dedup_key()
                count = batch_counts.get(key, 0) + 1
                batch_counts[key] = count
                if key in self._seen_keys:
                    if rotating is not False and count >= self.duplicate_rotating_threshold:
                        existing = self._entries_by_key.get(key)
                        if existing is not None:
                            target_conc = min(200, max(count, self.rotating_concurrency))
                            if not existing.rotating or existing.max_concurrent < target_conc:
                                existing.rotating = True
                                existing.max_concurrent = max(existing.max_concurrent, target_conc)
                                eid = id(existing)
                                if (
                                    not existing.dead
                                    and eid not in self._queued_ids
                                    and self._in_use_counts.get(eid, 0) < existing.max_concurrent
                                ):
                                    self._queue.append(existing)
                                    self._queued_ids.add(eid)
                                promoted = True
                    continue
                self._seen_keys.add(key)
                self._entries_by_key[key] = entry
                self._entries.append(entry)
                self._entry_ids.add(id(entry))
                if not entry.dead:
                    self._queue.append(entry)
                    self._queued_ids.add(id(entry))
                added += 1
            if added or promoted:
                self._cond.notify_all()
        return added

    def load_from_file(self, path: Union[str, os.PathLike[str]]) -> int:
        file_path = Path(path)
        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            logger.warning("Could not read proxy file %s: %s", file_path, exc)
            return 0
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_bytes.decode("latin-1")
        return self.add_proxies(text.splitlines())

    def fetch_from_urls(self, urls: Iterable[str], timeout: float = 10.0) -> int:
        if isinstance(urls, str):
            url_list = [urls]
        else:
            url_list = list(urls)
        total_added = 0
        for url in url_list:
            try:
                resp = requests.get(url, timeout=timeout)
                resp.raise_for_status()
                text = self._decode_response_text(resp)
                total_added += self.add_proxies(text.splitlines())
            except Exception as exc:
                logger.warning("Failed fetching proxies from %s: %s", url, exc)
        return total_added

    @staticmethod
    def _decode_response_text(resp: requests.Response) -> str:
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)):
            try:
                return bytes(content).decode("utf-8")
            except UnicodeDecodeError:
                return bytes(content).decode("latin-1")
        try:
            resp.encoding = "utf-8"
            return resp.text
        except UnicodeDecodeError:
            resp.encoding = "latin-1"
            return resp.text

    def validate_proxies(
        self,
        test_url: str = DEFAULT_TEST_URL,
        max_workers: int = 50,
        timeout: float = 5.0,
        remove_dead: bool = True,
    ) -> list[ProxyEntry]:
        with self._lock:
            candidates = [entry for entry in self._entries if not entry.dead]
        if not candidates:
            return []

        def _probe(entry: ProxyEntry) -> bool:
            attempts = 3 if entry.rotating else 1
            for _ in range(attempts):
                try:
                    resp = requests.get(
                        test_url,
                        proxies=entry.as_requests_proxies(),
                        timeout=timeout,
                    )
                    if 200 <= resp.status_code < 400:
                        return True
                except Exception:
                    pass
            return False

        worker_count = max(1, min(int(max_workers), len(candidates)))
        results: dict[int, bool] = {}
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_map = {executor.submit(_probe, entry): entry for entry in candidates}
            for future in as_completed(future_map):
                entry = future_map[future]
                try:
                    results[id(entry)] = bool(future.result())
                except Exception:
                    results[id(entry)] = False

        live_entries: list[ProxyEntry] = []
        with self._cond:
            kept_entries: list[ProxyEntry] = []
            new_seen: set[tuple[str, str, int, Optional[str], Optional[str]]] = set()
            new_by_key: dict[tuple[str, str, int, Optional[str], Optional[str]], ProxyEntry] = {}
            new_queue: deque[ProxyEntry] = deque()
            new_queued_ids: set[int] = set()

            for entry in self._entries:
                eid = id(entry)
                if eid in results:
                    is_live = results[eid]
                    if is_live:
                        entry.dead = False
                        entry.failures = 0
                        live_entries.append(entry)
                    else:
                        if remove_dead:
                            self._in_use_counts.pop(eid, None)
                            self._in_use.discard(eid)
                            continue
                        entry.dead = True

                kept_entries.append(entry)
                dkey = entry.dedup_key()
                new_seen.add(dkey)
                new_by_key[dkey] = entry
                max_conc = max(1, entry.max_concurrent) if entry.rotating else 1
                if not entry.dead and self._in_use_counts.get(eid, 0) < max_conc:
                    new_queue.append(entry)
                    new_queued_ids.add(eid)

            self._entries = kept_entries
            self._entry_ids = {id(e) for e in kept_entries}
            self._entries_by_key = new_by_key
            self._seen_keys = new_seen
            self._queue = new_queue
            self._queued_ids = new_queued_ids
            self._cond.notify_all()

        return live_entries

    def acquire_entry(self, timeout: Optional[float] = 5.0) -> Optional[ProxyEntry]:
        deadline = None if timeout is None else (time.monotonic() + max(0.0, timeout))
        with self._cond:
            while True:
                now = time.time()
                ready_entry: Optional[ProxyEntry] = None
                earliest_cooldown: Optional[float] = None

                for _ in range(len(self._queue)):
                    candidate = self._queue.popleft()
                    cid = id(candidate)
                    self._queued_ids.discard(cid)
                    if candidate.dead:
                        continue
                    if candidate.cooldown_until > now:
                        self._queue.append(candidate)
                        self._queued_ids.add(cid)
                        if earliest_cooldown is None or candidate.cooldown_until < earliest_cooldown:
                            earliest_cooldown = candidate.cooldown_until
                        continue
                    max_conc = max(1, candidate.max_concurrent) if candidate.rotating else 1
                    if self._in_use_counts.get(cid, 0) >= max_conc:
                        continue
                    ready_entry = candidate
                    break

                if ready_entry is not None:
                    rid = id(ready_entry)
                    if (
                        not ready_entry.rotating
                        and self.max_uses_per_proxy
                        and ready_entry.uses >= self.max_uses_per_proxy
                    ):
                        ready_entry.uses = 0
                    ready_entry.uses += 1
                    new_active = self._in_use_counts.get(rid, 0) + 1
                    self._in_use_counts[rid] = new_active
                    self._in_use.add(rid)
                    max_conc = max(1, ready_entry.max_concurrent) if ready_entry.rotating else 1
                    if ready_entry.rotating and new_active < max_conc and rid not in self._queued_ids:
                        self._queue.append(ready_entry)
                        self._queued_ids.add(rid)
                    return ready_entry

                if self.allow_direct:
                    return None

                if not self._in_use and earliest_cooldown is None:
                    return None

                if deadline is None:
                    wait_time = (
                        max(0.001, earliest_cooldown - now)
                        if earliest_cooldown is not None
                        else None
                    )
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    if earliest_cooldown is not None:
                        wait_time = min(remaining, max(0.001, earliest_cooldown - now))
                    else:
                        wait_time = remaining

                self._cond.wait(timeout=wait_time)

    def acquire(self, timeout: Optional[float] = 5.0) -> Optional[dict[str, str]]:
        entry = self.acquire_entry(timeout=timeout)
        return entry.as_requests_proxies() if entry is not None else None

    def release(
        self,
        entry: Union[ProxyEntry, dict[str, str], None],
        success: bool = True,
        rate_limited: bool = False,
        dead: bool = False,
    ) -> None:
        if entry is None:
            return

        with self._cond:
            target = self._resolve_entry(entry)
            if target is None:
                return

            eid = id(target)
            active = self._in_use_counts.get(eid, 0)
            if active > 1:
                self._in_use_counts[eid] = active - 1
            else:
                self._in_use_counts.pop(eid, None)
                self._in_use.discard(eid)
            now = time.time()

            if target.rotating:
                rotating_death_threshold = max(20, self.max_consecutive_failures * 5)
                if dead or (not success and not rate_limited):
                    target.failures += 1
                    if target.failures >= rotating_death_threshold:
                        target.dead = True
                elif rate_limited:
                    if self.rotating_cooldown_seconds > 0:
                        target.cooldown_until = max(
                            target.cooldown_until, now + self.rotating_cooldown_seconds
                        )
                else:
                    target.failures = 0
            else:
                if dead:
                    target.dead = True
                    target.failures += 1
                elif rate_limited:
                    target.cooldown_until = max(target.cooldown_until, now + self.cooldown_seconds)
                elif not success:
                    target.failures += 1
                    if target.failures >= self.max_consecutive_failures:
                        target.dead = True
                else:
                    target.failures = 0
                    if self.max_uses_per_proxy and target.uses >= self.max_uses_per_proxy:
                        rot_cd = (
                            self.cooldown_seconds
                            if self.rotation_cooldown_seconds is None
                            else self.rotation_cooldown_seconds
                        )
                        if rot_cd > 0:
                            target.cooldown_until = max(target.cooldown_until, now + rot_cd)
                        else:
                            target.uses = 0

            max_conc = max(1, target.max_concurrent) if target.rotating else 1
            if (
                not target.dead
                and eid not in self._queued_ids
                and self._in_use_counts.get(eid, 0) < max_conc
            ):
                self._queue.append(target)
                self._queued_ids.add(eid)

            self._cond.notify_all()

    def _resolve_entry(self, entry: Union[ProxyEntry, dict[str, str]]) -> Optional[ProxyEntry]:
        if isinstance(entry, ProxyEntry):
            return entry if id(entry) in self._entry_ids else None
        if isinstance(entry, dict):
            for candidate in self._entries:
                if self._in_use_counts.get(id(candidate), 0) > 0 and candidate.as_requests_proxies() == entry:
                    return candidate
            for candidate in self._entries:
                if candidate.as_requests_proxies() == entry:
                    return candidate
        return None

    @contextmanager
    def lease(self, timeout: Optional[float] = 5.0) -> Iterator[Optional[ProxyEntry]]:
        entry = self.acquire_entry(timeout=timeout)
        state = {"success": True, "rate_limited": False, "dead": False}
        try:
            yield entry
        except requests.exceptions.ProxyError:
            state["success"] = False
            state["dead"] = True
            raise
        except Exception:
            state["success"] = False
            raise
        finally:
            if entry is not None:
                self.release(entry, **state)

    def shuffle(self) -> None:
        with self._cond:
            items = list(self._queue)
            random.shuffle(items)
            self._queue = deque(items)

    def clear(self) -> None:
        with self._cond:
            self._entries.clear()
            self._entry_ids.clear()
            self._entries_by_key.clear()
            self._seen_keys.clear()
            self._queue.clear()
            self._queued_ids.clear()
            self._in_use.clear()
            self._in_use_counts.clear()
            self._cond.notify_all()

    def has_rotating(self) -> bool:
        with self._lock:
            return any(entry.rotating and not entry.dead for entry in self._entries)

    def effective_concurrency(self) -> int:
        with self._lock:
            now = time.time()
            total = 0
            for entry in self._entries:
                if entry.dead or entry.cooldown_until > now:
                    continue
                total += max(1, entry.max_concurrent) if entry.rotating else 1
            return total

    def stats(self) -> dict[str, Union[int, bool]]:
        with self._lock:
            now = time.time()
            dead_count = 0
            cooldown_count = 0
            alive_count = 0
            for entry in self._entries:
                if entry.dead:
                    dead_count += 1
                elif entry.cooldown_until > now:
                    cooldown_count += 1
                else:
                    alive_count += 1
            return {
                "total": len(self._entries),
                "alive": alive_count,
                "cooldown": cooldown_count,
                "dead": dead_count,
                "direct_mode": self.allow_direct,
            }
