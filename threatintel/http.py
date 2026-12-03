"""Polite async HTTP client: per-host throttling, retries with backoff,
conditional requests, response size cap."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import aiohttp

log = logging.getLogger(__name__)

_RETRY_STATUSES = {429, 500, 502, 503, 504}


def _lower(headers) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


class HttpError(Exception):
    """A request failed after all retries. str() is a short readable reason."""


@dataclass
class Response:
    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)   # keys are lower-case
    url: str = ""

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def not_modified(self) -> bool:
        return self.status == 304

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HttpClient:
    def __init__(
        self,
        user_agent: str,
        timeout: float = 25.0,
        per_host_interval: float = 1.0,
        max_concurrency: int = 6,
        retries: int = 2,
    ):
        self._user_agent = user_agent
        self._timeout = aiohttp.ClientTimeout(total=timeout, connect=10)
        self._interval = per_host_interval
        self._retries = retries
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._host_next: dict[str, float] = {}
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> "HttpClient":
        await self.start()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def start(self) -> None:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=self._timeout,
                headers={
                    "User-Agent": self._user_agent,
                    "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, "
                              "application/json;q=0.9, text/html;q=0.8, */*;q=0.5",
                    "Accept-Language": "en-US,en;q=0.8",
                },
            )

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    async def _throttle(self, host: str) -> None:
        """Space out requests to the same host (the rate-limit protection)."""
        lock = self._host_locks.setdefault(host, asyncio.Lock())
        async with lock:
            wait = self._host_next.get(host, 0.0) - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._host_next[host] = time.monotonic() + self._interval

    async def get(
        self,
        url: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        max_bytes: int = 6_000_000,
        timeout: float | None = None,
    ) -> Response:
        """GET with retries. Raises HttpError when the request cannot be completed."""
        if self._session is None:
            await self.start()
        assert self._session is not None

        request_headers = dict(headers or {})
        if etag:
            request_headers["If-None-Match"] = etag
        if last_modified:
            request_headers["If-Modified-Since"] = last_modified

        host = urlsplit(url).netloc.lower()
        client_timeout = aiohttp.ClientTimeout(total=timeout, connect=10) if timeout else None
        last_error = "unknown error"

        for attempt in range(self._retries + 1):
            await self._throttle(host)
            retry_after = 0.0
            try:
                async with self._semaphore:
                    kwargs = {"headers": request_headers, "params": params, "allow_redirects": True}
                    if client_timeout:
                        kwargs["timeout"] = client_timeout
                    async with self._session.get(url, **kwargs) as resp:
                        if resp.status == 304:
                            return Response(304, b"", _lower(resp.headers), str(resp.url))
                        if resp.status in _RETRY_STATUSES:
                            last_error = f"HTTP {resp.status}"
                            try:
                                retry_after = float(resp.headers.get("Retry-After", "0"))
                            except ValueError:
                                retry_after = 0.0
                        elif resp.status >= 400:
                            # 403/404/410 will not fix themselves; do not hammer the site.
                            raise HttpError(f"HTTP {resp.status}")
                        else:
                            chunks: list[bytes] = []
                            size = 0
                            async for chunk in resp.content.iter_chunked(65536):
                                size += len(chunk)
                                if size > max_bytes:
                                    raise HttpError(f"response larger than {max_bytes // 1_000_000} MB")
                                chunks.append(chunk)
                            return Response(resp.status, b"".join(chunks), _lower(resp.headers), str(resp.url))
            except HttpError:
                raise
            except asyncio.TimeoutError:
                last_error = "timed out"
            except aiohttp.ClientError as exc:
                last_error = f"{type(exc).__name__}: {exc}".strip(": ")
            except (UnicodeError, ValueError) as exc:      # malformed URL / redirect
                raise HttpError(f"bad URL or redirect: {exc}") from exc

            if attempt < self._retries:
                delay = min(60.0, max(retry_after, (2 ** attempt) * 2 + random.uniform(0, 1.5)))
                log.debug("GET %s failed (%s); retry %d in %.1fs", url, last_error, attempt + 1, delay)
                await asyncio.sleep(delay)

        raise HttpError(last_error)
