"""Client for a local Ollama server (https://ollama.com), which runs open
models on this machine. No cloud API, no key, no quota.

Every method degrades gracefully: when Ollama is not running or the model is
not pulled, calls return None and the caller falls back to non-LLM behaviour.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time

import aiohttp

log = logging.getLogger(__name__)

_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def parse_json_object(text: str) -> dict | None:
    """Pull the first JSON object out of a model reply, tolerating chatter."""
    text = _THINK_RE.sub("", text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", text).strip()
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else None
    except ValueError:
        pass
    start = text.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        value = json.loads(text[start : i + 1])
                        if isinstance(value, dict):
                            return value
                    except ValueError:
                        pass
                    break
        start = text.find("{", start + 1)
    return None


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: int = 240, num_ctx: int = 4096, enabled: bool = True):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.enabled = enabled
        self._timeout = timeout
        self._num_ctx = num_ctx
        self._session: aiohttp.ClientSession | None = None
        self._lock = asyncio.Lock()          # one generation at a time on a home PC
        self._available_cache: tuple[float, bool] = (0.0, False)
        self._schema_supported = True
        self._warned = False

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    # ---- health -----------------------------------------------------------
    async def health(self) -> tuple[bool, str]:
        """(ok, human-readable explanation)."""
        if not self.enabled:
            return False, "LLM is switched off (LLM_ENABLED=false)"
        try:
            session = await self._get_session()
            async with session.get(
                f"{self.base_url}/api/tags", timeout=aiohttp.ClientTimeout(total=8)
            ) as resp:
                if resp.status != 200:
                    return False, f"Ollama answered HTTP {resp.status} at {self.base_url}"
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            return False, (
                f"Ollama is not reachable at {self.base_url} ({type(exc).__name__}). "
                "Install it from https://ollama.com and make sure it is running."
            )
        names = {str(m.get("name", "")) for m in data.get("models") or []}
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        if wanted not in names and self.model not in names:
            return False, f"Model '{self.model}' is not downloaded. Run:  ollama pull {self.model}"
        return True, f"Ollama is running with model '{self.model}'"

    async def available(self) -> bool:
        """Cached health check so a stopped Ollama costs one probe per minute."""
        if not self.enabled:
            return False
        checked_at, ok = self._available_cache
        if time.monotonic() - checked_at < 60:
            return ok
        ok, message = await self.health()
        self._available_cache = (time.monotonic(), ok)
        if not ok and not self._warned:
            log.warning("Local LLM unavailable, using non-LLM fallbacks: %s", message)
            self._warned = True
        elif ok and self._warned:
            log.info("Local LLM is available again")
            self._warned = False
        return ok

    # ---- generation -------------------------------------------------------
    async def chat_json(
        self,
        system: str,
        user: str,
        schema: dict | None = None,
        temperature: float = 0.2,
        max_tokens: int = 500,
    ) -> dict | None:
        """Ask for a JSON object. Returns None on any failure (already logged)."""
        if not await self.available():
            return None

        payload = {
            "model": self.model,
            "stream": False,
            "keep_alive": "15m",
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema if (schema and self._schema_supported) else "json",
            "options": {"temperature": temperature, "num_ctx": self._num_ctx, "num_predict": max_tokens},
        }
        async with self._lock:
            for attempt in range(2):
                try:
                    session = await self._get_session()
                    async with session.post(
                        f"{self.base_url}/api/chat",
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=self._timeout),
                    ) as resp:
                        if resp.status == 400 and payload["format"] != "json":
                            # Older Ollama builds only accept format="json".
                            self._schema_supported = False
                            payload["format"] = "json"
                            continue
                        if resp.status == 404:
                            log.error("Ollama does not have model '%s'. Run:  ollama pull %s", self.model, self.model)
                            self._available_cache = (time.monotonic(), False)
                            return None
                        if resp.status != 200:
                            log.warning("Ollama returned HTTP %s: %s", resp.status, (await resp.text())[:200])
                            return None
                        data = await resp.json(content_type=None)
                except asyncio.TimeoutError:
                    log.warning(
                        "LLM call timed out after %ss (raise LLM_TIMEOUT_SECONDS or use a smaller model)",
                        self._timeout,
                    )
                    return None
                except (aiohttp.ClientError, ValueError) as exc:
                    log.warning("LLM call failed: %s: %s", type(exc).__name__, exc)
                    self._available_cache = (0.0, False)
                    return None

                content = str((data.get("message") or {}).get("content") or "")
                parsed = parse_json_object(content)
                if parsed is not None:
                    return parsed
                log.debug("LLM reply was not JSON (attempt %d): %.200s", attempt + 1, content)
        return None
