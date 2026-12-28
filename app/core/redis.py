"""Redis client lifecycle with a clean in-memory async fallback for testing/resilience."""

import fnmatch
import logging
import time
from typing import Protocol

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings

logger = logging.getLogger(__name__)


class CacheStore(Protocol):
    """Minimal async key-value/counter interface used by security services."""

    async def get(self, key: str) -> str | None: ...
    async def set(self, key: str, value: str, ex: int | None = None) -> bool: ...
    async def delete(self, *keys: str) -> int: ...
    async def exists(self, key: str) -> bool: ...
    async def incr(self, key: str) -> int: ...
    async def expire(self, key: str, seconds: int) -> bool: ...
    async def ttl(self, key: str) -> int: ...
    async def ping(self) -> bool: ...
    async def close(self) -> None: ...


class InMemoryRedis:
    """Thread-safe-enough single-process fallback mirroring Redis primitives for tests."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[str, float | None]] = {}

    def _purge_if_expired(self, key: str) -> None:
        entry = self._data.get(key)
        if entry is not None:
            _, expires_at = entry
            if expires_at is not None and time.monotonic() >= expires_at:
                self._data.pop(key, None)

    async def get(self, key: str) -> str | None:
        self._purge_if_expired(key)
        entry = self._data.get(key)
        return entry[0] if entry is not None else None

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        expires_at = (time.monotonic() + ex) if ex is not None else None
        self._data[key] = (str(value), expires_at)
        return True

    async def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if self._data.pop(key, None) is not None:
                removed += 1
        return removed

    async def exists(self, key: str) -> bool:
        self._purge_if_expired(key)
        return key in self._data

    async def incr(self, key: str) -> int:
        self._purge_if_expired(key)
        entry = self._data.get(key)
        if entry is None:
            self._data[key] = ("1", None)
            return 1
        value = int(entry[0]) + 1
        self._data[key] = (str(value), entry[1])
        return value

    async def expire(self, key: str, seconds: int) -> bool:
        self._purge_if_expired(key)
        entry = self._data.get(key)
        if entry is None:
            return False
        self._data[key] = (entry[0], time.monotonic() + seconds)
        return True

    async def ttl(self, key: str) -> int:
        self._purge_if_expired(key)
        entry = self._data.get(key)
        if entry is None:
            return -2
        if entry[1] is None:
            return -1
        return max(0, int(entry[1] - time.monotonic()))

    async def keys(self, pattern: str = "*") -> list[str]:
        now = time.monotonic()
        expired = [k for k, (_, exp) in self._data.items() if exp is not None and now >= exp]
        for key in expired:
            self._data.pop(key, None)
        return [k for k in self._data if fnmatch.fnmatch(k, pattern)]

    async def flushall(self) -> None:
        self._data.clear()

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        return None


class RedisManager:
    """Manages Redis connection lifecycle and prefixes all application keys."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: Redis | InMemoryRedis | None = None
        self._using_fallback: bool = False

    @property
    def prefix(self) -> str:
        return self._settings.REDIS_KEY_PREFIX

    def key(self, *parts: str) -> str:
        return ":".join((self.prefix, *parts))

    async def connect(self) -> None:
        if not self._settings.REDIS_ENABLED:
            logger.info("Redis disabled; using in-memory store.")
            self._client = InMemoryRedis()
            self._using_fallback = True
            return

        client = Redis.from_url(
            self._settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=3,
            socket_timeout=3,
        )
        try:
            await client.ping()
            self._client = client
            self._using_fallback = False
            logger.info("Connected to Redis successfully.")
        except (RedisError, OSError) as exc:
            await client.aclose()
            if self._settings.ENVIRONMENT == "production":
                raise RuntimeError("Failed to connect to Redis in production.") from exc
            logger.warning(
                "Redis unavailable (%s); falling back to in-memory store.",
                exc.__class__.__name__,
            )
            self._client = InMemoryRedis()
            self._using_fallback = True

    @property
    def client(self) -> Redis | InMemoryRedis:
        if self._client is None:
            self._client = InMemoryRedis()
            self._using_fallback = True
        return self._client

    @property
    def is_redis_connected(self) -> bool:
        return self._client is not None and not self._using_fallback

    async def ping(self) -> bool:
        try:
            return bool(await self.client.ping())
        except RedisError:
            return False

    async def close(self) -> None:
        if self._client is not None:
            if isinstance(self._client, Redis):
                await self._client.aclose()
            else:
                await self._client.close()
            self._client = None

    # Convenience helpers for token/session revocation
    async def blacklist_token(self, jti: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        await self.client.set(self.key("blacklist", "jti", jti), "1", ex=ttl_seconds)

    async def is_token_blacklisted(self, jti: str) -> bool:
        return bool(await self.client.exists(self.key("blacklist", "jti", jti)))

    async def revoke_session_cache(self, session_id: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        await self.client.set(self.key("revoked", "sid", session_id), "1", ex=ttl_seconds)

    async def is_session_revoked(self, session_id: str) -> bool:
        return bool(await self.client.exists(self.key("revoked", "sid", session_id)))

    async def set_user_tokens_revoked_after(self, user_id: str, unix_ts: int, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        await self.client.set(self.key("revoked", "user_after", user_id), str(unix_ts), ex=ttl_seconds)

    async def get_user_tokens_revoked_after(self, user_id: str) -> int | None:
        raw = await self.client.get(self.key("revoked", "user_after", user_id))
        return int(raw) if raw is not None else None
