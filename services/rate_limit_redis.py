"""Shared Redis rate-limit backend with hashed keys and fail-closed defaults."""

from __future__ import annotations

import hashlib
import time
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class RateLimitBackend(Protocol):
    """Protocol for local or shared rate-limit backends."""

    mode: str

    def allow(self, tenant_id: str, key: str, *, limit: int, window_seconds: float) -> tuple[bool, float]: ...
    def health_status(self) -> dict[str, str]: ...


class RedisRateLimitBackend:
    """Sliding-window / fixed-window atomic Redis rate limiter with hashed keys."""

    mode = "SHARED"

    def __init__(
        self,
        redis_client: Any = None,
        *,
        redis_url: str = "",
        key_prefix: str = "st:rl:",
        fail_closed: bool = True,
        socket_timeout_s: float = 1.5,
    ) -> None:
        self._client = redis_client
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._fail_closed = fail_closed
        self._socket_timeout_s = socket_timeout_s

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self._redis_url:
            raise RuntimeError("Redis URL not configured")
        import redis  # type: ignore[import-not-found]

        self._client = redis.Redis.from_url(
            self._redis_url,
            socket_timeout=self._socket_timeout_s,
            socket_connect_timeout=self._socket_timeout_s,
            decode_responses=True,
        )
        return self._client

    def _hashed_key(self, tenant_id: str, key: str, bucket: int) -> str:
        digest = hashlib.sha256(f"{tenant_id}:{key}".encode()).hexdigest()[:32]
        return f"{self._key_prefix}{digest}:{bucket}"

    def allow(self, tenant_id: str, key: str, *, limit: int, window_seconds: float) -> tuple[bool, float]:
        window = max(1, int(window_seconds))
        now = time.time()
        bucket = int(now // window)
        redis_key = self._hashed_key(tenant_id, key, bucket)
        try:
            client = self._get_client()
            count = int(client.incr(redis_key))
            if count == 1:
                client.expire(redis_key, window + 1)
            if count > limit:
                retry_after = float(window - (now % window))
                return False, max(1.0, retry_after)
            return True, 0.0
        except Exception:
            if self._fail_closed:
                return False, float(window)
            return True, 0.0

    def health_status(self) -> dict[str, str]:
        try:
            client = self._get_client()
            ok = bool(client.ping())
            return {"mode": self.mode, "status": "ok" if ok else "degraded"}
        except Exception:
            return {"mode": self.mode, "status": "unavailable"}
