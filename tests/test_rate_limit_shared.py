"""Tests for shared Redis rate-limit backend (offline fake + opt-in live Redis)."""

from __future__ import annotations

import os
import unittest

from services.rate_limit_redis import RedisRateLimitBackend


class _FakeRedis:
    def __init__(self) -> None:
        self._counts: dict[str, int] = {}
        self._ttl: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self._counts[key] = self._counts.get(key, 0) + 1
        return self._counts[key]

    def expire(self, key: str, seconds: int) -> bool:
        self._ttl[key] = seconds
        return True

    def ping(self) -> bool:
        return True


class _BrokenRedis:
    def incr(self, key: str) -> int:
        raise ConnectionError("redis down")

    def ping(self) -> bool:
        raise ConnectionError("redis down")


class SharedRateLimitTests(unittest.TestCase):
    def test_two_workers_share_counters_and_hash_keys(self) -> None:
        shared = _FakeRedis()
        w1 = RedisRateLimitBackend(redis_client=shared)
        w2 = RedisRateLimitBackend(redis_client=shared)

        self.assertTrue(w1.allow("org-1", "user-secret-key", limit=2, window_seconds=60)[0])
        self.assertTrue(w2.allow("org-1", "user-secret-key", limit=2, window_seconds=60)[0])
        allowed, retry_after = w1.allow("org-1", "user-secret-key", limit=2, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1.0)
        for stored_key in shared._counts:
            self.assertNotIn("user-secret-key", stored_key)

    def test_fail_closed_when_redis_unavailable(self) -> None:
        backend = RedisRateLimitBackend(redis_client=_BrokenRedis(), fail_closed=True)
        allowed, _ = backend.allow("org-1", "k", limit=5, window_seconds=60)
        self.assertFalse(allowed)
        self.assertEqual(backend.health_status()["status"], "unavailable")

    def test_live_redis_if_configured(self) -> None:
        url = os.environ.get("SECTOOLKIT_TEST_REDIS_URL", "").strip()
        if not url:
            self.skipTest("SECTOOLKIT_TEST_REDIS_URL is not set (Redis server unavailable)")
        backend = RedisRateLimitBackend(redis_url=url)
        self.assertEqual(backend.health_status()["status"], "ok")


if __name__ == "__main__":
    unittest.main()
