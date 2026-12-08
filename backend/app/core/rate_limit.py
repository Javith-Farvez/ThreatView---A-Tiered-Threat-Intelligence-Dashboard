import logging
import time
import uuid
from collections import defaultdict
from threading import Lock
from typing import Optional

from fastapi import HTTPException, Request, status

from app.core.config import settings

logger = logging.getLogger("threatview.rate_limiter")


def get_client_ip(request: Request) -> str:
    """
    Safely determines client IP without trusting arbitrary X-Forwarded-For headers.
    X-Forwarded-For is honored ONLY when the immediate peer IP is in TRUSTED_PROXY_IPS.
    """
    peer_ip = request.client.host if request.client and request.client.host else "127.0.0.1"
    trusted_proxies = {
        ip.strip()
        for ip in (settings.TRUSTED_PROXY_IPS or "").split(",")
        if ip.strip()
    }
    if peer_ip in trusted_proxies:
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            for hop in reversed(hops):
                if hop not in trusted_proxies:
                    return hop
            if hops:
                return hops[0]
    return peer_ip


class InMemoryRateLimiter:
    """
    Thread-safe sliding-window rate limiter with optional Redis shared backend
    for multi-worker deployments. Falls back to in-memory storage when Redis is
    not configured or temporarily unreachable.
    """

    def __init__(
        self,
        requests_limit: int = 15,
        window_seconds: int = 60,
        namespace: str = "default",
    ):
        self.requests_limit = requests_limit
        self.window_seconds = window_seconds
        self.namespace = namespace
        self.requests = defaultdict(list)
        self.lock = Lock()
        self._redis_client = None
        self._redis_warned = False

    def _get_redis(self):
        redis_url = (settings.REDIS_URL or "").strip()
        if not redis_url:
            return None
        if self._redis_client is not None:
            return self._redis_client
        try:
            import redis  # type: ignore

            client = redis.Redis.from_url(
                redis_url,
                socket_connect_timeout=5.0,
                socket_timeout=5.0,
                health_check_interval=30,
                retry_on_timeout=True,
                decode_responses=True,
            )
            client.ping()
            self._redis_client = client
            return self._redis_client
        except Exception as exc:
            is_prod_strict = (
                (settings.ENVIRONMENT or "").strip().lower() == "production"
                and not settings.ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER
            )
            if is_prod_strict:
                logger.error(
                    f"Production Redis rate-limit store unreachable ({exc}); refusing silent in-memory fallback."
                )
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Rate limiting backend temporarily unavailable.",
                )
            if not self._redis_warned:
                logger.warning(
                    f"Redis rate-limit store unavailable ({exc}); falling back to per-process in-memory limiter."
                )
                self._redis_warned = True
            return None

    def _check_redis(self, client, key: str) -> None:
        now = time.time()
        window_start = now - self.window_seconds
        redis_key = f"threatview:rl:{self.namespace}:{key}"
        member = f"{now}:{uuid.uuid4().hex[:8]}"

        pipe = client.pipeline()
        pipe.zremrangebyscore(redis_key, "-inf", window_start)
        pipe.zcard(redis_key)
        _, current_count = pipe.execute()

        if int(current_count) >= self.requests_limit:
            oldest = client.zrange(redis_key, 0, 0, withscores=True)
            oldest_ts = float(oldest[0][1]) if oldest else now
            retry_after = max(1, int(self.window_seconds - (now - oldest_ts)) + 1)
            logger.warning(
                f"Shared rate limit triggered [{self.namespace}] for key '{key}': "
                f"exceeded {self.requests_limit} reqs/{self.window_seconds}s."
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many requests. Please retry in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)},
            )

        pipe2 = client.pipeline()
        pipe2.zadd(redis_key, {member: now})
        pipe2.expire(redis_key, self.window_seconds + 5)
        pipe2.execute()

    def check(self, key: str) -> None:
        redis_client = self._get_redis()
        if redis_client is None:
            is_prod_strict = (
                (settings.ENVIRONMENT or "").strip().lower() == "production"
                and not settings.ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER
            )
            if is_prod_strict:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Shared Redis rate limiting is required in production.",
                )
        else:
            try:
                self._check_redis(redis_client, key)
                return
            except HTTPException:
                raise
            except Exception as exc:
                self._redis_client = None
                is_prod_strict = (
                    (settings.ENVIRONMENT or "").strip().lower() == "production"
                    and not settings.ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER
                )
                if is_prod_strict:
                    logger.error(f"Production Redis failure during rate check ({exc}); failing closed.")
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Shared rate-limit backend error.",
                    )
                if not self._redis_warned:
                    logger.warning(f"Redis error during rate limit check ({exc}); falling back in-memory.")
                    self._redis_warned = True

        now = time.time()
        with self.lock:
            self.requests[key] = [
                t for t in self.requests[key] if now - t < self.window_seconds
            ]

            if len(self.requests[key]) >= self.requests_limit:
                oldest_timestamp = self.requests[key][0]
                retry_after = max(1, int(self.window_seconds - (now - oldest_timestamp)) + 1)
                logger.warning(
                    f"Rate limit triggered [{self.namespace}] for key '{key}'. "
                    f"Exceeded {self.requests_limit} reqs/{self.window_seconds}s."
                )
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many requests. Please retry in {retry_after} seconds.",
                    headers={"Retry-After": str(retry_after)},
                )

            self.requests[key].append(now)

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()


# Scoped limiters across sensitive and resource-intensive endpoints
auth_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60, namespace="auth_login")
register_limiter = InMemoryRateLimiter(requests_limit=10, window_seconds=60, namespace="auth_register")
search_limiter = InMemoryRateLimiter(requests_limit=60, window_seconds=60, namespace="threats_search")
export_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60, namespace="exports_reports")
sync_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60, namespace="feed_sync")


def check_auth_rate_limit(request: Request) -> None:
    auth_limiter.check(get_client_ip(request))


def check_register_rate_limit(request: Request) -> None:
    register_limiter.check(get_client_ip(request))


def check_search_rate_limit(request: Request) -> None:
    search_limiter.check(get_client_ip(request))


def check_export_rate_limit(request: Request) -> None:
    export_limiter.check(get_client_ip(request))


def check_sync_rate_limit(request: Request) -> None:
    sync_limiter.check(get_client_ip(request))
