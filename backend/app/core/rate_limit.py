import time
from collections import defaultdict
from threading import Lock
from fastapi import HTTPException, status, Request
import logging

logger = logging.getLogger("threatview.rate_limiter")


class InMemoryRateLimiter:
    """
    Thread-safe in-memory sliding window rate limiter.
    Limits requests based on client IP address or customized key.
    """
    def __init__(self, requests_limit: int = 15, window_seconds: int = 60):
        self.requests_limit = requests_limit
        self.window_seconds = window_seconds
        self.requests = defaultdict(list)
        self.lock = Lock()

    def check(self, key: str) -> None:
        now = time.time()
        with self.lock:
            # Purge timestamps outside sliding window
            self.requests[key] = [t for t in self.requests[key] if now - t < self.window_seconds]
            
            if len(self.requests[key]) >= self.requests_limit:
                oldest_timestamp = self.requests[key][0]
                retry_after = int(self.window_seconds - (now - oldest_timestamp)) + 1
                logger.warning(f"Rate limit triggered for key '{key}'. Exceeded {self.requests_limit} reqs/{self.window_seconds}s.")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many requests. Please retry in {max(1, retry_after)} seconds.",
                    headers={"Retry-After": str(max(1, retry_after))}
                )
            
            self.requests[key].append(now)


# Global limiter for authentication endpoints (e.g. 20 requests per minute per IP)
auth_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60)


def check_auth_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "127.0.0.1"
    auth_limiter.check(client_ip)
