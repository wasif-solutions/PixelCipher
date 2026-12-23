"""In-memory sliding-window rate limiter for auth, upload, and benchmark endpoints."""

from collections import defaultdict, deque
import threading
import time
from typing import Deque, Dict, Tuple

from pixelcipher.core.exceptions import PixelCipherError


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by bucket and client identifier."""

    def __init__(self) -> None:
        self._events: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(
        self,
        bucket: str,
        client_key: str,
        max_requests: int,
        window_seconds: int,
        error_message: str = "Too many attempts. Please wait and try again.",
    ) -> None:
        """Enforce rate limit and raise HTTP 429 PixelCipherError when exceeded."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_key)

        with self._lock:
            dq = self._events[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                raise PixelCipherError(
                    message=error_message,
                    status_code=429,
                    code="rate_limit_exceeded",
                )
            dq.append(now)

    def reset(self) -> None:
        """Clear all recorded rate-limit buckets (used in tests)."""
        with self._lock:
            self._events.clear()


rate_limiter = SlidingWindowRateLimiter()
