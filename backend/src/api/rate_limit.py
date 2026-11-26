import hashlib
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from src.utils.config import CONFIG


_requests_by_key: dict[str, deque[float]] = defaultdict(deque)
_WINDOW_SECONDS = 60.0


async def enforce_rate_limit(request: Request) -> None:
    api_key = request.headers.get("x-api-key", "")
    client_host = request.client.host if request.client else "unknown"
    identity = hashlib.sha256((api_key or client_host).encode()).hexdigest()
    now = time.monotonic()
    timestamps = _requests_by_key[identity]
    while timestamps and now - timestamps[0] >= _WINDOW_SECONDS:
        timestamps.popleft()
    if len(timestamps) >= CONFIG.max_requests_per_minute:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
        )
    timestamps.append(now)
