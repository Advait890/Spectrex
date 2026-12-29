import asyncio
import time


class RateLimiter:
    def __init__(self, delay: float = 0.0):
        self._delay = delay
        self._last_call = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self):
        if self._delay <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self._delay:
                await asyncio.sleep(self._delay - elapsed)
            self._last_call = time.monotonic()
