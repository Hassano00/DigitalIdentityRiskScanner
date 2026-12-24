"""In-memory rate limiter."""
import threading
import time

class Limiter:
    """Small thread-safe in-memory sliding-window rate limiter (bounded)."""
    def __init__(self, limit, window, max_keys=2048):
        self.limit, self.window = limit, window
        self.max_keys = max_keys
        self.hits = {}
        self._lock = threading.Lock()

    def _recent_locked(self, key, now):
        recent = [t for t in self.hits.get(key, []) if now - t < self.window]
        if recent:
            self.hits[key] = recent
        else:
            self.hits.pop(key, None)
        return recent

    def _trim_locked(self, now):
        if len(self.hits) <= self.max_keys:
            return
        for key in list(self.hits):
            self._recent_locked(key, now)
        while len(self.hits) > self.max_keys:
            self.hits.pop(next(iter(self.hits)))

    def blocked(self, key):
        with self._lock:
            now = time.time()
            self._trim_locked(now)
            return len(self._recent_locked(key, now)) >= self.limit

    def hit(self, key):
        with self._lock:
            now = time.time()
            self._trim_locked(now)
            recent = self._recent_locked(key, now)
            recent.append(now)
            self.hits[key] = recent
