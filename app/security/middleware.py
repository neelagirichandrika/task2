"""
Defense-in-depth HTTP security middleware (Phase 8):
1. Hardened HTTP security headers + Cache-Control: no-store for API responses.
2. Safe request logging that redacts capability tokens and ignores query strings.
3. Sliding-window per-IP rate limiting on sensitive auth & capability routes.
   (Note: In multi-instance production deployments, replace the in-memory store
   with Redis or AWS WAF / API Gateway throttling.)
"""

from collections import defaultdict, deque
import logging
import threading
import time

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import get_settings

logger = logging.getLogger("securevault.access")

_SENSITIVE_PREFIXES = ("/auth/login", "/auth/register", "/shared/")


def _sanitize_path_for_logs(path: str) -> str:
    """Redact capability codes from URL paths before writing to logs."""
    if path.startswith("/shared/") and path != "/shared/redeem":
        return "/shared/[REDACTED]"
    return path


class _SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP rate limiter for sensitive endpoints."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        """Clear rate-limit counters (useful for automated test isolation)."""
        with self._lock:
            self._hits.clear()


rate_limiter = _SlidingWindowRateLimiter(
    max_requests=get_settings().rate_limit_per_minute,
    window_seconds=60,
)


class SecurityMiddleware(BaseHTTPMiddleware):
    """Applies rate limiting, security headers, and redacted access logging."""

    async def dispatch(self, request: Request, call_next) -> Response:
        start = time.perf_counter()
        safe_path = _sanitize_path_for_logs(request.url.path)
        client_ip = request.client.host if request.client else "unknown"

        # Rate-limit authentication and capability-redemption endpoints
        if any(request.url.path.startswith(p) for p in _SENSITIVE_PREFIXES):
            bucket_key = f"{client_ip}:{safe_path}"
            if not rate_limiter.allow(bucket_key):
                logger.warning(
                    "Rate limit exceeded: method=%s path=%s ip=%s",
                    request.method,
                    safe_path,
                    client_ip,
                )
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Please try again later."},
                    headers={"Retry-After": "60"},
                )

        response = await call_next(request)

        # Standard hardened HTTP response headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["X-XSS-Protection"] = "0"

        # Prevent browsers/proxies from caching decrypted secrets or tokens
        if not safe_path.startswith(("/docs", "/redoc", "/openapi.json", "/static/")):
            response.headers["Cache-Control"] = "no-store"

        # Apply strict CSP on the dashboard UI without breaking Swagger UI CDN assets
        if safe_path == "/" or safe_path.startswith("/static/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            )

        # Send HSTS only in production (behind HTTPS/TLS)
        if get_settings().environment.lower() == "production":
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains"
            )

        elapsed_ms = (time.perf_counter() - start) * 1000
        logger.info(
            "method=%s path=%s status=%d duration_ms=%.1f ip=%s",
            request.method,
            safe_path,
            response.status_code,
            elapsed_ms,
            client_ip,
        )
        return response
