# CYBERTRACE PRODUCTION SECURITY V1

import time
import threading
from collections import deque
from starlette.responses import JSONResponse

MB = 1024 * 1024

RATE_WINDOW = 60
MAX_BUCKETS = 10000


def request_body_limit(path):
    path = path.rstrip("/")

    if path == "/api/assistant/file-scan":
        return 10 * MB + 65536

    if path == "/api/assistant/screenshot":
        return 5 * MB + 65536

    if path.startswith("/api/auth/"):
        return 16 * 1024

    return 1 * MB


def rate_policy(method, path):
    path = path.rstrip("/")

    if method == "OPTIONS":
        return None

    if method == "POST":
        if path == "/api/auth/login":
            return "login", 10

        if path == "/api/auth/register":
            return "register", 5

        if path.startswith("/api/assistant/"):
            return "assistant", 20

        if path.startswith("/api/"):
            return "api_write", 60

    if path.startswith("/api/"):
        return "api_general", 120

    return None


class RequestSecurityMiddleware:

    def __init__(self, app, production=False):
        self.app = app
        self.production = production
        self.buckets = {}
        self.lock = threading.Lock()

    def rate_check(self, client, policy):

        if policy is None:
            return True

        group, limit = policy
        key = (client, group)
        now = time.monotonic()

        with self.lock:

            expired = [
                key for key, bucket in self.buckets.items()
                if not bucket
                or now - bucket[-1] >= RATE_WINDOW
            ]

            for old_key in expired:
                self.buckets.pop(old_key, None)

            if (
                key not in self.buckets
                and len(self.buckets) >= MAX_BUCKETS
            ):
                return False

            bucket = self.buckets.setdefault(key, deque())

            while (
                bucket
                and now - bucket[0] >= RATE_WINDOW
            ):
                bucket.popleft()

            if len(bucket) >= limit:
                return False

            bucket.append(now)
            return True

    async def __call__(self, scope, receive, send):

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "").upper()

        async def secure_send(message):

            if message["type"] == "http.response.start":

                headers = dict(message.get("headers", []))

                headers[b"x-content-type-options"] = b"nosniff"
                headers[b"x-frame-options"] = b"DENY"
                headers[b"referrer-policy"] = b"no-referrer"

                headers[b"permissions-policy"] = (
                    b"camera=(), microphone=(), geolocation=()"
                )

                if path.startswith("/api/"):
                    headers[b"cache-control"] = b"no-store"

                if self.production:
                    headers[b"strict-transport-security"] = (
                        b"max-age=31536000"
                    )

                message["headers"] = list(headers.items())

            await send(message)

        async def reject(status, detail, headers=None):

            response = JSONResponse(
                status_code=status,
                content={"detail": detail},
                headers=headers or {},
            )

            await response(scope, receive, secure_send)

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"

        policy = rate_policy(method, path)

        if not self.rate_check(client_ip, policy):

            await reject(
                429,
                "Too many requests. Please wait one minute.",
                {"Retry-After": "60"},
            )
            return

        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            await self.app(scope, receive, secure_send)
            return

        limit = request_body_limit(path)

        lengths = [
            value
            for key, value in scope.get("headers", [])
            if key.lower() == b"content-length"
        ]

        if len(lengths) > 1:
            await reject(400, "Invalid Content-Length.")
            return

        if lengths:
            try:
                declared = int(lengths[0])

                if declared < 0:
                    raise ValueError()

            except (ValueError, TypeError):
                await reject(400, "Invalid Content-Length.")
                return

            if declared > limit:
                await reject(413, "Request body too large.")
                return

        # Enforce the actual received size, including
        # requests without a Content-Length header.

        body = bytearray()

        while True:

            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")

            if len(body) + len(chunk) > limit:
                await reject(413, "Request body too large.")
                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        payload = bytes(body)
        del body

        delivered = False

        async def replay_receive():

            nonlocal delivered

            if not delivered:
                delivered = True

                return {
                    "type": "http.request",
                    "body": payload,
                    "more_body": False,
                }

            return await receive()

        await self.app(
            scope,
            replay_receive,
            secure_send,
        )
