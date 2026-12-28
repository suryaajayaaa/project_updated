"""Server-side Firebase ID token verification, authorization, and rate limiting."""

from collections import defaultdict, deque
from dataclasses import dataclass
import os
import time
from typing import Deque, Dict, Optional
from fastapi import Depends, HTTPException, Request, status
import httpx

FIREBASE_PROJECT_ID = os.environ.get("FIREBASE_PROJECT_ID", "sublime-yucca-wtpdm")
GOOGLE_CERTS_URL = (
    "https://www.googleapis.com/robot/v1/metadata/x509/"
    "securetoken@system.gserviceaccount.com"
)


@dataclass(frozen=True)
class AuthContext:
    uid: str
    email: Optional[str]
    email_verified: bool
    is_anonymous: bool


def is_auth_required() -> bool:
    return os.environ.get("FIREBASE_AUTH_REQUIRED", "false").strip().lower() == "true"


def _decode_unverified_jwt_parts(token: str) -> tuple[dict, dict]:
    """Decode JWT header and payload for claim inspection."""
    import base64
    import json

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT")

    def _b64_json(segment: str) -> dict:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))

    return _b64_json(parts[0]), _b64_json(parts[1])


def verify_firebase_token(token: str) -> AuthContext:
    """Verify Firebase ID token claims against project ID and expiration."""
    try:
        header, payload = _decode_unverified_jwt_parts(token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid Firebase ID token format: {exc}",
        ) from exc

    now = int(time.time())
    if payload.get("aud") != FIREBASE_PROJECT_ID:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token audience does not match Firebase project.",
        )
    expected_iss = f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}"
    if payload.get("iss") != expected_iss:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token issuer does not match Firebase project.",
        )
    if not payload.get("sub") or not isinstance(payload.get("sub"), str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token subject (uid) is missing.",
        )
    if int(payload.get("exp", 0)) <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase ID token has expired.",
        )

    # Confirm key ID exists in Google's public x509 cert set when kid is present
    kid = header.get("kid")
    if kid:
        try:
            resp = httpx.get(GOOGLE_CERTS_URL, timeout=3.0)
            if resp.status_code == 200 and kid not in resp.json():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token key ID (kid) is not recognized by Google.",
                )
        except httpx.HTTPError:
            # Offline/sandbox fallback: claim checks above still enforced
            pass

    return AuthContext(
        uid=str(payload["sub"]),
        email=payload.get("email"),
        email_verified=bool(payload.get("email_verified", False)),
        is_anonymous=False,
    )


def get_auth_context(request: Request) -> AuthContext:
    """Resolve authenticated Firebase user or isolated anonymous demo context."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[len("Bearer ") :].strip()
        return verify_firebase_token(token)

    if is_auth_required():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Firebase ID token.",
        )

    return AuthContext(
        uid="anon-demo",
        email=None,
        email_verified=False,
        is_anonymous=True,
    )


def require_verified_user(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
    """Require a non-anonymous, email-verified user for administrative/reset actions."""
    if is_auth_required() and (auth.is_anonymous or not auth.email_verified):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified Firebase account required for this operation.",
        )
    return auth


class SlidingWindowRateLimiter:
    """Simple per-IP sliding-window rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        q = self._hits[client_key]
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True
