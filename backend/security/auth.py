"""Server-side Firebase ID token verification, authorization, and rate limiting."""

from collections import defaultdict, deque
from dataclasses import dataclass
import os
import time
from typing import Deque, Dict, Optional
from cryptography.x509 import load_pem_x509_certificate
from fastapi import Depends, HTTPException, Request, status
import httpx
import jwt

FIREBASE_PROJECT_ID = os.environ.get("FIREBASE_PROJECT_ID", "sublime-yucca-wtpdm")
GOOGLE_CERTS_URL = (
    "https://www.googleapis.com/robot/v1/metadata/x509/"
    "securetoken@system.gserviceaccount.com"
)
_CERTS_CACHE: Dict[str, object] = {"certs": {}, "expires_at": 0.0}


@dataclass(frozen=True)
class AuthContext:
    uid: str
    email: Optional[str]
    email_verified: bool
    is_anonymous: bool


def is_auth_required() -> bool:
    return os.environ.get("FIREBASE_AUTH_REQUIRED", "false").strip().lower() == "true"


def _get_google_public_certs() -> Dict[str, str]:
    """Fetch and cache Google's public x509 certificates for Firebase ID tokens."""
    now = time.time()
    cached = _CERTS_CACHE.get("certs")
    if isinstance(cached, dict) and cached and now < float(_CERTS_CACHE.get("expires_at", 0.0)):
        return cached

    try:
        resp = httpx.get(GOOGLE_CERTS_URL, timeout=5.0)
        resp.raise_for_status()
        certs = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unable to fetch Google public certificates for token verification: {exc}",
        ) from exc

    _CERTS_CACHE["certs"] = certs
    _CERTS_CACHE["expires_at"] = now + 300.0
    return certs


def verify_firebase_token(token: str) -> AuthContext:
    """Cryptographically verify a Firebase ID token (RS256) against Google's x509 certs."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid Firebase ID token header: {exc}",
        ) from exc

    kid = header.get("kid")
    if not kid or not isinstance(kid, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase ID token is missing key ID (kid).",
        )

    certs = _get_google_public_certs()
    pem = certs.get(kid)
    if not pem:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token key ID (kid) is not recognized by Google.",
        )

    try:
        public_key = load_pem_x509_certificate(pem.encode("utf-8")).public_key()
        expected_iss = f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}"
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=FIREBASE_PROJECT_ID,
            issuer=expected_iss,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase ID token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid Firebase ID token signature or claims: {exc}",
        ) from exc

    sub = payload.get("sub")
    if not sub or not isinstance(sub, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token subject (uid) is missing.",
        )

    return AuthContext(
        uid=sub,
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
