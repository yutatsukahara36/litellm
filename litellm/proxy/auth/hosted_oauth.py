from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Literal, TypeAlias
from urllib.parse import unquote_plus, urlsplit

from pydantic import SecretStr

from litellm.proxy.auth.hosted_grants import HOSTED_ACCESS_PREFIX

HOSTED_REFRESH_PREFIX: Final = "litellm_hosted_refresh_"
HOSTED_CODE_PREFIX: Final = "litellm_hosted_code_"
HOSTED_CLIENT_SECRET_PREFIX: Final = "litellm_hosted_client_"
HOSTED_SCOPES: Final = frozenset({"models:read", "responses:write"})
ACCESS_LIFETIME: Final = timedelta(seconds=120)
CODE_LIFETIME: Final = timedelta(seconds=120)
REFRESH_INACTIVITY: Final = timedelta(minutes=30)
GRANT_LIFETIME: Final = timedelta(hours=8)
_VERIFIER: Final = re.compile(r"[A-Za-z0-9._~-]{43,128}\Z")
_CHALLENGE: Final = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_TOKEN_BODY: Final = re.compile(r"[A-Za-z0-9_-]{43}\Z")

HostedSecretKind: TypeAlias = Literal["access", "refresh", "code", "client"]


@dataclass(frozen=True, slots=True)
class HostedOAuthError:
    error: Literal[
        "invalid_client", "invalid_request", "invalid_grant", "invalid_scope",
        "invalid_target", "access_denied", "temporarily_unavailable",
    ]

    @property
    def status_code(self) -> Literal[400, 401, 403, 503]:
        if self.error == "invalid_client":
            return 401
        if self.error == "access_denied":
            return 403
        if self.error == "temporarily_unavailable":
            return 503
        return 400


@dataclass(frozen=True, slots=True)
class HostedSecret:
    value: SecretStr
    digest: str


@dataclass(frozen=True, slots=True)
class HostedClientCredentials:
    client_id: str
    secret: SecretStr


@dataclass(frozen=True, slots=True)
class HostedTokenPair:
    access: HostedSecret
    refresh: HostedSecret
    access_expires_at: datetime
    refresh_expires_at: datetime
    grant_expires_at: datetime
    generation: int


def _prefix(kind: HostedSecretKind) -> str:
    match kind:
        case "access":
            return HOSTED_ACCESS_PREFIX
        case "refresh":
            return HOSTED_REFRESH_PREFIX
        case "code":
            return HOSTED_CODE_PREFIX
        case "client":
            return HOSTED_CLIENT_SECRET_PREFIX


def secret_digest(kind: HostedSecretKind, value: str) -> str | None:
    prefix: Final = _prefix(kind)
    if not value.startswith(prefix) or _TOKEN_BODY.fullmatch(value[len(prefix):]) is None:
        return None
    return hashlib.sha256(f"hosted-{kind}\0{value}".encode("ascii")).hexdigest()


def new_secret(kind: HostedSecretKind) -> HostedSecret:
    value: Final = _prefix(kind) + secrets.token_urlsafe(32)
    return HostedSecret(SecretStr(value), hashlib.sha256(f"hosted-{kind}\0{value}".encode("ascii")).hexdigest())


def token_pair(now: datetime, grant_expires_at: datetime, generation: int) -> HostedTokenPair | HostedOAuthError:
    if any(value.tzinfo is None or value.utcoffset() is None for value in (now, grant_expires_at)):
        return HostedOAuthError("invalid_grant")
    if now >= grant_expires_at or generation < 0:
        return HostedOAuthError("invalid_grant")
    return HostedTokenPair(
        new_secret("access"),
        new_secret("refresh"),
        min(now + ACCESS_LIFETIME, grant_expires_at),
        min(now + REFRESH_INACTIVITY, grant_expires_at),
        grant_expires_at,
        generation,
    )


def validate_https_uri(uri: str) -> bool:
    if not uri or len(uri) > 2048 or any(ord(char) <= 32 or ord(char) > 126 for char in uri):
        return False
    try:
        parsed: Final = urlsplit(uri)
        port: Final = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None
        and parsed.password is None and "?" not in uri and "#" not in uri
        and "\\" not in uri and (port is None or port > 0)
    )


def validate_authorization(
    *, issuer: str, resource: str, redirect_uri: str, registered_redirect: str,
    scopes: frozenset[str], code_challenge: str, challenge_method: str, state: str,
) -> HostedOAuthError | None:
    if not validate_https_uri(issuer) or issuer.endswith("/"):
        return HostedOAuthError("temporarily_unavailable")
    if resource != issuer + "/v1":
        return HostedOAuthError("invalid_target")
    if not validate_https_uri(redirect_uri) or redirect_uri != registered_redirect:
        return HostedOAuthError("invalid_request")
    if scopes != HOSTED_SCOPES:
        return HostedOAuthError("invalid_scope")
    if challenge_method != "S256" or _CHALLENGE.fullmatch(code_challenge) is None:
        return HostedOAuthError("invalid_request")
    if not state or len(state) > 512 or any(ord(char) <= 32 or ord(char) > 126 for char in state):
        return HostedOAuthError("invalid_request")
    return None


def verify_pkce(verifier: str, challenge: str) -> bool:
    if _VERIFIER.fullmatch(verifier) is None or _CHALLENGE.fullmatch(challenge) is None:
        return False
    actual: Final = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(actual, challenge)


def parse_client_basic(authorization: str | None) -> HostedClientCredentials | HostedOAuthError:
    if authorization is None or len(authorization) > 2048:
        return HostedOAuthError("invalid_client")
    scheme, separator, encoded = authorization.partition(" ")
    if scheme.lower() != "basic" or not separator:
        return HostedOAuthError("invalid_client")
    try:
        decoded: Final = base64.b64decode(encoded, validate=True).decode("ascii")
    except (binascii.Error, UnicodeError, ValueError):
        return HostedOAuthError("invalid_client")
    client_id, colon, client_secret = decoded.partition(":")
    identifier: Final = unquote_plus(client_id)
    secret: Final = unquote_plus(client_secret)
    if not colon or not identifier or len(identifier) > 128:
        return HostedOAuthError("invalid_client")
    if secret_digest("client", secret) is None:
        return HostedOAuthError("invalid_client")
    return HostedClientCredentials(identifier, SecretStr(secret))
