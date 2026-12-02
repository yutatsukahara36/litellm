import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Final

import pytest

from litellm.proxy.auth.hosted_grants import hosted_token_hash
from litellm.proxy.auth.hosted_oauth import (
    ACCESS_LIFETIME,
    GRANT_LIFETIME,
    HOSTED_SCOPES,
    REFRESH_INACTIVITY,
    HostedClientCredentials,
    HostedOAuthError,
    HostedSecretKind,
    HostedTokenPair,
    new_secret,
    parse_client_basic,
    secret_digest,
    token_pair,
    validate_authorization,
    validate_https_uri,
    verify_pkce,
)

NOW: Final = datetime(2026, 1, 1, tzinfo=timezone.utc)
ISSUER: Final = "https://gateway.example.test"
CALLBACK: Final = "https://app.example.test/api/gateway/callback"
VERIFIER: Final = "a" * 43
CHALLENGE: Final = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


@pytest.mark.parametrize("kind", ("access", "refresh", "code", "client"))
def test_opaque_secrets_are_distinct_and_not_exposed_by_representation(kind: HostedSecretKind) -> None:
    secret: Final = new_secret(kind)
    raw: Final = secret.value.get_secret_value()
    assert secret_digest(kind, raw) == secret.digest
    assert raw not in repr(secret)
    assert tuple(secret_digest(other, raw) for other in ("access", "refresh", "code", "client") if other != kind) == (
        None, None, None,
    )


def test_minted_access_token_matches_authentication_lookup() -> None:
    secret: Final = new_secret("access")
    assert hosted_token_hash(secret.value.get_secret_value()) == secret.digest


def test_token_lifetimes_are_capped_by_the_original_grant() -> None:
    end: Final = NOW + GRANT_LIFETIME
    first: Final = token_pair(NOW, end, 0)
    assert isinstance(first, HostedTokenPair)
    assert first.access_expires_at == NOW + ACCESS_LIFETIME
    assert first.refresh_expires_at == NOW + REFRESH_INACTIVITY
    near_expiry: Final = token_pair(end - timedelta(seconds=1), end, 9)
    assert isinstance(near_expiry, HostedTokenPair)
    assert near_expiry.access_expires_at == near_expiry.refresh_expires_at == near_expiry.grant_expires_at == end
    assert near_expiry.generation == 9
    assert token_pair(end, end, 10) == HostedOAuthError("invalid_grant")


@pytest.mark.parametrize("uri", (
    "http://app.example.test/callback", "https://user:secret@app.example.test/callback",
    "https://app.example.test/callback?next=elsewhere", "https://app.example.test/callback#fragment",
    "https://app.example.test\\@evil.test/", "https://app.example.test/\ncallback",
    "https://app.example.test:70000/callback", "https://[broken/callback", "https:///callback",
    "https://app.example.test/callback?", "https://app.example.test/callback#",
))
def test_registration_rejects_unsafe_callbacks(uri: str) -> None:
    assert not validate_https_uri(uri)


@pytest.mark.parametrize(
    ("issuer", "resource", "redirect", "scopes", "method", "state", "expected"),
    (
        (ISSUER, ISSUER + "/v1", CALLBACK, HOSTED_SCOPES, "S256", "state", None),
        (ISSUER, ISSUER + "/mcp", CALLBACK, HOSTED_SCOPES, "S256", "state", "invalid_target"),
        (ISSUER, ISSUER + "/v1", CALLBACK + "/", HOSTED_SCOPES, "S256", "state", "invalid_request"),
        (ISSUER, ISSUER + "/v1", CALLBACK, frozenset[str](), "S256", "state", "invalid_scope"),
        (ISSUER, ISSUER + "/v1", CALLBACK, HOSTED_SCOPES | {"admin"}, "S256", "state", "invalid_scope"),
        (ISSUER, ISSUER + "/v1", CALLBACK, HOSTED_SCOPES, "plain", "state", "invalid_request"),
        (ISSUER, ISSUER + "/v1", CALLBACK, HOSTED_SCOPES, "S256", "", "invalid_request"),
        ("http://gateway.test", "http://gateway.test/v1", CALLBACK, HOSTED_SCOPES, "S256", "state", "temporarily_unavailable"),
    ),
)
def test_authorization_is_bound_to_registered_callback_resource_scopes_and_pkce(
    issuer: str, resource: str, redirect: str, scopes: frozenset[str], method: str, state: str, expected: str | None
) -> None:
    result: Final = validate_authorization(
        issuer=issuer, resource=resource, redirect_uri=redirect, registered_redirect=CALLBACK,
        scopes=scopes, code_challenge=CHALLENGE, challenge_method=method, state=state,
    )
    assert (result.error if result is not None else None) == expected


def test_pkce_verifier_is_required_and_checked() -> None:
    assert verify_pkce(VERIFIER, CHALLENGE)
    assert not verify_pkce("b" * 43, CHALLENGE)
    assert not verify_pkce("a" * 42, CHALLENGE)
    assert not verify_pkce("a" * 129, CHALLENGE)
    assert not verify_pkce(VERIFIER + "\n", CHALLENGE)
    assert not verify_pkce(VERIFIER, CHALLENGE + "\n")


def test_confidential_client_basic_preserves_form_encoded_client_identity() -> None:
    secret: Final = new_secret("client")
    encoded: Final = base64.b64encode(f"client%3Aone:{secret.value.get_secret_value()}".encode()).decode()
    result: Final = parse_client_basic("Basic " + encoded)
    assert result == HostedClientCredentials("client:one", secret.value)
    assert secret.value.get_secret_value() not in repr(result)


@pytest.mark.parametrize("authorization", (
    None, "", "Bearer secret", "Basic !!!", "Basic ", "Basic bm9jb2xvbg==", "Basic Y2xpZW50OnBlcm1hbmVudC1rZXk=",
))
def test_client_auth_rejects_other_schemes_and_malformed_secrets(authorization: str | None) -> None:
    assert parse_client_basic(authorization) == HostedOAuthError("invalid_client")
