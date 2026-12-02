import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Final

import pytest

from litellm.proxy.auth.hosted_grants import (
    HOSTED_ACCESS_PREFIX,
    HostedAccess,
    HostedAdmission,
    HostedBinding,
    HostedCatalog,
    HostedGrantAuthorizer,
    HostedGrantState,
    HostedIdentity,
    HostedRefusal,
    HostedRefusalReason,
    HostedRelease,
    HostedRequest,
    HostedScope,
    HostedStateResult,
    HostedTarget,
    hosted_token_hash,
)

NOW: Final = datetime(2026, 1, 1, tzinfo=timezone.utc)
ISSUER: Final = "https://gateway.example.test"
RESOURCE: Final = ISSUER + "/v1"
TOKEN: Final = HOSTED_ACCESS_PREFIX + "a" * 43
MODEL: Final = "opaque-gateway-model"
TARGET: Final = HostedTarget(MODEL, "deployment-1", "revision-1", "responses-v1")
REQUEST: Final = object()
BINDING: Final = HostedBinding(
    issuer=ISSUER,
    resource=RESOURCE,
    client_id="client-1",
    subject="irreassignable-subject-1",
    user_id="database-user-1",
    grant_id="grant-1",
    grant_version=1,
    team_id="team-1",
    payer_id="team-1",
)
SCOPES: Final[frozenset[HostedScope]] = frozenset({"models:read", "responses:write"})


def _state() -> HostedGrantState:
    token_hash: Final = hosted_token_hash(TOKEN)
    assert token_hash is not None
    return HostedGrantState(
        access=HostedAccess(
            token_id="access-record-1",
            binding=BINDING,
            expires_at=NOW + timedelta(seconds=120),
            scopes=SCOPES,
        ),
        token_hash=token_hash,
        binding=BINDING,
        grant_expires_at=NOW + timedelta(hours=8),
        client_enabled=True,
        subject_enabled=True,
        team_enabled=True,
        is_member=True,
        revoked=False,
        client_scopes=SCOPES,
        consented_scopes=SCOPES,
        current_scopes=SCOPES,
        targets=frozenset({TARGET}),
    )


class CurrentPolicy:
    def __init__(self, state: HostedStateResult, *, read_duration: timedelta = timedelta(0)) -> None:
        self.state = state
        self.now = NOW
        self.read_duration = read_duration

    async def read_current_by_hash(self, token_hash: str) -> HostedStateResult:
        self.now = self.now + self.read_duration
        if isinstance(self.state, HostedGrantState) and self.state.token_hash != token_hash:
            return HostedRefusal("invalid_token")
        return self.state

    async def read_current_by_id(self, token_id: str) -> HostedStateResult:
        await asyncio.sleep(0)
        self.now = self.now + self.read_duration
        if isinstance(self.state, HostedGrantState) and self.state.access.token_id != token_id:
            return HostedRefusal("invalid_token")
        return self.state

    def clock(self) -> datetime:
        return self.now

    def authorizer(self, request: object = REQUEST) -> HostedRequest:
        return HostedGrantAuthorizer(ISSUER, RESOURCE, self, self.clock).for_request(request)


@pytest.mark.asyncio
async def test_admission_and_release_preserve_identity_team_and_payer_without_bearer() -> None:
    state: Final = _state()
    authorizer: Final = CurrentPolicy(state).authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert context == HostedAdmission(state.access, TARGET)
    assert isinstance(context, HostedAdmission)
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRelease(context.access, TARGET)
    assert TOKEN not in repr(context)
    assert state.token_hash not in repr(context)


@pytest.mark.parametrize(
    ("method", "path"),
    (
        ("POST", "/key/generate"),
        ("GET", "/user/info"),
        ("GET", "/v1/responses/other-users-response"),
        ("POST", "/mcp"),
        ("POST", "/v1/chat/completions"),
        ("POST", "/responses"),
        ("GET", "/models"),
        ("POST", "/v1/responses/"),
        ("DELETE", "/v1/models"),
    ),
)
@pytest.mark.asyncio
async def test_hosted_credentials_do_not_authorize_other_routes(method: str, path: str) -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    assert await authorizer.authorize(TOKEN, method, path, MODEL) == HostedRefusal("route_not_allowed")


@pytest.mark.parametrize(
    "token",
    ("sk-personal-key", "litellm_login_native", HOSTED_ACCESS_PREFIX, TOKEN + "x", TOKEN[:-1] + "\n"),
)
@pytest.mark.asyncio
async def test_other_credential_formats_cannot_enter_hosted_authorization(token: str) -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    assert await authorizer.authorize(token, "GET", "/v1/models") == HostedRefusal("invalid_token")


@pytest.mark.parametrize("field", ("client_scopes", "consented_scopes", "current_scopes"))
@pytest.mark.asyncio
async def test_empty_scope_intersection_denies_identity_and_inference(field: str) -> None:
    state: Final = replace(_state(), **{field: frozenset()})
    policy: Final = CurrentPolicy(state)
    assert await policy.authorizer().authorize(TOKEN, "GET", "/hosted/oauth/identity") == HostedRefusal("insufficient_scope")
    assert await policy.authorizer().authorize(TOKEN, "POST", "/v1/responses", MODEL) == HostedRefusal("insufficient_scope")


@pytest.mark.parametrize(
    ("state", "reason"),
    (
        (replace(_state(), revoked=True), "revoked"),
        (replace(_state(), client_enabled=False), "client_disabled"),
        (replace(_state(), subject_enabled=False), "subject_disabled"),
        (replace(_state(), team_enabled=False), "team_unavailable"),
        (replace(_state(), is_member=False), "not_a_member"),
        (replace(_state(), targets=frozenset()), "target_changed"),
        (replace(_state(), current_scopes=frozenset({"models:read"})), "insufficient_scope"),
        (HostedRefusal("policy_unavailable"), "policy_unavailable"),
    ),
)
@pytest.mark.asyncio
async def test_policy_changes_between_admission_and_release_deny(
    state: HostedStateResult, reason: HostedRefusalReason
) -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    policy.state = state
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal(reason)


@pytest.mark.parametrize(
    "binding",
    (
        replace(BINDING, issuer="https://different.example.test"),
        replace(BINDING, resource=RESOURCE + "/mcp"),
        replace(BINDING, grant_id="different-grant"),
        replace(BINDING, grant_version=2),
        replace(BINDING, client_id="different-client"),
        replace(BINDING, subject="different-subject"),
        replace(BINDING, user_id="different-user"),
        replace(BINDING, team_id="different-team"),
        replace(BINDING, payer_id="different-payer"),
        replace(BINDING, team_id=""),
    ),
)
@pytest.mark.asyncio
async def test_changed_binding_cannot_retarget_admitted_work(binding: HostedBinding) -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    policy.state = replace(_state(), binding=binding)
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("invalid_binding")


@pytest.mark.asyncio
async def test_newly_authorized_model_is_usable_without_recreating_authorizer() -> None:
    policy: Final = CurrentPolicy(replace(_state(), targets=frozenset()))
    authorizer: Final = HostedGrantAuthorizer(ISSUER, RESOURCE, policy, policy.clock)
    before: Final = authorizer.for_request(REQUEST)
    assert await before.authorize(TOKEN, "POST", "/v1/responses", MODEL) == HostedRefusal("model_not_allowed")
    policy.state = _state()
    after: Final = authorizer.for_request(REQUEST)
    context: Final = await after.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    assert await after.release(context, request=REQUEST, target=TARGET) == HostedRelease(context.access, TARGET)


@pytest.mark.asyncio
async def test_release_checks_expiry_after_policy_lookup() -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    policy.now = NOW + timedelta(seconds=120)
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("expired")


@pytest.mark.asyncio
async def test_release_rejects_missing_context() -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    assert await authorizer.release(None, request=REQUEST, target=TARGET) == HostedRefusal("invalid_admission")


@pytest.mark.parametrize(
    "target",
    (
        replace(TARGET, model_id="another-allowed-model"),
        replace(TARGET, deployment_id="different-deployment"),
        replace(TARGET, configuration_revision="different-revision"),
        replace(TARGET, profile="different-profile"),
    ),
)
@pytest.mark.asyncio
async def test_release_rejects_model_or_physical_target_substitution(target: HostedTarget) -> None:
    state: Final = replace(_state(), targets=frozenset({TARGET, replace(TARGET, model_id="another-allowed-model")}))
    authorizer: Final = CurrentPolicy(state).authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    assert await authorizer.release(context, request=REQUEST, target=target) == HostedRefusal("target_changed")


@pytest.mark.asyncio
async def test_discovery_authorization_cannot_release_inference() -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    context: Final = await authorizer.authorize(TOKEN, "GET", "/v1/models")
    assert context == HostedCatalog(_state().access, (TARGET,))
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("invalid_admission")


@pytest.mark.asyncio
async def test_independent_admissions_recheck_revocation_before_release() -> None:
    policy: Final = CurrentPolicy(_state())
    first: Final = policy.authorizer()
    second: Final = policy.authorizer()
    contexts: Final = await asyncio.gather(
        first.authorize(TOKEN, "POST", "/v1/responses", MODEL),
        second.authorize(TOKEN, "POST", "/v1/responses", MODEL),
    )
    left, right = contexts
    assert isinstance(left, HostedAdmission)
    assert isinstance(right, HostedAdmission)
    policy.state = replace(_state(), revoked=True)
    assert await asyncio.gather(first.release(left, request=REQUEST, target=TARGET), second.release(right, request=REQUEST, target=TARGET)) == [
        HostedRefusal("revoked"),
        HostedRefusal("revoked"),
    ]


@pytest.mark.parametrize(
    "state",
    (
        replace(_state(), grant_expires_at=NOW),
        replace(_state(), access=replace(_state().access, expires_at=NOW)),
    ),
)
@pytest.mark.asyncio
async def test_access_cannot_outlive_either_credential_or_grant(state: HostedGrantState) -> None:
    authorizer: Final = CurrentPolicy(state).authorizer()
    assert await authorizer.authorize(TOKEN, "GET", "/hosted/oauth/identity") == HostedRefusal("expired")


@pytest.mark.asyncio
async def test_empty_credential_scope_cannot_inherit_broader_current_scopes() -> None:
    state: Final = replace(_state(), access=replace(_state().access, scopes=frozenset()))
    authorizer: Final = CurrentPolicy(state).authorizer()
    assert await authorizer.authorize(TOKEN, "GET", "/v1/models") == HostedRefusal("insufficient_scope")


@pytest.mark.asyncio
async def test_expiry_is_read_after_a_slow_policy_lookup() -> None:
    policy: Final = CurrentPolicy(_state(), read_duration=timedelta(seconds=121))
    authorizer: Final = policy.authorizer()
    assert await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL) == HostedRefusal("expired")


@pytest.mark.asyncio
async def test_reissued_token_record_cannot_replace_an_admitted_binding() -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    other_binding: Final = replace(BINDING, grant_id="other-grant")
    policy.state = replace(_state(), binding=other_binding, access=replace(_state().access, binding=other_binding))
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("invalid_binding")


@pytest.mark.asyncio
async def test_equal_forged_admission_cannot_release_inference() -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    assert await authorizer.release(replace(context), request=REQUEST, target=TARGET) == HostedRefusal("invalid_admission")
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRelease(context.access, TARGET)


@pytest.mark.asyncio
async def test_admission_cannot_cross_request_boundaries() -> None:
    policy: Final = CurrentPolicy(_state())
    first_request: Final = object()
    second_request: Final = object()
    first: Final = policy.authorizer(first_request)
    second: Final = policy.authorizer(second_request)
    context: Final = await first.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    assert await first.release(context, request=second_request, target=TARGET) == HostedRefusal("invalid_admission")
    assert await second.release(context, request=second_request, target=TARGET) == HostedRefusal("invalid_admission")


@pytest.mark.asyncio
async def test_concurrent_releases_authorize_only_one_attempt() -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    assert isinstance(context, HostedAdmission)
    assert await asyncio.gather(
        authorizer.release(context, request=REQUEST, target=TARGET),
        authorizer.release(context, request=REQUEST, target=TARGET),
    ) == [HostedRelease(context.access, TARGET), HostedRefusal("attempt_consumed")]


@pytest.mark.asyncio
async def test_failed_release_cannot_be_retried_after_policy_recovers() -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    policy.state = HostedRefusal("policy_unavailable")
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("policy_unavailable")
    policy.state = _state()
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("attempt_consumed")


@pytest.mark.asyncio
async def test_model_catalog_is_current_and_empty_when_no_targets_are_eligible() -> None:
    policy: Final = CurrentPolicy(_state())
    assert await policy.authorizer().authorize(TOKEN, "GET", "/v1/models") == HostedCatalog(_state().access, (TARGET,))
    policy.state = replace(_state(), targets=frozenset())
    assert await policy.authorizer().authorize(TOKEN, "GET", "/v1/models") == HostedCatalog(_state().access, ())


@pytest.mark.parametrize(
    "targets",
    (
        frozenset({TARGET, replace(TARGET, deployment_id="second-deployment")}),
        frozenset({replace(TARGET, configuration_revision="")}),
    ),
)
@pytest.mark.asyncio
async def test_catalog_cannot_advertise_ambiguous_or_unpinned_targets(targets: frozenset[HostedTarget]) -> None:
    policy: Final = CurrentPolicy(replace(_state(), targets=targets))
    assert await policy.authorizer().authorize(TOKEN, "GET", "/v1/models") == HostedRefusal("policy_unavailable")


@pytest.mark.asyncio
async def test_same_model_remapped_after_admission_cannot_release() -> None:
    policy: Final = CurrentPolicy(_state())
    authorizer: Final = policy.authorizer()
    context: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    policy.state = replace(_state(), targets=frozenset({replace(TARGET, deployment_id="remapped-deployment")}))
    assert await authorizer.release(context, request=REQUEST, target=TARGET) == HostedRefusal("target_changed")


@pytest.mark.parametrize("field", ("access", "client_scopes", "consented_scopes", "current_scopes"))
@pytest.mark.asyncio
async def test_unknown_stored_scopes_do_not_authorize_identity(field: str) -> None:
    unknown: Final = SCOPES | {"admin"}
    state: Final = (
        replace(_state(), access=replace(_state().access, scopes=unknown))
        if field == "access" else replace(_state(), **{field: unknown})
    )
    authorizer: Final = CurrentPolicy(state).authorizer()
    assert await authorizer.authorize(TOKEN, "GET", "/hosted/oauth/identity") == HostedRefusal("insufficient_scope")


class FailingReader:
    def __init__(self, error: Exception | asyncio.CancelledError, admission_succeeds: bool) -> None:
        self.error = error
        self.admission_succeeds = admission_succeeds

    async def read_current_by_hash(self, token_hash: str) -> HostedStateResult:
        if self.admission_succeeds:
            return _state()
        raise self.error

    async def read_current_by_id(self, token_id: str) -> HostedStateResult:
        raise self.error


@pytest.mark.parametrize("at_release", (False, True))
@pytest.mark.asyncio
async def test_reader_failure_returns_unavailable_without_another_authentication_lane(at_release: bool) -> None:
    reader: Final = FailingReader(ConnectionError("database unavailable"), at_release)
    authorizer: Final = HostedGrantAuthorizer(ISSUER, RESOURCE, reader, lambda: NOW).for_request(REQUEST)
    admission: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
    result: Final = (
        await authorizer.release(admission, request=REQUEST, target=TARGET) if at_release else admission
    )
    assert result == HostedRefusal("policy_unavailable")
    assert isinstance(result, HostedRefusal)
    assert result.status_code == 503


@pytest.mark.parametrize("at_release", (False, True))
@pytest.mark.asyncio
async def test_reader_cancellation_propagates(at_release: bool) -> None:
    reader: Final = FailingReader(asyncio.CancelledError(), at_release)
    authorizer: Final = HostedGrantAuthorizer(ISSUER, RESOURCE, reader, lambda: NOW).for_request(REQUEST)
    with pytest.raises(asyncio.CancelledError):
        admission: Final = await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL)
        if at_release:
            await authorizer.release(admission, request=REQUEST, target=TARGET)


@pytest.mark.asyncio
async def test_identity_is_nonsecret_and_cannot_admit_a_second_operation() -> None:
    authorizer: Final = CurrentPolicy(_state()).authorizer()
    assert await authorizer.authorize(TOKEN, "GET", "/hosted/oauth/identity") == HostedIdentity(
        _state().access, _state().grant_expires_at
    )
    assert await authorizer.authorize(TOKEN, "POST", "/v1/responses", MODEL) == HostedRefusal("invalid_admission")


@pytest.mark.parametrize(
    ("reason", "status"),
    (("revoked", 401), ("invalid_token", 401), ("model_not_allowed", 403), ("policy_unavailable", 503)),
)
def test_refusals_distinguish_authentication_policy_and_availability(reason: HostedRefusalReason, status: int) -> None:
    assert HostedRefusal(reason).status_code == status
