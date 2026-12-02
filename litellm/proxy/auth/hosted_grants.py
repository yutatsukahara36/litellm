from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, Protocol, TypeAlias

from typing_extensions import assert_never

HOSTED_ACCESS_PREFIX: Final = "litellm_hosted_"
_ACCESS_TOKEN: Final = re.compile(r"litellm_hosted_[A-Za-z0-9_-]{43}\Z")
_SCOPES: Final = frozenset({"models:read", "responses:write"})

HostedScope: TypeAlias = Literal["models:read", "responses:write"]
HostedOperation: TypeAlias = Literal["identity", "models", "responses"]
HostedRefusalReason: TypeAlias = Literal[
    "invalid_token",
    "invalid_binding",
    "expired",
    "revoked",
    "client_disabled",
    "subject_disabled",
    "team_unavailable",
    "not_a_member",
    "insufficient_scope",
    "route_not_allowed",
    "model_not_allowed",
    "policy_unavailable",
    "invalid_admission",
    "attempt_consumed",
    "target_changed",
]


@dataclass(frozen=True, slots=True)
class HostedBinding:
    issuer: str
    resource: str
    client_id: str
    subject: str
    user_id: str
    grant_id: str
    grant_version: int
    team_id: str
    payer_id: str


@dataclass(frozen=True, slots=True)
class HostedAccess:
    token_id: str
    binding: HostedBinding
    expires_at: datetime
    scopes: frozenset[str]


@dataclass(frozen=True, slots=True)
class HostedTarget:
    model_id: str
    deployment_id: str
    configuration_revision: str
    profile: str


@dataclass(frozen=True, slots=True)
class HostedGrantState:
    """Current policy input. The production reader must use the writer database."""

    access: HostedAccess
    token_hash: str
    binding: HostedBinding
    grant_expires_at: datetime
    client_enabled: bool
    subject_enabled: bool
    team_enabled: bool
    is_member: bool
    revoked: bool
    client_scopes: frozenset[str]
    consented_scopes: frozenset[str]
    current_scopes: frozenset[str]
    targets: frozenset[HostedTarget]


@dataclass(frozen=True, slots=True)
class HostedRefusal:
    reason: HostedRefusalReason

    @property
    def status_code(self) -> Literal[401, 403, 503]:
        match self.reason:
            case "invalid_token" | "invalid_binding" | "expired" | "revoked" | "client_disabled" | "subject_disabled":
                return 401
            case (
                "team_unavailable" | "not_a_member" | "insufficient_scope" | "route_not_allowed"
                | "model_not_allowed" | "invalid_admission" | "attempt_consumed" | "target_changed"
            ):
                return 403
            case "policy_unavailable":
                return 503
        assert_never(self.reason)


@dataclass(frozen=True, slots=True)
class HostedAdmission:
    """Nonsecret request-local view. Only the issuing request can consume it."""

    access: HostedAccess
    target: HostedTarget


@dataclass(frozen=True, slots=True)
class HostedCatalog:
    access: HostedAccess
    models: tuple[HostedTarget, ...]


@dataclass(frozen=True, slots=True)
class HostedIdentity:
    access: HostedAccess
    grant_expires_at: datetime


@dataclass(frozen=True, slots=True)
class HostedRelease:
    access: HostedAccess
    target: HostedTarget


HostedStateResult: TypeAlias = HostedGrantState | HostedRefusal
HostedResult: TypeAlias = HostedAdmission | HostedCatalog | HostedIdentity | HostedRefusal
HostedClock: TypeAlias = Callable[[], datetime]


class HostedStateReader(Protocol):
    async def read_current_by_hash(self, token_hash: str) -> HostedStateResult: ...

    async def read_current_by_id(self, token_id: str) -> HostedStateResult: ...


async def _read_current(
    read: Callable[[str], Awaitable[HostedStateResult]], identifier: str
) -> HostedStateResult:
    try:
        return await read(identifier)
    except Exception:  # noqa: BLE001  # Fail closed at the policy I/O boundary without exposing exception secrets.
        return HostedRefusal("policy_unavailable")


def hosted_operation(method: str, path: str) -> HostedOperation | None:
    match method, path:
        case "GET", "/hosted/oauth/identity":
            return "identity"
        case "GET", "/v1/models":
            return "models"
        case "POST", "/v1/responses":
            return "responses"
        case _:
            return None


def hosted_token_hash(token: str) -> str | None:
    if _ACCESS_TOKEN.fullmatch(token) is None:
        return None
    return hashlib.sha256(b"hosted-access\0" + token.encode("ascii")).hexdigest()


def _aware(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() is not None


def _valid_binding(binding: HostedBinding, issuer: str, resource: str) -> bool:
    return (
        binding.issuer == issuer
        and binding.resource == resource
        and binding.payer_id == binding.team_id
        and binding.grant_version > 0
        and all(
            (
                binding.issuer,
                binding.resource,
                binding.client_id,
                binding.subject,
                binding.user_id,
                binding.grant_id,
                binding.team_id,
                binding.payer_id,
            )
        )
    )


def _binding_refusal(
    state: HostedGrantState, expected: HostedAccess | None, issuer: str, resource: str
) -> HostedRefusal | None:
    if not state.access.token_id:
        return HostedRefusal("invalid_token")
    if not _valid_binding(state.binding, issuer, resource):
        return HostedRefusal("invalid_binding")
    if state.revoked:
        return HostedRefusal("revoked")
    if state.access.binding != state.binding:
        return HostedRefusal("invalid_binding")
    if expected is not None and state.access != expected:
        return HostedRefusal("invalid_binding")
    if not state.client_enabled:
        return HostedRefusal("client_disabled")
    if not state.subject_enabled:
        return HostedRefusal("subject_disabled")
    if not state.team_enabled:
        return HostedRefusal("team_unavailable")
    if not state.is_member:
        return HostedRefusal("not_a_member")
    return None


def _scope_refusal(state: HostedGrantState, operation: HostedOperation) -> HostedRefusal | None:
    if any(
        not scopes <= _SCOPES
        for scopes in (state.access.scopes, state.client_scopes, state.consented_scopes, state.current_scopes)
    ):
        return HostedRefusal("insufficient_scope")
    effective: Final = (
        state.access.scopes & state.client_scopes & state.consented_scopes & state.current_scopes
    )
    if not effective:
        return HostedRefusal("insufficient_scope")
    if operation == "models" and "models:read" not in effective:
        return HostedRefusal("insufficient_scope")
    if operation == "responses" and "responses:write" not in effective:
        return HostedRefusal("insufficient_scope")
    return None


def _evaluate(
    state: HostedGrantState,
    *,
    expected: HostedAccess | None,
    issuer: str,
    resource: str,
    operation: HostedOperation,
    now: datetime,
) -> HostedRefusal | None:
    binding_refusal: Final = _binding_refusal(state, expected, issuer, resource)
    if binding_refusal is not None:
        return binding_refusal
    if not all(_aware(value) for value in (now, state.access.expires_at, state.grant_expires_at)):
        return HostedRefusal("policy_unavailable")
    if now >= state.access.expires_at or now >= state.grant_expires_at:
        return HostedRefusal("expired")
    scope_refusal: Final = _scope_refusal(state, operation)
    if scope_refusal is not None:
        return scope_refusal
    if any(
        not all((target.model_id, target.deployment_id, target.configuration_revision, target.profile))
        for target in state.targets
    ):
        return HostedRefusal("policy_unavailable")
    if len(frozenset(target.model_id for target in state.targets)) != len(state.targets):
        return HostedRefusal("policy_unavailable")
    return None


@dataclass(frozen=True, slots=True)
class HostedGrantAuthorizer:
    issuer: str
    resource: str
    reader: HostedStateReader
    clock: HostedClock

    def for_request(self, request: object) -> HostedRequest:
        return HostedRequest(self, request)


class HostedRequest:
    __slots__ = ("__admission", "__authorizer", "__consumed", "__request", "__started")

    def __init__(self, authorizer: HostedGrantAuthorizer, request: object) -> None:
        self.__authorizer = authorizer
        self.__request = request
        self.__started = False
        self.__admission: HostedAdmission | None = None
        self.__consumed = False

    async def authorize(self, token: str, method: str, path: str, model_id: str | None = None) -> HostedResult:
        if self.__started:
            return HostedRefusal("invalid_admission")
        self.__started = True
        token_hash: Final = hosted_token_hash(token)
        if token_hash is None:
            return HostedRefusal("invalid_token")
        operation: Final = hosted_operation(method, path)
        if operation is None:
            return HostedRefusal("route_not_allowed")
        state: Final = await _read_current(self.__authorizer.reader.read_current_by_hash, token_hash)
        if isinstance(state, HostedRefusal):
            return state
        if state.token_hash != token_hash:
            return HostedRefusal("invalid_token")
        refusal: Final = _evaluate(
            state,
            expected=None,
            issuer=self.__authorizer.issuer,
            resource=self.__authorizer.resource,
            operation=operation,
            now=self.__authorizer.clock(),
        )
        if refusal is not None:
            return refusal
        if operation == "models":
            return HostedCatalog(state.access, tuple(sorted(state.targets, key=lambda target: target.model_id)))
        if operation == "identity":
            return HostedIdentity(state.access, state.grant_expires_at)
        target: Final = next((target for target in state.targets if target.model_id == model_id), None)
        if target is None:
            return HostedRefusal("model_not_allowed")
        admission: Final = HostedAdmission(state.access, target)
        self.__admission = admission
        return admission

    async def release(
        self, admission: HostedResult | None, *, request: object, target: HostedTarget
    ) -> HostedRelease | HostedRefusal:
        if not isinstance(admission, HostedAdmission) or admission is not self.__admission or request is not self.__request:
            return HostedRefusal("invalid_admission")
        if self.__consumed:
            return HostedRefusal("attempt_consumed")
        self.__consumed = True
        if target != admission.target:
            return HostedRefusal("target_changed")
        state: Final = await _read_current(self.__authorizer.reader.read_current_by_id, admission.access.token_id)
        if isinstance(state, HostedRefusal):
            return state
        refusal: Final = _evaluate(
            state,
            expected=admission.access,
            issuer=self.__authorizer.issuer,
            resource=self.__authorizer.resource,
            operation="responses",
            now=self.__authorizer.clock(),
        )
        if refusal is not None:
            return refusal
        if target not in state.targets:
            return HostedRefusal("target_changed")
        return HostedRelease(state.access, target)
