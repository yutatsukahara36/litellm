from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Literal, Protocol, TypeVar
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, SecretStr

from litellm.proxy.auth.hosted_oauth import (
    CODE_LIFETIME,
    GRANT_LIFETIME,
    HOSTED_SCOPES,
    REFRESH_INACTIVITY,
    HostedClientCredentials,
    HostedOAuthError,
    HostedTokenPair,
    new_secret,
    secret_digest,
    token_pair,
    validate_authorization,
    validate_https_uri,
    verify_pkce,
)

if TYPE_CHECKING:
    from litellm.proxy.utils import PrismaClient

_T = TypeVar("_T")
_SCHEMA_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
_SQL_TABLE: Final = re.compile(r'"LiteLLM_(?:HostedOAuth(?:Client|Subject|Code|Grant|Token)|UserTable|TeamTable)"')


class _SQL(Protocol):
    async def query_raw(self, query: str, *args: object) -> Sequence[Mapping[str, object]]: ...

    async def execute_raw(self, query: str, *args: object) -> int: ...


@dataclass(frozen=True, slots=True)
class _SchemaSQL:
    db: _SQL
    schema: str

    def _query(self, query: str) -> str:
        return _SQL_TABLE.sub(lambda match: f'"{self.schema}".{match.group(0)}', query)

    async def query_raw(self, query: str, *args: object) -> Sequence[Mapping[str, object]]:
        return await self.db.query_raw(self._query(query), *args)

    async def execute_raw(self, query: str, *args: object) -> int:
        return await self.db.execute_raw(self._query(query), *args)


class HostedClientRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    issuer: str
    display_name: str
    redirect_uri: str
    secret_hash: str
    scopes: frozenset[str]
    disabled: bool


class HostedSubjectRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    sub: str
    version: int
    user_id: str


class HostedGrantRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    version: int
    client_id: str
    subject_id: str
    user_id: str | None
    team_id: str
    payer_id: str
    audience: str
    scopes: frozenset[str]
    refresh_generation: int
    expires_at: AwareDatetime
    last_refresh_at: AwareDatetime
    revoked: bool
    client_enabled: bool
    subject_enabled: bool
    team_enabled: bool
    is_member: bool
    lifecycle_valid: bool


class HostedTokenRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    token_hash: str
    kind: Literal["ACCESS", "REFRESH"]
    client_scopes: frozenset[str]
    grant_version: int
    generation: int
    expires_at: AwareDatetime
    consumed: bool
    grant: HostedGrantRecord


class _CodeRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    subject_id: str
    subject_version: int
    team_id: str
    payer_id: str
    audience: str
    scopes: frozenset[str]
    redirect_uri: str
    challenge: str
    expires_at: AwareDatetime
    consumed: bool
    issued_grant_id: str | None
    eligible: bool
    lifecycle_valid: bool


@dataclass(frozen=True, slots=True)
class HostedRegistration:
    client: HostedClientRecord
    secret: SecretStr


@dataclass(frozen=True, slots=True)
class HostedIssuedPair:
    grant_id: str
    grant_version: int
    tokens: HostedTokenPair


_CLIENT_SQL: Final = """
SELECT id, issuer, "displayName" AS display_name, "redirectUri" AS redirect_uri,
       "secretHash" AS secret_hash, scopes, ("disabledAt" IS NOT NULL) AS disabled
FROM "LiteLLM_HostedOAuthClient" WHERE id = $1
"""

_ACTIVE_SQL: Final = """
jsonb_typeof(u.metadata) = 'object'
AND (NOT (u.metadata ? 'scim_active') OR (u.metadata->'scim_active') = 'true'::jsonb)
"""

_LIFECYCLE_VALID_SQL: Final = """
COALESCE(u.user_id IS NULL OR (
    jsonb_typeof(u.metadata) = 'object' AND
    (NOT (u.metadata ? 'scim_active') OR jsonb_typeof(u.metadata->'scim_active') = 'boolean')
), false)
"""

_ELIGIBLE_SQL: Final = f"""
u.user_id IS NOT NULL
AND ({_ACTIVE_SQL})
AND t.team_id IS NOT NULL AND NOT t.blocked
AND t.team_id = ANY(u.teams)
"""

_GRANT_JSON_SQL: Final = f"""
jsonb_build_object(
    'id', g.id, 'version', g.version, 'client_id', g."clientId", 'subject_id', g."subjectId",
    'user_id', s."userId", 'team_id', g."teamId", 'payer_id', g."payerId",
    'audience', g.audience, 'scopes', g.scopes, 'refresh_generation', g."refreshGeneration",
    'expires_at', g."expiresAt", 'last_refresh_at', g."lastRefreshAt",
    'revoked', g."revokedAt" IS NOT NULL OR s.version <> g."subjectVersion",
    'client_enabled', c."disabledAt" IS NULL AND c.issuer = $2,
    'subject_enabled', COALESCE(u.user_id IS NOT NULL AND s.version = g."subjectVersion" AND ({_ACTIVE_SQL}), false),
    'team_enabled', t.team_id IS NOT NULL AND NOT COALESCE(t.blocked, true),
    'is_member', COALESCE(g."teamId" = ANY(u.teams), false),
    'lifecycle_valid', {_LIFECYCLE_VALID_SQL}
)
"""

_TOKEN_SELECT_SQL: Final = f"""
SELECT tok.id, tok."tokenHash" AS token_hash, tok.kind, c.scopes AS client_scopes, tok."grantVersion" AS grant_version,
       tok.generation, tok."expiresAt" AS expires_at, (tok."consumedAt" IS NOT NULL) AS consumed,
       {_GRANT_JSON_SQL} AS grant
FROM "LiteLLM_HostedOAuthToken" tok
JOIN "LiteLLM_HostedOAuthGrant" g ON g.id = tok."grantId"
JOIN "LiteLLM_HostedOAuthClient" c ON c.id = g."clientId"
JOIN "LiteLLM_HostedOAuthSubject" s ON s.sub = g."subjectId"
LEFT JOIN "LiteLLM_UserTable" u ON u.user_id = s."userId"
LEFT JOIN "LiteLLM_TeamTable" t ON t.team_id = g."teamId"
"""


_SCHEMA_PROOF_SQL: Final = """
SELECT t.tgname AS name, p.prosrc AS body, n.nspname AS database_schema,
       replace(pg_get_triggerdef(t.oid), format('%I.', n.nspname), '') AS definition,
       (
           t.tgenabled IN ('O', 'A') AND NOT t.tgisinternal
           AND current_setting('session_replication_role') = 'origin'
           AND l.lanname = 'plpgsql' AND NOT p.prosecdef AND p.proconfig IS NULL
           AND p.pronamespace = c.relnamespace
           AND EXISTS (
               SELECT 1 FROM pg_constraint fk
               WHERE fk.conrelid = to_regclass('"LiteLLM_HostedOAuthSubject"')
                 AND fk.confrelid = to_regclass('"LiteLLM_UserTable"')
                 AND fk.contype = 'f' AND fk.convalidated
                 AND fk.confdeltype = 'n' AND fk.confupdtype = 'r'
                 AND fk.conkey = ARRAY[
                     (SELECT attnum FROM pg_attribute
                      WHERE attrelid = fk.conrelid AND attname = 'userId')
                 ]::smallint[]
                 AND fk.confkey = ARRAY[
                     (SELECT attnum FROM pg_attribute
                      WHERE attrelid = fk.confrelid AND attname = 'user_id')
                 ]::smallint[]
           )
       ) AS installed
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_proc p ON p.oid = t.tgfoid
JOIN pg_language l ON l.oid = p.prolang
WHERE n.nspname = current_schema()
  AND t.tgname IN ('litellm_hosted_subject_immutable', 'litellm_hosted_scim_deactivate')
"""

# Fingerprints bind the guard to the installed hosted OAuth migration functions.
_SCHEMA_PROOFS: Final = frozenset({
    (
        "litellm_hosted_subject_immutable",
        "bf220a33c7e4a4ebd9eed575f7f9a9816885c669515945804b27e3b8358b5e05",
        'CREATE TRIGGER litellm_hosted_subject_immutable BEFORE UPDATE ON "LiteLLM_HostedOAuthSubject" '
        'FOR EACH ROW EXECUTE FUNCTION litellm_hosted_subject_immutable()',
    ),
    (
        "litellm_hosted_scim_deactivate",
        "26f8cb9333b78dcbe64423750d1ea6163510a04435d80a70d82bf540bc317ace",
        'CREATE TRIGGER litellm_hosted_scim_deactivate AFTER UPDATE OF metadata ON "LiteLLM_UserTable" '
        "FOR EACH ROW WHEN ((((old.metadata -> 'scim_active'::text) IS DISTINCT FROM 'false'::jsonb) "
        "AND ((new.metadata -> 'scim_active'::text) = 'false'::jsonb))) "
        "EXECUTE FUNCTION litellm_hosted_scim_deactivate()",
    ),
})


class _SchemaProof(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    body: str
    database_schema: str
    definition: str
    installed: bool


class _AccessRead(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_proof: tuple[_SchemaProof, ...]
    token: HostedTokenRecord | None


def _schema_proof_valid(rows: tuple[_SchemaProof, ...], schema: str) -> bool:
    return (
        len(rows) == len(_SCHEMA_PROOFS)
        and all(row.installed and row.database_schema == schema for row in rows)
        and frozenset(
            (
                row.name,
                hashlib.sha256(" ".join(re.sub(r"--[^\n]*", "", row.body).split()).encode()).hexdigest(),
                row.definition,
            )
            for row in rows
        ) == _SCHEMA_PROOFS
    )


async def _schema_ready(db: _SQL, schema: str = "public") -> bool:
    if _SCHEMA_NAME.fullmatch(schema) is None:
        return False
    rows: Final = tuple(
        _SchemaProof.model_validate(row) for row in await _SchemaSQL(db, schema).query_raw(_SCHEMA_PROOF_SQL)
    )
    return _schema_proof_valid(rows, schema)


def _grant_eligible(grant: HostedGrantRecord, issuer: str, now: datetime) -> bool:
    return (
        all((grant.client_enabled, grant.subject_enabled, grant.team_enabled, grant.is_member))
        and not grant.revoked and now < grant.expires_at
        and grant.payer_id == grant.team_id and bool(grant.team_id)
        and grant.audience == issuer + "/v1" and grant.scopes == HOSTED_SCOPES
    )


async def _revoke(db: _SQL, grant_id: str, reason: str, now: datetime) -> None:
    await db.execute_raw(
        """UPDATE "LiteLLM_HostedOAuthGrant"
           SET "revokedAt" = $2::timestamptz, "revocationReason" = $3, version = version + 1
           WHERE id = $1 AND "revokedAt" IS NULL""",
        grant_id, now, reason,
    )


async def _insert_pair(db: _SQL, grant_id: str, version: int, pair: HostedTokenPair, now: datetime) -> None:
    await db.execute_raw(
        """INSERT INTO "LiteLLM_HostedOAuthToken"
           (id, "tokenHash", kind, "grantId", "grantVersion", generation, "issuedAt", "expiresAt")
           VALUES ($1, $2, 'ACCESS', $3, $4, $5, $6::timestamptz, $7::timestamptz),
                  ($8, $9, 'REFRESH', $3, $4, $5, $6::timestamptz, $10::timestamptz)""",
        str(uuid4()), pair.access.digest, grant_id, version, pair.generation, now,
        pair.access_expires_at, str(uuid4()), pair.refresh.digest, pair.refresh_expires_at,
    )


@dataclass(frozen=True, slots=True)
class HostedOAuthStore:
    client: PrismaClient
    issuer: str
    clock: Callable[[], datetime]
    schema: str = "public"

    async def _transaction(self, action: Callable[[_SQL], Awaitable[_T]]) -> _T | HostedOAuthError:
        if not validate_https_uri(self.issuer) or self.issuer.endswith("/"):
            return HostedOAuthError("temporarily_unavailable")
        try:
            async with self.client.writer_db.tx(max_wait=timedelta(seconds=3), timeout=timedelta(seconds=10)) as db:
                if not await _schema_ready(db, self.schema):
                    return HostedOAuthError("temporarily_unavailable")
                return await action(_SchemaSQL(db, self.schema))
        except Exception:  # noqa: BLE001  # Database failures must not leak credentials or trigger a fallback auth lane.
            return HostedOAuthError("temporarily_unavailable")

    async def ready(self) -> bool:
        try:
            return await _schema_ready(self.client.writer_db, self.schema)
        except Exception:  # noqa: BLE001  # Missing migrations or writer access must disable hosted delegation.
            return False

    async def _authenticate(
        self, db: _SQL, credentials: HostedClientCredentials
    ) -> HostedClientRecord | HostedOAuthError:
        digest: Final = secret_digest("client", credentials.secret.get_secret_value())
        if digest is None:
            return HostedOAuthError("invalid_client")
        rows: Final = await db.query_raw(_CLIENT_SQL, credentials.client_id)
        if len(rows) != 1:
            return HostedOAuthError("invalid_client")
        client: Final = HostedClientRecord.model_validate(rows[0])
        if client.disabled or client.issuer != self.issuer or not hmac.compare_digest(client.secret_hash, digest):
            return HostedOAuthError("invalid_client")
        if client.scopes != HOSTED_SCOPES:
            return HostedOAuthError("invalid_client")
        return client

    async def register(self, display_name: str, redirect_uri: str, admin_id: str) -> HostedRegistration | HostedOAuthError:
        if not display_name or len(display_name) > 128 or not admin_id:
            return HostedOAuthError("invalid_request")
        if not validate_https_uri(redirect_uri):
            return HostedOAuthError("invalid_request")
        secret: Final = new_secret("client")
        client: Final = HostedClientRecord(
            id=str(uuid4()), issuer=self.issuer, display_name=display_name, redirect_uri=redirect_uri,
            secret_hash=secret.digest, scopes=HOSTED_SCOPES, disabled=False,
        )

        async def insert(db: _SQL) -> HostedRegistration:
            await db.execute_raw(
                """INSERT INTO "LiteLLM_HostedOAuthClient"
                   (id, issuer, "displayName", "redirectUri", "secretHash", scopes, "createdBy")
                   VALUES ($1, $2, $3, $4, $5, $6::text[], $7)""",
                client.id, client.issuer, display_name, redirect_uri, secret.digest, sorted(HOSTED_SCOPES), admin_id,
            )
            return HostedRegistration(client, secret.value)

        return await self._transaction(insert)

    async def disable_client(self, client_id: str) -> HostedOAuthError | None:
        async def disable(db: _SQL) -> None:
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthClient" SET "disabledAt" = $3::timestamptz
                   WHERE id = $1 AND issuer = $2 AND "disabledAt" IS NULL""",
                client_id, self.issuer, self.clock(),
            )

        return await self._transaction(disable)

    async def subject_for_login(self, user_id: str) -> HostedSubjectRecord | HostedOAuthError:
        async def provision(db: _SQL) -> HostedSubjectRecord | HostedOAuthError:
            active: Final = await db.query_raw(
                f"""SELECT user_id, ({_ACTIVE_SQL}) AS active, ({_LIFECYCLE_VALID_SQL}) AS lifecycle_valid
                    FROM "LiteLLM_UserTable" u WHERE user_id = $1 FOR UPDATE""",
                user_id,
            )
            if len(active) != 1:
                return HostedOAuthError("access_denied")
            if active[0]["lifecycle_valid"] is not True:
                return HostedOAuthError("temporarily_unavailable")
            if active[0]["active"] is not True:
                return HostedOAuthError("access_denied")
            await db.execute_raw(
                f"""INSERT INTO "LiteLLM_HostedOAuthSubject" (sub, "userId")
                   SELECT $1, user_id FROM "LiteLLM_UserTable" u
                   WHERE user_id = $2 AND ({_ACTIVE_SQL})
                   ON CONFLICT ("userId") DO NOTHING""",
                str(uuid4()), user_id,
            )
            rows: Final = await db.query_raw(
                f"""SELECT s.sub, s.version, s."userId" AS user_id FROM "LiteLLM_HostedOAuthSubject" s
                   JOIN "LiteLLM_UserTable" u ON u.user_id = s."userId"
                   WHERE s."userId" = $1 AND ({_ACTIVE_SQL})""",
                user_id,
            )
            return HostedSubjectRecord.model_validate(rows[0]) if len(rows) == 1 else HostedOAuthError("access_denied")

        return await self._transaction(provision)

    async def issue_code(
        self, *, client_id: str, subject: HostedSubjectRecord, team_id: str, redirect_uri: str,
        resource: str, scopes: frozenset[str], challenge: str, state: str, flow_hash: str,
    ) -> SecretStr | HostedOAuthError:
        async def issue(db: _SQL) -> SecretStr | HostedOAuthError:
            clients: Final = await db.query_raw(_CLIENT_SQL, client_id)
            if len(clients) != 1:
                return HostedOAuthError("invalid_client")
            client: Final = HostedClientRecord.model_validate(clients[0])
            if client.disabled or client.issuer != self.issuer or client.scopes != HOSTED_SCOPES:
                return HostedOAuthError("invalid_client")
            refusal: Final = validate_authorization(
                issuer=self.issuer, resource=resource, redirect_uri=redirect_uri,
                registered_redirect=client.redirect_uri, scopes=scopes, code_challenge=challenge,
                challenge_method="S256", state=state,
            )
            if refusal is not None:
                return refusal
            if not flow_hash or not team_id:
                return HostedOAuthError("invalid_request")
            code: Final = new_secret("code")
            written: Final = await db.execute_raw(
                f"""INSERT INTO "LiteLLM_HostedOAuthCode"
                   ("codeHash", "flowHash", "clientId", "subjectId", "subjectVersion", "redirectUri", "s256Challenge",
                    audience, scopes, "teamId", "payerId", "expiresAt")
                   SELECT $1, $2, $3, s.sub, s.version, $5, $6, $7, $8::text[], $9, $9, $10::timestamptz
                   FROM "LiteLLM_HostedOAuthSubject" s
                   JOIN "LiteLLM_UserTable" u ON u.user_id = s."userId"
                   JOIN "LiteLLM_TeamTable" t ON t.team_id = $9
                   WHERE s.sub = $4 AND s.version = $11 AND s."userId" = $12 AND ({_ELIGIBLE_SQL})
                   ON CONFLICT ("flowHash") DO NOTHING""",
                code.digest, flow_hash, client_id, subject.sub, redirect_uri, challenge,
                resource, sorted(scopes), team_id, self.clock() + CODE_LIFETIME, subject.version, subject.user_id,
            )
            return code.value if written == 1 else HostedOAuthError("invalid_grant")

        return await self._transaction(issue)

    async def redeem(
        self, credentials: HostedClientCredentials, *, code: str, redirect_uri: str, resource: str, verifier: str
    ) -> HostedIssuedPair | HostedOAuthError:
        digest: Final = secret_digest("code", code)
        if digest is None:
            return HostedOAuthError("invalid_grant")

        async def exchange(db: _SQL) -> HostedIssuedPair | HostedOAuthError:
            client: Final = await self._authenticate(db, credentials)
            if isinstance(client, HostedOAuthError):
                return client
            rows: Final = await db.query_raw(
                f"""SELECT code."subjectId" AS subject_id, code."subjectVersion" AS subject_version,
                           code."teamId" AS team_id, code."payerId" AS payer_id,
                           code.audience, code.scopes, code."redirectUri" AS redirect_uri,
                           code."s256Challenge" AS challenge, code."expiresAt" AS expires_at,
                           (code."consumedAt" IS NOT NULL) AS consumed, code."issuedGrantId" AS issued_grant_id,
                           COALESCE(({_ELIGIBLE_SQL}) AND s.version = code."subjectVersion", false) AS eligible,
                           ({_LIFECYCLE_VALID_SQL}) AS lifecycle_valid
                    FROM "LiteLLM_HostedOAuthCode" code
                    JOIN "LiteLLM_HostedOAuthSubject" s ON s.sub = code."subjectId"
                    LEFT JOIN "LiteLLM_UserTable" u ON u.user_id = s."userId"
                    LEFT JOIN "LiteLLM_TeamTable" t ON t.team_id = code."teamId"
                    WHERE code."codeHash" = $1 AND code."clientId" = $2 FOR UPDATE OF code""",
                digest, client.id,
            )
            if len(rows) != 1:
                return HostedOAuthError("invalid_grant")
            record: Final = _CodeRecord.model_validate(rows[0])
            now: Final = self.clock()
            if not record.lifecycle_valid:
                return HostedOAuthError("temporarily_unavailable")
            if record.consumed:
                if record.issued_grant_id is not None:
                    await _revoke(db, record.issued_grant_id, "code_replayed", now)
                return HostedOAuthError("invalid_grant")
            if not record.eligible or now >= record.expires_at or record.payer_id != record.team_id:
                return HostedOAuthError("invalid_grant")
            if record.redirect_uri != redirect_uri or record.audience != resource or resource != self.issuer + "/v1":
                return HostedOAuthError("invalid_grant")
            if record.scopes != HOSTED_SCOPES or not verify_pkce(verifier, record.challenge):
                return HostedOAuthError("invalid_grant")
            pair: Final = token_pair(now, now + GRANT_LIFETIME, 0)
            if isinstance(pair, HostedOAuthError):
                return pair
            grant_id: Final = str(uuid4())
            await db.execute_raw(
                """INSERT INTO "LiteLLM_HostedOAuthGrant"
                   (id, "clientId", "subjectId", "teamId", "payerId", audience, scopes, "lastRefreshAt", "expiresAt",
                    "subjectVersion", "createdAt")
                   VALUES ($1, $2, $3, $4, $4, $5, $6::text[], $7::timestamptz, $8::timestamptz, $9, $7::timestamptz)""",
                grant_id, client.id, record.subject_id, record.team_id, resource, sorted(record.scopes), now,
                pair.grant_expires_at, record.subject_version,
            )
            await _insert_pair(db, grant_id, 1, pair, now)
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthCode"
                   SET "consumedAt" = $2::timestamptz, "issuedGrantId" = $3 WHERE "codeHash" = $1""",
                digest, now, grant_id,
            )
            return HostedIssuedPair(grant_id, 1, pair)

        return await self._transaction(exchange)

    async def rotate(
        self, credentials: HostedClientCredentials, *, refresh_token: str, resource: str
    ) -> HostedIssuedPair | HostedOAuthError:
        digest: Final = secret_digest("refresh", refresh_token)
        if digest is None:
            return HostedOAuthError("invalid_grant")

        async def exchange(db: _SQL) -> HostedIssuedPair | HostedOAuthError:
            client: Final = await self._authenticate(db, credentials)
            if isinstance(client, HostedOAuthError):
                return client
            rows: Final = await db.query_raw(
                _TOKEN_SELECT_SQL + """ WHERE tok."tokenHash" = $1 AND tok.kind = 'REFRESH'
                    AND g."clientId" = $3 FOR UPDATE OF g, tok""",
                digest, self.issuer, client.id,
            )
            if len(rows) != 1:
                return HostedOAuthError("invalid_grant")
            record: Final = HostedTokenRecord.model_validate(rows[0])
            grant: Final = record.grant
            now: Final = self.clock()
            if not grant.lifecycle_valid:
                return HostedOAuthError("temporarily_unavailable")
            if record.consumed or record.generation != grant.refresh_generation:
                await _revoke(db, grant.id, "refresh_replayed", now)
                return HostedOAuthError("invalid_grant")
            if not _grant_eligible(grant, self.issuer, now) or record.grant_version != grant.version:
                return HostedOAuthError("invalid_grant")
            if now >= record.expires_at or now >= grant.last_refresh_at + REFRESH_INACTIVITY:
                return HostedOAuthError("invalid_grant")
            if resource != grant.audience:
                return HostedOAuthError("invalid_target")
            pair: Final = token_pair(now, grant.expires_at, record.generation + 1)
            if isinstance(pair, HostedOAuthError):
                return pair
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthToken" SET "consumedAt" = $2::timestamptz WHERE id = $1""",
                record.id, now,
            )
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthGrant"
                   SET "refreshGeneration" = $2, "lastRefreshAt" = $3::timestamptz WHERE id = $1""",
                grant.id, pair.generation, now,
            )
            await _insert_pair(db, grant.id, grant.version, pair, now)
            return HostedIssuedPair(grant.id, grant.version, pair)

        return await self._transaction(exchange)

    async def revoke(self, credentials: HostedClientCredentials, token: str) -> HostedOAuthError | None:
        digest: Final = secret_digest("refresh", token) or secret_digest("access", token)

        async def revoke_owned(db: _SQL) -> HostedOAuthError | None:
            client: Final = await self._authenticate(db, credentials)
            if isinstance(client, HostedOAuthError):
                return client
            if digest is None:
                return None
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthGrant" g
                   SET "revokedAt" = $3::timestamptz, "revocationReason" = 'client_revoked', version = version + 1
                   WHERE g."clientId" = $2 AND g."revokedAt" IS NULL AND EXISTS
                   (SELECT 1 FROM "LiteLLM_HostedOAuthToken" tok WHERE tok."grantId" = g.id AND tok."tokenHash" = $1)""",
                digest, client.id, self.clock(),
            )
            return None

        return await self._transaction(revoke_owned)

    async def revoke_grant(self, credentials: HostedClientCredentials, grant_id: str) -> HostedOAuthError | None:
        async def revoke_owned(db: _SQL) -> HostedOAuthError | None:
            client: Final = await self._authenticate(db, credentials)
            if isinstance(client, HostedOAuthError):
                return client
            await db.execute_raw(
                """UPDATE "LiteLLM_HostedOAuthGrant"
                   SET "revokedAt" = $3::timestamptz, "revocationReason" = 'client_revoked', version = version + 1
                   WHERE id = $1 AND "clientId" = $2 AND "revokedAt" IS NULL""",
                grant_id, client.id, self.clock(),
            )
            return None

        return await self._transaction(revoke_owned)

    async def read_access(self, *, token_hash: str) -> HostedTokenRecord | HostedOAuthError:
        return await self._read_access(token_hash, "tokenHash")

    async def read_access_by_id(self, token_id: str) -> HostedTokenRecord | HostedOAuthError:
        return await self._read_access(token_id, "id")

    async def _read_access(
        self, value: str, column: Literal["tokenHash", "id"]
    ) -> HostedTokenRecord | HostedOAuthError:
        if _SCHEMA_NAME.fullmatch(self.schema) is None:
            return HostedOAuthError("temporarily_unavailable")
        try:
            rows: Final = await _SchemaSQL(self.client.writer_db, self.schema).query_raw(
                f"""WITH schema_proof AS ({_SCHEMA_PROOF_SQL}),
                         access_record AS (
                             {_TOKEN_SELECT_SQL} WHERE tok."{column}" = $1 AND tok.kind = 'ACCESS'
                         )
                    SELECT
                        (SELECT COALESCE(jsonb_agg(to_jsonb(proof)), '[]'::jsonb) FROM schema_proof proof) AS schema_proof,
                        (SELECT to_jsonb(access) FROM access_record access) AS token""",
                value, self.issuer,
            )
            if len(rows) != 1:
                return HostedOAuthError("temporarily_unavailable")
            result: Final = _AccessRead.model_validate(rows[0])
            if not _schema_proof_valid(result.schema_proof, self.schema):
                return HostedOAuthError("temporarily_unavailable")
            if result.token is None:
                return HostedOAuthError("invalid_grant")
            record: Final = result.token
            return record if record.grant.lifecycle_valid else HostedOAuthError("temporarily_unavailable")
        except Exception:  # noqa: BLE001  # A writer read failure denies access without exposing database exception values.
            return HostedOAuthError("temporarily_unavailable")
