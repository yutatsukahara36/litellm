import asyncio
import base64
import hashlib
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Final
from unittest.mock import patch
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from litellm.proxy._types import LiteLLM_UserTable
from litellm.proxy.auth.hosted_oauth import (
    HOSTED_SCOPES,
    REFRESH_INACTIVITY,
    HostedClientCredentials,
    HostedOAuthError,
)
from litellm.proxy.auth.hosted_oauth_store import (
    HostedIssuedPair,
    HostedOAuthStore,
    HostedRegistration,
    HostedSubjectRecord,
    HostedTokenRecord,
    _schema_ready,  # pyright: ignore[reportPrivateUsage]  # Verify the readiness contract inside rollback-only DDL.
)
from litellm.proxy.management_endpoints.internal_user_endpoints import (
    _write_user_update,  # pyright: ignore[reportPrivateUsage]  # Exercise the real transactional writer against PostgreSQL.
)
from litellm.proxy.management_endpoints.scim.scim_v2 import (
    _write_scim_user_update,  # pyright: ignore[reportPrivateUsage]  # Exercise the shared SCIM lifecycle writer.
    patch_user,
)
from litellm.proxy.management_endpoints.ui_sso import (
    _persist_cli_sso_user_metadata,  # pyright: ignore[reportPrivateUsage]  # Exercise the real SSO metadata transaction.
)
from litellm.proxy.utils import PrismaClient
from litellm.types.proxy.management_endpoints.scim_v2 import SCIMPatchOp, SCIMPatchOperation
from tests.integration._support.prisma_clients import connected_proxy_prisma

ISSUER: Final = "https://gateway.example.test"
RESOURCE: Final = ISSUER + "/v1"
CALLBACK: Final = "https://app.example.test/api/gateway/callback"
VERIFIER: Final = "a" * 43
CHALLENGE: Final = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
NOW: Final = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@dataclass(frozen=True, slots=True)
class Case:
    database: PrismaClient
    first: HostedOAuthStore
    second: HostedOAuthStore
    credentials: HostedClientCredentials
    user_id: str
    team_id: str
    clock: Clock

    async def code(self, flow_hash: str | None = None) -> str:
        subject: Final = await self.first.subject_for_login(self.user_id)
        assert isinstance(subject, HostedSubjectRecord), subject
        result: Final = await self.first.issue_code(
            client_id=self.credentials.client_id, subject=subject, team_id=self.team_id,
            redirect_uri=CALLBACK, resource=RESOURCE, scopes=HOSTED_SCOPES, challenge=CHALLENGE,
            state="bound-browser-state", flow_hash=flow_hash or uuid4().hex,
        )
        assert not isinstance(result, HostedOAuthError), result
        return result.get_secret_value()

    async def grant(self) -> HostedIssuedPair:
        code: Final = await self.code()
        result: Final = await self.first.redeem(
            self.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
        )
        assert isinstance(result, HostedIssuedPair), result
        return result

    async def read(self, grant: HostedIssuedPair) -> HostedTokenRecord:
        result: Final = await self.first.read_access(token_hash=grant.tokens.access.digest)
        assert isinstance(result, HostedTokenRecord), result
        return result


@pytest_asyncio.fixture(loop_scope="function")
async def case() -> AsyncIterator[Case]:
    async with connected_proxy_prisma() as first, connected_proxy_prisma() as second:
        user_id: Final = "hosted-user-" + uuid4().hex
        team_id: Final = "hosted-team-" + uuid4().hex
        await first.writer_db.execute_raw(
            """INSERT INTO "LiteLLM_TeamTable" (team_id, admins, members, models, updated_at)
               VALUES ($1, '{}'::text[], ARRAY[$2], ARRAY['allowed-model'], NOW())""",
            team_id, user_id,
        )
        await first.writer_db.execute_raw(
            """INSERT INTO "LiteLLM_UserTable" (user_id, teams, models)
               VALUES ($1, ARRAY[$2], ARRAY['allowed-model'])""",
            user_id, team_id,
        )
        clock: Final = Clock()
        store: Final = HostedOAuthStore(first, ISSUER, clock)
        registration: Final = await store.register("Hosted integration", CALLBACK, "test-admin")
        assert isinstance(registration, HostedRegistration), registration
        credentials: Final = HostedClientCredentials(registration.client.id, registration.secret)
        try:
            yield Case(first, store, HostedOAuthStore(second, ISSUER, clock), credentials, user_id, team_id, clock)
        finally:
            subjects: Final = await first.writer_db.query_raw(
                """SELECT DISTINCT "subjectId" FROM "LiteLLM_HostedOAuthCode" WHERE "clientId" = $1""",
                credentials.client_id,
            )
            await first.writer_db.execute_raw(
                """DELETE FROM "LiteLLM_HostedOAuthToken" WHERE "grantId" IN
                   (SELECT id FROM "LiteLLM_HostedOAuthGrant" WHERE "clientId" = $1)""",
                credentials.client_id,
            )
            await first.writer_db.execute_raw(
                """DELETE FROM "LiteLLM_HostedOAuthGrant" WHERE "clientId" = $1""", credentials.client_id,
            )
            await first.writer_db.execute_raw(
                """DELETE FROM "LiteLLM_HostedOAuthCode" WHERE "clientId" = $1""", credentials.client_id,
            )
            for subject in subjects:
                await first.writer_db.execute_raw(
                    """DELETE FROM "LiteLLM_HostedOAuthSubject" WHERE sub = $1""", subject["subjectId"],
                )
            await first.writer_db.execute_raw(
                """DELETE FROM "LiteLLM_HostedOAuthClient" WHERE id = $1""", credentials.client_id,
            )
            await first.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", user_id)
            await first.writer_db.execute_raw("""DELETE FROM "LiteLLM_TeamTable" WHERE team_id = $1""", team_id)


@pytest.mark.asyncio
async def test_code_replay_revokes_the_issued_grant(case: Case) -> None:
    code: Final = await case.code()
    issued: Final = await case.first.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
    )
    assert isinstance(issued, HostedIssuedPair), issued
    assert await case.second.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
    ) == HostedOAuthError("invalid_grant")
    record: Final = await case.read(issued)
    assert record.grant.revoked
    assert record.grant.version == issued.grant_version + 1


@pytest.mark.asyncio
async def test_bad_pkce_cannot_consume_code_or_mint_tokens(case: Case) -> None:
    code: Final = await case.code()
    assert await case.first.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier="b" * 43,
    ) == HostedOAuthError("invalid_grant")
    result: Final = await case.second.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
    )
    assert isinstance(result, HostedIssuedPair), result
    record: Final = await case.read(result)
    assert record.grant.team_id == record.grant.payer_id == case.team_id
    assert record.grant.user_id == case.user_id
    assert record.grant.subject_id != case.user_id


@pytest.mark.asyncio
async def test_concurrent_refresh_has_one_winner_and_replay_revokes_the_family(case: Case) -> None:
    issued: Final = await case.grant()
    results: Final = await asyncio.gather(*(
        store.rotate(case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE)
        for store in (case.first, case.second)
    ))
    assert sum(isinstance(result, HostedIssuedPair) for result in results) == 1, results
    assert sum(result == HostedOAuthError("invalid_grant") for result in results) == 1, results
    record: Final = await case.read(issued)
    assert record.grant.revoked
    assert record.grant.refresh_generation == 1


@pytest.mark.asyncio
async def test_refresh_rotates_secrets_without_changing_identity_or_absolute_expiry(case: Case) -> None:
    issued: Final = await case.grant()
    before: Final = await case.read(issued)
    case.clock.now = NOW + timedelta(minutes=10)
    refreshed: Final = await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    )
    assert isinstance(refreshed, HostedIssuedPair), refreshed
    after: Final = await case.read(refreshed)
    assert refreshed.grant_id == issued.grant_id
    assert refreshed.tokens.generation == issued.tokens.generation + 1
    assert refreshed.tokens.access.digest != issued.tokens.access.digest
    assert refreshed.tokens.refresh.digest != issued.tokens.refresh.digest
    assert refreshed.tokens.grant_expires_at == issued.tokens.grant_expires_at
    assert (after.grant.subject_id, after.grant.team_id, after.grant.payer_id) == (
        before.grant.subject_id, before.grant.team_id, before.grant.payer_id,
    )


@pytest.mark.asyncio
async def test_deleted_user_cannot_reclaim_previous_subject_or_refresh_grant(case: Case) -> None:
    issued: Final = await case.grant()
    before: Final = await case.read(issued)
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id)
    await case.database.writer_db.execute_raw(
        """INSERT INTO "LiteLLM_UserTable" (user_id, teams, models) VALUES ($1, ARRAY[$2], ARRAY['allowed-model'])""",
        case.user_id, case.team_id,
    )
    old: Final = await case.read(issued)
    assert old.grant.user_id is None
    assert not old.grant.subject_enabled
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")
    newly_issued: Final = await case.grant()
    new: Final = await case.read(newly_issued)
    assert new.grant.subject_id != before.grant.subject_id
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id)
    assert (await case.read(issued)).grant.user_id is None
    assert (await case.read(newly_issued)).grant.user_id is None


@pytest.mark.parametrize("change", ("membership", "scim", "team_block", "client"))
@pytest.mark.asyncio
async def test_current_identity_and_team_are_rechecked_on_refresh(case: Case, change: str) -> None:
    issued: Final = await case.grant()
    if change == "membership":
        await case.database.writer_db.execute_raw(
            """UPDATE "LiteLLM_UserTable" SET teams = '{}'::text[] WHERE user_id = $1""", case.user_id,
        )
    elif change == "scim":
        await case.database.writer_db.execute_raw(
            """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": false}'::jsonb WHERE user_id = $1""", case.user_id,
        )
    elif change == "team_block":
        await case.database.writer_db.execute_raw(
            """UPDATE "LiteLLM_TeamTable" SET blocked = true WHERE team_id = $1""", case.team_id,
        )
    else:
        assert await case.first.disable_client(case.credentials.client_id) is None
    result: Final = await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    )
    assert result == HostedOAuthError("invalid_client" if change == "client" else "invalid_grant")


@pytest.mark.asyncio
async def test_writer_reads_observe_revocation_after_both_connections_have_read_access(case: Case) -> None:
    issued: Final = await case.grant()
    access: Final = await case.read(issued)
    before: Final = await asyncio.gather(*(
        store.read_access(token_hash=issued.tokens.access.digest) for store in (case.first, case.second)
    ))
    assert all(isinstance(record, HostedTokenRecord) and not record.grant.revoked for record in before)
    assert await case.first.revoke(case.credentials, issued.tokens.refresh.value.get_secret_value()) is None
    after: Final = await asyncio.gather(
        case.first.read_access(token_hash=issued.tokens.access.digest),
        case.second.read_access_by_id(access.id),
    )
    assert all(isinstance(record, HostedTokenRecord) and record.grant.revoked for record in after)


@pytest.mark.asyncio
async def test_inactive_refresh_and_wrong_audience_cannot_extend_a_grant(case: Case) -> None:
    issued: Final = await case.grant()
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=ISSUER + "/mcp",
    ) == HostedOAuthError("invalid_target")
    case.clock.now = NOW + REFRESH_INACTIVITY
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")


@pytest.mark.asyncio
async def test_one_consent_flow_cannot_issue_multiple_codes(case: Case) -> None:
    flow: Final = uuid4().hex
    assert await case.code(flow)
    subject: Final = await case.first.subject_for_login(case.user_id)
    assert isinstance(subject, HostedSubjectRecord), subject
    assert await case.first.issue_code(
        client_id=case.credentials.client_id, subject=subject, team_id=case.team_id,
        redirect_uri=CALLBACK, resource=RESOURCE, scopes=HOSTED_SCOPES, challenge=CHALLENGE,
        state="bound-browser-state", flow_hash=flow,
    ) == HostedOAuthError("invalid_grant")


@pytest.mark.asyncio
async def test_stale_consent_cannot_bind_to_a_recreated_user(case: Case) -> None:
    subject: Final = await case.first.subject_for_login(case.user_id)
    assert isinstance(subject, HostedSubjectRecord), subject
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id)
    await case.database.writer_db.execute_raw(
        """INSERT INTO "LiteLLM_UserTable" (user_id, teams, models) VALUES ($1, ARRAY[$2], ARRAY['allowed-model'])""",
        case.user_id, case.team_id,
    )
    assert await case.first.issue_code(
        client_id=case.credentials.client_id, subject=subject, team_id=case.team_id,
        redirect_uri=CALLBACK, resource=RESOURCE, scopes=HOSTED_SCOPES, challenge=CHALLENGE,
        state="bound-browser-state", flow_hash=uuid4().hex,
    ) == HostedOAuthError("invalid_grant")
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_HostedOAuthSubject" WHERE sub = $1""", subject.sub)


@pytest.mark.asyncio
async def test_reactivation_requires_new_consent_and_cannot_restore_old_grants(case: Case) -> None:
    issued: Final = await case.grant()
    code: Final = await case.code()
    subject: Final = await case.first.subject_for_login(case.user_id)
    assert isinstance(subject, HostedSubjectRecord), subject
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": false}'::jsonb WHERE user_id = $1""", case.user_id,
    )
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": true}'::jsonb WHERE user_id = $1""", case.user_id,
    )
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")
    assert await case.second.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
    ) == HostedOAuthError("invalid_grant")
    assert await case.first.issue_code(
        client_id=case.credentials.client_id, subject=subject, team_id=case.team_id,
        redirect_uri=CALLBACK, resource=RESOURCE, scopes=HOSTED_SCOPES, challenge=CHALLENGE,
        state="bound-browser-state", flow_hash=uuid4().hex,
    ) == HostedOAuthError("invalid_grant")
    renewed: Final = await case.grant()
    after: Final = await case.read(renewed)
    assert after.grant.subject_id == subject.sub
    assert after.grant.subject_enabled


@pytest.mark.asyncio
async def test_stale_self_update_cannot_undo_committed_scim_deactivation(case: Case) -> None:
    issued: Final = await case.grant()
    original: Final = LiteLLM_UserTable(user_id=case.user_id, metadata={"scim_active": True})
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": false}'::jsonb WHERE user_id = $1""", case.user_id,
    )
    await _write_user_update(
        case.database, case.user_id, {"metadata": {"scim_active": True, "display_color": "blue"}}, original,
    )
    rows: Final = await case.database.writer_db.query_raw(
        """SELECT metadata FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id,
    )
    assert rows == [{"metadata": {"scim_active": False, "display_color": "blue"}}]
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")


@pytest.mark.asyncio
async def test_pending_self_update_cannot_recreate_a_deleted_account(case: Case) -> None:
    original: Final = LiteLLM_UserTable(user_id=case.user_id)
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id)
    with pytest.raises(HTTPException) as error:
        await _write_user_update(
            case.database, case.user_id, {"metadata": {"display_color": "blue"}}, original,
        )
    assert error.value.status_code == 403
    rows: Final = await case.database.writer_db.query_raw(
        """SELECT user_id FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id,
    )
    assert rows == []


@pytest.mark.asyncio
async def test_stale_scim_profile_cannot_reactivate_a_user(case: Case) -> None:
    issued: Final = await case.grant()
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": false}'::jsonb WHERE user_id = $1""",
        case.user_id,
    )
    await _write_scim_user_update(
        case.database, case.user_id,
        data={"metadata": {"scim_active": True, "scim_metadata": {"givenName": "Updated"}}}, active=None,
    )
    assert await case.first.subject_for_login(case.user_id) == HostedOAuthError("access_denied")
    inactive: Final = await case.read(issued)
    assert not inactive.grant.subject_enabled
    assert inactive.grant.revoked
    await _write_scim_user_update(case.database, case.user_id, data={"metadata": {}}, active=True)
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")
    new_grant: Final = await case.grant()
    assert (await case.read(new_grant)).grant.subject_enabled


@pytest.mark.parametrize("path", (
    "urn:ietf:params:scim:schemas:core:2.0:User:active",
    "URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:ACTIVE",
))
@pytest.mark.parametrize("pathless", (False, True))
@pytest.mark.asyncio
async def test_qualified_scim_deactivation_revokes_grants_and_refuses_fresh_consent(
    case: Case, path: str, pathless: bool,
) -> None:
    issued: Final = await case.grant()
    operation: Final = (
        SCIMPatchOperation(op="replace", value={path: False})
        if pathless else SCIMPatchOperation(op="replace", path=path, value=False)
    )
    with patch("litellm.proxy.proxy_server.prisma_client", case.database):
        response: Final = await patch_user(case.user_id, SCIMPatchOp(Operations=[operation]))
    assert response.active is False
    assert await case.first.subject_for_login(case.user_id) == HostedOAuthError("access_denied")
    inactive: Final = await case.read(issued)
    assert not inactive.grant.subject_enabled
    assert inactive.grant.revoked
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")


@pytest.mark.asyncio
async def test_cli_sso_metadata_preserves_deactivation_and_cannot_supply_directory_state(case: Case) -> None:
    issued: Final = await case.grant()
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable"
           SET metadata = '{"scim_active": false, "profile": {"existing": "kept"}}'::jsonb WHERE user_id = $1""",
        case.user_id,
    )
    await _persist_cli_sso_user_metadata(
        case.database, case.user_id, {"scim_active": True, "profile": {"department": "engineering"}},
    )
    rows: Final = await case.database.writer_db.query_raw(
        """SELECT metadata FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id,
    )
    assert rows == [{"metadata": {"scim_active": False, "profile": {"existing": "kept", "department": "engineering"}}}]
    assert not (await case.read(issued)).grant.subject_enabled


@pytest.mark.parametrize("metadata", (
    '{"scim_active": "false"}', '{"scim_active": null}', '{"scim_active": {"value": false}}', 'null', '[]',
))
@pytest.mark.asyncio
async def test_malformed_lifecycle_data_never_authorizes_or_refreshes(case: Case, metadata: str) -> None:
    issued: Final = await case.grant()
    code: Final = await case.code()
    await case.database.writer_db.execute_raw(
        """UPDATE "LiteLLM_UserTable" SET metadata = $2::jsonb WHERE user_id = $1""", case.user_id, metadata,
    )
    assert await case.first.subject_for_login(case.user_id) == HostedOAuthError("temporarily_unavailable")
    assert await case.first.read_access(token_hash=issued.tokens.access.digest) == HostedOAuthError("temporarily_unavailable")
    assert await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("temporarily_unavailable")
    assert await case.second.redeem(
        case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
    ) == HostedOAuthError("temporarily_unavailable")


@pytest.mark.asyncio
async def test_tombstone_cannot_be_reattached_to_a_recreated_user(case: Case) -> None:
    from prisma.errors import RawQueryError  # noqa: PLC0415  # Prisma is an optional integration dependency.

    issued: Final = await case.grant()
    before: Final = await case.read(issued)
    await case.database.writer_db.execute_raw("""DELETE FROM "LiteLLM_UserTable" WHERE user_id = $1""", case.user_id)
    await case.database.writer_db.execute_raw(
        """INSERT INTO "LiteLLM_UserTable" (user_id, teams, models) VALUES ($1, ARRAY[$2], ARRAY['allowed-model'])""",
        case.user_id, case.team_id,
    )
    with pytest.raises(RawQueryError, match="cannot reassign hosted subject"):
        await case.database.writer_db.execute_raw(
            """UPDATE "LiteLLM_HostedOAuthSubject" SET "userId" = $1 WHERE sub = $2""",
            case.user_id, before.grant.subject_id,
        )
    assert (await case.read(issued)).grant.user_id is None


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", (
    'ALTER TABLE "LiteLLM_UserTable" DISABLE TRIGGER litellm_hosted_scim_deactivate',
    'DROP TRIGGER litellm_hosted_subject_immutable ON "LiteLLM_HostedOAuthSubject"',
    'ALTER TABLE "LiteLLM_HostedOAuthSubject" DROP CONSTRAINT "LiteLLM_HostedOAuthSubject_userId_fkey"',
    """CREATE OR REPLACE FUNCTION litellm_hosted_scim_deactivate()
       RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$""",
))
async def test_hosted_readiness_rejects_missing_or_changed_lifecycle_guards(case: Case, damage: str) -> None:
    assert await case.first.ready()
    async with case.database.writer_db.tx() as transaction:
        await transaction.execute_raw("SAVEPOINT lifecycle_guard")
        try:
            await transaction.execute_raw(damage)
            assert not await _schema_ready(transaction)
        finally:
            await transaction.execute_raw("ROLLBACK TO SAVEPOINT lifecycle_guard")
    assert await case.first.ready()


@pytest.mark.asyncio
async def test_hosted_reads_refuse_a_database_outside_the_pinned_schema(case: Case) -> None:
    issued: Final = await case.grant()
    record: Final = await case.read(issued)
    wrong_schema: Final = replace(case.second, schema="another_installation")
    assert not await wrong_schema.ready()
    assert await wrong_schema.read_access(token_hash=issued.tokens.access.digest) == HostedOAuthError(
        "temporarily_unavailable"
    )
    assert await wrong_schema.read_access_by_id(record.id) == HostedOAuthError("temporarily_unavailable")
    assert await wrong_schema.subject_for_login(case.user_id) == HostedOAuthError("temporarily_unavailable")


@pytest.mark.asyncio
async def test_scim_revocation_cannot_be_redirected_by_the_writers_search_path(case: Case) -> None:
    issued: Final = await case.grant()
    schema: Final = "hosted_shadow_" + uuid4().hex
    try:
        async with case.database.writer_db.tx() as transaction:
            await transaction.execute_raw(f'CREATE SCHEMA "{schema}"')
            await transaction.execute_raw(
                f'CREATE TABLE "{schema}"."LiteLLM_HostedOAuthSubject" ("userId" TEXT, version INTEGER)'
            )
            await transaction.execute_raw(
                f'INSERT INTO "{schema}"."LiteLLM_HostedOAuthSubject" VALUES ($1, 1)', case.user_id
            )
            await transaction.execute_raw(f'SET LOCAL search_path = "{schema}", public')
            await transaction.execute_raw(
                """UPDATE public."LiteLLM_UserTable"
                   SET metadata = '{"scim_active": false}'::jsonb WHERE user_id = $1""", case.user_id,
            )
            shadow: Final = await transaction.query_raw(
                f'SELECT version FROM "{schema}"."LiteLLM_HostedOAuthSubject" WHERE "userId" = $1', case.user_id
            )
        assert shadow == [{"version": 1}]
        await case.database.writer_db.execute_raw(
            """UPDATE "LiteLLM_UserTable" SET metadata = '{"scim_active": true}'::jsonb WHERE user_id = $1""",
            case.user_id,
        )
        assert (await case.read(issued)).grant.revoked
    finally:
        await case.database.writer_db.execute_raw(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


@pytest.mark.asyncio
async def test_access_and_refresh_ignore_a_temporary_grant_table_after_revocation(case: Case) -> None:
    issued: Final = await case.grant()
    record: Final = await case.read(issued)
    parts: Final = urlsplit(os.environ["DATABASE_URL"])
    query: Final = urlencode({**dict(parse_qsl(parts.query)), "connection_limit": 1})
    async with connected_proxy_prisma(urlunsplit(parts._replace(query=query))) as database:
        store: Final = HostedOAuthStore(database, ISSUER, case.clock)
        await database.writer_db.execute_raw(
            'CREATE TEMP TABLE "LiteLLM_HostedOAuthGrant" AS TABLE public."LiteLLM_HostedOAuthGrant"'
        )
        assert await store.ready()
        assert await case.first.revoke(case.credentials, issued.tokens.access.value.get_secret_value()) is None
        for result in (
            await store.read_access(token_hash=issued.tokens.access.digest),
            await store.read_access_by_id(record.id),
        ):
            assert isinstance(result, HostedTokenRecord), result
            assert result.grant.revoked
        assert await store.rotate(
            case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
        ) == HostedOAuthError("invalid_grant")


@pytest.mark.asyncio
async def test_consent_ignores_a_temporary_code_table_and_can_be_redeemed_by_another_worker(case: Case) -> None:
    parts: Final = urlsplit(os.environ["DATABASE_URL"])
    query: Final = urlencode({**dict(parse_qsl(parts.query)), "connection_limit": 1})
    async with connected_proxy_prisma(urlunsplit(parts._replace(query=query))) as database:
        store: Final = HostedOAuthStore(database, ISSUER, case.clock)
        await database.writer_db.execute_raw(
            'CREATE TEMP TABLE "LiteLLM_HostedOAuthCode" (LIKE public."LiteLLM_HostedOAuthCode" INCLUDING ALL)'
        )
        code: Final = await replace(case, first=store).code()
        issued: Final = await case.second.redeem(
            case.credentials, code=code, redirect_uri=CALLBACK, resource=RESOURCE, verifier=VERIFIER,
        )
        assert isinstance(issued, HostedIssuedPair), issued
        assert (await case.read(issued)).grant.user_id == case.user_id


@pytest.mark.asyncio
async def test_forward_migration_replaces_the_old_guard_before_readiness_succeeds(case: Case) -> None:
    migrations: Final = (
        Path(__file__).resolve().parents[3] / "litellm/proxy-extras/litellm_proxy_extras/migrations"
    )
    original: Final = (migrations / "20261201000000_hosted_oauth/migration.sql").read_text()
    old_function: Final = (
        "CREATE OR REPLACE FUNCTION litellm_hosted_scim_deactivate"
        + original.split("CREATE FUNCTION litellm_hosted_scim_deactivate", 1)[1].split(
            "CREATE TRIGGER litellm_hosted_scim_deactivate", 1
        )[0]
    )
    forward: Final = (migrations / "20261202000000_hosted_oauth_schema_binding/migration.sql").read_text()
    async with case.database.writer_db.tx() as transaction:
        await transaction.execute_raw("SAVEPOINT original_guard")
        try:
            await transaction.execute_raw(old_function)
            assert not await _schema_ready(transaction)
            await transaction.execute_raw(forward)
            assert await _schema_ready(transaction)
        finally:
            await transaction.execute_raw("ROLLBACK TO SAVEPOINT original_guard")


@pytest.mark.asyncio
async def test_grant_revocation_survives_token_rotation_and_is_idempotent(case: Case) -> None:
    issued: Final = await case.grant()
    rotated: Final = await case.second.rotate(
        case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    )
    assert isinstance(rotated, HostedIssuedPair), rotated
    assert await case.first.revoke_grant(case.credentials, issued.grant_id) is None
    revoked: Final = await case.read(rotated)
    assert revoked.grant.revoked
    assert revoked.grant.version == issued.grant_version + 1
    assert (await case.read(issued)).grant.revoked
    assert await case.second.revoke_grant(case.credentials, issued.grant_id) is None
    assert await case.read(rotated) == revoked
    assert await case.second.rotate(
        case.credentials, refresh_token=rotated.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
    ) == HostedOAuthError("invalid_grant")
    other: Final = await case.grant()
    assert await case.first.revoke_grant(case.credentials, str(uuid4())) is None
    assert not (await case.read(other)).grant.revoked


@pytest.mark.asyncio
async def test_grant_revocation_requires_the_owning_clients_valid_secret(case: Case) -> None:
    issued: Final = await case.grant()
    registration: Final = await case.first.register("Another hosted client", CALLBACK, "test-admin")
    assert isinstance(registration, HostedRegistration), registration
    credentials: Final = HostedClientCredentials(registration.client.id, registration.secret)
    try:
        assert await case.second.revoke_grant(credentials, issued.grant_id) is None
        assert not (await case.read(issued)).grant.revoked
        assert await case.second.revoke_grant(
            HostedClientCredentials(case.credentials.client_id, registration.secret), issued.grant_id,
        ) == HostedOAuthError("invalid_client")
        assert not (await case.read(issued)).grant.revoked
        assert isinstance(await case.first.rotate(
            case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
        ), HostedIssuedPair)
    finally:
        await case.database.writer_db.execute_raw(
            """DELETE FROM "LiteLLM_HostedOAuthClient" WHERE id = $1""", credentials.client_id,
        )


@pytest.mark.asyncio
async def test_grant_revocation_and_concurrent_refresh_cannot_leave_active_authority(case: Case) -> None:
    issued: Final = await case.grant()
    refreshed, revoked = await asyncio.gather(
        case.first.rotate(
            case.credentials, refresh_token=issued.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
        ),
        case.second.revoke_grant(case.credentials, issued.grant_id),
    )
    assert revoked is None
    assert isinstance(refreshed, HostedIssuedPair) or refreshed == HostedOAuthError("invalid_grant")
    assert (await case.read(issued)).grant.revoked
    if isinstance(refreshed, HostedIssuedPair):
        assert (await case.read(refreshed)).grant.revoked
        assert await case.first.rotate(
            case.credentials, refresh_token=refreshed.tokens.refresh.value.get_secret_value(), resource=RESOURCE,
        ) == HostedOAuthError("invalid_grant")
