-- CreateTable
CREATE TABLE "LiteLLM_HostedOAuthClient" (
    "id" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "issuer" TEXT NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "secretHash" TEXT NOT NULL,
    "scopes" TEXT[],
    "createdBy" TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "disabledAt" TIMESTAMPTZ(6),

    CONSTRAINT "LiteLLM_HostedOAuthClient_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LiteLLM_HostedOAuthSubject" (
    "sub" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "userId" TEXT,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LiteLLM_HostedOAuthSubject_pkey" PRIMARY KEY ("sub")
);

-- CreateTable
CREATE TABLE "LiteLLM_HostedOAuthCode" (
    "codeHash" TEXT NOT NULL,
    "flowHash" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "subjectId" TEXT NOT NULL,
    "subjectVersion" INTEGER NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "s256Challenge" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "scopes" TEXT[],
    "teamId" TEXT NOT NULL,
    "payerId" TEXT NOT NULL,
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "consumedAt" TIMESTAMPTZ(6),
    "issuedGrantId" TEXT,

    CONSTRAINT "LiteLLM_HostedOAuthCode_pkey" PRIMARY KEY ("codeHash")
);

-- CreateTable
CREATE TABLE "LiteLLM_HostedOAuthGrant" (
    "id" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "clientId" TEXT NOT NULL,
    "subjectId" TEXT NOT NULL,
    "subjectVersion" INTEGER NOT NULL,
    "teamId" TEXT NOT NULL,
    "payerId" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "scopes" TEXT[],
    "refreshGeneration" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastRefreshAt" TIMESTAMPTZ(6) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "revokedAt" TIMESTAMPTZ(6),
    "revocationReason" TEXT,

    CONSTRAINT "LiteLLM_HostedOAuthGrant_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LiteLLM_HostedOAuthToken" (
    "id" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "grantId" TEXT NOT NULL,
    "grantVersion" INTEGER NOT NULL,
    "generation" INTEGER NOT NULL,
    "issuedAt" TIMESTAMPTZ(6) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "consumedAt" TIMESTAMPTZ(6),

    CONSTRAINT "LiteLLM_HostedOAuthToken_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "LiteLLM_HostedOAuthClient_secretHash_key" ON "LiteLLM_HostedOAuthClient"("secretHash");

-- CreateIndex
CREATE UNIQUE INDEX "LiteLLM_HostedOAuthSubject_userId_key" ON "LiteLLM_HostedOAuthSubject"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "LiteLLM_HostedOAuthCode_flowHash_key" ON "LiteLLM_HostedOAuthCode"("flowHash");

-- CreateIndex
CREATE INDEX "LiteLLM_HostedOAuthCode_expiresAt_idx" ON "LiteLLM_HostedOAuthCode"("expiresAt");

-- CreateIndex
CREATE INDEX "LiteLLM_HostedOAuthGrant_clientId_idx" ON "LiteLLM_HostedOAuthGrant"("clientId");

-- CreateIndex
CREATE INDEX "LiteLLM_HostedOAuthGrant_subjectId_idx" ON "LiteLLM_HostedOAuthGrant"("subjectId");

-- CreateIndex
CREATE INDEX "LiteLLM_HostedOAuthGrant_expiresAt_idx" ON "LiteLLM_HostedOAuthGrant"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "LiteLLM_HostedOAuthToken_tokenHash_key" ON "LiteLLM_HostedOAuthToken"("tokenHash");

-- CreateIndex
CREATE INDEX "LiteLLM_HostedOAuthToken_expiresAt_idx" ON "LiteLLM_HostedOAuthToken"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "LiteLLM_HostedOAuthToken_grantId_kind_generation_key" ON "LiteLLM_HostedOAuthToken"("grantId", "kind", "generation");

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthSubject" ADD CONSTRAINT "LiteLLM_HostedOAuthSubject_userId_fkey" FOREIGN KEY ("userId") REFERENCES "LiteLLM_UserTable"("user_id") ON DELETE SET NULL ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthCode" ADD CONSTRAINT "LiteLLM_HostedOAuthCode_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "LiteLLM_HostedOAuthClient"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthCode" ADD CONSTRAINT "LiteLLM_HostedOAuthCode_subjectId_fkey" FOREIGN KEY ("subjectId") REFERENCES "LiteLLM_HostedOAuthSubject"("sub") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthGrant" ADD CONSTRAINT "LiteLLM_HostedOAuthGrant_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "LiteLLM_HostedOAuthClient"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthGrant" ADD CONSTRAINT "LiteLLM_HostedOAuthGrant_subjectId_fkey" FOREIGN KEY ("subjectId") REFERENCES "LiteLLM_HostedOAuthSubject"("sub") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LiteLLM_HostedOAuthToken" ADD CONSTRAINT "LiteLLM_HostedOAuthToken_grantId_fkey" FOREIGN KEY ("grantId") REFERENCES "LiteLLM_HostedOAuthGrant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "LiteLLM_HostedOAuthSubject"
ADD CONSTRAINT "hosted_subject_positive_version" CHECK (version > 0);

ALTER TABLE "LiteLLM_HostedOAuthGrant"
ADD CONSTRAINT "hosted_grant_fixed_payer" CHECK ("payerId" = "teamId" AND length("teamId") > 0),
ADD CONSTRAINT "hosted_grant_positive_versions" CHECK (version > 0 AND "subjectVersion" > 0 AND "refreshGeneration" >= 0),
ADD CONSTRAINT "hosted_grant_expiry" CHECK ("expiresAt" > "createdAt" AND "expiresAt" <= "createdAt" + INTERVAL '8 hours');

ALTER TABLE "LiteLLM_HostedOAuthCode"
ADD CONSTRAINT "hosted_code_fixed_payer" CHECK ("payerId" = "teamId" AND length("teamId") > 0);

ALTER TABLE "LiteLLM_HostedOAuthToken"
ADD CONSTRAINT "hosted_token_kind" CHECK (kind IN ('ACCESS', 'REFRESH')),
ADD CONSTRAINT "hosted_token_positive_versions" CHECK ("grantVersion" > 0 AND generation >= 0),
ADD CONSTRAINT "hosted_token_expiry" CHECK (
    "expiresAt" > "issuedAt" AND
    "expiresAt" <= "issuedAt" + CASE kind WHEN 'ACCESS' THEN INTERVAL '120 seconds' ELSE INTERVAL '30 minutes' END
);

CREATE FUNCTION litellm_hosted_subject_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.sub IS DISTINCT FROM OLD.sub
       OR NEW.version < OLD.version
       OR (NEW."userId" IS NOT NULL AND NEW."userId" IS DISTINCT FROM OLD."userId") THEN
        RAISE EXCEPTION 'cannot reassign hosted subject' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER litellm_hosted_subject_immutable
BEFORE UPDATE ON "LiteLLM_HostedOAuthSubject"
FOR EACH ROW EXECUTE FUNCTION litellm_hosted_subject_immutable();

CREATE FUNCTION litellm_hosted_scim_deactivate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- data-migration-ok: this trigger updates at most one subject via its unique userId, only on later user writes.
    EXECUTE format(
        'UPDATE %I."LiteLLM_HostedOAuthSubject" SET version = version + 1 WHERE "userId" = $1',
        TG_TABLE_SCHEMA
    ) USING NEW.user_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER litellm_hosted_scim_deactivate
AFTER UPDATE OF metadata ON "LiteLLM_UserTable"
FOR EACH ROW
WHEN ((OLD.metadata->'scim_active') IS DISTINCT FROM 'false'::jsonb AND
      (NEW.metadata->'scim_active') = 'false'::jsonb)
EXECUTE FUNCTION litellm_hosted_scim_deactivate();
