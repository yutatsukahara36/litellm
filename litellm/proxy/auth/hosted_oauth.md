Hosted delegation is in development and is not connected to serving routes.
The OAuth store and authorization decisions do not yet provide a working login
or inference flow. Provider identity binding, current policy and budget
resolution, final provider release, and Moyai integration remain release gates.

G1 requires discovery of the user's current LiteLLM models without a Moyai
resource allowlist. A compatible model added after login must work through
admission, durable workers and the broker without a restart. Capability
metadata determines which workflows a model supports. Catalog visibility
does not authorize execution.

G2 requires the same current-permission contract for models, MCP servers and
tools, skills, and delegated agents. Each operation uses the admitted subject,
team, app grant, purpose and payer. App consent and Moyai action rules can
narrow gateway permissions. Children cannot widen their parent's delegated
authority. Direct resource access, remote task ownership, revocation and
unavailable policy must be tested separately for each resource type.
The current models-only grant is the first slice and does not complete G2.

The client-owned grant ID supports disconnect even when a refresh response is
lost. Revoking that ID invalidates all access and refresh generations. The
operation authenticates the confidential client, ignores grants owned by
another client, and is idempotent. Unknown and foreign IDs return the same
result. This store operation does not yet expose a serving route.

The store uses the writer connection and an explicitly configured PostgreSQL
schema. The schema name must be an ASCII identifier of at most 63 characters.
Every relation used by the store is qualified with that schema, including
catalog checks, reads and writes. Temporary tables and later search-path
entries cannot supply authorization records.

Apply both the hosted OAuth migration and its forward schema-binding migration
before using the store. Database push and migration baselining alone do not
install the required triggers. The readiness check verifies the installed
function bodies, enabled triggers, subject foreign key and pinned schema. A
failure returns unavailable. It never repairs the database or falls back to
another authentication method.

Readiness proves the current schema state. It cannot prove that lifecycle
protection was continuously installed. Before lifecycle DDL or recovery, stop
hosted authorization, token exchange, refresh and provider release on every
worker and drain outstanding authorization decisions. Keep them stopped until
the required guards are installed and verified on the writer.

After any unverified protection interval, invalidate every existing hosted
grant and pending flow before reopening access. In one writer transaction,
advance every subject version, mark every grant revoked while advancing its
version, and consume all pending authorization codes. Preserve subject
tombstones and do not reset versions. Future browser assertions must also be
invalidated as part of this procedure. Require fresh verified SSO and consent.
Installing the trigger again without invalidating prior authority is
insufficient. Restoring a database snapshot requires the same treatment and
must not resurrect a previously revoked grant.

Run the gateway with a dedicated database role whose schema privileges exclude
unrelated writers. Migration and maintenance authority must remain separate
from serving authority. Schema binding does not protect against a principal
that can change the pinned tables or their trigger functions.

The PostgreSQL regressions exercise actual storage, including concurrent
redemption and refresh, lifecycle changes, and conflicting temporary tables.
They do not establish live SSO, two serving workers, gateway revocation timing,
provider inference, or Moyai workflow replay.
