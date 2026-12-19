# @alphabros/enterprise

Alpha Bros studio enterprise layer for [better-auth](https://www.better-auth.com/) `1.7.10`:
SSO (SAML + OIDC), SCIM 2.0 provisioning (Users + Groups), organizations, a hash-chained
audit log (tamper-evident against database writers when keyed with `audit.chainKey` and its
head exported off-box — see `docs/security.md`), security policy enforcement, and a
framework-agnostic admin portal — as one package with four subpath entry points and a CLI.

## Status

**v1.4.** Server plugins, schema/CLI, client helpers, all seven portal elements and the pure
product-feature resolver are implemented and tested (the core suites on both SQLite and
Postgres). Postgres, the staff-managed entitlement table, staff-only organization creation and
the product feature tables are optional and additive: upgrading from 1.3.x, read
[`docs/upgrading-to-1.4.md`](./docs/upgrading-to-1.4.md); from 1.1.x, read
[`docs/upgrading-to-1.2.md`](./docs/upgrading-to-1.2.md).
Upgrading from 1.0.x or 0.1.x: read
[`docs/upgrading-to-1.1.md`](./docs/upgrading-to-1.1.md) first — every change is on by default,
a few change what existing users see, and a product that replaces one of the preset's plugins
sets the preset's settings on its own call (step 2). Read
[`docs/security.md`](./docs/security.md) before deploying to a real customer — it documents the patched SCIM migration, token storage, policy
enforcement, audit chain limitations, and the retention/GDPR posture.

## Install

```sh
pnpm add @alphabros/enterprise
```

This package ships one dependency of its own (`zod`) and declares everything else as a
**peer dependency**. The better-auth family and `better-call` are caret ranges that start at the
releases this package is tested against (the security-patched floor), so you can run any later
1.x release:

```jsonc
{
  "@better-auth/api-key": "^1.7.10",
  "@better-auth/core": "^1.7.10",
  "@better-auth/passkey": "^1.7.10",
  "@better-auth/scim": "^1.7.10",
  "@better-auth/sso": "^1.7.10",
  "better-auth": "^1.7.10",
  "better-call": "^1.4.2",
  "@libsql/client": "^0.15.15 || ^0.17.3 || ^0.18.0", // optional — only needed for ./schema and the CLI
  "drizzle-orm": "^0.45.2", // optional — only needed for ./schema
  "lit": "^3", // optional — only needed for ./portal
  "samlify": "^2.15.1", // peer since 1.1.0; 2.15.1+ is required for GHSA-w8r9-gp23-wcxp and others; already a dependency of @better-auth/sso
}
```

`better-auth` and its `@better-auth/*` plugin set must be at `1.7.10` or later within 1.x (1.7.7 fixed
GHSA-965c-763c-88jm, and 1.7.10 includes that fix). The package reads records better-auth writes
(the magic-link pre-flight reads the pending link's verification row); CI runs the full suite
against the latest 1.7.x release, and its `peer-floor` job installs the whole family at exactly `1.7.10` and
runs the 1.3 SSO option suites there (`qa/pdr/F-FEAT-0015-sso-peer-floor.sh`), so the declared floor is proven,
not assumed. A future minor that changes those records may need a new
release of this package. Upgrade `better-auth` and every `@better-auth/*` package together.
The former advisory exception is removed. See [`docs/security.md`](./docs/security.md)
and the [migration guide](./docs/migration-1-7.md) for the new credential and identity model.
`samlify` is the SAML library `@better-auth/sso` already uses; the package asks it which
certificates a SAML configuration will be verified against, so it must resolve from your app —
add it explicitly if your package manager does not install peer dependencies.
`samlify` 2.15 (a security release) is the minimum: it trusts only X.509 signing certificates declared
in the IdP metadata and checks `Audience`, `Destination` and `Recipient` against the service provider, so
an existing SAML connection whose IdP metadata declares no signing certificate, or whose service provider
entity ID or ACS URL does not match what the IdP puts in its responses, now fails to sign in.

Requirements: Node `>=22`, pnpm 10 (or any package manager — pnpm is only this repo's own
dev toolchain).

## Package layout

| Entry point                       | What it's for                                                     |
| --------------------------------- | ----------------------------------------------------------------- |
| `@alphabros/enterprise/server`    | better-auth plugin preset (`enterprisePreset`) and its pieces     |
| `@alphabros/enterprise/schema`    | Drizzle table definitions + SQL migrations (Node-only, see below) |
| `@alphabros/enterprise/schema/pg` | Postgres Drizzle tables (`pg-core`); see "Postgres" below         |
| `@alphabros/enterprise/client`    | better-auth client plugins + home-realm login helpers             |
| `@alphabros/enterprise/portal`    | Lit web components for a security-settings admin UI               |
| `@alphabros/enterprise/features`  | Pure product-feature resolver and types; no peers, runs anywhere  |
| `ab-enterprise` (bin)             | CLI: `migrate`, `verify`, `audit-verify` (Node-only)              |

### Postgres (schema only)

`@alphabros/enterprise/schema/pg` exports `orgPolicy`, `auditEvent`,
`enterpriseScimMember`, `enterpriseSchema` and `studioRefColumns()` (spread it into your
`user` and `organization` tables for the `studio_ref` column). `sql/pg/0001_enterprise.sql`
is one idempotent migration; `applyMigrationPg(client)` and `verifyDatabase(client)` from
`@alphabros/enterprise/schema` accept any client with `query(sql, params?)` (`pg`, PGlite).
`audit_event.metadata` is `json`, never `jsonb`: `jsonb` re-orders keys and breaks the audit
hash chain, and `@better-auth/cli generate` emits `jsonb` for `json` fields, so do not
regenerate this table with it. `verifyDatabase` fails on a `jsonb` column and on a missing
unique index (`audit_event (org_id, seq)` anchors the hash chain; `org_policy (org_id)` and
`enterprise_scim_member (member_id)` too). `applyMigrationPg` is not wrapped in a transaction
and must not run concurrently: a failure part-way leaves earlier statements applied (re-running
is safe, every statement is idempotent), so run it once per deploy. The CLI takes
`--dialect pg` ([below](#cli-ab-enterprise)). The optional
`sql/pg/0002_org_entitlement.sql` (the staff-managed entitlement table,
[below](#staff-managed-entitlement-table)) is applied only by `applyMigrationPg(client, { entitlements: true })`
and checked only by `verifyDatabase(client, { entitlements: true })`; the default calls skip it.
The optional `sql/pg/0003_product_features.sql` ([below](#product-features)) is the same kind of
opt-in, with `{ productFeatures: true }`.

Upgrading from 0.1 requires new SCIM tables, a separate credential HMAC secret and
IdP reprovisioning. Read [the migration guide](./docs/migration-1-7.md) first.

#### Postgres audit writes

Set `database: { dialect: "pg" }` (default `"sqlite"`, unchanged) and wrap the Drizzle database
your adapter is built on: `drizzleAdapter(withPgAuditLock(db), { provider: "pg", transaction:
true })` (`withPgAuditLock` is exported from `@alphabros/enterprise/server`). The audit writer
then takes a transaction-scoped advisory lock per organization (`pg_advisory_xact_lock`, keyed by
a hash of the org id) before it reads the chain head, inside the transaction the row is written
in — the caller's own when the write is part of a larger one (SCIM, an entitlement change), else
one it opens. A writer never hits the `(org_id, seq)` unique index (`23505`) inside an open
transaction, so the transaction is not aborted (`25P02`); the unique-violation retry stays as a
safety net. Without `withPgAuditLock` the lock cannot be taken (one warning is logged) and only
the retry guards the write. The lock is held until the surrounding transaction ends, so keep
transactions that write audit rows short.

## Quick start — server

```ts
import { betterAuth } from "better-auth";
import { enterprisePreset, type Feature } from "@alphabros/enterprise/server";

export const auth = betterAuth({
  database: /* drizzleAdapter(db, { provider: "sqlite", transaction: true }) */ myAdapter,
  plugins: enterprisePreset({
    product: "my-app",
    // Reads your own billing/plan state — see "Entitlements" below.
    resolveEntitlements: async (orgId) => resolveEntitlementsFromStripe(orgId),
    // Encrypts the per-provider IdP secrets stored on the `ssoProvider` row
    // (OIDC `clientSecret`, SAML private-key fields). >=32 chars, from your
    // deployment's secret manager — never a literal in source. See
    // docs/security.md for exactly which fields it covers.
    secretsKey: process.env.ENTERPRISE_SECRETS_KEY!,
    scimCredentialHashSecret: process.env.ENTERPRISE_SCIM_CREDENTIAL_HASH_SECRET!,
    // Optional: runs on every SSO-driven JIT signup (CRM sync, welcome email, ...).
    provisionUser: async (user) => trackNewEnterpriseUser(user),
    audit: { retentionDays: 365 },
    scim: { groupRoleMap: { "Acme-Admins": "admin" } },
  }),
});
```

For OIDC, configure the provider's exact origin through Better Auth's
`trustedOrigins` option or `BETTER_AUTH_TRUSTED_ORIGINS` before using the portal —
that is Better Auth's SSRF boundary for discovery/endpoint origins, **not** an issuer
allow-list. To restrict which IdPs tenants may register, set `sso.allowedIssuers` — it is
applied to the `issuer` **and** to the trust root the configuration actually points at: for
OIDC every endpoint (upstream fetches the keys from the tenant-supplied JWKS), for SAML the
entity id/entry point **and the signing certificates**, which must be pinned in
`sso.samlCertificateFingerprints` (a SAML provider with no pins is refused — fail closed).
`sso.samlPolicy.requireCertificatePin` accepts either that static pin or a per-provider pin: an
`sso.allowedIssuers` predicate that returns `true` for the provider's certificate fingerprints
(`samlCertFingerprints`). A provider with neither pin, or a certificate that does not match its pin,
is refused with `SSO_SAML_CERT_NOT_PINNED` (docs/sso.md).
Stored providers are re-checked at every sign-in. SSO
sign-ins are bound to the signing provider's verified domain by default
(`sso.domainBinding`) — that, not the allow-list, is the per-tenant control; `domainBinding:
"off"` is only safe with the allow-list (and, for SAML, the pins) configured. See
[OIDC origins and the issuer allow-list](./docs/sso.md#oidc-provider-origins-trustedorigins-and-the-issuer-allow-list)
and [domain binding](./docs/sso.md#domain-binding-ssodomainbinding-default-verified-domain).

`samlSpKeys` is **not** in that list. It is typed on `EnterpriseOptions` and reserved, but
`enterprisePreset` cannot consume it: `@better-auth/sso@1.7.7`'s `sso()` has no plugin-level slot
for a shared SP signing identity — only a _per-provider_ `samlConfig.spMetadata`, set at
`/sso/register` time. Read it back yourself and put it in your own registration body if you want
one shared identity across orgs; see [`docs/sso.md`](./docs/sso.md). Wiring it properly is a P2
item, gated on upstream.

`enterprisePreset` returns the full plugin list: `organization` (teams enabled), `sso`,
`scim`, `twoFactor`, `passkey`, `apiKey`, plus this package's own `enterpriseGate` (entitlement
enforcement), `auditLog`, `orgPolicy`, `scimMembershipSchema`, and `enterpriseApi` (the portal-facing
`/enterprise/*` wrapper endpoints). Every product already mounting the better-auth handler
needs **no per-framework server code** beyond this.

## Entitlements

`requireFeature(ctx, orgId, feature)` is the single choke point for plan-gated behaviour.
`enterpriseGate` already calls it in front of every path listed in `GATED_PATHS` (SSO/SCIM
registration, team creation, API key creation, audit reads, policy writes, and the portal's
`/enterprise/sso/*` and `/enterprise/scim/tokens*` wrappers) — you only need to implement
`resolveEntitlements` (or opt into the [staff-managed table](#staff-managed-entitlement-table)).
`Feature` is `"sso" | "scim" | "audit_log" | "enforce_2fa" | "api_keys" | "teams"`.

A typical implementation maps a Stripe price/plan onto the feature set it unlocks:

```ts
import type { Feature } from "@alphabros/enterprise/server";

const PLAN_FEATURES: Record<string, Feature[]> = {
  free: [],
  team: ["teams", "api_keys"],
  business: ["teams", "api_keys", "audit_log"],
  enterprise: ["teams", "api_keys", "audit_log", "sso", "scim", "enforce_2fa"],
};

// price_... -> plan name, from your Stripe dashboard / pricing config.
const STRIPE_PRICE_TO_PLAN: Record<string, keyof typeof PLAN_FEATURES> = {
  price_1AbcTeam: "team",
  price_1AbcBusiness: "business",
  price_1AbcEnterprise: "enterprise",
};

export async function resolveEntitlementsFromStripe(orgId: string): Promise<Feature[]> {
  const org = await db.query.organization.findFirst({ where: eq(organization.id, orgId) });
  const plan = org?.stripePriceId ? (STRIPE_PRICE_TO_PLAN[org.stripePriceId] ?? "free") : "free";
  return PLAN_FEATURES[plan];
}
```

Entitlements are cached per request (one `resolveEntitlements` call per org per request, however
many gated paths/`requireFeature` calls it serves), so it's safe to hit your own database or a
cached plan lookup here without worrying about N+1 calls on a single request.
`GET /enterprise/features` answers through the same cached resolver.

### Staff-managed entitlement table

Do **not** keep entitlements in `organization.metadata`: an organization's owner can write it
through better-auth's `/organization/update`, so an owner could grant itself SSO or SCIM. If the
plan lives in your own billing system, `resolveEntitlements` above is the right source. If it
does not — you grant features by hand, per organization — use the staff-managed table:

```ts
enterprisePreset({
  product: "my-app",
  entitlements: { store: "table" }, // no resolveEntitlements needed
  // staffRoles: ["admin"] (default) — the `user.role` values that count as platform staff
  // ...secretsKey, scimCredentialHashSecret
});
```

Features then resolve from the `org_entitlement` table (one row per organization, a missing row
means **no features**, unknown names in a row are ignored). Nothing a tenant can call writes it.
The only writers are platform staff:

- `POST /enterprise/entitlements/set` with `{ orgId, features: Feature[] }` (the whole set is
  replaced; `[]` revokes everything). The caller must be a signed-in, non-banned user whose `role`
  holds one of `entitlements.staffRoles` (the `admin()` plugin's role, default `"admin"`), reading
  the role from the database on every call, and **must not be in an impersonation session** — an
  org owner, an org admin, an API key and a staff member impersonating a user are all refused
  (`403 NOT_PLATFORM_STAFF`, `IMPERSONATION_NOT_ALLOWED`, `API_KEY_NOT_ALLOWED_HERE`). It is rate
  limited (20 per minute per client; keep rate limiting enabled in production) and not
  entitlement-gated, since the target org usually has no features yet.
- `setEntitlements(auth, orgId, features, { userId })` from `@alphabros/enterprise/server`, for
  your own server code (an admin console, or a billing webhook running as a dedicated staff
  service user). It applies the same staff check to `userId` and throws an `APIError` otherwise.

Every change is audited as `entitlement.changed` (new and previous feature set, the staff user as
actor) in the target organization's hash chain, in the same transaction as the write.

The table is **opt-in**: it comes from an optional migration that the default migration set and
`verify` do not include, so a deployment that never sets `entitlements.store` is unaffected.

```bash
ab-enterprise migrate --out ./drizzle/migrations --entitlements   # or: --from 0004
ab-enterprise verify --entitlements
```

```ts
await applyMigration(client, { entitlements: true }); // SQLite / libSQL
await applyMigrationPg(client, { entitlements: true }); // Postgres (sql/pg/0002_org_entitlement.sql)
await verifyDatabase(client, { entitlements: true });
```

For Drizzle, spread `orgEntitlementSchema` from `@alphabros/enterprise/schema` (or
`/schema/pg`) into your schema next to `enterpriseSchema`. A `resolveEntitlements` callback given
together with `entitlements: { store: "table" }` still takes precedence: the table is then
written but not read for gating. Upgrade notes: [`docs/upgrading-to-1.2.md`](./docs/upgrading-to-1.2.md).

### Staff-only organization creation and metadata

An organization's owner can write `organization.metadata` through `/organization/update` (and at
creation), so any plan, quota or flag your product keeps there is owner-controlled. Two opt-in
options lock the writes down; the defaults are unchanged.

```ts
enterprisePreset({
  // ...
  organization: {
    creation: "staff-only", // "self-service" (default) | "staff-only" | (ctx) => boolean
    metadata: "staff-only", // "open" (default) | "staff-only"
  },
});
```

- `creation: "staff-only"` refuses `/organization/create` with `403 ORG_CREATION_STAFF_ONLY` for
  everyone but platform staff. A function `({ user, body }) => boolean` decides for callers who are
  not staff (`true` allows).
- `metadata: "staff-only"` refuses any `/organization/create` or `/organization/update` request
  that carries a `metadata` field with `403 ORG_METADATA_STAFF_ONLY`, unless the caller is staff.
- Staff is the same test as `setEntitlements` (`entitlements.staffRoles`, default `["admin"]`, read
  from the database, **never an impersonation session**). A server-only call (`auth.api.*` with
  neither a `Request` nor headers) is never refused.
- Each refusal is appended to the hash-chained audit as `organization.write_refused` (code and path
  in the metadata), in the chain of the organization the request names when the caller belongs to
  it (update), or of each organization the caller belongs to (creation). A caller who belongs to no
  organization (a first creation under `staff-only`) has no chain: that refusal is only logged at
  `warn`. A `creation` function that throws counts as a refusal.
- The lock is a separate plugin (`enterprise-org-lock`, mounted by the preset only when an option
  is set), so it also holds when your product replaces the preset's `organization()` with its own.
  Hand-composed lists mount `orgWriteLock(opts)` from `@alphabros/enterprise/server` after
  `enterpriseGate(opts)`.

Details and the relation to upstream's `allowUserToCreateOrganization`:
[`docs/security.md`](./docs/security.md#staff-only-organization-creation-and-metadata).

## Product features

`@alphabros/enterprise/features` decides whether a part of **a product** (a feature the product
owns, such as `publishr.ai_generate`) is switched on for a person. It is not the entitlement layer
above: entitlements gate this package's own security features (`sso`, `scim`, ...) per
organization; product features are a product's own keys, switched per workspace, per profile type
and per user. The two never share code, names or tables, and nothing here is re-exported from
`/server`.

The module is pure TypeScript with relative imports only (no better-auth, Drizzle or database, no
peer dependency), so it works in a product where enterprise is disabled.

**Three levels, one rule.** For a person, a feature key and the person's profile type:

1. The workspace has the feature when its level 1 row says so, else when the catalogue's
   `workspaceDefault` says so. If it does not, the feature is **off** for everyone below
   (`source: "workspace"`): the workspace is a cap.
2. Otherwise a per-user override wins (`source: "user"`),
3. else the workspace's row for the person's profile type (`source: "workspace-profile"`),
4. else the catalogue's default for that profile type (`source: "default"`).

A stored user override of `true` under a workspace that lacks the feature stays stored but has no
effect; the decision says so with `inactiveOverride: true`. `false` is a value, never an absence:
only a missing row (or `undefined`) falls through to the level above.

```ts
import {
  isWorkspaceAvailable,
  resolveAllFeatures,
  resolveFeature,
  resolveProfile,
  type FeatureCatalogue,
} from "@alphabros/enterprise/features";

const catalogue = {
  "app.ai": {
    group: "Writing",
    workspaceDefault: true,
    profileDefaults: { member: true, studio: true, guest: false },
  },
  "app.replies": {
    group: "Publishing",
    workspaceDefault: false,
    profileDefaults: { member: true, studio: true, guest: false },
  },
} satisfies FeatureCatalogue<"app.ai" | "app.replies">;

// Rows are read from your own database (the three tables below): only the rows of
// this workspace, and, for levels 2 and 3, of the person's profile and of the person.
const settings = { workspace: {}, profile: { "app.ai": true }, user: {} };
const profile = resolveProfile({ workspaceProfile: "guest", ownerProfile: null });

resolveFeature(catalogue, settings, profile, "app.ai");
// { enabled: true, source: "workspace-profile", inactiveOverride: false }
resolveAllFeatures(catalogue, settings, profile); // exactly the catalogue's keys
```

- Rollout rule: declare every feature that already exists with all defaults on, so turning the
  system on changes nothing for anyone.
- Background jobs (scheduled publishing, imports) call `isWorkspaceAvailable(catalogue,
workspaceRows, key)`: level 1 only, so a person changing profile never silently breaks work that
  was already approved.
- An unknown key throws (`Unknown feature key "..."`); rows stored for keys that are no longer in the
  catalogue are ignored. `resolveFeature` takes the already resolved profile type: first match wins
  between the workspace profile, the owner tenant's profile and `guest`.
- A profile read from a TEXT column may be anything: pass it through `isProfileType` first.
  `PROFILE_TYPES` is `member`, `studio`, `guest`.

**Tables** (optional, in your product's database): `feature_workspace_setting`
(`workspace_id`, `feature_key`, `enabled`, `updated_by_user_id`, `updated_at`),
`feature_profile_setting` (adds `profile`, checked to be one of the three types) and
`feature_user_override` (adds `user_id`). A row exists only when someone changed something. There
are no foreign keys, because products name their workspace table differently: add your own to it.
Upserts, audit events, caching and the endpoints and screens that write these rows belong to your
product; this package ships no endpoint and no UI for them.

They are an opt-in migration (SQLite `0005_product_features.sql`, Postgres
`0003_product_features.sql`), like `org_entitlement`: a deployment that does not opt in sees no
schema change and the same `verify`.

```sh
# New install: the package migrations and this one.
ab-enterprise migrate --out ./drizzle/migrations --product-features
# A product whose package tables came from its own migration: just this file.
ab-enterprise migrate --out ./drizzle/migrations --from 0005
# Postgres (numbered 0003 there).
ab-enterprise migrate --out ./drizzle/migrations --dialect pg --product-features
# Check the three tables (and, on Postgres, their primary keys).
ab-enterprise verify --product-features
```

Without the CLI: `applyMigration(client, { productFeatures: true })` or
`applyMigrationPg(client, { productFeatures: true })` from `@alphabros/enterprise/schema`, and
`verifyDatabase(client, { productFeatures: true })`. For Drizzle, spread `productFeatureSchema`
from `@alphabros/enterprise/schema` (or `/schema/pg`) into your schema. Upgrade notes:
[`docs/upgrading-to-1.4.md`](./docs/upgrading-to-1.4.md).

## Quick start — client

```ts
import { createAuthClient } from "better-auth/client";
import {
  enterpriseClient,
  ssoClient,
  organizationClient,
  twoFactorClient,
  passkeyClient,
  apiKeyClient,
  discoverHomeRealm,
} from "@alphabros/enterprise/client";

export const authClient = createAuthClient({
  plugins: [
    enterpriseClient(),
    ssoClient(),
    organizationClient(),
    twoFactorClient(),
    passkeyClient(),
    apiKeyClient(),
  ],
});

// Email-first login: ask for the email, then decide SSO vs. local sign-in.
const result = await discoverHomeRealm(email);
if (result.method === "sso") {
  await authClient.signIn.sso({ providerId: result.providerId, callbackURL: "/dashboard" });
} else {
  // fall back to your existing magic-link / password / social sign-in
}
```

See [`docs/sso.md`](./docs/sso.md#home-realm-discovery-email-first-login) for the full flow,
including what `org_policy.sso_enforced` does to non-SSO sign-in attempts. `org_policy.require_2fa`
is enforced too: a session for a member of such an org stands only through a method that carries a
second factor (SSO by default, `policy.twoFactor.satisfiedBy`) or a password sign-in that upstream's
`twoFactor()` challenges, and a password user who has not enrolled reaches only the enrolment
endpoints until they have — `/get-session` reports `enterprise.enrollmentRequired` for them. A session
that predates the requirement for a user who cannot enrol (switched on later, or the user joined
later) is refused, and `/get-session` — hence `auth.api.getSession` — answers `null` for it; with the
opt-in API-key mock session, a key's owner is judged the same way (a no-password owner's key must
postdate the requirement, an un-enrolled password holder's key yields no session). No schema change:
upgrading needs only the data-only migration `0003`. A product whose package tables came from its
own migration emits just that one with
`ab-enterprise migrate --out <folder> --from 0003` — never the full emit, which would re-run `0001`
and `0002` after its own. Any 1.0.x install runs `--from 0003` too, even a folder whose `0001` this
command wrote: 1.0.0 applied `0002` outside it ([`docs/migration-1-7.md`](./docs/migration-1-7.md)
step 4). Only a folder from 0.1.x that never applied `0002` runs `--from 0002`; a plain run on a
folder holding this command's `0001` without its `0002` stops and asks which.
Details in
[`docs/security.md`](./docs/security.md#policy-resolution-and-enforcement-points).

## Portal — embedding the admin UI

`@alphabros/enterprise/portal` registers seven framework-agnostic Lit custom elements:
`<ab-members>`, `<ab-security-settings>` (tabbed shell), `<ab-sso-wizard>`, `<ab-scim-tokens>`,
`<ab-security-policy>`, `<ab-api-keys>`, `<ab-audit-log>`. They render a shadow DOM and talk to
the `/enterprise/*` API directly — no server code needed beyond `enterprisePreset` above.

**Accessibility.** The components target WCAG 2.2 AA out of the box, so an embedding app does not
need local accessibility overrides: every select, input, textarea and button has an accessible name
(in all five locales; buttons repeated per table row are tied to their row with `aria-describedby`),
focus order is document order, the shared base styles draw a `:focus-visible` outline, and moving
between `<ab-sso-wizard>` steps keeps keyboard focus inside the wizard. The package test suite
runs axe-core (WCAG 2.0/2.1/2.2 A and AA tags) over every component in each state it renders
controls in. Colour contrast depends on the `--ab-*` theme you supply, so verify it against your
own palette. The `:focus-visible` ring reuses your `--ab-border` token, so keep it a visible
line (at least 2px, never `none`) or the focus indicator disappears.

One scope caveat: **API keys are per user, not per organization.** `<ab-api-keys>` drives
upstream `/api-key/list` and `/api-key/create`, which are scoped to the signed-in user, so an
org's security screen shows and creates _that user's_ keys wherever they were created. Keys are
bound to the user at use time and bounded by expiry (since 1.1.0): every use re-checks the live
user row (a banned or removed user's key is refused — `USER_BANNED` / `USER_NOT_FOUND`), keys
expire after 90 days unless the caller picks another lifetime (`apiKeys.defaultExpiresInS`,
capped by `apiKeys.maxExpiresInDays`, default 365), and every deprovisioning path — a SCIM
deactivation, `/admin/ban-user`, `/admin/remove-user` — revokes all of that user's keys, not only
the ones they used for this org, audited as `api_key.revoked` into every org the user belonged
to. (A user who holds an `owner` membership anywhere is never _banned_ by a SCIM feed, but their
keys are revoked like everyone else's; they can sign in and mint new ones.) A request carrying an
API key reaches an **allow-list** and nothing else: `/get-session` over HTTP, plus upstream's own
server-side `auth.api.verifyApiKey` call. Every other better-auth endpoint — `/enterprise/*`, every
credential-minting path, every key, organization, SSO-provider, account and credential write, every
other read (`/list-sessions`, `/organization/list`, `/api-key/list`, `/sso/get-provider`,
`/list-accounts`, …), every sign-in flow, `/admin/*`, `/two-factor/*`, and every endpoint of a
plugin you add that this package has never heard of (`jwt()`'s `/token`, `oneTimeToken()`'s
`/one-time-token/generate`, your own) — answers `403 API_KEY_NOT_ALLOWED_HERE`. An allow-list,
because a deny-list is fail-open for what it does not know; built from how integrators use a key
(resolve its owner through `auth.api.getSession({ headers })`, nothing else) and widened
only by a reviewed change to this package. The refusal is enforced in the key validator itself (so
it holds however a key is carried) and on the `x-api-key` header alone (so it holds under the
preset default and next to a valid cookie; `/get-session` with a stray header still answers the
cookie's session). To let a key authenticate as its owner on your own routes, set
`apiKeys.enableSessionForAPIKeys: true` on the preset rather than hand-composing `apiKey()` — and
size `apiKeys.rateLimit` (upstream's default is 10 requests per key per 24 h) — see
[`docs/security.md`](./docs/security.md) for the must-keep settings if you do. An expiry can never
be removed from a key (`/api-key/update { expiresIn: null }` → `400 API_KEY_EXPIRY_REQUIRED`) unless
the operator set `apiKeys.defaultExpiresInS: null`. Per-org key scoping remains a follow-up.

**Import the elements only from a browser-only context.** Lit's browser build references
`HTMLElement`, which doesn't exist on the server; importing the module in server-rendered code
(SSR frontmatter, a Next Server Component) throws or bloats the server bundle. Import from a
client-only place instead — verified against the fleet's own three Cloudflare-targeted stacks
(spike report `2026-09-15-p0c-lit-portal-frameworks`):

### SvelteKit

```svelte
<script lang="ts">
  import { onMount } from "svelte";
  import { browser } from "$app/environment";
  let orgId = "acme";
  onMount(async () => {
    if (browser) await import("@alphabros/enterprise/portal");
  });
</script>

<main style="--ab-color-primary: #0f766e">
  <ab-security-settings org-id={orgId}></ab-security-settings>
</main>
```

### Astro

```astro
---
const orgId = "acme"; // do NOT import the portal module in frontmatter — see above
---
<main style="--ab-color-primary: #0f766e">
  <ab-security-settings org-id={orgId}></ab-security-settings>
</main>
<script>
  import "@alphabros/enterprise/portal"; // bundled by Vite, browser-only
</script>
```

### Next.js (App Router)

```tsx
"use client";
import { useEffect, useState } from "react";

export default function SecuritySettingsPage() {
  const [orgId] = useState("acme");
  useEffect(() => {
    import("@alphabros/enterprise/portal");
  }, []);
  return (
    <main style={{ "--ab-color-primary": "#0f766e" } as React.CSSProperties}>
      <ab-security-settings org-id={orgId} />
    </main>
  );
}
```

React needs a one-time JSX intrinsic-element declaration for each custom tag you use (put this
once in a `.d.ts`, not per page — a stray `@ts-expect-error` on it elsewhere becomes a hard
`next build` failure):

```ts
declare module "react" {
  namespace JSX {
    interface IntrinsicElements {
      "ab-security-settings": React.DetailedHTMLProps<
        React.HTMLAttributes<HTMLElement>,
        HTMLElement
      > & {
        "org-id"?: string;
      };
      // ...one entry per <ab-*> element you use
    }
  }
}
```

Net cost: lit 3 + the portal elements add about 6.5 kB gzip, code-split to whichever route
renders them, in all three frameworks.

### Theming

The portal ships **no colours, fonts, or spacing of its own** — every visual value is a
`var(--ab-*)` CSS custom property with no fallback, so it inherits your product's design
tokens (`DESIGN.md`) instead of imposing new ones:

| Token                           | Purpose                                                             |
| ------------------------------- | ------------------------------------------------------------------- |
| `--ab-font-family`              | Base font stack for every portal component.                         |
| `--ab-font-size`                | Base font size.                                                     |
| `--ab-color-text`               | Primary text colour.                                                |
| `--ab-color-text-muted`         | Secondary/muted text — hints, empty states, loading copy.           |
| `--ab-color-bg`                 | Component background.                                               |
| `--ab-color-surface`            | Raised/secondary surface, e.g. an inactive tab button.              |
| `--ab-color-primary`            | Primary action / selected-state colour.                             |
| `--ab-color-on-primary`         | Text/icon colour rendered on top of `--ab-color-primary`.           |
| `--ab-color-danger`             | Errors and destructive state.                                       |
| `--ab-color-success`            | Success / positive state, e.g. an accepted invitation.              |
| `--ab-color-border`             | Border colour used on its own, outside the `--ab-border` shorthand. |
| `--ab-border`                   | Full border shorthand (width, style, colour).                       |
| `--ab-radius`                   | Corner radius for buttons, panels, and controls.                    |
| `--ab-space-1` … `--ab-space-4` | Spacing scale, smallest to largest.                                 |
| `--ab-shadow`                   | Elevation shadow for panels/popovers.                               |

Define these once in a global stylesheet or `:root` block; the components consume them, they
don't ship defaults. Full reference: `src/portal/tokens.md`.

### Language

Every label, heading, button, placeholder, status line and confirmation prompt the portal
renders comes from a built-in catalogue (`src/portal/i18n.ts`) in **en, fr, es, it and de** — all
six tabs, not only the four that carry the most copy. There is no `labels` property to fill:
the host picks a language and the portal translates itself.

```html
<ab-security-settings org-id="acme" locale="fr"></ab-security-settings>
```

The language is resolved per element, in this order:

1. the `locale` attribute (`fr`, or a region-qualified tag such as `fr-CA` — only the primary
   subtag counts);
2. the closest `lang` attribute on the element or an ancestor, looking through shadow roots, so
   `<html lang="de">` is enough and a nested `<div lang="it">` overrides it;
3. `en`.

An unsupported `locale` falls through to `lang`; an unsupported closest `lang` (`lang="ja"`)
renders `en` rather than keeping on to a farther ancestor. `<ab-security-settings>` passes the
language it resolved to the tab it shows, so the whole portal follows one setting. Every other
`<ab-*>` element accepts the same attribute when used on its own.

`locale` is reactive; a change to `lang` is picked up on the element's next render, not
observed. Text that comes from the server — a `PortalError` message, an audit action name, a role
or invitation status the catalogue does not list — is shown as received.

## CLI (`ab-enterprise`)

Node-only (reads/writes the local filesystem and talks to libSQL directly) — run it from a
deploy step or locally, not from an edge/Workers runtime:

```sh
# Write this package's SQL migration into your product's drizzle migrations
# folder, numbered to follow whatever's already there. If the folder has a
# drizzle `meta/_journal.json`, the new file is registered in it too — that
# journal is the only thing `drizzle-kit migrate` reads to decide what to
# apply, so a file dropped in without an entry is silently skipped. Statements
# are separated by `--> statement-breakpoint`, which is what lets drizzle run
# them one at a time; it is an ordinary SQL comment everywhere else.
ab-enterprise migrate --out ./drizzle/migrations

# Upgrading from 1.0.x: always --from 0003 (the data-only 0003 is all 1.1.0
# adds), whatever wrote the folder's 0001 — a product's OWN migration (e.g. a
# hand-written NNNN_enterprise_pilot.sql) or this command — because 1.0.0
# applied 0002 outside the folder (docs/migration-1-7.md step 4).
ab-enterprise migrate --out ./drizzle/migrations --from 0003

# Upgrading from 0.1.x, where 0002 was never applied: 0002 and 0003.
ab-enterprise migrate --out ./drizzle/migrations --from 0002

# Opt-in 0004 (the staff-managed `org_entitlement` table, for `entitlements: {
# store: "table" }`) is written only on request — never by a plain run or by
# --from 0003: add --entitlements, or use --from 0004 for just that file.
ab-enterprise migrate --out ./drizzle/migrations --entitlements
ab-enterprise migrate --out ./drizzle/migrations --from 0004

# Opt-in 0005 (the three product feature tables, see "Product features") works the
# same way with its own flag: --product-features, or --from 0005 for just that file.
# Each flag writes only its own migration; --entitlements never writes 0005.
ab-enterprise migrate --out ./drizzle/migrations --product-features
ab-enterprise migrate --out ./drizzle/migrations --from 0005

# A plain run (no --from) is for a new install, or a folder whose 0002 this
# command wrote. It refuses, writing nothing, a folder holding an
# *enterprise*.sql file this command did not write, or this command's 0001
# without its 0002 — the folder alone cannot show what that one applied.

# No journal in the target folder? The command says so, and the supported
# application paths are `applyMigration()` from `@alphabros/enterprise/schema`
# or `turso db shell <db> < ./drizzle/migrations/NNNN_enterprise.sql`. Either
# way, `ab-enterprise verify` below is the backstop that proves it landed.

# Check a LIVE database has every table/column this package expects.
# Exits 1 and prints one line per gap if anything is missing.
ab-enterprise verify --url $TURSO_DATABASE_URL --token $TURSO_AUTH_TOKEN
# Prefer TURSO_DATABASE_URL / TURSO_AUTH_TOKEN env vars over --url/--token —
# CLI flags are visible in `ps` output and shell history.
# A deployment with `entitlements: { store: "table" }` adds --entitlements, which
# also expects `org_entitlement`; without it that table is not checked. --product-features
# does the same for the three `feature_*` tables.

# Recompute an org's audit_event hash chain and confirm nothing was tampered
# with (within the retention window — see docs/security.md). A keyed chain
# (audit.chainKey) is verified with the key from AB_AUDIT_CHAIN_KEY (env only);
# --expect-head checks the chain still holds a head exported earlier from
# GET /enterprise/audit/head (catches truncation and wholesale rewrites).
ab-enterprise audit-verify --org org_123 --url $TURSO_DATABASE_URL
AB_AUDIT_CHAIN_KEY=... ab-enterprise audit-verify --org org_123 --expect-head "$(cat head.json)"
```

Postgres: every command takes `--dialect pg`, and a `postgres://` / `postgresql://` URL is
detected on its own (so `--dialect` is optional there). Credentials stay out of argv: the URL is
read from `AB_DATABASE_URL`, `DATABASE_URL` or `TURSO_DATABASE_URL`; `--url` is accepted only for a
URL without a password, and `--dialect pg` with no URL at all uses the `PG*` environment
variables. The driver is `pg` (an optional peer — install it next to this package).

```sh
ab-enterprise migrate --dialect pg --out ./drizzle/migrations    # sql/pg/0001 (+ 0002 with --entitlements, 0003 with --product-features)
AB_DATABASE_URL=postgres://... ab-enterprise verify              # also checks metadata is json + unique indexes
AB_DATABASE_URL=postgres://... AB_AUDIT_CHAIN_KEY=... ab-enterprise audit-verify --org org_123
```

`audit-verify` reads the `json` metadata column as an object and `timestamptz` `created_at` as a
date, so keyed (`AB_AUDIT_CHAIN_KEY`) and compacted chains verify the same as on SQLite.

Run `ab-enterprise verify` after every deploy (fleet migrations have historically not reached
Turso even when the migration file itself was committed).

`@alphabros/enterprise/schema` is likewise Node-only — it reads the packaged SQL file from disk
at runtime and does not run on Cloudflare Workers/workerd. `./server`, `./client`, and
`./portal` have no Node built-ins and run anywhere better-auth itself does.
The `workerd` Vitest project (`test/workerd`) boots `enterprisePreset` on better-auth's memory
adapter inside the real workerd runtime on every `pnpm test` run and covers social sign-in
start, SAML SP metadata, SCIM ServiceProviderConfig and Groups, an audit write, a boot with every
1.3 SSO option set, and operator domain verification. A full SSO sign-in does not run there (the
memory adapter has no native transactions); see `docs/sso.md`, "SSO on Cloudflare Workers".

## Documentation

- [`docs/sso.md`](./docs/sso.md) — the SSO wizard flow, DNS TXT verification, SAML SP metadata
  URLs, SSO on Cloudflare Workers (native transactions, operator domain verification, nonce and
  PKCE), and the opt-in pre-provisioned-users and Google Workspace `hd` options.
- [`docs/scim.md`](./docs/scim.md) — native SCIM Users/Groups, credential rotation,
  membership projection, decommissioning, and IdP setup notes.
- [`docs/security.md`](./docs/security.md) — patched SCIM migration, secrets/token storage,
  policy enforcement, API keys, audit coverage and chain limits, retention/GDPR, and this
  package's trusted-publishing setup.
- [`docs/upgrading-to-1.4.md`](./docs/upgrading-to-1.4.md) — upgrading from 1.3.x: the pure
  `@alphabros/enterprise/features` resolver and the opt-in product feature tables.
- [`docs/upgrading-to-1.3.md`](./docs/upgrading-to-1.3.md) — upgrading from 1.2.x: the opt-in SSO
  options (pre-provisioned users only, no automatic org joins, ID-token claim checks, operator
  domain verification) and their new error codes.
- [`docs/upgrading-to-1.2.md`](./docs/upgrading-to-1.2.md) — upgrading from 1.1.x: optional
  Postgres support, the staff-managed entitlement table and staff-only organization creation.
- [`docs/upgrading-to-1.1.md`](./docs/upgrading-to-1.1.md) — upgrading from 1.0.x: pre-upgrade
  checks, steps, behaviour changes, new options and error codes.
- [`docs/releases/1.1.0.md`](./docs/releases/1.1.0.md) — 1.1.0 release notes.

## Development

```sh
mise exec node@24 -- pnpm install
mise exec node@24 -- pnpm typecheck
mise exec node@24 -- pnpm lint
mise exec node@24 -- pnpm format:check
mise exec node@24 -- pnpm test
mise exec node@24 -- pnpm build
```

Node `>=24` is used for this repo's own toolchain and CI; the published package keeps `engines.node` `>=22`.
`mise exec node@24 -- <cmd>` pins the working version regardless of your global default.
