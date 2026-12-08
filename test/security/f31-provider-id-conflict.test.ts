// A `providerId` owned by another organization is a client error, not a 500.
//
// Upstream's `/sso/register` looks the `providerId` up and answers 422 when it
// exists; that lookup and the insert are separate statements, so two
// registrations racing for one `providerId` leave the loser to the unique
// index, whose violation reached the client as a generic 500
// (`src/server/db-errors.ts`). It now answers the same 422 body, and the
// victim provider is untouched.
import { describe, expect, it } from "vitest";
import { createOrg, makeAuth, signUpOwner } from "../helpers/auth";
import { isPg } from "../helpers/dialect";
import type { AuthContext } from "better-auth";
import { redactDatabaseError, withDatabaseErrorRedaction } from "../../src/server/db-errors";

type Adapter = AuthContext["adapter"];

const oidcConfig = {
  clientId: "c",
  clientSecret: "s",
  skipDiscovery: true,
  authorizationEndpoint: "https://idp.example.com/authorize",
  tokenEndpoint: "https://idp.example.com/token",
  jwksEndpoint: "https://idp.example.com/jwks",
};
const CONFLICT = { message: "SSO provider with this providerId already exists" };

describe("a providerId owned by another organization", () => {
  it("is 422 on a sequential duplicate, with the victim row preserved", async () => {
    const t = await makeAuth();
    const acme = await signUpOwner(t, "owner@acme.test");
    const { orgId: acmeOrg } = await createOrg(t, acme.cookie, "acme");
    const evil = await signUpOwner(t, "owner@evil.test");
    const { orgId: evilOrg } = await createOrg(t, evil.cookie, "evil");
    const body = { providerId: "shared", issuer: "https://idp.example.com", oidcConfig };
    const first = await t.api.post(
      "/sso/register",
      { ...body, domain: "acme.test", organizationId: acmeOrg },
      { cookie: acme.cookie },
    );
    expect(first.status).toBe(200);
    for (const path of ["/sso/register", "/enterprise/sso/register"]) {
      const res = await t.api.post(
        path,
        { ...body, domain: "evil.test", organizationId: evilOrg },
        { cookie: evil.cookie },
      );
      expect(res.status, path).toBe(422);
      expect(await res.json(), path).toEqual(CONFLICT);
    }
    const rows = await t.client.execute({
      sql: `SELECT organizationId FROM "ssoProvider" WHERE providerId = ?`,
      args: ["shared"],
    });
    expect(rows.rows.map((r) => String(r.organizationId))).toEqual([acmeOrg]);
  });

  // `@better-auth/sso` 1.7.29 files the provider inside a transaction. The
  // synchronous libsql driver cannot overlap two write transactions on one
  // file: on SQLite the loser fails at BEGIN with SQLITE_BUSY, before the unique
  // index is reached, so the race is staged on Postgres only (`server-pg`; two
  // pool connections really overlap on the CI job's server). The index-violation
  // to 422 mapping itself is also pinned by the `redactDatabaseError` cases below.
  it.skipIf(!isPg)("is 422 when the unique index, not the lookup, rejects the insert", async () => {
    const t = await makeAuth();
    const acme = await signUpOwner(t, "owner@acme.test");
    const { orgId: acmeOrg } = await createOrg(t, acme.cookie, "acme");
    const evil = await signUpOwner(t, "owner@evil.test");
    const { orgId: evilOrg } = await createOrg(t, evil.cookie, "evil");
    const register = (cookie: string, organizationId: string, domain: string) =>
      t.api.post(
        "/sso/register",
        {
          providerId: "raced",
          issuer: "https://idp.example.com",
          oidcConfig,
          domain,
          organizationId,
        },
        { cookie },
      );
    const results = await Promise.all([
      register(acme.cookie, acmeOrg, "acme.test"),
      register(evil.cookie, evilOrg, "evil.test"),
    ]);
    const statuses = results.map((r) => r.status).sort();
    expect(statuses, "one wins, the loser is a client error, never a 500").toEqual([200, 422]);
    const loser = results.find((r) => r.status === 422)!;
    expect(await loser.json()).toEqual(CONFLICT);
  });
});

describe("withDatabaseErrorRedaction and a providerId conflict inside a transaction", () => {
  // `@better-auth/sso` 1.7.29 inserts the provider through the transaction's
  // adapter, not the outer one: the wrapper must cover that inner adapter too,
  // or the unique-index loser is a 500 again.
  it("a unique violation on the ssoProvider insert in the transaction adapter is upstream's 422", async () => {
    const unique = Object.assign(
      new Error(`Failed query: insert into "ssoProvider" params: secret`),
      {
        query: "insert into ssoProvider",
        params: ["secret"],
        cause: Object.assign(new Error("UNIQUE constraint failed: ssoProvider.providerId"), {
          code: "SQLITE_CONSTRAINT_UNIQUE",
        }),
      },
    );
    const inner = {
      create: async () => {
        throw unique;
      },
    } as unknown as Adapter;
    const adapter = {
      transaction: (callback: (tx: Adapter) => Promise<unknown>) => callback(inner),
    } as unknown as Adapter;
    const wrapped = withDatabaseErrorRedaction(adapter);
    const result = await wrapped
      .transaction((tx) => tx.create({ model: "ssoProvider", data: {} }))
      .then(
        () => null,
        (error: unknown) => error,
      );
    expect(result).toMatchObject({ statusCode: 422, body: CONFLICT });
    expect(JSON.stringify(result)).not.toContain("secret");
  });
});

describe("redactDatabaseError and a providerId conflict", () => {
  const driver = (code: string, message: string) =>
    Object.assign(new Error(`Failed query: insert into "ssoProvider" params: secret-value`), {
      query: "insert into ssoProvider",
      params: ["secret-value"],
      cause: Object.assign(new Error(message), { code }),
    });

  for (const [label, error] of [
    [
      "sqlite",
      driver("SQLITE_CONSTRAINT_UNIQUE", "UNIQUE constraint failed: ssoProvider.providerId"),
    ],
    [
      "postgres",
      driver(
        "23505",
        'duplicate key value violates unique constraint "ssoProvider_providerId_key"',
      ),
    ],
    ["mysql", driver("ER_DUP_ENTRY", "Duplicate entry 'x' for key 'providerId'")],
  ] as const) {
    it(`${label}: 422 with upstream's body and no statement`, () => {
      const out = redactDatabaseError(error, { model: "ssoProvider", method: "create" });
      expect(out).toMatchObject({ statusCode: 422, body: CONFLICT });
      expect(JSON.stringify(out)).not.toContain("secret-value");
    });
  }

  it("another model, another method, or another constraint keeps the redacted 500 path", () => {
    const unique = driver("SQLITE_CONSTRAINT_UNIQUE", "UNIQUE constraint failed: user.email");
    for (const where of [
      { model: "user", method: "create" },
      { model: "ssoProvider", method: "update" },
    ]) {
      expect(redactDatabaseError(unique, where)).toMatchObject({ name: "DatabaseQueryError" });
    }
    const notNull = driver(
      "SQLITE_CONSTRAINT_NOTNULL",
      "NOT NULL constraint failed: ssoProvider.issuer",
    );
    expect(redactDatabaseError(notNull, { model: "ssoProvider", method: "create" })).toMatchObject({
      name: "DatabaseQueryError",
    });
  });
});
