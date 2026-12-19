// FEAT-enterprise-0014 — SAML membership resolution parity with OIDC.
//
// One membership matrix, run against both protocols. The SAML and the OIDC
// halves of the SSO resolver bind a sign-in to a local user through the same
// function (`linkExistingUser` -> `checkUserBinding`, src/server/sso-resolve.ts):
// the same user lookup (the IdP e-mail, lower-cased), the same `member` row
// lookup (`organizationId` of the provider + `userId`), the same refusal code.
// This file pins that, so a future change to one protocol's resolution cannot
// drift from the other's: each case drives the same provisioned (or not)
// person through an OIDC provider and a SAML provider of the same organization
// and expects the same outcome.
//
// Every refusal asserts the whole contract: a 302 carrying `error=<code>`, no
// session cookie, no new `user`, `account` or `member` row, and an
// `auth.sign_in_refused` audit row naming the code and the provider.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createOrg, extractCookie, makeAuth, signUpOwner, type TestAuth } from "../helpers/auth";
import { getNoRedirect, startOidcIssuer, type OidcIssuer } from "../helpers/oidc-issuer";
import { registerOidcProvider, registerSamlProvider } from "../helpers/sso";
import { mintSamlResponse } from "../helpers/saml-idp";
import { insertMemberRow } from "./helpers";
import type { EnterpriseOptions } from "../../src/server/types";

type SsoOptions = NonNullable<EnterpriseOptions["sso"]>;
type Protocol = "oidc" | "saml";

const SSO: SsoOptions = { existingUsersOnly: true, organizationProvisioning: "off" };

let issuer: OidcIssuer;
beforeAll(async () => {
  issuer = await startOidcIssuer();
});
afterAll(async () => {
  await issuer.close();
});

async function insertUser(t: TestAuth, email: string): Promise<string> {
  const id = `usr_${email.replace(/[^a-z0-9]/g, "_")}`;
  const now = Date.now();
  await t.client.execute({
    sql: `INSERT INTO user (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 0, ?, ?)`,
    args: [id, email.split("@")[0]!, email, now, now],
  });
  return id;
}

async function count(t: TestAuth, table: string): Promise<number> {
  const rows = await t.client.execute({ sql: `SELECT COUNT(*) AS n FROM ${table}` });
  return Number(rows.rows[0]!.n);
}

async function counts(t: TestAuth) {
  return {
    user: await count(t, "user"),
    account: await count(t, "account"),
    member: await count(t, "member"),
  };
}

async function refusedAudit(t: TestAuth): Promise<Array<Record<string, unknown>>> {
  const rows = await t.client.execute({
    sql: `SELECT metadata FROM audit_event WHERE action = 'auth.sign_in_refused'`,
  });
  return rows.rows.map((row) => {
    const raw = row.metadata;
    return (typeof raw === "string" ? JSON.parse(raw) : raw) as Record<string, unknown>;
  });
}

async function linkedUserIds(t: TestAuth, providerId: string): Promise<unknown[]> {
  const rows = await t.client.execute({
    sql: `SELECT "userId" FROM account WHERE "providerId" = ?`,
    args: [providerId],
  });
  return rows.rows.map((r) => r.userId);
}

interface World {
  t: TestAuth;
  orgId: string;
  ownerCookie: string;
  janeId: string;
  /** Signs `email` in through the protocol's provider of the acme organization. */
  signIn: (email: string) => Promise<Response>;
  providerId: string;
}

/**
 * An acme org with a domain-verified provider of the protocol and a
 * pre-provisioned `jane@acme.test` user (a member of acme unless `member` is
 * false). Account linking is off, as in a hardened product.
 */
async function world(
  protocol: Protocol,
  sso: SsoOptions = SSO,
  { member = true }: { member?: boolean } = {},
): Promise<World> {
  const t = await makeAuth({
    trustedOrigins: [issuer.issuerUrl],
    account: { accountLinking: { enabled: false } },
    sso,
  });
  const owner = await signUpOwner(t, "owner@acme.test");
  const { orgId } = await createOrg(t, owner.cookie, "acme");
  const janeId = await insertUser(t, "jane@acme.test");
  if (member) await insertMemberRow(t, orgId, janeId, "member");

  if (protocol === "oidc") {
    const providerId = "acme-oidc";
    await registerOidcProvider(t, owner.cookie, orgId, issuer, providerId, "acme.test");
    const signIn = async (email: string): Promise<Response> => {
      issuer.setUser({ sub: `sub-${email.toLowerCase()}`, email, hd: "acme.test" });
      const start = await t.api.post("/sign-in/sso", { providerId, callbackURL: "/" }, {});
      expect(start.status).toBe(200);
      const stateCookie = extractCookie(start);
      const { url } = (await start.json()) as { url: string };
      const authorize = await getNoRedirect(url);
      return t.auth.handler(
        new Request(authorize.location!, {
          headers: { cookie: stateCookie, origin: "http://localhost:3000" },
        }),
      );
    };
    return { t, orgId, ownerCookie: owner.cookie, janeId, signIn, providerId };
  }

  const providerId = "acme-saml";
  const saml = await registerSamlProvider(
    t,
    owner.cookie,
    orgId,
    providerId,
    undefined,
    "acme.test",
  );
  const signIn = async (email: string): Promise<Response> =>
    t.api.postForm(`/sso/saml2/sp/acs/${providerId}`, {
      SAMLResponse: await mintSamlResponse({ ...saml, email }),
      RelayState: "",
    });
  return { t, orgId, ownerCookie: owner.cookie, janeId, signIn, providerId };
}

async function expectRefused(
  w: World,
  res: Response,
  code: string,
  before: Awaited<ReturnType<typeof counts>>,
): Promise<void> {
  expect(res.status).toBe(302);
  expect(res.headers.get("location") ?? "").toContain(`error=${code}`);
  expect(extractCookie(res)).not.toContain("session_token");
  expect(await counts(w.t)).toEqual(before);
  const refused = await refusedAudit(w.t);
  expect(refused.some((m) => m.code === code && m.providerId === w.providerId)).toBe(true);
}

describe.each<Protocol>(["oidc", "saml"])(
  "FEAT-enterprise-0014 — membership resolution (%s)",
  (protocol) => {
    it("a provisioned member signs in, is linked to their own user row, and nothing is created", async () => {
      const w = await world(protocol);
      const before = await counts(w.t);
      const res = await w.signIn("jane@acme.test");
      expect(extractCookie(res)).toContain("session_token");
      expect(await linkedUserIds(w.t, w.providerId)).toEqual([w.janeId]);
      expect(await counts(w.t)).toEqual({ ...before, account: before.account + 1 });
    });

    it("a user who exists but is not a member is refused SSO_NOT_MEMBER", async () => {
      const w = await world(protocol, SSO, { member: false });
      const before = await counts(w.t);
      await expectRefused(w, await w.signIn("jane@acme.test"), "SSO_NOT_MEMBER", before);
    });

    it("a member of another organization only is refused SSO_NOT_MEMBER for this provider's organization", async () => {
      const w = await world(protocol, SSO, { member: false });
      const other = await createOrg(w.t, w.ownerCookie, "globex");
      await insertMemberRow(w.t, other.orgId, w.janeId, "member");
      const before = await counts(w.t);
      await expectRefused(w, await w.signIn("jane@acme.test"), "SSO_NOT_MEMBER", before);
    });

    it("an address with no user is SSO_USER_NOT_PROVISIONED, not SSO_NOT_MEMBER", async () => {
      const w = await world(protocol);
      const before = await counts(w.t);
      await expectRefused(w, await w.signIn("ghost@acme.test"), "SSO_USER_NOT_PROVISIONED", before);
    });

    it("requireMembership:false drops the check on this protocol too", async () => {
      const w = await world(protocol, { ...SSO, requireMembership: false }, { member: false });
      const before = await counts(w.t);
      const res = await w.signIn("jane@acme.test");
      expect(extractCookie(res)).toContain("session_token");
      expect(await linkedUserIds(w.t, w.providerId)).toEqual([w.janeId]);
      expect(await counts(w.t)).toEqual({ ...before, account: before.account + 1 });
    });
  },
);
