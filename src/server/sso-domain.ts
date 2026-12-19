// Alpha Bros enterprise layer — SSO domain ownership, uniqueness and the
// issuer allow-list (GHSA-8p84-pc7q-69jr, F-30 and F-28), installed by
// `./gate.ts` as a `hooks.before` on the four upstream `@better-auth/sso`
// endpoints that write or resolve a provider `domain`:
//
// - `/sso/register`, `/sso/update-provider` — a domain list is normalised
//   (`normalizeProviderDomains`, `./policy/domains.ts`; the upstream row
//   stores it verbatim while every match is normalised, F-04/R15), refused
//   when it cannot be normalised (`SSO_DOMAIN_INVALID`), refused when it
//   overlaps a domain **another** org has already verified
//   (`SSO_DOMAIN_TAKEN`, 409 — naming only the caller's own colliding
//   entries, never the other org's list), and the issuer **and the IdP
//   endpoints the configuration points at** must pass `sso.allowedIssuers`
//   when the operator set one (`SSO_ISSUER_NOT_ALLOWED`; on update whenever
//   `issuer`, `oidcConfig` or `samlConfig` is sent). For SAML the trust
//   root is the signing certificate, not a URL, so under an allow-list
//   every certificate the configuration carries must also be pinned by
//   `sso.samlCertificateFingerprints` (`collectSamlTrustRoot`; fail closed).
//   "Every certificate" is the union of what samlify would verify
//   signatures against — computed **through samlify** from the very inputs
//   upstream builds the IdP from at the ACS (`samlifySigningCertificates`),
//   never re-derived with a parser of our own — and every certificate the
//   configuration carries in a signing position. A stored row is re-judged
//   at every SSO sign-in
//   (`storedProviderAllowed`, called from `./policy/sso-jit.ts` and
//   `./policy/enforcement.ts`). Upstream never
//   checked uniqueness at all: any tenant could register a second provider
//   for a domain some other org had verified, and — because upstream's
//   e-mail `/sign-in/sso` resolves the provider with an exact `findOne({
//   domain })` over *unverified* rows too — the squat row won that lookup
//   and broke the legitimate org's e-mail sign-in ("domain has not been
//   verified"), F-30.
// - `/sso/verify-domain` — the same overlap check at verification time, so
//   two orgs can never both hold a verified claim on one domain even if the
//   second registered before the first verified.
// - `/sign-in/sso` with an `email`/`domain` and no `providerId` — the
//   request is *pinned* to the verified provider `findOrgsByEmailDomain`
//   ranks first (most specific matched domain, then `providerId`), but only
//   when every provider at that specificity belongs to one org; otherwise
//   upstream's own lookup is left alone and the ambiguity is logged
//   (legacy data written before uniqueness was enforced — see the
//   pre-upgrade checks in `docs/upgrading-to-1.1.md`).
//
// `trustedOrigins` was documented as the way to control which IdPs an org
// admin may point a provider at. It is not: it is better-auth's SSRF
// boundary for discovery/endpoint origins (and doubles as its redirect
// allow-list), and an org admin's `issuer` is stored whatever it is.
// `sso.allowedIssuers` is the allow-list (F-28).

import { X509Certificate } from "node:crypto";
import { APIError, createAuthMiddleware, getSessionFromCtx } from "better-auth/api";
// The same namespace-vs-default guard `@better-auth/sso` uses: samlify is a
// CommonJS package, and which shape a bundler hands an ESM importer varies.
import * as samlifyNamespace from "samlify";
import samlifyDefault from "samlify";
import type { GenericEndpointContext } from "better-auth";
import type { EnterpriseOptions } from "./types";
import { policyRefusal } from "./audit/refusal";
import {
  findOrgsByEmailDomain,
  listVerifiedProviders,
  normalizeProviderDomains,
  type VerifiedProviderRow,
} from "./policy/domains";
import { getMemberRoles } from "./policy/store";
import { isOrgId } from "./org-id";

export const SSO_DOMAIN_GUARD_PATHS = new Set([
  "/sso/register",
  "/sso/update-provider",
  "/sso/request-domain-verification",
  "/sso/verify-domain",
  "/sign-in/sso",
]);

/** Two normalised hostnames overlap when equal or when one is a subdomain of the other — either direction, since a provider for `acme.test` also matches `eu.acme.test` mail. */
function domainsOverlap(a: string, b: string): boolean {
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

/**
 * Every domain-verified `ssoProvider` row — other than the excluded org's
 * own rows and the excluded provider itself — whose normalised `domain` list
 * overlaps any of `domains`. Rows without an `organizationId` (legacy
 * "personal" providers) count as another party's claim. Fails closed past
 * the scan limit like every other caller of `listVerifiedProviders`.
 */
export async function findVerifiedProvidersOverlapping(
  ctx: GenericEndpointContext,
  domains: readonly string[],
  options: { excludeOrgId?: string | null; excludeProviderId?: string | null } = {},
): Promise<VerifiedProviderRow[]> {
  if (domains.length === 0) return [];
  const rows = await listVerifiedProviders(ctx);
  return rows.filter((row) => {
    if (options.excludeProviderId && row.providerId === options.excludeProviderId) return false;
    if (options.excludeOrgId && row.organizationId === options.excludeOrgId) return false;
    const theirs = normalizeProviderDomains(row.domain);
    if (!theirs) return false;
    return domains.some((mine) => theirs.some((other) => domainsOverlap(mine, other)));
  });
}

/**
 * The IdP-defining values of a provider configuration — the URLs and
 * entity ids that decide *whose* keys and endpoints a sign-in through the
 * provider will trust. The `issuer` string alone binds nothing: upstream
 * verifies an OIDC id_token's `iss` against the stored `issuer` but fetches
 * the signing keys from the tenant-supplied `jwksEndpoint`, and a SAML
 * assertion is checked against the tenant-supplied `cert`/`entryPoint`/
 * `idpMetadata` — so a tenant could satisfy a string-only allow-list while
 * pointing every endpoint at an IdP of their own. The allow-list therefore
 * covers these too (`issuerAllowed`).
 *
 * OIDC: `discoveryEndpoint`, `authorizationEndpoint`, `tokenEndpoint`,
 * `jwksEndpoint`, `userInfoEndpoint`. SAML: `entryPoint`,
 * `idpMetadata.entityID`, every `idpMetadata.singleSignOnService[]` /
 * `singleLogoutService[]` `Location`, and — when the IdP is given as a
 * metadata XML document — the `EntityDescriptor`'s `entityID` and the
 * `SingleSignOnService`/`SingleLogoutService` locations inside it. Returns
 * `null` (fail closed) for a metadata document without an extractable
 * `entityID`. Non-string values are ignored (upstream's schema refuses them).
 */
export function collectIdpEndpoints(oidcConfig: unknown, samlConfig: unknown): string[] | null {
  const out = new Set<string>();
  const add = (value: unknown) => {
    if (typeof value === "string" && value.length > 0) out.add(value);
  };
  if (isRecord(oidcConfig)) {
    for (const key of OIDC_ENDPOINT_FIELDS) add(oidcConfig[key]);
  }
  if (isRecord(samlConfig)) {
    add(samlConfig.entryPoint);
    const idp = samlConfig.idpMetadata;
    if (isRecord(idp)) {
      add(idp.entityID);
      for (const key of ["singleSignOnService", "singleLogoutService"] as const) {
        const services = idp[key];
        if (Array.isArray(services)) {
          for (const service of services) if (isRecord(service)) add(service.Location);
        }
      }
      if (typeof idp.metadata === "string" && idp.metadata.length > 0) {
        const entity = SAML_METADATA_ENTITY_ID.exec(idp.metadata);
        const entityId = (entity?.[1] ?? entity?.[2])?.trim();
        if (!entityId) return null;
        out.add(entityId);
        for (const match of idp.metadata.matchAll(SAML_METADATA_SERVICE_LOCATION)) {
          add(match[1] ?? match[2]);
        }
      }
    }
  }
  return [...out];
}

const OIDC_ENDPOINT_FIELDS = [
  "discoveryEndpoint",
  "authorizationEndpoint",
  "tokenEndpoint",
  "jwksEndpoint",
  "userInfoEndpoint",
] as const;

// `<md:EntityDescriptor … entityID="…">` (any/no namespace prefix, either
// quote style, any attribute order); `<md:SingleSignOnService … Location="…">`.
const SAML_METADATA_ENTITY_ID =
  /<(?:[\w.-]+:)?EntityDescriptor\b[^>]*?\sentityID\s*=\s*(?:"([^"]*)"|'([^']*)')/;
const SAML_METADATA_SERVICE_LOCATION =
  /<(?:[\w.-]+:)?Single(?:SignOn|Logout)Service\b[^>]*?\sLocation\s*=\s*(?:"([^"]*)"|'([^']*)')/g;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The SAML trust root of a provider configuration. A SAML sign-in trusts
 * whoever holds the key behind the configured signing certificate — the
 * `entityID`/`entryPoint` strings only *name* an IdP, they do not bind it —
 * so under an allow-list the certificates are what must be pinned.
 */
export interface SamlTrustRoot {
  /** The entity ids the pins are looked up under: `idpMetadata.entityID` and/or the metadata document's `entityID` (as samlify reads it); the `issuer` when the configuration names neither. */
  entityIds: string[];
  /**
   * Normalised SHA-256 fingerprints (lowercase hex, no colons) of the DER
   * form of every certificate a SAML sign-in through this configuration
   * could be verified against — the **union** of (a) the signing
   * certificates samlify derives from it, built the way upstream builds the
   * IdP at the ACS (`samlifySigningCertificates`), and (b) every
   * certificate the configuration carries in a signing position: `cert`,
   * `idpMetadata.cert` (string or list) and each `X509Certificate` inside a
   * `KeyDescriptor` of `idpMetadata.metadata` whose `use` is `signing` or
   * unset. A `use="encryption"` descriptor is left out unless samlify
   * returns it as a signing certificate (it does not as of samlify 2.15). `null` — the caller fails
   * closed — when samlify cannot build the IdP or yields no signing
   * certificate, when any certificate cannot be parsed, or when a metadata
   * document has no `entityID`.
   */
  certFingerprints: string[] | null;
}

/** `AB:cd:…` / `abcd…` → `abcd…` (64 lowercase hex characters); `null` for anything that is not a SHA-256 fingerprint. */
export function normalizeFingerprint(value: string): string | null {
  const hex = value.replace(/[:\s]/g, "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}

/** SHA-256 fingerprint of a PEM certificate, or — as upstream accepts — a bare base64 body; `null` when it does not parse. */
function certificateFingerprint(material: string): string | null {
  const pem = material.includes("-----BEGIN")
    ? material
    : `-----BEGIN CERTIFICATE-----\n${material.replace(/\s+/g, "")}\n-----END CERTIFICATE-----`;
  try {
    return normalizeFingerprint(new X509Certificate(pem).fingerprint256);
  } catch {
    return null;
  }
}

// `<md:KeyDescriptor use="signing"> … </md:KeyDescriptor>` (any/no prefix;
// `use` optional) and the `<ds:X509Certificate>` bodies inside one.
const SAML_METADATA_KEY_DESCRIPTOR =
  /<(?:[\w.-]+:)?KeyDescriptor\b([^>]*)>([\s\S]*?)<\/(?:[\w.-]+:)?KeyDescriptor\s*>/g;
const SAML_METADATA_KEY_USE = /\suse\s*=\s*(?:"([^"]*)"|'([^']*)')/;
const SAML_METADATA_X509 =
  /<(?:[\w.-]+:)?X509Certificate\b[^>]*>([\s\S]*?)<\/(?:[\w.-]+:)?X509Certificate\s*>/g;

const samlify =
  typeof samlifyNamespace.IdentityProvider === "function"
    ? samlifyNamespace
    : (samlifyDefault ?? samlifyNamespace);

type SamlifyIdpSettings = Parameters<typeof samlify.IdentityProvider>[0];

/** Upstream's `normalizePem`: every line trimmed, one trailing newline; falsy values pass through. */
function normalizePem(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length === 0) return undefined;
  return `${value
    .split("\n")
    .map((line) => line.trim())
    .join("\n")
    .trim()}\n`;
}

/** Upstream's `resolveSigningCerts`: `idpMetadata.cert` wins over `cert`; a string becomes a one-entry list; `undefined` when neither is set. */
function resolveSigningCerts(samlConfig: Record<string, unknown>): unknown[] | undefined {
  const idp = isRecord(samlConfig.idpMetadata) ? samlConfig.idpMetadata : undefined;
  const cert = idp?.cert ?? samlConfig.cert;
  if (cert === undefined) return undefined;
  return Array.isArray(cert) ? cert : [cert];
}

/**
 * The signing certificates samlify would verify a SAML assertion against
 * for `samlConfig` — **computed through samlify itself**, from the same
 * `IdentityProvider(...)` inputs `@better-auth/sso`'s `createIdP` builds
 * at the ACS (its branch selection mirrored: the metadata document when
 * `idpMetadata.metadata` is present, else the manual configuration with
 * `idpMetadata.cert` taking precedence over `cert`), read back with
 * `entityMeta.getX509Certificate("signing")`. Returns the certificate
 * bodies as samlify holds them (bare base64) plus the entity id samlify
 * reads; `null` when samlify throws, when upstream's own precondition
 * (`idpMetadata.metadata` or `idpMetadata.entityID`) is missing, or when
 * samlify yields no signing certificate at all — a configuration whose
 * trust root cannot be determined is not one an allow-list can vouch for.
 *
 * Why through samlify: what samlify treats as "the signing certificate" is
 * samlify's call, not ours. Since samlify 2.15 (GHSA-w8r9-gp23-wcxp) only
 * certificates declared in the metadata are trusted and `KeyDescriptor use`
 * is honoured: `use="signing"` and use-less descriptors are signing
 * certificates, an `encryption` descriptor never is, and a document with no
 * signing certificate yields none (so this returns `null`). samlify <= 2.14
 * instead read a lone descriptor as one shared certificate whatever its
 * `use` said and paired several descriptors with `use` values positionally.
 * Re-deriving the rule with a parser of our own is how a certificate slips
 * in through a source the check did not consider — and the rule has already
 * changed once — so the pinned set is whatever samlify returns, unioned
 * with the literal sources (`collectSamlTrustRoot`).
 */
export function samlifySigningCertificates(
  samlConfig: unknown,
): { certificates: string[]; entityId: string | null } | null {
  if (!isRecord(samlConfig)) return null;
  const idp = isRecord(samlConfig.idpMetadata) ? samlConfig.idpMetadata : undefined;
  // Upstream `assertSAMLIdentityProviderAuthority`: without one of these
  // `createIdP` throws at the ACS, so there is no trust root to pin.
  const hasMetadata = typeof idp?.metadata === "string" && idp.metadata.length > 0;
  const hasEntityId = typeof idp?.entityID === "string" && idp.entityID.length > 0;
  if (!hasMetadata && !hasEntityId) return null;
  let settings: SamlifyIdpSettings;
  if (hasMetadata) {
    settings = {
      metadata: idp.metadata as string,
      privateKey: normalizePem(idp.privateKey),
      privateKeyPass: typeof idp.privateKeyPass === "string" ? idp.privateKeyPass : undefined,
      isAssertionEncrypted:
        typeof idp.isAssertionEncrypted === "boolean" ? idp.isAssertionEncrypted : undefined,
      encPrivateKey: normalizePem(idp.encPrivateKey),
      encPrivateKeyPass:
        typeof idp.encPrivateKeyPass === "string" ? idp.encPrivateKeyPass : undefined,
    };
  } else {
    const certs = resolveSigningCerts(samlConfig);
    // Upstream `normalizePemList`: a non-string entry is passed through as
    // is (samlify then embeds `String(entry)`); it is refused below when it
    // does not parse as a certificate.
    const signingCert = certs?.map((entry) => normalizePem(entry) ?? (entry as string));
    settings = {
      entityID: idp?.entityID as string,
      // Verbatim upstream (`||`, not a shape check): a value samlify cannot
      // read makes it throw here as it would at the ACS — fail closed.
      singleSignOnService: (idp?.singleSignOnService || [
        {
          Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
          Location: samlConfig.entryPoint as string,
        },
      ]) as SamlifyIdpSettings["singleSignOnService"],
      singleLogoutService: idp?.singleLogoutService as SamlifyIdpSettings["singleLogoutService"],
      signingCert,
      wantAuthnRequestsSigned: samlConfig.authnRequestsSigned === true,
      isAssertionEncrypted: idp?.isAssertionEncrypted === true,
      encPrivateKey: normalizePem(idp?.encPrivateKey),
      encPrivateKeyPass:
        typeof idp?.encPrivateKeyPass === "string" ? idp.encPrivateKeyPass : undefined,
    };
  }
  try {
    const meta = samlify.IdentityProvider(settings).entityMeta;
    const signing: unknown = meta.getX509Certificate("signing");
    const certificates: string[] = [];
    const collect = (value: unknown): boolean => {
      if (typeof value === "string") {
        if (value.trim().length === 0) return false;
        certificates.push(value);
        return true;
      }
      if (Array.isArray(value)) return value.every(collect); // nested: one descriptor, several certificates
      return false;
    };
    if (signing === null || signing === undefined || !collect(signing)) return null;
    if (certificates.length === 0) return null;
    const entityId: unknown = meta.getEntityID();
    return {
      certificates,
      entityId: typeof entityId === "string" && entityId.length > 0 ? entityId : null,
    };
  } catch {
    return null;
  }
}

/**
 * `SamlTrustRoot` of `samlConfig` (see the interface), or `null` when the
 * configuration is not a SAML one (an OIDC provider has no certificate to
 * pin). The fingerprints are the union of what samlify would verify
 * against (`samlifySigningCertificates`) and every certificate source the
 * configuration carries in a signing position — the inline `cert`,
 * `idpMetadata.cert` and the signing/use-less `KeyDescriptor`s of
 * `idpMetadata.metadata` — so a certificate cannot be slipped in through a
 * source the check did not look at, in either direction: one samlify
 * trusts but the literal reading skips, or one the literal reading sees but
 * samlify would pair differently.
 */
export function collectSamlTrustRoot(samlConfig: unknown, issuer: string): SamlTrustRoot | null {
  if (!isRecord(samlConfig)) return null;
  const entityIds = new Set<string>();
  const materials: string[] = [];
  let unreadable = false;
  const addCert = (value: unknown): void => {
    if (typeof value === "string") {
      if (value.trim().length > 0) materials.push(value);
      else unreadable = true;
    } else if (Array.isArray(value)) {
      for (const entry of value) addCert(entry);
    } else if (value !== undefined && value !== null) {
      unreadable = true;
    }
  };
  addCert(samlConfig.cert);
  const idp = samlConfig.idpMetadata;
  if (isRecord(idp)) {
    if (typeof idp.entityID === "string" && idp.entityID.length > 0) entityIds.add(idp.entityID);
    addCert(idp.cert);
    if (typeof idp.metadata === "string" && idp.metadata.length > 0) {
      const entity = SAML_METADATA_ENTITY_ID.exec(idp.metadata);
      const entityId = (entity?.[1] ?? entity?.[2])?.trim();
      if (entityId) entityIds.add(entityId);
      else unreadable = true;
      for (const descriptor of idp.metadata.matchAll(SAML_METADATA_KEY_DESCRIPTOR)) {
        const use = SAML_METADATA_KEY_USE.exec(descriptor[1] ?? "");
        // Literal reading: signing or use-less descriptors. An `encryption`
        // descriptor is not skipped for good — it joins the set below
        // whenever samlify returns it as a signing certificate.
        if ((use?.[1] ?? use?.[2])?.trim() === "encryption") continue;
        for (const cert of (descriptor[2] ?? "").matchAll(SAML_METADATA_X509)) {
          addCert(cert[1]);
        }
      }
    }
  }
  // (a) — what samlify would actually verify against. Nothing readable
  // there means no determinable trust root: fail closed.
  const viaSamlify = samlifySigningCertificates(samlConfig);
  if (!viaSamlify) unreadable = true;
  else {
    materials.push(...viaSamlify.certificates);
    if (viaSamlify.entityId) entityIds.add(viaSamlify.entityId);
  }
  if (entityIds.size === 0) entityIds.add(issuer);
  const fingerprints = new Set<string>();
  for (const material of materials) {
    const fingerprint = certificateFingerprint(material);
    if (!fingerprint) {
      unreadable = true;
      break;
    }
    fingerprints.add(fingerprint);
  }
  return {
    entityIds: [...entityIds],
    certFingerprints: unreadable || fingerprints.size === 0 ? null : [...fingerprints],
  };
}

/**
 * Array-form verdict on a SAML trust root: every entity id the
 * configuration names must have pins under `sso.samlCertificateFingerprints`
 * and every certificate it carries must be one of them. No pins at all, an
 * entity id without pins, or an unreadable trust root → `false`.
 */
export function samlTrustRootPinned(
  pins: Record<string, string[]> | undefined,
  saml: SamlTrustRoot,
): boolean {
  if (!pins || saml.certFingerprints === null || saml.certFingerprints.length === 0) return false;
  const pinned = new Set<string>();
  for (const entityId of saml.entityIds) {
    // Own properties only — `constructor`/`__proto__` as an entity id must
    // not resolve to `Object.prototype` members.
    if (!Object.hasOwn(pins, entityId)) return false;
    const entries = pins[entityId];
    if (!Array.isArray(entries) || entries.length === 0) return false;
    for (const entry of entries) {
      const fingerprint = typeof entry === "string" ? normalizeFingerprint(entry) : null;
      if (fingerprint) pinned.add(fingerprint);
    }
  }
  return saml.certFingerprints.every((fingerprint) => pinned.has(fingerprint));
}

/** `https://idp.example/path` → `https://idp.example`; `null` for a value with no origin (a URN, a bare name). */
function originOf(value: string): string | null {
  try {
    const origin = new URL(value).origin;
    return origin === "null" ? null : origin;
  } catch {
    return null;
  }
}

function entryMatches(entry: string | RegExp, value: string): boolean {
  return typeof entry === "string" ? entry === value : entry.test(value);
}

/**
 * An IdP-defining value passes an array allow-list when it *is* the (already
 * allowed) issuer, sits on the issuer's origin, or is itself — or its origin
 * is — an entry of the list. Operators whose IdP serves endpoints from
 * several origins (e.g. Google: `accounts.google.com` issues, `oauth2.
 * googleapis.com` exchanges) list those origins alongside the issuer.
 */
function endpointAllowed(
  allowed: ReadonlyArray<string | RegExp>,
  issuer: string,
  endpoint: string,
): boolean {
  if (endpoint === issuer) return true;
  const endpointOrigin = originOf(endpoint);
  const issuerOrigin = originOf(issuer);
  if (endpointOrigin && issuerOrigin && endpointOrigin === issuerOrigin) return true;
  return allowed.some(
    (entry) =>
      entryMatches(entry, endpoint) || (!!endpointOrigin && entryMatches(entry, endpointOrigin)),
  );
}

export interface IssuerCheckContext {
  organizationId: string | null;
  /** The IdP-defining values of the configuration being stored (`collectIdpEndpoints`); `null` when they could not be read (a metadata document without an `entityID`). */
  endpoints: string[] | null;
  /** The SAML trust root (`collectSamlTrustRoot`) — absent or `null` for an OIDC configuration. */
  saml?: SamlTrustRoot | null;
}

/**
 * Whether `issuer` **and the IdP it actually points at** pass
 * `sso.allowedIssuers` for a provider bound to `ctx.organizationId`: no
 * allow-list → anything (upstream behaviour); an array → the issuer must
 * match an entry (exact string or `RegExp`), every one of `ctx.endpoints`
 * must pass `endpointAllowed` and, for a SAML configuration, its trust root
 * must be pinned (`samlTrustRootPinned` — no pins means no SAML provider,
 * fail closed); a predicate → its verdict on `(issuer, { organizationId,
 * endpoints, samlCertFingerprints })` (`false` on a throw — fail closed).
 * Unreadable endpoints or an unreadable SAML trust root (`null`) fail every
 * configured list before any predicate is consulted.
 */
export async function issuerAllowed(
  opts: EnterpriseOptions | undefined,
  issuer: string,
  ctx: IssuerCheckContext,
): Promise<boolean> {
  const allowed = opts?.sso?.allowedIssuers;
  if (allowed === undefined) return true;
  const endpoints = ctx.endpoints;
  if (endpoints === null) return false;
  const saml = ctx.saml ?? null;
  if (saml && saml.certFingerprints === null) return false;
  const samlCertFingerprints = saml?.certFingerprints ?? [];
  if (typeof allowed === "function") {
    try {
      const verdict = await allowed(issuer, {
        organizationId: ctx.organizationId,
        endpoints,
        samlCertFingerprints,
      });
      return verdict === true;
    } catch {
      return false;
    }
  }
  if (!allowed.some((entry) => entryMatches(entry, issuer))) return false;
  if (!endpoints.every((endpoint) => endpointAllowed(allowed, issuer, endpoint))) return false;
  if (!saml) return true;
  return samlTrustRootPinned(opts?.sso?.samlCertificateFingerprints, saml);
}

function domainInvalidError(): APIError {
  return new APIError("BAD_REQUEST", {
    code: "SSO_DOMAIN_INVALID",
    message:
      "domain must be a comma-separated list of plain hostnames (e.g. acme.test, acme-two.test).",
  });
}

/**
 * Names only the **caller's own** submitted entries that collide. The other
 * organization's verified list is never echoed: a tenant who registers one
 * domain it happens to know must not learn every other domain the victim
 * org has verified (a cross-tenant disclosure oracle).
 */
export function domainTakenError(mine: readonly string[], taken: VerifiedProviderRow[]): APIError {
  const theirs = taken.flatMap((row) => normalizeProviderDomains(row.domain) ?? []);
  const colliding = mine.filter((domain) => theirs.some((other) => domainsOverlap(domain, other)));
  return new APIError("CONFLICT", {
    code: "SSO_DOMAIN_TAKEN",
    message: `Another organization has already verified a domain overlapping ${colliding.join(", ")}.`,
  });
}

export function issuerNotAllowedError(issuer: string): APIError {
  return policyRefusal(
    new APIError("FORBIDDEN", {
      code: "SSO_ISSUER_NOT_ALLOWED",
      message: `The issuer ${JSON.stringify(issuer)}, an identity-provider endpoint the configuration points at, or a SAML signing certificate it carries, is not on this deployment's SSO issuer allow-list.`,
    }),
  );
}

/** Whether any `sso.oidcClaims` option is on (they read OIDC claims, so a SAML provider cannot satisfy them). */
export function oidcClaimsEnabled(opts: EnterpriseOptions | undefined): boolean {
  const claims = opts?.sso?.oidcClaims;
  const hosted = claims?.requireHostedDomain;
  return (
    claims?.requireEmailVerified === true ||
    claims?.requirePkce === true ||
    hosted === true ||
    (Array.isArray(hosted) && hosted.length > 0)
  );
}

/** A SAML provider is refused (registration, update, sign-in) only when the host opted out of SAML (`sso.samlPolicy: false`) — `SSO_POLICY_UNSUPPORTED_PROTOCOL`. */
export function unsupportedProtocolError(): APIError {
  return policyRefusal(
    new APIError("FORBIDDEN", {
      code: "SSO_POLICY_UNSUPPORTED_PROTOCOL",
      message: "This deployment does not accept SAML providers (sso.samlPolicy is false).",
    }),
  );
}

/** The effective SAML pins: `sso.samlPolicy` as the host wrote it, defaulted strict whenever `sso.oidcClaims` is on, else `null` (the 1.2 behaviour). */
export interface SamlPolicy {
  requireSignedAssertions: boolean;
  requireCertificatePin: boolean;
  allowIdpInitiated: boolean;
}

/**
 * The per-protocol claims policy: `sso.oidcClaims` binds OIDC providers
 * only, `sso.samlPolicy` binds SAML ones. `false` (an explicit opt-out of
 * SAML) and "not configured and no `oidcClaims`" both return `null` — the
 * caller tells them apart with `samlOptedOut`. With `oidcClaims` on and no
 * `samlPolicy`, every pin is on, so turning an OIDC option on never loosens
 * what SAML had to pass (it used to be refused outright).
 */
export function effectiveSamlPolicy(opts: EnterpriseOptions | undefined): SamlPolicy | null {
  const configured = opts?.sso?.samlPolicy;
  if (configured === false) return null;
  if (configured === undefined && !oidcClaimsEnabled(opts)) return null;
  return {
    requireSignedAssertions: configured?.requireSignedAssertions !== false,
    requireCertificatePin: configured?.requireCertificatePin !== false,
    allowIdpInitiated: configured?.allowIdpInitiated === true,
  };
}

/** Whether the host opted out of SAML (`sso.samlPolicy: false`). */
export function samlOptedOut(opts: EnterpriseOptions | undefined): boolean {
  return opts?.sso?.samlPolicy === false;
}

export type SamlPolicyRefusal = "SSO_SAML_UNSIGNED_ASSERTIONS" | "SSO_SAML_CERT_NOT_PINNED";

const SP_WANTS_SIGNED = /WantAssertionsSigned\s*=\s*["']?(?:true|1)\b/i;

/**
 * The first `sso.samlPolicy` pin a stored or about-to-be-stored `samlConfig`
 * does not satisfy, or `null`. Signed assertions: `wantAssertionsSigned` must
 * be `true` and custom SP metadata (which upstream lets override it) must say
 * so too. Certificate pin: the configuration's whole trust root must be under
 * `sso.samlCertificateFingerprints` — with no `allowedIssuers` list too, which
 * is what makes it a per-provider pin and not only a deployment-wide one — or,
 * when `sso.allowedIssuers` is a predicate, that predicate must accept the
 * provider with its trust root's fingerprints (`samlTrustRootPinnedPerProvider`).
 */
export async function samlPolicyRefusal(
  opts: EnterpriseOptions | undefined,
  policy: SamlPolicy,
  samlConfig: unknown,
  issuer: string,
  organizationId: string | null = null,
): Promise<SamlPolicyRefusal | null> {
  if (!isRecord(samlConfig)) return "SSO_SAML_UNSIGNED_ASSERTIONS";
  if (policy.requireSignedAssertions) {
    const sp = isRecord(samlConfig.spMetadata) ? samlConfig.spMetadata.metadata : undefined;
    const spOk = typeof sp !== "string" || sp.length === 0 || SP_WANTS_SIGNED.test(sp);
    if (samlConfig.wantAssertionsSigned !== true || !spOk) return "SSO_SAML_UNSIGNED_ASSERTIONS";
  }
  if (policy.requireCertificatePin) {
    const root = collectSamlTrustRoot(samlConfig, issuer);
    if (!root) return "SSO_SAML_CERT_NOT_PINNED";
    const pinned =
      samlTrustRootPinned(opts?.sso?.samlCertificateFingerprints, root) ||
      (await samlTrustRootPinnedPerProvider(opts, issuer, samlConfig, root, organizationId));
    if (!pinned) return "SSO_SAML_CERT_NOT_PINNED";
  }
  return null;
}

/**
 * The per-provider pin behind `sso.samlPolicy.requireCertificatePin`: with
 * `sso.allowedIssuers` as a predicate, the predicate is the pin. It is called
 * exactly as `issuerAllowed` calls it — the issuer and `{ organizationId,
 * endpoints, samlCertFingerprints }` — and only a `true` verdict counts as
 * pinned. No predicate (absent or the array form, which pins through
 * `sso.samlCertificateFingerprints`), an unreadable trust root or endpoint
 * set, no readable certificate, or a throw → `false` (fail closed).
 */
export async function samlTrustRootPinnedPerProvider(
  opts: EnterpriseOptions | undefined,
  issuer: string,
  samlConfig: unknown,
  root: SamlTrustRoot,
  organizationId: string | null,
): Promise<boolean> {
  const predicate = opts?.sso?.allowedIssuers;
  if (typeof predicate !== "function") return false;
  if (root.certFingerprints === null || root.certFingerprints.length === 0) return false;
  const endpoints = collectIdpEndpoints(null, samlConfig);
  if (endpoints === null) return false;
  try {
    const verdict = await predicate(issuer, {
      organizationId,
      endpoints,
      samlCertFingerprints: root.certFingerprints,
    });
    return verdict === true;
  } catch {
    return false;
  }
}

/** A SAML configuration that does not meet `sso.samlPolicy` is refused at registration and update. */
export function samlPolicyError(refusal: SamlPolicyRefusal): APIError {
  return policyRefusal(
    new APIError("BAD_REQUEST", {
      code: refusal,
      message:
        refusal === "SSO_SAML_UNSIGNED_ASSERTIONS"
          ? "This deployment requires signed SAML assertions (sso.samlPolicy.requireSignedAssertions); set samlConfig.wantAssertionsSigned to true."
          : "This deployment requires the SAML signing certificate to be pinned (sso.samlPolicy.requireCertificatePin) under sso.samlCertificateFingerprints or by the sso.allowedIssuers predicate.",
    }),
  );
}

/** `sso.oidcClaims.requirePkce` refuses a provider configured without PKCE — `SSO_PKCE_REQUIRED`. */
export function pkceRequiredError(): APIError {
  return policyRefusal(
    new APIError("BAD_REQUEST", {
      code: "SSO_PKCE_REQUIRED",
      message: "This deployment requires PKCE (sso.oidcClaims.requirePkce); pkce cannot be false.",
    }),
  );
}

/** `sso.domainVerificationMode: "operator"` replaces the DNS endpoints with `verifySsoDomainOperator` (`./sso-domain-operator.ts`) — not a sign-in refusal. */
export function domainVerificationOperatorOnlyError(): APIError {
  return new APIError("FORBIDDEN", {
    code: "SSO_DOMAIN_VERIFICATION_OPERATOR_ONLY",
    message:
      "Domain verification on this deployment is done by the operator, not by a DNS check; ask your administrator to verify the domain.",
  });
}

type Body = Record<string, unknown>;
type HookResult = { context: { body: Body } } | undefined;

function stringField(body: Body, key: string): string | null {
  const value = body[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

interface GuardedProviderRow extends VerifiedProviderRow {
  issuer: string;
  userId: string | null;
  /** JSON as upstream stores it (a string), or `null`. */
  oidcConfig?: string | null;
  samlConfig?: string | null;
}

function parseStoredConfig(raw: unknown): Record<string, unknown> | null {
  if (isRecord(raw)) return raw; // an adapter that already decoded the JSON column
  if (typeof raw !== "string" || raw.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** The `ssoProvider` columns a stored row is re-judged on. */
export interface StoredProviderTrust {
  issuer: string;
  organizationId: string | null;
  oidcConfig?: unknown;
  samlConfig?: unknown;
}

/**
 * Whether an **already-stored** provider still passes `sso.allowedIssuers`
 * (issuer, endpoints and — for SAML — the certificate pins), judged on the
 * row exactly as `/sso/register`/`/sso/update-provider` would judge the same
 * configuration. Called at every SSO sign-in (`./policy/sso-jit.ts` before
 * a JIT user row is written, `./policy/enforcement.ts` before any session
 * is minted) so an operator who configures or tightens the allow-list after
 * a row was registered also refuses that row, instead of only rows written
 * afterwards. `true` when no allow-list is configured.
 */
export async function storedProviderAllowed(
  opts: EnterpriseOptions | undefined,
  provider: StoredProviderTrust,
): Promise<boolean> {
  if (opts?.sso?.allowedIssuers === undefined) return true;
  const oidcConfig = parseStoredConfig(provider.oidcConfig);
  const samlConfig = parseStoredConfig(provider.samlConfig);
  return issuerAllowed(opts, provider.issuer, {
    organizationId: provider.organizationId,
    endpoints: collectIdpEndpoints(oidcConfig, samlConfig),
    saml: collectSamlTrustRoot(samlConfig, provider.issuer),
  });
}

/** The configuration `/sso/update-provider` will store: upstream merges the body over the stored config (one level; `idpMetadata` one level deeper), so the allow-list judges the merged result. */
function mergedProviderConfig(
  provider: GuardedProviderRow,
  body: Body,
): { oidcConfig: unknown; samlConfig: unknown } {
  const storedOidc = parseStoredConfig(provider.oidcConfig);
  const storedSaml = parseStoredConfig(provider.samlConfig);
  const bodyOidc = isRecord(body.oidcConfig) ? body.oidcConfig : null;
  const bodySaml = isRecord(body.samlConfig) ? body.samlConfig : null;
  const oidcConfig = bodyOidc ? { ...(storedOidc ?? {}), ...bodyOidc } : storedOidc;
  let samlConfig: unknown = storedSaml;
  if (bodySaml) {
    const storedIdp = isRecord(storedSaml?.idpMetadata) ? storedSaml.idpMetadata : {};
    const bodyIdp = isRecord(bodySaml.idpMetadata) ? bodySaml.idpMetadata : null;
    samlConfig = {
      ...(storedSaml ?? {}),
      ...bodySaml,
      ...(bodyIdp ? { idpMetadata: { ...storedIdp, ...bodyIdp } } : {}),
    };
  }
  return { oidcConfig, samlConfig };
}

async function findProvider(
  ctx: GenericEndpointContext,
  providerId: string,
): Promise<GuardedProviderRow | null> {
  return ctx.context.adapter.findOne<GuardedProviderRow>({
    model: "ssoProvider",
    where: [{ field: "providerId", value: providerId }],
  });
}

/** Mirrors upstream `checkProviderAccess`: an owner/admin of the provider's org, or — for a legacy org-less row — its creator. */
async function callerMayMutate(
  ctx: GenericEndpointContext,
  provider: GuardedProviderRow,
  userId: string,
): Promise<boolean> {
  if (provider.organizationId) {
    const roles = await getMemberRoles(ctx, provider.organizationId, userId);
    return roles.includes("owner") || roles.includes("admin");
  }
  return provider.userId === userId;
}

async function guardRegister(
  ctx: GenericEndpointContext,
  body: Body,
  opts: EnterpriseOptions | undefined,
): Promise<HookResult> {
  // The 1.3 claim options (`sso.oidcClaims`, OIDC only) and the per-protocol
  // SAML pins (`sso.samlPolicy`): checked first, on the body as sent, before
  // anything is looked up. A provider without PKCE cannot satisfy
  // `requirePkce`.
  if (samlOptedOut(opts) && isRecord(body.samlConfig)) throw unsupportedProtocolError();
  const samlPolicy = effectiveSamlPolicy(opts);
  if (samlPolicy && isRecord(body.samlConfig)) {
    const refusal = await samlPolicyRefusal(
      opts,
      samlPolicy,
      body.samlConfig,
      stringField(body, "issuer") ?? "",
      isOrgId(body.organizationId) ? body.organizationId : null,
    );
    if (refusal) throw samlPolicyError(refusal);
  }
  if (opts?.sso?.oidcClaims?.requirePkce === true && isRecord(body.oidcConfig)) {
    if (body.oidcConfig.pkce === false) throw pkceRequiredError();
  }
  // `ORG_REQUIRED` is the entitlement gate's job and it runs first; a
  // missing org here (a hand-composed plugin list) simply means "no org's
  // own rows are excluded" — still fail-closed.
  const organizationId = isOrgId(body.organizationId) ? body.organizationId : null;
  const issuer = stringField(body, "issuer");
  if (issuer) {
    const endpoints = collectIdpEndpoints(body.oidcConfig, body.samlConfig);
    const saml = collectSamlTrustRoot(body.samlConfig, issuer);
    if (!(await issuerAllowed(opts, issuer, { organizationId, endpoints, saml }))) {
      throw issuerNotAllowedError(issuer);
    }
  }
  const domains = normalizeProviderDomains(stringField(body, "domain"));
  if (!domains) throw domainInvalidError();
  const taken = await findVerifiedProvidersOverlapping(ctx, domains, {
    excludeOrgId: organizationId,
  });
  if (taken.length > 0) throw domainTakenError(domains, taken);
  return { context: { body: { ...body, domain: domains.join(",") } } };
}

async function guardUpdate(
  ctx: GenericEndpointContext,
  body: Body,
  opts: EnterpriseOptions | undefined,
  userId: string,
): Promise<HookResult> {
  const providerId = stringField(body, "providerId");
  if (!providerId) return; // upstream's schema answers 400
  const provider = await findProvider(ctx, providerId);
  if (!provider) return; // upstream answers 404
  // A caller upstream would refuse (403) must not get to probe the domain
  // scan or the allow-list through this hook either.
  if (!(await callerMayMutate(ctx, provider, userId))) return;

  // The 1.3 claim options, on the provider as it will be after the update:
  // no SAML configuration for a host that opted out of SAML, the SAML pins on
  // the merged configuration, and `requirePkce` judged the way upstream merges
  // it (`updates.pkce ?? current.pkce ?? true`).
  if (samlOptedOut(opts) && isRecord(body.samlConfig)) throw unsupportedProtocolError();
  const samlPolicy = effectiveSamlPolicy(opts);
  if (samlPolicy && isRecord(body.samlConfig)) {
    const merged = mergedProviderConfig(provider, body);
    const refusal = await samlPolicyRefusal(
      opts,
      samlPolicy,
      merged.samlConfig,
      stringField(body, "issuer") ?? provider.issuer,
      provider.organizationId,
    );
    if (refusal) throw samlPolicyError(refusal);
  }
  if (opts?.sso?.oidcClaims?.requirePkce === true && isRecord(body.oidcConfig)) {
    const stored = parseStoredConfig(provider.oidcConfig);
    if ((body.oidcConfig.pkce ?? stored?.pkce ?? true) === false) throw pkceRequiredError();
  }

  // The allow-list judges the provider as it will be *after* the update: a
  // new issuer against the (stored or replaced) endpoints, and replaced
  // endpoints against the (stored or new) issuer — `oidcConfig`/`samlConfig`
  // alone, with the issuer untouched, is the endpoint-swap this exists for.
  // For SAML the merged configuration's certificates (a `cert`-only swap, an
  // `idpMetadata.cert` that would win over a pinned `cert`, a replaced
  // metadata document) are re-pinned the same way.
  const issuer = stringField(body, "issuer");
  const configSent = isRecord(body.oidcConfig) || isRecord(body.samlConfig);
  if ((issuer || configSent) && opts?.sso?.allowedIssuers !== undefined) {
    const effectiveIssuer = issuer ?? provider.issuer;
    const merged = mergedProviderConfig(provider, body);
    const endpoints = collectIdpEndpoints(merged.oidcConfig, merged.samlConfig);
    const allowed = await issuerAllowed(opts, effectiveIssuer, {
      organizationId: provider.organizationId,
      endpoints,
      saml: collectSamlTrustRoot(merged.samlConfig, effectiveIssuer),
    });
    if (!allowed) throw issuerNotAllowedError(effectiveIssuer);
  }
  const domain = stringField(body, "domain");
  // An unchanged domain (repeated verbatim) is not a domain change: upstream
  // keeps `domainVerified` only when the stored string is repeated exactly,
  // so it is passed through untouched rather than re-normalised.
  if (domain === null || domain === provider.domain) return;
  const domains = normalizeProviderDomains(domain);
  if (!domains) throw domainInvalidError();
  const taken = await findVerifiedProvidersOverlapping(ctx, domains, {
    excludeOrgId: provider.organizationId,
    excludeProviderId: provider.providerId,
  });
  if (taken.length > 0) throw domainTakenError(domains, taken);
  return { context: { body: { ...body, domain: domains.join(",") } } };
}

async function guardVerify(ctx: GenericEndpointContext, body: Body): Promise<HookResult> {
  const providerId = stringField(body, "providerId");
  if (!providerId) return;
  const provider = await findProvider(ctx, providerId);
  // Not found → upstream 404; already verified → upstream 409 DOMAIN_VERIFIED.
  if (!provider || provider.domainVerified) return;
  const domains = normalizeProviderDomains(provider.domain);
  if (!domains) throw domainInvalidError();
  const taken = await findVerifiedProvidersOverlapping(ctx, domains, {
    excludeOrgId: provider.organizationId,
    excludeProviderId: provider.providerId,
  });
  if (taken.length > 0) throw domainTakenError(domains, taken);
  return;
}

async function pinEmailSignIn(ctx: GenericEndpointContext, body: Body): Promise<HookResult> {
  if (stringField(body, "providerId")) return; // explicit provider: upstream's own lookup
  if (stringField(body, "organizationSlug")) return; // org-scoped lookup: upstream's own
  // Upstream resolves `body.domain || email.split("@")[1]`; the same domain
  // is handed to the shared matcher as an address so one lookup serves both
  // forms (`findOrgsByEmailDomain` only ever reads the domain part).
  const domain = stringField(body, "domain");
  const email = stringField(body, "email");
  const address = domain ? `probe@${domain}` : email;
  if (!address) return;
  const matches = await findOrgsByEmailDomain(ctx, address);
  const first = matches[0];
  if (!first) return; // no verified claim: upstream decides (404 or an unverified row's 401)
  const top = matches.filter((m) => m.matchedDomain.length === first.matchedDomain.length);
  const orgs = new Set(top.map((m) => m.orgId));
  if (orgs.size !== 1) {
    ctx.context.logger.warn(
      `enterprise-gate: ${orgs.size} organizations hold a verified SSO provider for the same domain (${first.matchedDomain}) — leaving the e-mail sign-in lookup to upstream; de-duplicate the legacy rows`,
    );
    return;
  }
  return { context: { body: { ...body, providerId: first.providerId } } };
}

/**
 * The `hooks.before` entry `./gate.ts` installs after its entitlement gate.
 * Anonymous calls to the three provider-mutating paths are let through
 * untouched (their `sessionMiddleware` answers 401 — the scan is never run
 * for a stranger); `/sign-in/sso` is public by design.
 */
export function buildSsoDomainGuardHook(opts?: EnterpriseOptions) {
  return {
    matcher: (ctx: { path?: string }) => !!ctx.path && SSO_DOMAIN_GUARD_PATHS.has(ctx.path),
    handler: createAuthMiddleware(async (ctx) => {
      const fullCtx = ctx as unknown as GenericEndpointContext;
      const body = (ctx.body && typeof ctx.body === "object" ? ctx.body : {}) as Body;
      if (ctx.path === "/sign-in/sso") return pinEmailSignIn(fullCtx, body);

      // `sso.domainVerificationMode: "operator"`: the two DNS endpoints are
      // closed to everyone, signed in or not; the operator function
      // (`./sso-domain-operator.ts`) is the only way to verify a domain. Thrown
      // here because this hook's result type cannot carry a response.
      if (
        (ctx.path === "/sso/request-domain-verification" || ctx.path === "/sso/verify-domain") &&
        opts?.sso?.domainVerificationMode === "operator"
      ) {
        throw domainVerificationOperatorOnlyError();
      }
      if (ctx.path === "/sso/request-domain-verification") return;

      const session = await getSessionFromCtx(fullCtx);
      if (!session) return;
      if (ctx.path === "/sso/register") return guardRegister(fullCtx, body, opts);
      if (ctx.path === "/sso/update-provider") {
        return guardUpdate(fullCtx, body, opts, session.user.id);
      }
      if (ctx.path === "/sso/verify-domain") return guardVerify(fullCtx, body);
      return;
    }),
  };
}
