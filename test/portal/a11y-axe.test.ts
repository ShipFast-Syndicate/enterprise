// Alpha Bros enterprise layer — automated WCAG 2.2 AA checks over every portal component
// (FEAT-enterprise-0016).
//
// Each `<ab-*>` element is mounted for real (happy-dom), in every state it can render a
// control in, in English and in a translated locale, and axe-core runs over the document
// (it pierces the open shadow roots). The run is restricted to the WCAG 2.0/2.1/2.2 A and AA
// rule tags, so a best-practice-only finding cannot fail it and a conformance finding cannot
// hide. `color-contrast` needs a layout engine and real computed colours, which happy-dom
// does not have: it is the one rule turned off, and the palette is the consumer's own
// (`--ab-*` tokens), so contrast is theirs to verify against their theme.
//
// Beyond axe, the keyboard checks pin what axe cannot see in a DOM without layout:
// no positive tabindex (focus order is document order), every control reachable except
// the inactive roving tabs, a visible `:focus-visible` style in the shared base styles and
// no `outline: none` anywhere in the portal sources.

import axe from "axe-core";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import "../../src/portal/index";
import type { AbElement } from "../../src/portal/base";

const PORTAL_DIR = join(dirname(fileURLToPath(import.meta.url)), "../../src/portal");

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

const POLICY = {
  orgId: "org_1",
  require2fa: false,
  ssoEnforced: false,
  breakGlassUserId: null,
  sessionMaxAgeS: null,
  allowedMethods: ["sso", "password"],
  groupRoleMap: { engineering: "admin" },
};

function route(input: RequestInfo | URL): Response {
  const url = String(input);
  if (url.includes("/enterprise/features"))
    return jsonResponse({
      features: ["sso", "scim", "audit", "security-policy", "api-keys", "members"],
    });
  if (url.includes("/enterprise/members"))
    return jsonResponse({
      members: [
        { id: "m1", userId: "u1", email: "a@acme.com", name: "A", role: "member", teams: ["x"] },
      ],
      invitations: [{ id: "i1", email: "b@acme.com", role: "member", status: "pending" }],
    });
  if (url.includes("/enterprise/policy")) return jsonResponse(POLICY);
  if (url.includes("/enterprise/audit/list"))
    return jsonResponse({
      items: [
        {
          id: "e1",
          seq: 1,
          createdAt: "2026-01-01T00:00:00.000Z",
          actorType: "user",
          actorId: "u1",
          action: "member.invited",
          targetType: "member",
          targetId: "m1",
        },
      ],
      nextCursor: "next",
    });
  if (url.includes("/enterprise/scim/tokens"))
    return jsonResponse({
      tokens: [
        { providerId: "okta", createdAt: "2026-01-01T00:00:00.000Z", lastUsedAt: null },
        {
          providerId: "azure",
          createdAt: "2026-01-02T00:00:00.000Z",
          lastUsedAt: null,
          status: "decommissioning",
        },
      ],
    });
  if (url.includes("/api-key/list"))
    return jsonResponse({
      apiKeys: [{ id: "k1", name: "ci", start: "ab_1", createdAt: "2026-01-01T00:00:00.000Z" }],
      total: 1,
    });
  if (url.includes("/enterprise/sso/providers")) return jsonResponse({ providers: [] });
  return jsonResponse({});
}

type Mounted = AbElement & Record<string, unknown>;

async function mount(tag: string, locale: string): Promise<Mounted> {
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (input) => route(input)),
  );
  const el = document.createElement(tag) as Mounted;
  el.orgId = "org_1";
  el.locale = locale;
  document.body.appendChild(el);
  // Loaded = past the loading paragraph and the first fetch has settled.
  await vi.waitFor(() => {
    expect(el.shadowRoot!.querySelector(".ab-loading")).toBeNull();
    expect(el.shadowRoot!.children.length).toBeGreaterThan(0);
  });
  await el.updateComplete;
  return el;
}

const PROVIDER = {
  providerId: "acme",
  domain: "acme.com",
  domainVerified: false,
  verificationRecord: { name: "_ab.acme.com", value: "token" },
};

interface Case {
  name: string;
  tag: string;
  /** Moves the mounted element into the state under test. */
  setup?: (el: Mounted) => Promise<void>;
}

const wizard =
  (patch: Record<string, unknown>) =>
  async (el: Mounted): Promise<void> => {
    Object.assign(el, patch);
    await el.updateComplete;
  };

const CASES: Case[] = [
  { name: "security settings shell", tag: "ab-security-settings" },
  { name: "members", tag: "ab-members" },
  { name: "sso wizard: choose (oidc)", tag: "ab-sso-wizard" },
  { name: "sso wizard: choose (saml)", tag: "ab-sso-wizard", setup: wizard({ ssoType: "saml" }) },
  {
    name: "sso wizard: verify domain",
    tag: "ab-sso-wizard",
    setup: wizard({ step: "verify-domain", provider: PROVIDER }),
  },
  {
    name: "sso wizard: test login",
    tag: "ab-sso-wizard",
    setup: wizard({
      step: "test-login",
      provider: { ...PROVIDER, domainVerified: true },
      testLoginError: new Error("not yet"),
    }),
  },
  {
    name: "sso wizard: enforce",
    tag: "ab-sso-wizard",
    setup: wizard({
      step: "enforce",
      provider: { ...PROVIDER, domainVerified: true, testLoginPassedAt: "2026-01-01" },
    }),
  },
  { name: "sso wizard: done", tag: "ab-sso-wizard", setup: wizard({ step: "done" }) },
  { name: "scim tokens", tag: "ab-scim-tokens" },
  {
    name: "scim tokens: shown-once secret",
    tag: "ab-scim-tokens",
    setup: wizard({ newToken: { scimToken: "tok", baseUrl: "https://x/scim" } }),
  },
  { name: "security policy", tag: "ab-security-policy" },
  { name: "api keys", tag: "ab-api-keys" },
  {
    name: "api keys: shown-once secret",
    tag: "ab-api-keys",
    setup: wizard({ newKey: { key: "ab_secret", name: "ci" } }),
  },
  { name: "audit log", tag: "ab-audit-log" },
  {
    name: "audit log: verification result",
    tag: "ab-audit-log",
    setup: wizard({ verifyResult: { ok: false, brokenAtSeq: 3 } }),
  },
];

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function runAxe(): Promise<axe.Result[]> {
  const results = await axe.run(document.body, {
    runOnly: { type: "tag", values: WCAG_TAGS },
    rules: { "color-contrast": { enabled: false } },
  });
  return results.violations;
}

function describeViolations(violations: axe.Result[]): string {
  return violations
    .map(
      (v) =>
        `${v.id} (${v.impact}): ${v.help}\n` +
        v.nodes.map((n) => `  - ${n.html.slice(0, 160)}`).join("\n"),
    )
    .join("\n");
}

afterEach(() => {
  document.body.innerHTML = "";
  vi.unstubAllGlobals();
});

describe.each(["en", "fr"] as const)("portal WCAG 2.2 AA (axe) (%s)", (locale) => {
  it.each(CASES)("$name has no violations", async ({ tag, setup }) => {
    const el = await mount(tag, locale);
    await setup?.(el);
    const violations = await runAxe();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

/** Every focusable element in `root`, in document order, crossing open shadow roots. */
function focusables(root: ParentNode): Element[] {
  const out: Element[] = [];
  const selector = "a[href],button,input:not([type=hidden]),select,textarea,[tabindex],summary";
  for (const el of root.querySelectorAll("*")) {
    if (el.matches(selector)) out.push(el);
    if (el.shadowRoot) out.push(...focusables(el.shadowRoot));
  }
  return out;
}

/** The accessible name of a control, without the placeholder fallback: aria-label, aria-labelledby, a <label>, or its own text. */
function nameOf(el: Element): string {
  const own = el.getAttribute("aria-label")?.trim();
  if (own) return own;
  const root = el.getRootNode() as ShadowRoot;
  const ref = (el.getAttribute("aria-labelledby") ?? "")
    .split(/\s+/)
    .map((id) => root.getElementById(id)?.textContent?.trim() ?? "")
    .join(" ")
    .trim();
  if (ref) return ref;
  const wrapping = el.closest("label");
  const text = (wrapping ?? el).cloneNode(true) as HTMLElement;
  text.querySelectorAll("input,select,textarea").forEach((c) => c.remove());
  const fromText = text.textContent?.trim() ?? "";
  return el.matches("input,select,textarea") && !wrapping ? "" : fromText;
}

describe("portal accessible names", () => {
  it.each(CASES)(
    "$name: every select, input, textarea and button has a real name (not a placeholder)",
    async ({ tag, setup }) => {
      const el = await mount(tag, "en");
      await setup?.(el);
      const controls = [
        ...el.shadowRoot!.querySelectorAll("select,input:not([type=hidden]),textarea,button"),
      ];
      for (const c of controls) {
        expect(nameOf(c), `unnamed control: ${c.outerHTML.slice(0, 120)}`).not.toBe("");
      }
    },
  );

  it.each(["ab-members", "ab-scim-tokens", "ab-api-keys", "ab-security-policy"])(
    "%s: a button repeated per row says which row it acts on",
    async (tag) => {
      const el = await mount(tag, "en");
      const rowButtons = [...el.shadowRoot!.querySelectorAll("tbody button")];
      expect(rowButtons.length).toBeGreaterThan(0);
      for (const b of rowButtons) {
        const id = b.getAttribute("aria-describedby");
        expect(id, b.outerHTML.slice(0, 120)).toBeTruthy();
        expect(el.shadowRoot!.getElementById(id!)?.textContent?.trim()).toBeTruthy();
      }
    },
  );
});

describe("portal keyboard focus order", () => {
  it.each(CASES)(
    "$name: focus order is document order, nothing is skipped",
    async ({ tag, setup }) => {
      const el = await mount(tag, "en");
      await setup?.(el);
      for (const f of focusables(document.body)) {
        const tabindex = f.getAttribute("tabindex");
        expect(
          Number(tabindex ?? 0),
          `positive tabindex on ${f.outerHTML.slice(0, 120)}`,
        ).toBeLessThanOrEqual(0);
        // A tabindex of -1 takes a control out of the Tab sequence: only the roving, unselected
        // tabs of the shell may do it, and only while they are reachable by arrow keys.
        if (tabindex === "-1") {
          expect(f.getAttribute("role"), f.outerHTML.slice(0, 120)).toBe("tab");
          expect(f.getAttribute("aria-selected")).toBe("false");
        }
      }
    },
  );

  it("shell: exactly one tab is in the Tab sequence, the others are reached with the arrow keys", async () => {
    const el = await mount("ab-security-settings", "en");
    const tabs = [...el.shadowRoot!.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    expect(tabs.length).toBeGreaterThan(1);
    expect(tabs.filter((t) => t.tabIndex === 0)).toHaveLength(1);
    const first = tabs.find((t) => t.tabIndex === 0)!;
    first.focus();
    first.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    await el.updateComplete;
    await vi.waitFor(() => expect(el.shadowRoot!.activeElement).not.toBe(first));
    expect(el.shadowRoot!.activeElement?.getAttribute("role")).toBe("tab");
  });

  describe("sso wizard: submitting the choose form keeps focus inside the wizard", () => {
    /** Mounts the wizard with `/enterprise/sso/register` held open until the returned function settles it. */
    async function mountHeldRegister(): Promise<{
      el: Mounted;
      settle: (ok: boolean) => void;
    }> {
      const el = await mount("ab-sso-wizard", "en");
      let settle!: (ok: boolean) => void;
      const held = new Promise<boolean>((resolve) => {
        settle = resolve;
      });
      vi.stubGlobal(
        "fetch",
        vi.fn<typeof fetch>(async (input) => {
          if (String(input).includes("/enterprise/sso/register")) {
            return (await held) ? jsonResponse({}) : new Response("{}", { status: 500 });
          }
          if (String(input).includes("/enterprise/sso/providers")) {
            return jsonResponse({ providers: [PROVIDER] });
          }
          return route(input);
        }),
      );
      const root = el.shadowRoot!;
      for (const name of ["providerId", "issuer", "domain", "clientId", "clientSecret"]) {
        root.querySelector<HTMLInputElement>(`input[name="${name}"]`)!.value = "x";
      }
      const submit = root.querySelector<HTMLButtonElement>('button[type="submit"]')!;
      submit.focus();
      expect(root.activeElement).toBe(submit);
      root
        .querySelector("form")!
        .dispatchEvent(new SubmitEvent("submit", { bubbles: true, cancelable: true }));
      // The register step renders only the loading paragraph: no control to focus yet.
      await vi.waitFor(() => expect(root.querySelector(".ab-loading")).not.toBeNull());
      await el.updateComplete;
      return { el, settle };
    }

    it("register succeeds: focus lands on a control of the verify-domain step, not <body>", async () => {
      const { el, settle } = await mountHeldRegister();
      settle(true);
      await vi.waitFor(() => expect(el.shadowRoot!.querySelector("button")).not.toBeNull());
      await el.updateComplete;
      expect(el.step).toBe("verify-domain");
      expect(el.shadowRoot!.activeElement).not.toBeNull();
    });

    it("register fails: focus returns to a control of the choose step, not <body>", async () => {
      const { el, settle } = await mountHeldRegister();
      settle(false);
      await vi.waitFor(() => expect(el.step).toBe("choose"));
      await el.updateComplete;
      expect(el.shadowRoot!.activeElement).not.toBeNull();
    });
  });

  it("sso wizard: a step change nobody interacted with never moves focus", async () => {
    const el = await mount("ab-sso-wizard", "en");
    expect(el.shadowRoot!.activeElement).toBeNull();
    Object.assign(el, { step: "verify-domain", provider: PROVIDER });
    await el.updateComplete;
    expect(el.shadowRoot!.activeElement).toBeNull();
  });
});

describe("portal visible focus", () => {
  const sources = readdirSync(PORTAL_DIR)
    .filter((n) => n.endsWith(".ts"))
    .map((n) => [n, readFileSync(join(PORTAL_DIR, n), "utf8")] as const);

  it("the shared base styles draw a :focus-visible outline", () => {
    const base = sources.find(([n]) => n === "base.ts")![1];
    expect(base).toMatch(/:focus-visible\s*{[^}]*outline:/);
  });

  it.each(sources)("%s never removes the focus indicator", (_name, src) => {
    expect(src).not.toMatch(/outline\s*:\s*(none|0)\b/);
  });
});
