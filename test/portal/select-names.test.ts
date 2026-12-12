// Alpha Bros enterprise layer — every portal `<select>` has an accessible name.
//
// axe `select-name` (WCAG 2.2 AA) failed on `/settings/security` because the
// role / action / expiry pickers had no label, aria-label or aria-labelledby.
// Each element is mounted for real and every `<select>` in its shadow DOM must
// resolve a non-empty name (a wrapping <label>, `aria-label`, or
// `aria-labelledby`), in English and in a translated locale.

import { afterEach, describe, expect, it, vi } from "vitest";
import "../../src/portal/index";
import type { AbElement } from "../../src/portal/base";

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
  if (url.includes("/enterprise/members"))
    return jsonResponse({
      members: [
        { id: "m1", userId: "u1", email: "a@acme.com", name: "A", role: "member", teams: [] },
      ],
      invitations: [],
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
      nextCursor: null,
    });
  if (url.includes("/api-key/list")) return jsonResponse({ apiKeys: [], total: 0 });
  return jsonResponse({});
}

/** The accessible name of `el`: aria-label, aria-labelledby target text, or a wrapping <label>'s text. */
function accessibleName(el: Element): string {
  const label = el.getAttribute("aria-label")?.trim();
  if (label) return label;
  const root = el.getRootNode() as ShadowRoot;
  const ids = el.getAttribute("aria-labelledby")?.split(/\s+/).filter(Boolean) ?? [];
  const referenced = ids
    .map((id) => root.getElementById(id)?.textContent?.trim() ?? "")
    .filter(Boolean)
    .join(" ");
  if (referenced) return referenced;
  const wrapping = el.closest("label");
  if (wrapping) {
    const clone = wrapping.cloneNode(true) as HTMLElement;
    clone.querySelectorAll("select").forEach((s) => s.remove());
    return clone.textContent?.trim() ?? "";
  }
  return "";
}

const ELEMENTS: { tag: string; selects: number }[] = [
  { tag: "ab-members", selects: 2 },
  { tag: "ab-security-policy", selects: 3 },
  { tag: "ab-audit-log", selects: 1 },
  { tag: "ab-api-keys", selects: 1 },
];

afterEach(() => {
  document.body.innerHTML = "";
  vi.unstubAllGlobals();
});

describe.each(["en", "fr"] as const)("portal <select> accessible names (%s)", (locale) => {
  it.each(ELEMENTS)("$tag names all $selects of its selects", async ({ tag, selects }) => {
    vi.stubGlobal(
      "fetch",
      vi.fn<typeof fetch>(async (input) => route(input)),
    );
    const el = document.createElement(tag) as AbElement & { orgId: string };
    el.orgId = "org_1";
    el.locale = locale;
    document.body.appendChild(el);
    await vi.waitFor(() => expect(el.shadowRoot!.querySelectorAll("select").length).toBe(selects));

    const names = [...el.shadowRoot!.querySelectorAll("select")].map(accessibleName);
    expect(
      names.every((n) => n.length > 0),
      `${tag} ${locale}: ${JSON.stringify(names)}`,
    ).toBe(true);
  });
});
