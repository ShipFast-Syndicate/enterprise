// Alpha Bros enterprise layer — `<ab-audit-log>` (Task 12).
//
// `GET /enterprise/audit/list` (filtered, cursor-paginated — `../server/
// audit/plugin.ts`), a plain `<a download>` to `GET /enterprise/audit/
// export` carrying the same filters (a CSV download, not a `fetch` —
// letting the browser's own navigation carry the session cookie and honor
// the server's `content-disposition` filename), and `GET /enterprise/audit/
// verify` for the hash-chain integrity badge.

import { html, css, type TemplateResult } from "lit";
import { AbElement } from "./base";

interface AuditEvent {
  id: string;
  seq: number;
  createdAt: string;
  actorType: string;
  actorId: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
}

interface ListResponse {
  items: AuditEvent[];
  nextCursor: string | null;
}

interface VerifyResponse {
  ok: boolean;
  brokenAtSeq?: number;
  /** Whether the newest row is an HMAC link (`audit.chainKey`); present when `ok`. */
  keyed?: boolean;
}

interface Filters {
  action: string;
  actorId: string;
  from: string;
  to: string;
}

const EMPTY_FILTERS: Filters = { action: "", actorId: "", from: "", to: "" };

function toEpochMs(dateValue: string): string | undefined {
  if (!dateValue) return undefined;
  const ms = Date.parse(dateValue);
  return Number.isNaN(ms) ? undefined : String(ms);
}

export class AbAuditLog extends AbElement {
  static properties = {
    ...AbElement.properties,
    items: { state: true },
    nextCursor: { state: true },
    loading: { state: true },
    loadingMore: { state: true },
    loadError: { state: true },
    submitError: { state: true },
    filters: { state: true },
    verifyResult: { state: true },
    verifying: { state: true },
  };

  declare items: AuditEvent[];
  declare nextCursor: string | null;
  declare loading: boolean;
  declare loadingMore: boolean;
  /** Fatal load error (the initial load, or a filter re-submit) — replaces the whole view (`./base.ts`'s `renderError`). */
  declare loadError: unknown;
  /** Inline error ("Load more" pagination, or "Verify chain") — rendered above the toolbar; the already-loaded rows are left untouched. */
  declare submitError: unknown;
  declare filters: Filters;
  declare verifyResult: VerifyResponse | null;
  declare verifying: boolean;

  static styles = [
    AbElement.baseStyles,
    AbElement.tableStyles,
    css`
      form {
        display: flex;
        flex-wrap: wrap;
        gap: var(--ab-space-2);
        margin-bottom: var(--ab-space-3);
      }
      .ab-toolbar {
        display: flex;
        gap: var(--ab-space-2);
        align-items: center;
        margin-top: var(--ab-space-3);
      }
      .ab-badge-ok {
        color: var(--ab-color-success);
      }
      .ab-badge-broken {
        color: var(--ab-color-danger);
      }
      a[download] {
        color: var(--ab-color-primary);
      }
    `,
  ];

  constructor() {
    super();
    this.items = [];
    this.nextCursor = null;
    this.loading = true;
    this.loadingMore = false;
    this.loadError = undefined;
    this.submitError = undefined;
    this.filters = { ...EMPTY_FILTERS };
    this.verifyResult = null;
    this.verifying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.load(true);
  }

  private queryFromFilters(): Record<string, string | undefined> {
    return {
      orgId: this.orgId,
      action: this.filters.action || undefined,
      actorId: this.filters.actorId || undefined,
      from: toEpochMs(this.filters.from),
      to: toEpochMs(this.filters.to),
    };
  }

  private async load(reset: boolean): Promise<void> {
    // Cleared unconditionally on every call, not just the branch that can
    // set it (`else` below) — a stale `submitError` from an earlier failed
    // "Load more"/"Verify chain" must not linger over freshly loaded data
    // once a *reset* load (initial load or a filter re-submit) succeeds.
    this.submitError = undefined;
    if (reset) {
      this.loading = true;
      this.loadError = undefined;
    } else {
      this.loadingMore = true;
    }
    try {
      const query = this.queryFromFilters();
      if (!reset && this.nextCursor) query.cursor = this.nextCursor;
      const data = await this.api.get<ListResponse>("/enterprise/audit/list", query);
      this.items = reset ? (data.items ?? []) : [...this.items, ...(data.items ?? [])];
      this.nextCursor = data.nextCursor ?? null;
    } catch (e) {
      // A "Load more" failure (reset === false) must not discard the rows
      // already on screen — inline `submitError` only; the initial/filtered
      // load (reset === true) has nothing meaningful to show yet, so it's
      // the one case that still replaces the whole view.
      if (reset) this.loadError = e;
      else this.submitError = e;
    } finally {
      this.loading = false;
      this.loadingMore = false;
    }
  }

  private handleFilterSubmit(e: SubmitEvent): void {
    e.preventDefault();
    const form = e.currentTarget as HTMLFormElement;
    const data = new FormData(form);
    this.filters = {
      action: String(data.get("action") ?? ""),
      actorId: String(data.get("actorId") ?? "").trim(),
      from: String(data.get("from") ?? ""),
      to: String(data.get("to") ?? ""),
    };
    void this.load(true);
  }

  private async handleVerify(): Promise<void> {
    this.verifying = true;
    this.submitError = undefined;
    try {
      this.verifyResult = await this.api.get<VerifyResponse>("/enterprise/audit/verify", {
        orgId: this.orgId,
      });
    } catch (e) {
      this.submitError = e;
    } finally {
      this.verifying = false;
    }
  }

  private get exportHref(): string {
    const query = this.queryFromFilters();
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) params.set(key, value);
    }
    return `${this.basePath}/enterprise/audit/export?${params.toString()}`;
  }

  private get knownActions(): string[] {
    return [...new Set(this.items.map((i) => i.action))].sort();
  }

  override render(): TemplateResult {
    if (this.loadError) return this.renderError(this.loadError);
    if (this.loading) return this.renderLoading();

    return html`
      ${this.submitError ? this.renderError(this.submitError) : ""}
      <form @submit=${(e: SubmitEvent) => this.handleFilterSubmit(e)}>
        <select name="action" aria-label=${this.t("audit.col.action")}>
          <option value="">${this.t("audit.allActions")}</option>
          ${this.knownActions.map(
            (a) => html`<option value=${a} ?selected=${a === this.filters.action}>${a}</option>`,
          )}
        </select>
        <input
          name="actorId"
          placeholder=${this.t("audit.actorId")}
          aria-label=${this.t("audit.actorId")}
          .value=${this.filters.actorId}
        />
        <input
          name="from"
          type="date"
          aria-label=${this.t("audit.from")}
          .value=${this.filters.from}
        />
        <input name="to" type="date" aria-label=${this.t("audit.to")} .value=${this.filters.to} />
        <button type="submit">${this.t("audit.filter")}</button>
      </form>

      <table>
        <thead>
          <tr>
            <th>${this.t("audit.col.time")}</th>
            <th>${this.t("audit.col.actor")}</th>
            <th>${this.t("audit.col.action")}</th>
            <th>${this.t("audit.col.target")}</th>
          </tr>
        </thead>
        <tbody>
          ${this.items.map(
            (i) => html`
              <tr>
                <td>${i.createdAt}</td>
                <td>${i.actorId ?? i.actorType}</td>
                <td>${i.action}</td>
                <td>${i.targetType}${i.targetId ? `:${i.targetId}` : ""}</td>
              </tr>
            `,
          )}
        </tbody>
      </table>
      ${this.items.length === 0 ? html`<p class="ab-muted">${this.t("audit.noEvents")}</p>` : ""}

      <div class="ab-toolbar">
        ${
          this.nextCursor
            ? html`
                <button
                  type="button"
                  ?disabled=${this.loadingMore}
                  @click=${() => void this.load(false)}
                >
                  ${this.t("audit.loadMore")}
                </button>
              `
            : ""
        }
        <a href=${this.exportHref} download>${this.t("audit.export")}</a>
        <button type="button" ?disabled=${this.verifying} @click=${() => void this.handleVerify()}>
          ${this.t("audit.verify")}
        </button>
        ${
          this.verifyResult
            ? this.verifyResult.ok
              ? html`<span class="ab-badge-ok">${this.t("audit.intact")}</span>`
              : html`<span class="ab-badge-broken"
                  >${this.t("audit.brokenAt", { seq: this.verifyResult.brokenAtSeq ?? "" })}</span
                >`
            : ""
        }
      </div>
    `;
  }
}
