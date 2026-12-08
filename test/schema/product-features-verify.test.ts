// `verifyDatabase` expects the product feature tables only on opt-in.

import { PGlite } from "@electric-sql/pglite";
import { createClient } from "@libsql/client";
import { afterEach, describe, expect, it } from "vitest";
import {
  EXPECTED_PRODUCT_FEATURE_TABLES,
  EXPECTED_TABLES,
  applyMigration,
  applyMigrationPg,
  verifyDatabase,
} from "../../src/schema";
import { baseAuthOptions, runMigrations } from "../helpers/auth";

const THREE_MISSING = [
  { table: "feature_workspace_setting" },
  { table: "feature_profile_setting" },
  { table: "feature_user_override" },
];

describe("verifyDatabase with productFeatures (SQLite)", () => {
  async function migrated() {
    const client = createClient({ url: ":memory:" });
    await runMigrations({ options: baseAuthOptions() }, client);
    await applyMigration(client);
    return client;
  }

  it("the default contract is unchanged (Review Focus 5)", async () => {
    expect(await verifyDatabase(await migrated())).toEqual({ ok: true, missing: [] });
    expect(Object.keys(EXPECTED_PRODUCT_FEATURE_TABLES)).toEqual([
      "feature_workspace_setting",
      "feature_profile_setting",
      "feature_user_override",
    ]);
    expect(Object.keys(EXPECTED_TABLES).filter((t) => t.startsWith("feature_"))).toEqual([]);
  });

  it("{ productFeatures: true } reports the three tables until they are applied", async () => {
    const client = await migrated();
    expect(await verifyDatabase(client, { productFeatures: true })).toEqual({
      ok: false,
      missing: THREE_MISSING,
    });
    // The entitlements opt-in alone never asks for the feature tables.
    await applyMigration(client, { entitlements: true });
    expect(await verifyDatabase(client, { entitlements: true })).toEqual({
      ok: true,
      missing: [],
    });
    await applyMigration(client, { productFeatures: true });
    expect(await verifyDatabase(client, { productFeatures: true })).toEqual({
      ok: true,
      missing: [],
    });
  });

  it("entitlements alone still reports only org_entitlement", async () => {
    const client = await migrated();
    expect((await verifyDatabase(client, { entitlements: true })).missing).toEqual([
      { table: "org_entitlement" },
    ]);
  });

  it("a dropped column is reported", async () => {
    const client = await migrated();
    await applyMigration(client, { productFeatures: true });
    await client.execute("ALTER TABLE feature_user_override DROP COLUMN updated_by_user_id");
    expect((await verifyDatabase(client, { productFeatures: true })).missing).toEqual([
      { table: "feature_user_override", column: "updated_by_user_id" },
    ]);
  });
});

describe("verifyDatabase with productFeatures (Postgres)", () => {
  let db: PGlite | undefined;
  afterEach(async () => {
    await db?.close();
  });

  async function pgWithBetterAuthTables(): Promise<PGlite> {
    db = new PGlite();
    for (const [table, columns] of Object.entries(EXPECTED_TABLES)) {
      if (["audit_event", "org_policy", "enterprise_scim_member"].includes(table)) continue;
      const defs = columns.filter((c) => c !== "studio_ref").map((c) => `"${c}" text`);
      await db.exec(`CREATE TABLE "${table}" (${defs.join(", ")})`);
    }
    return db;
  }

  it("the default contract is unchanged, and the opt-in reports then accepts the tables", async () => {
    const pg = await pgWithBetterAuthTables();
    await applyMigrationPg(pg);
    expect(await verifyDatabase(pg)).toEqual({ ok: true, missing: [] });
    expect((await verifyDatabase(pg, { productFeatures: true })).missing).toEqual(THREE_MISSING);
    await applyMigrationPg(pg, { productFeatures: true });
    expect(await verifyDatabase(pg, { productFeatures: true })).toEqual({ ok: true, missing: [] });
  });

  it("a product-made table without its primary key is reported", async () => {
    const pg = await pgWithBetterAuthTables();
    await applyMigrationPg(pg, { productFeatures: true });
    await pg.exec("DROP TABLE feature_workspace_setting");
    await pg.exec(
      `CREATE TABLE feature_workspace_setting (workspace_id text NOT NULL, feature_key text NOT NULL, enabled boolean NOT NULL, updated_by_user_id text, updated_at timestamptz NOT NULL)`,
    );
    expect((await verifyDatabase(pg, { productFeatures: true })).missing).toEqual([
      {
        table: "feature_workspace_setting",
        reason: "no unique index on (workspace_id, feature_key)",
      },
    ]);
    await pg.exec("DROP TABLE feature_workspace_setting");
    await applyMigrationPg(pg, { productFeatures: true });
    expect(await verifyDatabase(pg, { productFeatures: true })).toEqual({ ok: true, missing: [] });
  });
});
