// The optional product-feature tables (SQLite 0005, Postgres 0003) are opt-in:
// the default `applyMigration*` and `verifyDatabase` neither create nor expect them.

import { PGlite } from "@electric-sql/pglite";
import { createClient } from "@libsql/client";
import { getTableConfig } from "drizzle-orm/sqlite-core";
import { drizzle } from "drizzle-orm/libsql";
import { drizzle as drizzlePg } from "drizzle-orm/pglite";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { PROFILE_TYPES } from "../../src/features";
import {
  EXPECTED_TABLES,
  applyMigration,
  applyMigrationPg,
  featureProfileSetting,
  featureUserOverride,
  featureWorkspaceSetting,
  productFeatureSchema,
} from "../../src/schema";
import {
  featureProfileSetting as featureProfileSettingPg,
  featureUserOverride as featureUserOverridePg,
  featureWorkspaceSetting as featureWorkspaceSettingPg,
  productFeatureSchema as productFeatureSchemaPg,
} from "../../src/schema/pg";
import { MIGRATION_FILES, OPTIONAL_MIGRATION_FILES } from "../../src/schema/migrate";
import { OPTIONAL_PG_MIGRATION_FILES, PG_MIGRATION_FILES } from "../../src/schema/migrate-pg";

const TABLES = ["feature_profile_setting", "feature_user_override", "feature_workspace_setting"];
const COLUMNS = {
  feature_workspace_setting: [
    "workspace_id",
    "feature_key",
    "enabled",
    "updated_by_user_id",
    "updated_at",
  ],
  feature_profile_setting: [
    "workspace_id",
    "profile",
    "feature_key",
    "enabled",
    "updated_by_user_id",
    "updated_at",
  ],
  feature_user_override: [
    "workspace_id",
    "user_id",
    "feature_key",
    "enabled",
    "updated_by_user_id",
    "updated_at",
  ],
} as const;
const PRIMARY_KEYS = {
  feature_workspace_setting: ["workspace_id", "feature_key"],
  feature_profile_setting: ["workspace_id", "profile", "feature_key"],
  feature_user_override: ["workspace_id", "user_id", "feature_key"],
} as const;

describe("SQLite 0005_product_features", () => {
  async function names(client: ReturnType<typeof createClient>, like: string): Promise<string[]> {
    const result = await client.execute({
      sql: "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE ? ORDER BY name",
      args: [like],
    });
    return result.rows.map((row) => String(row.name));
  }

  it("is optional: not in MIGRATION_FILES or EXPECTED_TABLES", () => {
    expect(MIGRATION_FILES).not.toContain("0005_product_features.sql");
    expect(OPTIONAL_MIGRATION_FILES).toEqual([
      "0004_org_entitlement.sql",
      "0005_product_features.sql",
    ]);
    expect(Object.keys(EXPECTED_TABLES).filter((t) => t.startsWith("feature_"))).toEqual([]);
  });

  it("the default migration creates none of the three tables; { productFeatures: true } creates exactly them", async () => {
    const plain = createClient({ url: ":memory:" });
    await applyMigration(plain);
    expect(await names(plain, "feature_%")).toEqual([]);

    const opted = createClient({ url: ":memory:" });
    await applyMigration(opted, { productFeatures: true });
    expect(await names(opted, "feature_%")).toEqual(TABLES);
    expect(await names(opted, "org_entitlement")).toEqual([]);

    const entitlementsOnly = createClient({ url: ":memory:" });
    await applyMigration(entitlementsOnly, { entitlements: true });
    expect(await names(entitlementsOnly, "org_entitlement")).toEqual(["org_entitlement"]);
    expect(await names(entitlementsOnly, "feature_%")).toEqual([]);
  });

  it("is idempotent", async () => {
    const client = createClient({ url: ":memory:" });
    await applyMigration(client, { productFeatures: true });
    await expect(applyMigration(client, { productFeatures: true })).resolves.toBeUndefined();
  });

  it("columns and primary keys match the spec, in order, with no foreign keys", async () => {
    const client = createClient({ url: ":memory:" });
    await applyMigration(client, { productFeatures: true });
    for (const table of Object.keys(COLUMNS) as (keyof typeof COLUMNS)[]) {
      const info = await client.execute(`PRAGMA table_info("${table}")`);
      expect(info.rows.map((row) => String(row.name))).toEqual(COLUMNS[table]);
      const pk = info.rows
        .filter((row) => Number(row.pk) > 0)
        .sort((a, b) => Number(a.pk) - Number(b.pk))
        .map((row) => String(row.name));
      expect(pk).toEqual(PRIMARY_KEYS[table]);
      expect((await client.execute(`PRAGMA foreign_key_list("${table}")`)).rows).toEqual([]);
    }
  });

  it("Drizzle round trip, and a duplicate primary key rejects in each table", async () => {
    const client = createClient({ url: ":memory:" });
    await applyMigration(client, { productFeatures: true });
    const db = drizzle(client);
    const updatedAt = new Date(1_700_000_000_000);

    const row = { workspaceId: "w1", featureKey: "demo.ai", enabled: false, updatedAt };
    await db.insert(featureWorkspaceSetting).values(row);
    const [stored] = await db.select().from(featureWorkspaceSetting);
    expect(stored!.enabled).toBe(false);
    expect(stored!.updatedByUserId).toBeNull();
    expect(stored!.updatedAt.getTime()).toBe(1_700_000_000_000);
    await expect(db.insert(featureWorkspaceSetting).values(row)).rejects.toThrow();
    await db.insert(featureWorkspaceSetting).values({ ...row, workspaceId: "w2" });

    const profileRow = { ...row, profile: "member" };
    await db.insert(featureProfileSetting).values(profileRow);
    await expect(db.insert(featureProfileSetting).values(profileRow)).rejects.toThrow();

    const userRow = { ...row, userId: "u1" };
    await db.insert(featureUserOverride).values(userRow);
    await expect(db.insert(featureUserOverride).values(userRow)).rejects.toThrow();
  });

  it("profile is checked (Review Focus 4)", async () => {
    const client = createClient({ url: ":memory:" });
    await applyMigration(client, { productFeatures: true });
    const insert = (profile: string) =>
      client.execute({
        sql: "INSERT INTO feature_profile_setting (workspace_id, profile, feature_key, enabled, updated_at) VALUES ('w', ?, 'k', 1, 0)",
        args: [profile],
      });
    for (const profile of PROFILE_TYPES) await insert(profile);
    await expect(insert("admin")).rejects.toThrow();
    await expect(insert("Member")).rejects.toThrow();

    for (const path of [
      "../../src/schema/sql/0005_product_features.sql",
      "../../src/schema/sql/pg/0003_product_features.sql",
    ]) {
      const sql = readFileSync(new URL(path, import.meta.url), "utf8");
      const list = /CHECK \(profile IN \(([^)]*)\)\)/.exec(sql);
      expect(list, path).not.toBeNull();
      expect(list![1]!.replace(/['\s]/g, "").split(",")).toEqual([...PROFILE_TYPES]);
    }
    expect(getTableConfig(featureProfileSetting).checks).toHaveLength(1);
    expect(Object.keys(productFeatureSchema)).toEqual([
      "featureWorkspaceSetting",
      "featureProfileSetting",
      "featureUserOverride",
    ]);
  });
});

describe("Postgres 0003_product_features", () => {
  let db: PGlite | undefined;
  afterEach(async () => {
    await db?.close();
  });

  async function tableNames(pg: PGlite, like: string): Promise<string[]> {
    const result = await pg.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE $1 ORDER BY table_name",
      [like],
    );
    return result.rows.map((row) => row.table_name);
  }

  it("is optional; the default creates none, opt-in creates exactly the three and is idempotent", async () => {
    expect(PG_MIGRATION_FILES).not.toContain("0003_product_features.sql");
    expect(OPTIONAL_PG_MIGRATION_FILES).toEqual([
      "0002_org_entitlement.sql",
      "0003_product_features.sql",
    ]);
    db = new PGlite();
    await applyMigrationPg(db);
    expect(await tableNames(db, "feature_%")).toEqual([]);
    await applyMigrationPg(db, { productFeatures: true });
    await applyMigrationPg(db, { productFeatures: true });
    expect(await tableNames(db, "feature_%")).toEqual(TABLES);
    expect(await tableNames(db, "org_entitlement")).toEqual([]);
  });

  it("columns, types and primary keys match, with no foreign keys", async () => {
    db = new PGlite();
    await applyMigrationPg(db, { productFeatures: true });
    for (const table of Object.keys(COLUMNS) as (keyof typeof COLUMNS)[]) {
      const columns = await db.query<{ column_name: string; data_type: string }>(
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position",
        [table],
      );
      expect(columns.rows.map((c) => c.column_name)).toEqual(COLUMNS[table]);
      expect(columns.rows.find((c) => c.column_name === "enabled")?.data_type).toBe("boolean");
      expect(columns.rows.find((c) => c.column_name === "updated_at")?.data_type).toBe(
        "timestamp with time zone",
      );
      const pk = await db.query<{ column_name: string }>(
        `SELECT kcu.column_name FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON kcu.constraint_name = tc.constraint_name AND kcu.table_schema = tc.table_schema
         WHERE tc.table_name = $1 AND tc.constraint_type = 'PRIMARY KEY'
         ORDER BY kcu.ordinal_position`,
        [table],
      );
      expect(pk.rows.map((r) => r.column_name)).toEqual(PRIMARY_KEYS[table]);
    }
    const fks = await db.query(
      "SELECT 1 FROM information_schema.table_constraints WHERE constraint_type = 'FOREIGN KEY' AND table_name LIKE 'feature_%'",
    );
    expect(fks.rows).toEqual([]);
  });

  it("Drizzle round trip returns a Date and a boolean; duplicates and bad profiles reject", async () => {
    db = new PGlite();
    await applyMigrationPg(db, { productFeatures: true });
    const orm = drizzlePg(db);
    const row = {
      workspaceId: "w1",
      featureKey: "demo.ai",
      enabled: false,
      updatedAt: new Date(1_700_000_000_000),
    };
    await orm.insert(featureWorkspaceSettingPg).values(row);
    const [stored] = await orm.select().from(featureWorkspaceSettingPg);
    expect(stored!.enabled).toBe(false);
    expect(stored!.updatedAt).toBeInstanceOf(Date);
    expect(stored!.updatedAt.getTime()).toBe(1_700_000_000_000);
    await expect(orm.insert(featureWorkspaceSettingPg).values(row)).rejects.toThrow();

    const userRow = { ...row, userId: "u1" };
    await orm.insert(featureUserOverridePg).values(userRow);
    await expect(orm.insert(featureUserOverridePg).values(userRow)).rejects.toThrow();

    await orm.insert(featureProfileSettingPg).values({ ...row, profile: "guest" });
    await expect(
      orm.insert(featureProfileSettingPg).values({ ...row, profile: "admin" }),
    ).rejects.toThrow();
    expect(Object.keys(productFeatureSchemaPg)).toEqual(Object.keys(productFeatureSchema));
  });
});
