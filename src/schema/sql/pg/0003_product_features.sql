-- Alpha Bros enterprise layer — Postgres migration 0003 (OPTIONAL: product feature access).
--
-- Only for a deployment that uses the product feature tables; the Postgres
-- counterpart of SQLite `0005_product_features.sql` (Postgres numbers its own
-- sequence: 0001, optional 0002 and 0003). Not part of the default set:
-- `applyMigrationPg()` runs it only with `{ productFeatures: true }` and
-- `verifyDatabase()` expects the tables only with `{ productFeatures: true }`.
--
-- `feature_workspace_setting` is written by studio staff, `feature_profile_setting`
-- and `feature_user_override` by workspace admins. A row exists only when someone
-- changed something: no row means "use the level above, or the catalogue default"
-- (`@alphabros/enterprise/features`).
--
-- No foreign keys: products name their workspace table differently, so each
-- product adds its own to its workspace table. No defaults and no extra indexes:
-- the primary keys serve the three lookups.
--
-- Idempotent like 0001; same concurrency note: run it once per deploy.
-- Safe to re-run (`CREATE TABLE IF NOT EXISTS`); it touches no existing table.

CREATE TABLE IF NOT EXISTS feature_workspace_setting (
  workspace_id text NOT NULL,
  feature_key text NOT NULL,
  enabled boolean NOT NULL,
  updated_by_user_id text,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, feature_key)
);

CREATE TABLE IF NOT EXISTS feature_profile_setting (
  workspace_id text NOT NULL,
  profile text NOT NULL,
  feature_key text NOT NULL,
  enabled boolean NOT NULL,
  updated_by_user_id text,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, profile, feature_key),
  CONSTRAINT feature_profile_setting_profile_check CHECK (profile IN ('member', 'studio', 'guest'))
);

CREATE TABLE IF NOT EXISTS feature_user_override (
  workspace_id text NOT NULL,
  user_id text NOT NULL,
  feature_key text NOT NULL,
  enabled boolean NOT NULL,
  updated_by_user_id text,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, user_id, feature_key)
);
