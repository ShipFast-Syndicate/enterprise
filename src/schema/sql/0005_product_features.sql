-- Alpha Bros enterprise layer — migration 0005 (OPTIONAL: product feature access).
--
-- Only for a deployment that uses the product feature tables. It is not part of
-- the default migration set: `applyMigration()` runs it only with
-- `{ productFeatures: true }`, `ab-enterprise migrate` writes it only with
-- `--product-features` or `--from 0005`, and `verifyDatabase()` expects the tables
-- only with `{ productFeatures: true }` (`ab-enterprise verify --product-features`).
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
-- Safe to re-run (`CREATE TABLE IF NOT EXISTS`); it touches no existing table.

CREATE TABLE IF NOT EXISTS feature_workspace_setting (
  workspace_id TEXT NOT NULL,
  feature_key TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_by_user_id TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, feature_key)
);

CREATE TABLE IF NOT EXISTS feature_profile_setting (
  workspace_id TEXT NOT NULL,
  profile TEXT NOT NULL,
  feature_key TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_by_user_id TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, profile, feature_key),
  CONSTRAINT feature_profile_setting_profile_check CHECK (profile IN ('member', 'studio', 'guest'))
);

CREATE TABLE IF NOT EXISTS feature_user_override (
  workspace_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  feature_key TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_by_user_id TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, user_id, feature_key)
);
