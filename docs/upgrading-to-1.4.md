# Upgrading to 1.4

1.4.0 is a minor release (semantic-release computes it from the `feat` commits since 1.3.0, with no
breaking-change footer). It adds one thing, **additive and opt-in**: product feature access, which
lets a product switch its own features on per workspace, per profile type and per person.

- `@alphabros/enterprise/features`: a pure resolver and its types. No better-auth, Drizzle or
  database, no peer dependency.
- Three optional tables with SQLite and Postgres migrations: `feature_workspace_setting`,
  `feature_profile_setting`, `feature_user_override`.

A deployment that changes nothing sees no schema change, no migration, the same `ab-enterprise
verify`, the same plugin list and the same HTTP routes. The security entitlements (`Feature`,
`FEATURES`, `requireFeature`, `org_entitlement`) are not touched: product features are a separate
layer.

Upgrading from 1.2.x or earlier: do [`docs/upgrading-to-1.3.md`](./upgrading-to-1.3.md) (and the
ones before it) first.

## 1. Use the resolver (no database change)

Import from `@alphabros/enterprise/features`, declare a catalogue, and resolve; see
[Product features](../README.md#product-features) in the README. Nothing else is required to use it,
including in a product where enterprise is disabled.

**Rollout rule.** Declare every feature your product already has with all defaults on
(`workspaceDefault: true` and `true` for each profile type). Turning the system on then changes
nothing for anyone; new features choose their own defaults.

## 2. Add the tables (SQLite)

The tables are an opt-in migration, `0005_product_features.sql`. A plain `ab-enterprise migrate`,
`--entitlements`, `--from 0003` and `--from 0004` write exactly what they wrote before.

For a product whose drizzle folder already holds the package's earlier migrations (written by this
command, or by a migration of its own name), write only the new file. `--from` is needed because a
folder holding an `*enterprise*.sql` file this command did not write is refused without it:

```sh
ab-enterprise migrate --out ./drizzle/migrations --from 0005
```

The file is numbered after whatever the folder already holds
(`NNNN_enterprise_0005_product_features.sql`) and registered in `meta/_journal.json` after the
newest entry, so `drizzle-kit migrate` applies it once. A second run writes nothing. For a new
install, `--product-features` writes the package migrations and this one.

Without the CLI: `applyMigration(client, { productFeatures: true })`.

## 3. Add the tables (Postgres)

```sh
ab-enterprise migrate --out ./drizzle/migrations --dialect pg --product-features
```

or `applyMigrationPg(client, { productFeatures: true })`. The Postgres file is
`0003_product_features.sql` (`--from 0003` writes only it) because Postgres numbers its own
sequence: `0001`, then the optional `0002` (`org_entitlement`) and `0003`. The columns use
`boolean` and `timestamptz`.

## 4. Verify

```sh
ab-enterprise verify --product-features
```

reports one line per missing table or column, and on Postgres a missing primary key. Without the
flag the three tables are not checked, so a deployment that did not opt in cannot start failing.
`verifyDatabase(client, { productFeatures: true })` does the same from code.

## 5. Drizzle schema

Spread `productFeatureSchema` from `@alphabros/enterprise/schema` (or `/schema/pg`) into your
schema, next to `enterpriseSchema`. The tables declare no foreign key: add one from
`workspace_id` to your own workspace table in a migration of your own.

## What each level is, and who writes it

| Table                       | Level                              | Written by             |
| --------------------------- | ---------------------------------- | ---------------------- |
| `feature_workspace_setting` | 1: the workspace has the feature   | studio staff           |
| `feature_profile_setting`   | 2: a profile type in the workspace | the workspace's admins |
| `feature_user_override`     | 3: one person in the workspace     | the workspace's admins |

A row exists only when someone changed something. This package ships no endpoint and no UI: the
product writes the rows, records its own audit events and caches the resolution for the request.
