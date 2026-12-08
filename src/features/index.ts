// `@alphabros/enterprise/features`: product feature access. Pure TypeScript,
// relative imports only; no better-auth, drizzle or database.
export { PROFILE_TYPES, isProfileType, resolveProfile } from "./profile";
export type { ProfileType } from "./profile";
export { isWorkspaceAvailable, resolveAllFeatures, resolveFeature } from "./resolve";
export type {
  FeatureCatalogue,
  FeatureDecision,
  FeatureDefinition,
  FeatureSettings,
  FeatureSource,
} from "./resolve";
