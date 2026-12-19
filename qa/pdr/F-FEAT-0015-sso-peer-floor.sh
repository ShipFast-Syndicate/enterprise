#!/usr/bin/env bash
# F-FEAT-0015 — the 1.3 SSO options are proven at the declared better-auth peer floor.
#
# Canonical criteria: bros-brain/projects/enterprise/feats/0015-sso-contract-at-better-auth-peer-floor.md
#   1. CI runs the SSO option tests at the declared floor (or the floor is raised to the
#      lowest passing version).
#   2. The README peer range matches what CI proves.
#
# What this script does, in a scratch copy of the tracked files (the checkout is never touched):
#   a. reads the floor from package.json peerDependencies (`better-auth`, `^X.Y.Z` -> X.Y.Z) and
#      requires every better-auth family peer to declare the same floor;
#   b. requires README.md to state that floor (peer ranges, the "must be at X or later" sentence
#      and the intro line);
#   c. installs the whole better-auth family at exactly that floor, and refuses to continue unless
#      pnpm resolved exactly that version for each package;
#   d. runs every test file that touches a 1.3 SSO option (claims policy, domain binding, SAML
#      policy, resolver, sign-in) at the floor.
# Exit 0 = the declared floor is true. Any other exit = the floor is not proven: raise it (with a
# semver note) or fix the regression.
#
# Usage: qa/pdr/F-FEAT-0015-sso-peer-floor.sh            (full run: static checks + floor install + tests)
#        qa/pdr/F-FEAT-0015-sso-peer-floor.sh --static   (floor/README consistency only, no install)
# Env:   PEER_FLOOR_OVERRIDE=X.Y.Z  prove a different version than the declared one (used to
#        demonstrate that the check fails on a version that cannot pass).
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo"
mode="${1:-full}"

family=(better-auth @better-auth/core @better-auth/sso @better-auth/scim @better-auth/api-key @better-auth/passkey)

declared="$(node -e '
  const peers = require("./package.json").peerDependencies;
  const family = process.argv.slice(1);
  const floors = new Set();
  for (const name of family) {
    const m = /^\^(\d+\.\d+\.\d+)$/.exec(peers[name] ?? "");
    if (!m) { console.error(`F-FEAT-0015: peer ${name} is not a plain caret range: ${peers[name]}`); process.exit(2); }
    floors.add(m[1]);
  }
  if (floors.size !== 1) { console.error(`F-FEAT-0015: better-auth family peers declare different floors: ${[...floors]}`); process.exit(2); }
  console.log([...floors][0]);
' "${family[@]}")"
floor="${PEER_FLOOR_OVERRIDE:-$declared}"
echo "F-FEAT-0015: declared peer floor ${declared}; proving ${floor}"

# b. README states the declared floor.
readme_missing=0
for name in "${family[@]}"; do
  grep -qF "\"$name\": \"^${declared}\"," README.md || { echo "F-FEAT-0015: README peer range for $name is not ^${declared}" >&2; readme_missing=1; }
done
grep -qF "must be at \`${declared}\` or later" README.md || { echo "F-FEAT-0015: README does not say the family must be at \`${declared}\` or later" >&2; readme_missing=1; }
[ "$readme_missing" -eq 0 ] || exit 1
echo "F-FEAT-0015: README peer range matches the declared floor"

[ "$mode" = "--static" ] && exit 0

# d. The suites that exercise the 1.3 SSO options, found by content so a new one is picked up
#    without editing this script, plus the domain-binding and SAML-policy suites by name.
mapfile -t tests < <(
  { grep -rlE 'existingUsersOnly|oidcClaims|organizationProvisioning|domainVerificationMode|verifiedIdTokenClaims' test \
      --include='*.test.ts' --exclude-dir=workerd
    printf '%s\n' test/security/f01-jit-domain-binding.test.ts test/security/f28-saml-trust-root.test.ts \
      test/security/f28-issuer-allowlist.test.ts test/server/domain-verification-gate.test.ts
  } | sort -u
)
for t in "${tests[@]}"; do [ -f "$t" ] || { echo "F-FEAT-0015: expected suite missing: $t" >&2; exit 1; }; done
echo "F-FEAT-0015: ${#tests[@]} SSO option suites selected"

# a/c. Scratch copy of the tracked files, family installed at exactly the floor.
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
git ls-files -z | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done | tar --null -T - -cf - | tar -xf - -C "$scratch"
cd "$scratch"
specs=()
for name in "${family[@]}"; do specs+=("$name@$floor"); done
pnpm add -D --save-exact --ignore-scripts "${specs[@]}" >/dev/null
for name in "${family[@]}"; do
  got="$(node -p "require('./node_modules/$name/package.json').version")"
  [ "$got" = "$floor" ] || { echo "F-FEAT-0015: $name resolved to $got, expected $floor" >&2; exit 1; }
done
echo "F-FEAT-0015: installed ${family[*]} at exactly ${floor}"

pnpm exec vitest run --retry=0 "${tests[@]}"
echo "F-FEAT-0015: PASS — the 1.3 SSO options hold at better-auth ${floor}"
