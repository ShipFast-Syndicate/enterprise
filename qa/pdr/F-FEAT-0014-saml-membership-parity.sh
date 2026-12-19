#!/usr/bin/env bash
# F-FEAT-0014 — SAML membership resolution is the same as OIDC's
# (FEAT-enterprise-0014).
#
# A package has no preview deployment, so this check runs the tests that prove
# the criteria against the checked-out tree: one membership matrix driven
# through an OIDC provider and a SAML provider of the same organization — a
# provisioned member signs in on both and is linked to the same kind of row, a
# user who is not a member (or is a member of another organization only) is
# refused SSO_NOT_MEMBER on both, an unknown address is
# SSO_USER_NOT_PROVISIONED on both, requireMembership:false drops the check on both.
# Usage: qa/pdr/F-FEAT-0014-saml-membership-parity.sh  (from the repository root)
set -euo pipefail

cd "$(dirname "$0")/../.."
if pnpm exec vitest run --project server \
  test/security/sso-membership-parity.test.ts \
  -t "FEAT-enterprise-0014" --retry 0 >/dev/null 2>&1; then
  echo "F-FEAT-0014: ok"
else
  echo "F-FEAT-0014: SAML/OIDC membership parity tests failed (run the command above for details)"
  exit 1
fi
