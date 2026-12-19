#!/usr/bin/env bash
# F-FEAT-0013 — per-provider SAML certificate pin satisfies
# sso.samlPolicy.requireCertificatePin (FEAT-enterprise-0013).
#
# A package has no preview deployment, so this check runs the tests that prove
# the criteria against the checked-out tree: a static pin and a per-provider pin
# (the sso.allowedIssuers predicate) sign in; no pin, a throwing predicate and a
# certificate that does not match its pin are refused SSO_SAML_CERT_NOT_PINNED,
# at sign-in (resolver) and at registration (/sso/register).
# Usage: qa/pdr/F-FEAT-0013-saml-per-provider-cert-pin.sh  (from the repository root)
set -euo pipefail

cd "$(dirname "$0")/../.."
if pnpm exec vitest run --project server \
  test/server/sso-resolve.test.ts test/security/sso-existing-users-only.test.ts \
  -t "FEAT-enterprise-0013" --retry 0 >/dev/null 2>&1; then
  echo "F-FEAT-0013: ok"
else
  echo "F-FEAT-0013: per-provider SAML certificate pin tests failed (run the command above for details)"
  exit 1
fi
