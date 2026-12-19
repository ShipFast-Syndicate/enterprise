#!/usr/bin/env bash
# F-FEAT-0016 — the Lit portal components meet WCAG 2.2 AA (FEAT-enterprise-0016).
#
# Canonical criteria: bros-brain/projects/enterprise/feats/0016-portal-accessibility-conformance.md
#   1. every select, input and button in the portal components has an accessible name;
#   2. automated WCAG 2.2 AA (axe) checks run in the package test suite over each portal
#      component and pass;
#   3. keyboard focus order and visible focus are correct in every portal view.
#   (4, the release, is the studio release policy's, not this script's.)
#
# A package has no preview deployment, so this runs the portal suite that proves 1-3 against the
# checked-out tree: test/portal/a11y-axe.test.ts mounts every <ab-*> element in each state it can
# render controls in (English and French), runs axe-core restricted to the WCAG 2.0/2.1/2.2 A and
# AA tags, and checks names, row context for repeated buttons, focus order and the focus indicator.
# Usage: qa/pdr/F-FEAT-0016-portal-accessibility.sh  (from the repository root)
set -euo pipefail

cd "$(dirname "$0")/../.."
cmd=(pnpm exec vitest run --project portal test/portal/a11y-axe.test.ts test/portal/select-names.test.ts --retry 0)
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
if "${cmd[@]}" >"$log" 2>&1; then
  echo "F-FEAT-0016: ok"
else
  cat "$log"
  echo "F-FEAT-0016: portal accessibility tests failed (command: ${cmd[*]})"
  exit 1
fi
