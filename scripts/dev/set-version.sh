#!/bin/bash
#
# Make the version of a release: the notes under [Unreleased] in CHANGELOG.md
# get it as their heading, with today's date, and the constant in
# go/cmd/dx/main.go is raised to it.
#
#   ./scripts/dev/set-version.sh 0.9.0
#
# This does NOT tag: CI releases the version once its pull request is merged
# (.github/CONTRIBUTING.md, "Releasing").

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
# this script lives in scripts/dev/, so the repo root is two levels up
REPO_ROOT_DIR="$(realpath "$SCRIPT_DIR/../..")"
cd "$REPO_ROOT_DIR"

VERSION="${1:-}"
CURRENT="$(grep -m1 -oE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' CHANGELOG.md | tr -d '#[] ')"

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Usage: $0 X.Y.Z   (the newest version in CHANGELOG.md is $CURRENT)" >&2
  exit 1
fi
if [[ "$(printf '%s\n' "$CURRENT" "$VERSION" | sort -V | tail -n 1)" != "$VERSION" || "$CURRENT" == "$VERSION" ]]; then
  echo "❌ $VERSION is not newer than $CURRENT." >&2
  exit 1
fi

sed -i "s|^## \[Unreleased\]\$|## [Unreleased]\n\n## [$VERSION] - $(date -u +%Y-%m-%d)|" CHANGELOG.md
sed -i "s|^const version = \".*\"\$|const version = \"$VERSION\"|" go/cmd/dx/main.go

echo "CHANGELOG.md and go/cmd/dx/main.go carry $VERSION now. CI releases it once this is merged."
