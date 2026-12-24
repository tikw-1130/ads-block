#!/usr/bin/env bash
set -euo pipefail
: "${GITHUB_TOKEN:?GITHUB_TOKEN is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
temp_dir="$(mktemp -d)"
cp -R "dist/rule-set/." "${temp_dir}/"
(
  cd "${temp_dir}"
  git init -b rule-set
  git config user.name "github-actions[bot]"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  git add --all
  git commit -m "Update rule-set"
  git remote add origin "https://x-access-token:${GITHUB_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
  git push --force origin "HEAD:rule-set"
)
rm -rf "${temp_dir}"
