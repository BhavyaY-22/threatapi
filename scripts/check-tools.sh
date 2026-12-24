#!/usr/bin/env bash
# Checks that everything needed for the weekend is installed. Changes nothing.
set -uo pipefail

missing=0

check() {
  local name="$1"
  shift
  if ! command -v "$name" > /dev/null 2>&1; then
    printf 'MISSING  %s\n' "$name"
    missing=1
    return
  fi
  local version
  version="$("$@" 2>&1 | head -n 1)"
  printf 'ok       %-10s %s\n' "$name" "$version"
}

check git git --version
check gh gh --version
check java java -version
check docker docker --version
check aws aws --version
check terraform terraform version
check semgrep semgrep --version
check trivy trivy --version
check checkov checkov --version
check conftest conftest --version
check jq jq --version

if command -v docker > /dev/null 2>&1 && ! docker info > /dev/null 2>&1; then
  echo "PROBLEM  Docker is installed but not running"
  missing=1
fi

if command -v trivy > /dev/null 2>&1; then
  trivy_version="$(trivy --version 2> /dev/null | head -n 1)"
  if [[ "$trivy_version" =~ 0\.69\.[456]$ ]]; then
    echo "DANGER   This Trivy version was part of the March 2026 compromise. Remove it and rotate your credentials."
    missing=1
  fi
fi

echo
if [[ "$missing" -eq 0 ]]; then
  echo "All set."
else
  echo "Fix the lines above, then run this again."
  exit 1
fi
