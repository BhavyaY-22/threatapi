#!/usr/bin/env bash
# Adds (or refreshes) the @sha256 digest of every base image in api/Dockerfile.
# Needs Docker and internet access. Review the change before committing it.
set -euo pipefail
cd "$(dirname "$0")/.."
file=api/Dockerfile

mapfile -t images < <(sed -nE 's/^FROM ([^ ]+:[^ ]+).*/\1/p' "$file")
if [[ ${#images[@]} -eq 0 ]]; then
  echo "No images found in $file" >&2
  exit 1
fi

for image in "${images[@]}"; do
  tag="${image%@*}"
  digest="$(docker buildx imagetools inspect "$tag" --format '{{json .Manifest}}' | jq -r .digest)"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "Could not find the digest of $tag" >&2
    exit 1
  fi
  sed -i "s|^FROM ${image}|FROM ${tag}@${digest}|" "$file"
  echo "$tag -> $digest"
done
