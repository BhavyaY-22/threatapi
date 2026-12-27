#!/usr/bin/env bash
# Adds (or refreshes) the @sha256 digest of every base image in our Dockerfiles.
# Needs Docker and internet access. Review the change before committing it.
set -euo pipefail
cd "$(dirname "$0")/.."

for file in api/Dockerfile keycloak/Dockerfile; do
  mapfile -t images < <(tr -d '\r' < "$file" | sed -nE 's/^FROM ([^ ]+:[^ ]+).*/\1/p' | sort -u)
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
    sed -i -E "s|^FROM ${image}( .*)?\$|FROM ${tag}@${digest}\1|" "$file"
    echo "$file: $tag -> $digest"
  done
done
