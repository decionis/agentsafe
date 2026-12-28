#!/usr/bin/env bash
# Publish only the tested Govern archives. A retry may finish a draft with missing
# files. Published bytes and existing tags are immutable to this script.
set -euo pipefail
: "${GOVERN_VERSION:?}" "${GITHUB_SHA:?}" "${RUNNER_TEMP:?}"
[[ "$GITHUB_REPOSITORY" == decionis/agentsafe && "$GITHUB_REF" == refs/heads/master ]]
[[ "$GITHUB_EVENT_NAME" == workflow_dispatch && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
[[ "$GOVERN_VERSION" == "$(cat govern/VERSION)" ]]
tag="govern/v$GOVERN_VERSION"
identity="https://github.com/decionis/agentsafe/.github/workflows/deploy.yml@refs/heads/master"
issuer="https://token.actions.githubusercontent.com"
assets=("govern-$GOVERN_VERSION"-{darwin,linux}-{arm64,x64}.tar.gz
  "govern-$GOVERN_VERSION-windows-x64.zip" "govern-$GOVERN_VERSION.cdx.json"
  govern-install.sh govern-release.json SHA256SUMS)
expected="$RUNNER_TEMP/govern-expected-assets.tsv"
listing="$RUNNER_TEMP/govern-release-listing.json"
(cd release && sha256sum --check --strict SHA256SUMS >&2 && sha256sum "${assets[@]}") \
  | awk '{print $2 "\tsha256:" $1}' | LC_ALL=C sort > "$expected"

gh auth setup-git
if git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null; then
  git fetch --no-tags origin "refs/tags/$tag:refs/tags/$tag"
else
  status=$?
  if [[ "$status" != 2 ]]; then exit "$status"; fi
  git config --local user.name 'github-actions[bot]'
  git config --local user.email '41898282+github-actions[bot]@users.noreply.github.com'
  git -c gpg.format=x509 -c gpg.x509.program=gitsign tag --sign "$tag" "$GITHUB_SHA" --message "Govern $GOVERN_VERSION"
fi
if [[ "$(git rev-list -n 1 "$tag")" != "$GITHUB_SHA" ]]; then
  echo "$tag belongs to a different commit." >&2
  exit 1
fi
gitsign verify-tag --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$tag"
git push origin "refs/tags/$tag"

if ! gh release view "$tag" --json isDraft,assets > "$listing"; then
  gh release create "$tag" --verify-tag --draft --latest=false --title "Govern $GOVERN_VERSION" \
    --notes "Govern CLI $GOVERN_VERSION. The five platform archives, installer, checksums and CycloneDX SBOM are attested by the AgentSafe release workflow. The download manifest is govern-release.json."
  gh release view "$tag" --json isDraft,assets > "$listing"
fi
# Never clobber an asset, including on a retry after an interrupted upload.
while IFS=$'\t' read -r file digest; do
  if jq -e --arg name "$file" 'any(.assets[]; .name == $name)' "$listing" >/dev/null; then
    jq -e --arg name "$file" --arg digest "$digest" \
      'any(.assets[]; .name == $name and .digest == $digest)' "$listing" >/dev/null || {
      echo "Existing asset differs: $file" >&2
      exit 1
    }
  else
    jq -e '.isDraft' "$listing" >/dev/null || { echo "Published release is missing $file" >&2; exit 1; }
    gh release upload "$tag" "release/$file"
  fi
done < "$expected"
gh release view "$tag" --json isDraft,assets > "$listing"
jq -r '.assets[] | [.name, .digest] | @tsv' "$listing" | LC_ALL=C sort > "$RUNNER_TEMP/govern-uploaded-assets.tsv"
diff -u "$expected" "$RUNNER_TEMP/govern-uploaded-assets.tsv"
if jq -e '.isDraft' "$listing" >/dev/null; then
  flags=(--draft=false --latest=false)
  if [[ "$GOVERN_VERSION" == *-* ]]; then flags+=(--prerelease); fi
  gh release edit "$tag" "${flags[@]}"
fi
gh release view "$tag" --json url --jq .url
