# Release tag signing

AgentSafe release tags are annotated Git tags signed keylessly by
[gitsign](https://github.com/sigstore/gitsign). The deploy workflow exchanges its
short-lived GitHub Actions OIDC token for a Fulcio signing certificate and records
the signature in Rekor. No long-lived private signing key is stored in GitHub.

This policy applies to tags created after this control is merged. Earlier tags,
including the existing release candidates, remain legacy unsigned or lightweight
tags and are not retroactively changed.

## Trust policy

The accepted signer is deliberately narrow:

- certificate identity:
  `https://github.com/decionis/agentsafe/.github/workflows/deploy.yml@refs/heads/master`
- certificate issuer: `https://token.actions.githubusercontent.com`
- target: the exact commit selected by the release workflow from `master`

The release job has only the permissions needed for publication: `contents: write`
to push the tag and create the release, `id-token: write` for the ephemeral signing
certificate, and `attestations: write` for release artifact attestations. Checkout
credentials are not persisted. The workflow installs a fixed gitsign release and
verifies its published SHA-256 checksum before use.

The coordinated release signs and verifies the tag before building its assets.
The Govern-only release checks the built archives before signing. Both publish the
verified tag and use `gh release create --verify-tag` when creating the release.

## Verify a release tag

Install gitsign using the instructions for your platform, then run:

```bash
tag=vX.Y.Z
git fetch origin "refs/tags/$tag:refs/tags/$tag"
gitsign verify-tag \
  --certificate-identity "https://github.com/decionis/agentsafe/.github/workflows/deploy.yml@refs/heads/master" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$tag"
git show --no-patch --format=fuller "$tag"
git rev-parse "$tag^{commit}"
```

The final command prints the commit the signed tag protects. Confirm it matches
the target commit shown by the corresponding GitHub release before using the
attached tarball or SBOM. A valid cryptographic signature with a different
identity, issuer, or target does not satisfy this policy.

Tags up to and including `v1.2.0` were signed before the repository moved from
`decionis/agent-safe-pipeline` to `decionis/agentsafe` on 24 December 2026, so their identity
names the old repository:
`https://github.com/decionis/agent-safe-pipeline/.github/workflows/deploy.yml@refs/heads/master`.
Use that identity for those tags and the one above for every later tag.

## Govern's module tag

Govern, the workflow gate under `govern/`, is a Go module, and `go install` resolves a
version through a tag of its own, `govern/v<version>`. The release that first ships a govern
version creates that tag the same way as the release tag, in the same job, with the same
identity and issuer, on the same commit, and verifies it before it builds anything; a later
release that ships the same govern version leaves the existing tag alone. The commands above
verify it with `tag=govern/vX.Y.Z`. A `go install` of a version whose tag does not verify
against this policy is a build of someone else's commit.

### Publishing a Govern-only release

After the Govern changes have been reviewed and merged, dispatch the existing signing workflow on
master with the version in `govern/VERSION`. The default is a dry run. It smoke-tests the five
archives and uploads the manifest, checksums, installer and CycloneDX SBOM as a workflow artifact.

```sh
gh workflow run deploy.yml --repo decionis/agentsafe --ref master -f govern_version=2.3.0
```

To publish those assets, repeat the dispatch with `-f release_dry_run=false`. The workflow signs
`govern/v2.3.0` at its tested commit, attests the files and publishes a release under that tag.
AgentSafe's package versions and latest release continue on their own schedule. A retry on the same
commit can finish a draft. The workflow checks the tag signature and every existing asset digest.
Use the attached `govern-release.json` to update the Action, Azure DevOps and Jenkins pins.

## The Go verifier's module tag

The Go implementation of the Verifying Provider Profile, `verifiers/envoy`, is a module of its
own, versioned in `verifiers/envoy/VERSION`. Its tag, `verifiers/envoy/v<version>`, is made the
same way as govern's: by the release that first ships that version, with the same identity and
issuer, on the same commit, and left alone by every later release. Verify it with
`tag=verifiers/envoy/vX.Y.Z`.

## Maintainer signing and rotation

Only `.github/workflows/deploy.yml` creates release tags. A push to `master`
starts the coordinated release. An explicit dispatch on `master` can publish
Govern independently. A dry run exercises the release build without requesting
a signing identity or creating a tag.

There is no private key to rotate. The workflow path, repository, branch, GitHub
Actions issuer, pinned gitsign version, and checksum form the maintained trust
configuration. If any identity component changes, update the workflow verification
arguments and this document in the same reviewed pull request. Existing signatures
continue to verify against the identity that signed them. A gitsign upgrade must
pin a specific release and checksum and pass the workflow policy tests before it
is merged.
