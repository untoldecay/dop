# Releasing dop

Releases are cut by hand with goreleaser on an Apple Silicon Mac (the darwin
build needs cgo and Security.framework). Nothing is released from CI.

## Signing

The darwin binary is signed by `scripts/sign-darwin.sh`, called from the
`dop-darwin` post-build hook in `.goreleaser.yaml`.

| Env var | Meaning |
| --- | --- |
| `DOP_SIGN_IDENTITY` | SHA-1 of a codesigning identity (`security find-identity -v -p codesigning`), or `auto`. |
| `DOP_SIGN_TEAM` | Team the signature must come from. Default `HX9P9MZK55`. |
| `DOP_ALLOW_ADHOC=1` | Allow an unsigned (ad-hoc) binary on a real release. |

- After signing, the script reads the TeamIdentifier from `codesign` and
  fails the build if it is not `DOP_SIGN_TEAM`. Never sign a release with
  someone else's identity.
- `auto` picks the team's "Developer ID Application" identity if there is
  one, otherwise its "Apple Development" identity. Revoked identities are
  skipped.
- The team is the certificate's OU, which `codesign` prints as
  `TeamIdentifier`. It is not the `(XXXXXXXXXX)` in an Apple Development
  cert's name; that is the Apple ID's user id (for Camille: name says
  `8L74UBM58L`, team is `HX9P9MZK55`).
- With only an Apple Development cert the script prints a note: the binary
  can't be notarized until a Developer ID Application cert exists for the
  team. Secure Enclave works on any build since v1.20.0, so signing is about
  ownership and Gatekeeper, not the SE.
- `DOP_SIGN_IDENTITY` unset gives an ad-hoc signature. That is fine for
  `goreleaser release --snapshot`. On a real tag it is refused unless
  `DOP_ALLOW_ADHOC=1`.

## Dev channel (release candidates)

Tag `vX.Y.Z-rcN-smoke` (for example `v1.22.0-rc7-smoke`). goreleaser marks any
tag with a suffix as a pre-release, and `dop update --channel dev` installs the
newest pre-release. Stable users never see it.

```sh
git tag v1.22.0-rc7-smoke
git push origin v1.22.0-rc7-smoke
DOP_SIGN_IDENTITY=auto GITHUB_TOKEN="$(gh auth token)" goreleaser release --clean
```

## Stable

Merge to `main`, then tag the plain version (`vX.Y.Z`, no suffix) on `main`
and run the same command. It becomes `/releases/latest`, which is what
`dop update` (stable) installs.

## Before tagging

- `go test ./...` and `scripts/test.sh`.
- `goreleaser check`.
- `goreleaser release --snapshot --clean --skip=publish` to try the build
  (signing is ad-hoc unless you set `DOP_SIGN_IDENTITY`).
