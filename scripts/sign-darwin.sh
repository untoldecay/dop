#!/bin/sh
# Sign a darwin binary for a dop release. Called from the goreleaser
# post-build hook in .goreleaser.yaml. See docs/RELEASING.md.
#
# Usage: scripts/sign-darwin.sh <binary> <snapshot: true|false>
#
# Env:
#   DOP_SIGN_IDENTITY  SHA-1 of a codesigning identity, or "auto" to pick
#                      one of the team's identities (Developer ID
#                      Application first, then Apple Development).
#                      Unset = ad-hoc signature.
#   DOP_SIGN_TEAM      expected TeamIdentifier (default HX9P9MZK55,
#                      the operator's team; her Apple Development cert
#                      is named "(8L74UBM58L)", which is her user id).
#                      A signature from any other team fails the build.
#   DOP_ALLOW_ADHOC=1  allow an ad-hoc signature on a real (non-snapshot)
#                      release.
set -eu

bin=${1:?usage: sign-darwin.sh <binary> <snapshot: true|false>}
snapshot=${2:-false}
team=${DOP_SIGN_TEAM:-HX9P9MZK55}
ident=${DOP_SIGN_IDENTITY:-}

die() { echo "[error] $*" >&2; exit 1; }

if [ -z "$ident" ]; then
  if [ "$snapshot" != "true" ] && [ "${DOP_ALLOW_ADHOC:-}" != "1" ]; then
    die "DOP_SIGN_IDENTITY is not set on a real release. Set it to a team $team identity (security find-identity -v -p codesigning) or to auto, or set DOP_ALLOW_ADHOC=1 to ship ad-hoc."
  fi
  echo "[warn] DOP_SIGN_IDENTITY not set — binary will be adhoc-signed (Gatekeeper warns on download; Secure Enclave works on any build since v1.20.0)"
  exit 0
fi

# The team is the certificate's OU (what codesign reports as
# TeamIdentifier). It is NOT the "(XXXXXXXXXX)" in an Apple Development
# cert's name: that is the Apple ID's user id.
cert_team() { # $1 = SHA-1
  security find-certificate -a -Z -p | awk -v h="$1" '
    /^SHA-1 hash:/ { on = ($3 == h) } on { print }' \
    | openssl x509 -noout -subject -nameopt multiline 2>/dev/null \
    | sed -n 's/^ *organizationalUnitName *= *//p'
}

if [ "$ident" = "auto" ]; then
  ident=
  for kind in 'Developer ID Application' 'Apple Development'; do
    for h in $(security find-identity -v -p codesigning | grep -v REVOKED | grep "\"$kind:" | awk '{print $2}'); do
      if [ "$(cert_team "$h")" = "$team" ]; then ident=$h; break 2; fi
    done
  done
  [ -n "$ident" ] || die "DOP_SIGN_IDENTITY=auto: no valid codesigning identity for team $team in the keychain."
  echo "[info] auto-selected identity $ident"
fi

codesign --force --sign "$ident" --options runtime --timestamp "$bin" \
  || die "codesign failed with identity $ident"

info=$(codesign --display --verbose=2 "$bin" 2>&1)
got=$(printf '%s\n' "$info" | sed -n 's/^TeamIdentifier=//p')
auth=$(printf '%s\n' "$info" | sed -n 's/^Authority=//p' | head -n1)
printf '%s\n' "$info" | grep -E 'Authority|TeamIdentifier' || true

if [ "$got" != "$team" ]; then
  die "identity $ident signed for team '${got:-none}', expected $team (DOP_SIGN_TEAM overrides). Refusing to release."
fi
case "$auth" in
  "Developer ID Application:"*) ;;
  *) echo "[note] signed with '$auth' — notarization isn't possible until a Developer ID Application cert exists for team $team." ;;
esac
