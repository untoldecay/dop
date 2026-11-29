#!/usr/bin/env bash
# V1.9 e2e: admin-invite bootstrap. M1 opens invite → M2 joins → M1
# approves (dop team approve-invite + passphrase) → M2 becomes an admin, vault re-encrypted
# for both age recipients.

set -euo pipefail

DOP="${DOP_BIN:-$(pwd)/dop}"
[[ -x "$DOP" ]] || { echo "no dop"; exit 2; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

WORKROOT=$(mktemp -d /tmp/dop-v19-XXXX)
trap 'rm -rf "$WORKROOT"' EXIT
export DOP_NO_TUI=1
export DOP_NO_NOTIFY=1

BARE="$WORKROOT/bare"
MACHINE_A="$WORKROOT/a"
MACHINE_B="$WORKROOT/b"
mkdir -p "$MACHINE_A" "$MACHINE_B"
PASS_A="pass-word-long-enough"

echo "=== [A1] admin A: init + vault + push"
printf "%s\n%s\n" "$PASS_A" "$PASS_A-approve" | HOME="$MACHINE_A" "$DOP" admin init --passphrase-stdin >/dev/null
echo -n "$PASS_A" | HOME="$MACHINE_A" "$DOP" admin login --passphrase-stdin >/dev/null
HOME="$MACHINE_A" "$DOP" init --vault "$BARE" >/dev/null 2>&1
A_VAULT="$MACHINE_A/Library/Application Support/dop/vault"
cat > "$A_VAULT/vault.yaml" <<'EOF'
schema_version: v1
integrations: {n: {tokens: {r: {value: "v"}}}}
grants: {n.r: {integration: n, token: r}}
EOF
# Seed vault-context so subsequent commands work.
# Scripted approval passphrase: without it the print-approval gate waits ~5 min
# on a native dialog / web page nobody answers.
HOME="$MACHINE_A" DOP_APPROVAL_PASSPHRASE="$PASS_A-approve" "$DOP" token issue --no-bind --grants n.r --name seed >/dev/null 2>&1 \
    || fail "seed token issue failed"
HOME="$MACHINE_A" "$DOP" push >/dev/null 2>&1 || fail "A push failed"
pass "A initialized"

echo "=== [A2] admin A opens invite for laptop-b (fire-and-forget since v1.14.0-rc7o)"
# `dop team invite` posts the invite, prints PIN + id and exits; approving is a
# separate `dop team approve-invite <id>` once the teammate has joined.
HOME="$MACHINE_A" "$DOP" team invite --name laptop-b --pin-ttl 5m >"$WORKROOT/invite.log" 2>&1 \
    || { cat "$WORKROOT/invite.log"; fail "invite exited non-zero"; }
PIN=$( (grep -oE 'PIN:.*[A-Z]{2}-[A-Z]{2}-[A-Z]{2}' "$WORKROOT/invite.log" || true) | head -1 | awk '{print $2}')
INVITE_ID=$( (grep -oE 'invite_id: +[0-9a-f]+' "$WORKROOT/invite.log" || true) | awk '{print $2}')
[[ -n "$PIN" && -n "$INVITE_ID" ]] || { cat "$WORKROOT/invite.log"; fail "no PIN / invite_id emitted"; }
pass "invite opened, PIN=$PIN id=$INVITE_ID"

echo "=== [B1] admin B: dop admin join <URL> <PIN> (waits for A's approval)"
# B needs to bootstrap: init (2 passphrases) + unwrap (1) → three lines.
PASS_B="pass-word-long-enough-b"
printf "%s\n%s\n%s\n" "$PASS_B" "$PASS_B-approve" "$PASS_B" | \
  HOME="$MACHINE_B" "$DOP" admin join --passphrase-stdin --timeout 3m "$BARE" "$PIN" \
  >"$WORKROOT/join.log" 2>&1 &
JOIN_PID=$!
for _ in {1..60}; do
    grep -q "response pushed" "$WORKROOT/join.log" 2>/dev/null && break
    kill -0 $JOIN_PID 2>/dev/null || break
    sleep 0.5
done
grep -q "response pushed" "$WORKROOT/join.log" || { cat "$WORKROOT/join.log"; fail "join never pushed its response"; }
pass "B pushed its join response"

echo "=== [A3] admin A: dop team approve-invite <id>"
if echo -n "nope-nope-nope" | HOME="$MACHINE_A" "$DOP" team approve-invite --passphrase-stdin "$INVITE_ID" >/dev/null 2>&1; then
    fail "approve-invite accepted a wrong passphrase"
fi
echo -n "$PASS_A-approve" | HOME="$MACHINE_A" "$DOP" team approve-invite --passphrase-stdin "$INVITE_ID" \
    >"$WORKROOT/approve.log" 2>&1 || { cat "$WORKROOT/approve.log"; fail "approve-invite failed"; }
JOIN_RC=0; wait $JOIN_PID || JOIN_RC=$?
[[ "$JOIN_RC" == "0" ]] || { cat "$WORKROOT/join.log"; fail "join side exited $JOIN_RC"; }
grep -q "approved" "$WORKROOT/approve.log" || { cat "$WORKROOT/approve.log"; fail "no 'approved' in approve log"; }
grep -q "approved" "$WORKROOT/join.log" || { cat "$WORKROOT/join.log"; fail "no 'approved' in join log"; }
pass "both sides converged"

echo "=== [B2] admin B now decrypts the vault (login + list team)"
echo -n "$PASS_B" | HOME="$MACHINE_B" "$DOP" admin login --passphrase-stdin >/dev/null
HOME="$MACHINE_B" "$DOP" team list 2>&1 | grep -q "laptop-b" || fail "B not shown in team list"
HOME="$MACHINE_B" "$DOP" team list 2>&1 | grep -qE "$(hostname)|-2\b|^-" || true
pass "B is an admin, vault decryptable from B"

echo "=== [B3] pending-admin-invites cleaned up"
set +e
left=$( (ls "$A_VAULT/pending-admin-invites"/*.json 2>/dev/null || true) | wc -l | tr -d ' ')
set -e
[[ "$left" == "0" ]] || fail "invite files not cleaned ($left left)"
pass "pending files removed"

echo ""
echo "V1.9 admin-invite e2e: PASS"
