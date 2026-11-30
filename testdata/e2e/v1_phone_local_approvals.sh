#!/usr/bin/env bash
# dop-1rj e2e: local approvals also reach the paired phone. The sandbox
# daemon runs with DOP_NO_POPUP=1 (no dialog on the operator's screen),
# so the phone alone answers the `dop use` question; fake relay + a
# software phone (testdata/e2e/fakephone).
#
#   [U1] dop use, no passphrase anywhere → "waiting … (up to 5m)" → the phone approves → export line
#   [U2] dop use in another trust context → the phone denies → refused
#   [U3] the card went out as print-bearer / red; phone decisions audited (surface local)
set -euo pipefail
DOP="${DOP_BIN:-$(pwd)/dop}"
[[ -x "$DOP" ]] || { echo "no dop"; exit 2; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }
WORKROOT=$(mktemp -d /tmp/dop-phl-XXXX)
RELAY_PID=""
cleanup() {
	[[ -n "$RELAY_PID" ]] && { kill "$RELAY_PID"; wait "$RELAY_PID"; } 2>/dev/null || true
	HOME="$WORKROOT/a" "$DOP" admin logout >/dev/null 2>&1 || true
	rm -rf "$WORKROOT"
}
trap cleanup EXIT
unset DOP_HOME DOP_PHONE_RELAY DOP_NO_PHONE
# DOP_NO_WATCH + DOP_NO_POPUP: no native dialogs from the sandbox daemon.
export DOP_NO_TUI=1 DOP_NO_KEYCHAIN=1 DOP_NO_NOTIFY=1 DOP_ALLOW_FILE_KEYS=1 DOP_NO_AUTO_PULL=1 DOP_NO_WATCH=1 DOP_NO_POPUP=1 DOP_PHONE_POLL=200ms
BARE="$WORKROOT/bare"; A="$WORKROOT/a"; mkdir -p "$A"
PASS="pass-word-long-enough"; APPROVE="$PASS-approve"; export DOP_APPROVAL_PASSPHRASE="$APPROVE"
a() { HOME="$A" "$DOP" "$@"; }
FP="$WORKROOT/fakephone"
DOP_SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
(cd "$DOP_SRC" && go build -o "$FP" ./testdata/e2e/fakephone) || fail "build fakephone"

echo "=== [A0] admin, vault, a portable bearer"
printf "%s\n%s\n" "$PASS" "$APPROVE" | a admin init --passphrase-stdin >/dev/null
echo -n "$PASS" | a admin login --passphrase-stdin >/dev/null
a init --vault "$BARE" >/dev/null 2>&1
A_VAULT="$A/Library/Application Support/dop/vault"
cat > "$A_VAULT/vault.yaml" <<'YAML'
schema_version: v1
integrations:
  notion: {metadata: {u: "1"}, tokens: {read: {value: "ntn_phone_secret"}}}
grants:
  notion.read: {integration: notion, token: read, env_prefix: N}
YAML
out=$(a token issue --grants notion.read --name cam-shell --portable 2>&1)
echo "$out" | grep -qE '^tok_1' || { echo "$out"; fail "issue portable failed"; }
pass "vault ready"

echo "=== [P0] relay + pair a phone"
"$FP" relay --port-file "$WORKROOT/relay.url" & RELAY_PID=$!
for i in $(seq 1 50); do [[ -s "$WORKROOT/relay.url" ]] && break; sleep 0.1; done
RELAY=$(cat "$WORKROOT/relay.url"); [[ -n "$RELAY" ]] || fail "relay did not start"
( echo "$APPROVE" | DOP_PHONE_RELAY="$RELAY" HOME="$A" "$DOP" phone pair --passphrase-stdin --name "Test iPhone" >"$WORKROOT/pair.out" 2>"$WORKROOT/pair.err" ) & PAIR=$!
LINK=""
for i in $(seq 1 50); do LINK=$(sed -n 's/^link: //p' "$WORKROOT/pair.err" 2>/dev/null); [[ -n "$LINK" ]] && break; sleep 0.1; done
[[ "$LINK" == dopphone://pair\?r=* ]] || { cat "$WORKROOT/pair.err"; fail "no pairing link"; }
"$FP" pair --link "$LINK" --state "$WORKROOT/phone.json" --wait 20s >"$WORKROOT/phone.out" 2>&1 || { cat "$WORKROOT/phone.out"; fail "fake phone pairing failed"; }
wait $PAIR || { cat "$WORKROOT/pair.err"; fail "dop phone pair failed"; }
DEV=$(awk '/^fingerprint/{print $4}' "$WORKROOT/phone.out")
pass "paired $DEV"

# use_with SESSION → dop use without any passphrase, in the background
use_with() {
	( env -u DOP_APPROVAL_PASSPHRASE DOP_SESSION_ID="$1" HOME="$A" "$DOP" use cam-shell >"$WORKROOT/use.out" 2>"$WORKROOT/use.err" ) & USE=$!
}

echo "=== [U1] dop use → the phone approves"
use_with e2e-one
"$FP" answer --state "$WORKROOT/phone.json" --decision approve --wait 20s >"$WORKROOT/ans.out" 2>&1 || { cat "$WORKROOT/ans.out" "$WORKROOT/use.err"; fail "phone saw no card"; }
wait $USE || { cat "$WORKROOT/use.err"; fail "dop use failed after the phone approved"; }
grep -q '^export DOP_TOKEN=tok_1' "$WORKROOT/use.out" || { cat "$WORKROOT/use.out" "$WORKROOT/use.err"; fail "no export line"; }
grep -q "approved on a paired phone" "$WORKROOT/use.err" || { cat "$WORKROOT/use.err"; fail "use output"; }
grep -q "waiting for approval on the Mac or a paired phone (up to 5m)" "$WORKROOT/use.err" || { cat "$WORKROOT/use.err"; fail "no wait line"; }
grep -q "^answered local:[0-9a-f]* print-bearer approve" "$WORKROOT/ans.out" || { cat "$WORKROOT/ans.out"; fail "card kind / id"; }
pass "approved on the phone, no passphrase typed"

echo "=== [U2] another trust context → the phone denies"
use_with e2e-two
"$FP" answer --state "$WORKROOT/phone.json" --decision deny --wait 20s >"$WORKROOT/ans.out" 2>&1 || { cat "$WORKROOT/ans.out" "$WORKROOT/use.err"; fail "phone saw no card"; }
if wait $USE; then cat "$WORKROOT/use.out"; fail "dop use printed after a phone deny"; fi
grep -q DOP_TOKEN "$WORKROOT/use.out" && fail "bearer printed after a deny"
grep -q "denied on a paired phone" "$WORKROOT/use.err" || { cat "$WORKROOT/use.err"; fail "deny output"; }
pass "denied on the phone"

echo "=== [U3] audit"
LOG=$(find "$A" -name audit.jsonl | head -1)
grep '"phone_forwarded"' "$LOG" | grep -q '"surface":"local"' || fail "no local phone_forwarded"
[[ $(grep '"phone_decision"' "$LOG" | grep '"surface":"local"' | grep -c "\"device_id\":\"$DEV\"") == 2 ]] || { grep phone_ "$LOG"; fail "phone_decision events"; }
grep '"print_approval_granted"' "$LOG" | grep -q '"channel":"phone_device"' || fail "grant not marked phone_device"
pass "forwarded + decisions + grant channel in the audit log"

echo ""
echo "phone local approvals e2e: PASS"
