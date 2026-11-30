#!/usr/bin/env bash
# dop-cd4.1 e2e: phone approver, Mac side, against a fake relay + a
# software phone (testdata/e2e/fakephone, built from internal/phone/phonetest).
# Machine A = admin Mac. Machine B = server (cache install).
#
#   [P1] dop phone pair: QR link → phone responds → fingerprint → passphrase → stored, confirmed
#   [P2] wrong passphrase → pairing refused, phone sees rejected
#   [P3] dop phone list shows the phone; dop phone test gets a verified answer
#   [L1] lease approved with --device-decision (no passphrase); lease = the phone's choice
#   [L2] decisions refused: other request id, unpaired key, choice outside the options, flags mixed
#   [C1] remote claim approved with --device-decision
#   [R1] dop phone remove → its decisions stop counting
set -euo pipefail
DOP="${DOP_BIN:-$(pwd)/dop}"
[[ -x "$DOP" ]] || { echo "no dop"; exit 2; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }
WORKROOT=$(mktemp -d /tmp/dop-phone-XXXX)
RELAY_PID=""
cleanup() {
	[[ -n "$RELAY_PID" ]] && { kill "$RELAY_PID"; wait "$RELAY_PID"; } 2>/dev/null || true
	HOME="$WORKROOT/a" "$DOP" admin logout >/dev/null 2>&1 || true
	rm -rf "$WORKROOT"
}
trap cleanup EXIT
# DOP_NO_WATCH: no native dialogs from the sandbox daemon.
export DOP_NO_TUI=1 DOP_NO_KEYCHAIN=1 DOP_NO_NOTIFY=1 DOP_ALLOW_FILE_KEYS=1 DOP_NO_AUTO_PULL=1 DOP_NO_WATCH=1 DOP_PHONE_POLL=200ms
unset DOP_PHONE_RELAY
BARE="$WORKROOT/bare"; A="$WORKROOT/a"; B="$WORKROOT/b"; mkdir -p "$A" "$B"
PASS="pass-word-long-enough"; APPROVE="$PASS-approve"; export DOP_APPROVAL_PASSPHRASE="$APPROVE"
a() { HOME="$A" "$DOP" "$@"; }
b() { HOME="$B" "$DOP" "$@"; }
FP="$WORKROOT/fakephone"
DOP_SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
(cd "$DOP_SRC" && go build -o "$FP" ./testdata/e2e/fakephone) || fail "build fakephone"

echo "=== [A0] admin, vault, a portable bearer (cap 30m) and a PIN bearer"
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
out=$(a token issue --grants notion.read --name cam-shell --portable --lease-cap 30m 2>&1)
echo "$out" | grep -qE '^tok_1' || { echo "$out"; fail "issue portable failed"; }
issue=$(a token issue --grants notion.read --name remote-bot 2>&1)
BEARER=$(echo "$issue" | grep -E '^tok_1' | head -1)
PIN=$(echo "$issue" | grep -E '^[A-Z]{2}-[A-Z]{2}-[A-Z]{2}$' | head -1)
[[ -n "$BEARER" && -n "$PIN" ]] || { echo "$issue"; fail "issue PIN bearer failed"; }
a push >/dev/null 2>&1 || fail "admin push failed"
b init --cache "$BARE" >/dev/null 2>&1 || fail "server attach failed"
pass "vault ready"

echo "=== [P0] fake relay"
"$FP" relay --port-file "$WORKROOT/relay.url" & RELAY_PID=$!
for i in $(seq 1 50); do [[ -s "$WORKROOT/relay.url" ]] && break; sleep 0.1; done
RELAY=$(cat "$WORKROOT/relay.url"); [[ -n "$RELAY" ]] || fail "relay did not start"
pass "relay at $RELAY"

# pair_with PASSPHRASE STATEFILE → runs dop phone pair + the fake phone
pair_with() {
	rm -f "$WORKROOT/pair.err"
	( echo "$1" | DOP_PHONE_RELAY="$RELAY" HOME="$A" "$DOP" phone pair --passphrase-stdin --name "Test iPhone" >"$WORKROOT/pair.out" 2>"$WORKROOT/pair.err" ) & PAIR=$!
	LINK=""
	for i in $(seq 1 50); do LINK=$(sed -n 's/^link: //p' "$WORKROOT/pair.err" 2>/dev/null); [[ -n "$LINK" ]] && break; sleep 0.1; done
	[[ "$LINK" == dopphone://pair\?r=* ]] || { cat "$WORKROOT/pair.err"; fail "no pairing link"; }
	"$FP" pair --link "$LINK" --state "$2" --wait 20s >"$WORKROOT/phone.out" 2>&1 || { cat "$WORKROOT/phone.out"; fail "fake phone pairing failed"; }
	PAIR_RC=0; wait $PAIR || PAIR_RC=$?
}

echo "=== [P1] pair a phone"
pair_with "$APPROVE" "$WORKROOT/phone.json"
[[ $PAIR_RC == 0 ]] || { cat "$WORKROOT/pair.err"; fail "dop phone pair failed"; }
grep -q "^state confirmed" "$WORKROOT/phone.out" || { cat "$WORKROOT/phone.out"; fail "phone not confirmed"; }
PHONE_FP=$(awk '/^fingerprint/{print $2}' "$WORKROOT/phone.out"); DEV=$(awk '/^fingerprint/{print $4}' "$WORKROOT/phone.out")
grep -q "Fingerprint:  $PHONE_FP" "$WORKROOT/pair.err" || { cat "$WORKROOT/pair.err"; fail "fingerprints differ"; }
grep -q "Device id:    $DEV" "$WORKROOT/pair.err" || fail "device id not shown"
pass "paired $DEV ($PHONE_FP) — same fingerprint on both sides"

echo "=== [P2] wrong passphrase → refused"
pair_with "not-the-passphrase" "$WORKROOT/phone2.json"
[[ $PAIR_RC != 0 ]] || fail "pairing with a wrong passphrase succeeded"
grep -q "^state rejected" "$WORKROOT/phone.out" || { cat "$WORKROOT/phone.out"; fail "phone not told rejected"; }
pass "refused, phone sees rejected"

echo "=== [P3] list + test"
out=$(a phone list 2>&1)
echo "$out" | grep -q "$DEV" && echo "$out" | grep -q "Test iPhone" && echo "$out" | grep -q "$PHONE_FP" || { echo "$out"; fail "phone list"; }
[[ $(echo "$out" | grep -c "Test iPhone") == 1 ]] || { echo "$out"; fail "refused phone was stored"; }
a phone list --json | grep -q inbox_token && fail "phone list --json leaks the inbox token"
( a phone test --wait 20s >"$WORKROOT/test.out" 2>"$WORKROOT/test.err" ) & TEST=$!
"$FP" answer --state "$WORKROOT/phone.json" --decision approve --wait 20s >/dev/null || { cat "$WORKROOT/test.err"; fail "phone saw no test card"; }
wait $TEST || { cat "$WORKROOT/test.out" "$WORKROOT/test.err"; fail "phone test failed"; }
grep -q "approve — signature verified" "$WORKROOT/test.out" || { cat "$WORKROOT/test.out"; fail "phone test result"; }
pass "list + test ok"

# stage_lease → REQ (full request id)
stage_lease() {
	find "$B" -type d -name leases -exec rm -rf {} + 2>/dev/null || true
	( b use cam-shell --remote --agent-name buzz-reader >"$WORKROOT/use.out" 2>"$WORKROOT/use.err" ) & USE=$!
	REQ=""
	for i in $(seq 1 30); do a pull >/dev/null 2>&1 || true
		REQ=$(ls "$A_VAULT/pending-use" 2>/dev/null | grep -v lease | sed -n 's/\.json$//p' | head -1 || true); [[ -n "$REQ" ]] && break; sleep 1; done
	[[ -n "$REQ" ]] || { cat "$WORKROOT/use.err"; fail "lease request not staged"; }
}
sign() { "$FP" sign --state "${STATE:-$WORKROOT/phone.json}" --out "$WORKROOT/d.json" "$@"; }

echo "=== [L1] lease approved by the phone's signed decision"
stage_lease
sign --request-id "lease:$REQ" --decision approve --choice 30m
a approve-remote --use "$REQ" --device-decision "$WORKROOT/d.json" </dev/null >"$WORKROOT/ap.log" 2>&1 || { cat "$WORKROOT/ap.log"; fail "device-decision approve failed"; }
grep -q "approved on phone Test iPhone" "$WORKROOT/ap.log" && grep -q "for 30m" "$WORKROOT/ap.log" || { cat "$WORKROOT/ap.log"; fail "approve output"; }
wait $USE || { cat "$WORKROOT/use.err"; fail "server did not get the lease"; }
grep -q '^export DOP_TOKEN=' "$WORKROOT/use.out" || fail "no lease exported"
grep -q '"via":"phone"' "$A/Library/Application Support/dop/logs/audit.jsonl" 2>/dev/null || grep -rq '"via":"phone"' "$A" 2>/dev/null || fail "audit lacks via=phone"
pass "leased for the phone's 30m, no passphrase"

echo "=== [L2] bad decisions refused"
stage_lease
refuse() { if a approve-remote --use "$REQ" "$@" </dev/null >"$WORKROOT/bad.log" 2>&1; then cat "$WORKROOT/bad.log"; fail "accepted: $*"; fi; }
sign --request-id "lease:0000$REQ" --decision approve --choice 10m; refuse --device-decision "$WORKROOT/d.json"
sign --request-id "lease:$REQ" --decision approve --choice 4h;      refuse --device-decision "$WORKROOT/d.json"
sign --request-id "lease:$REQ" --decision deny;                     refuse --device-decision "$WORKROOT/d.json"
sign --request-id "lease:$REQ" --decision approve --choice 10m --at 2020-01-01T00:00:00Z; refuse --device-decision "$WORKROOT/d.json"
STATE="$WORKROOT/phone2.json" sign --request-id "lease:$REQ" --decision approve --choice 10m; refuse --device-decision "$WORKROOT/d.json"
sign --request-id "lease:$REQ" --decision approve --choice 10m
sed -i '' 's/"choice":"10m"/"choice":"1h"/' "$WORKROOT/d.json";    refuse --device-decision "$WORKROOT/d.json"
sign --request-id "lease:$REQ" --decision approve --choice 10m
refuse --device-decision "$WORKROOT/d.json" --lease 30m
refuse --device-decision "$WORKROOT/d.json" --passphrase-stdin
pass "wrong request, choice, deny, stale, unpaired key, tampered, mixed flags: all refused"
a approve-remote --use "$REQ" --reject >/dev/null 2>&1; wait $USE || true

echo "=== [C1] remote claim approved by the phone"
out=$(HOME="$B" DOP_TOKEN="$BEARER" "$DOP" claim --remote --key-type p256 "$PIN" 2>&1)
echo "$out" | grep -q "staged remote-bot for approval" || { echo "$out"; fail "remote claim did not stage"; }
a pull >/dev/null 2>&1 || true
LOOKUP=$(ls "$A_VAULT/pending-remote-claims" 2>/dev/null | sed -n 's/\.json$//p' | head -1 || true); [[ -n "$LOOKUP" ]] || fail "claim not visible"
sign --request-id "lease:$LOOKUP" --decision approve
refuse_claim() { if a approve-remote --subject remote-bot "$@" </dev/null >"$WORKROOT/bad.log" 2>&1; then cat "$WORKROOT/bad.log"; fail "claim accepted: $*"; fi; }
refuse_claim --device-decision "$WORKROOT/d.json"
sign --request-id "claim:$LOOKUP" --decision approve --choice 10m; refuse_claim --device-decision "$WORKROOT/d.json"
sign --request-id "claim:$LOOKUP" --decision approve
a approve-remote --subject remote-bot --device-decision "$WORKROOT/d.json" </dev/null >"$WORKROOT/apc.log" 2>&1 || { cat "$WORKROOT/apc.log"; fail "claim approve failed"; }
grep -q "approved remote-bot" "$WORKROOT/apc.log" || { cat "$WORKROOT/apc.log"; fail "claim approve output"; }
pass "remote claim approved by the phone (lease-kind id and a stray choice refused first)"

echo "=== [R1] remove → decisions stop counting"
stage_lease
echo "$APPROVE" | a phone remove "Test iPhone" --passphrase-stdin >/dev/null 2>&1 || fail "phone remove failed"
a phone list | grep -q "$DEV" && fail "phone still listed"
sign --request-id "lease:$REQ" --decision approve --choice 10m; refuse --device-decision "$WORKROOT/d.json"
grep -q "not a paired phone" "$WORKROOT/bad.log" || { cat "$WORKROOT/bad.log"; fail "wrong refusal reason"; }
a approve-remote --use "$REQ" --reject >/dev/null 2>&1; wait $USE || true
pass "removed phone refused"

echo ""
echo "phone approver e2e: PASS"
