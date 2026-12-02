#!/usr/bin/env bash
# dpi-dds / dop-guv e2e: the phone is an admin machine of its own and
# answers while the Mac is off — no server holds a key. The "phone" is
# mobile/dopcore driven by testdata/e2e/phonecore (what the app calls),
# its Secure Enclave decision key is the software fakephone. Everything
# lives under /tmp; the only daemons touched are this script's own.
#
#   A = the operator's Mac (admin, vault, portable bearer; pairs the phone)
#   P = the phone's dop core (joins as its own admin, A approves)
#   S = a server (cache install) asking `dop use --remote`
#
#   [J1] the phone's decision key is paired (A); the core joins as an admin; A approves; Mac offline
#   [Q1] a server's lease request shows in the core's pending list, without unlocking
#   [L0] approving without unlocking fails; nothing is granted
#   [L1] unlock + the phone's signed 30m → the server gets its lease; audit says via phone
#   [L2] a decision for another request is refused
#   [L3] reject → the server is told
#   [C1] remote claim approved by the core
#   [K1] the core holds no session afterwards (socket gone)
#   [R1] phone remove also removes its admin entry and co-ownership
set -euo pipefail
DOP="${DOP_BIN:-$(pwd)/dop}"
[[ -x "$DOP" ]] || { echo "no dop"; exit 2; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }
WORKROOT=$(mktemp -d /tmp/dop-pa-XXXX)
RELAY_PID=""; USE=""
cleanup() {
	[[ -n "$USE" ]] && kill "$USE" 2>/dev/null || true
	[[ -n "${MKADMIN:-}" ]] && kill "$MKADMIN" 2>/dev/null || true
	pkill -f "$WORKROOT" 2>/dev/null || true
	[[ -n "$RELAY_PID" ]] && { kill "$RELAY_PID"; wait "$RELAY_PID"; } 2>/dev/null || true
	HOME="$WORKROOT/a" "$DOP" admin logout >/dev/null 2>&1 || true
	[[ -n "${KEEP:-}" ]] || rm -rf "$WORKROOT"
}
trap cleanup EXIT
export DOP_NO_TUI=1 DOP_NO_KEYCHAIN=1 DOP_NO_NOTIFY=1 DOP_ALLOW_FILE_KEYS=1 DOP_NO_AUTO_PULL=1 DOP_NO_WATCH=1 DOP_NO_POPUP=1 DOP_PHONE_POLL=200ms
unset DOP_PHONE_RELAY DOP_HOME DOP_ADMIN_SOCK
BARE="$WORKROOT/bare"; A="$WORKROOT/a"; P="$WORKROOT/p"; S="$WORKROOT/s"; mkdir -p "$A" "$P" "$S"
PASS="pass-word-long-enough"; APPROVE="$PASS-approve"
PASS_P="phone-pass-word-long-enough"; APPROVE_P="$PASS_P-approve"
SOCK="$WORKROOT/p.sock"
a() { HOME="$A" DOP_APPROVAL_PASSPHRASE="$APPROVE" "$DOP" "$@"; }
s() { HOME="$S" "$DOP" "$@"; }
DOP_SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
FP="$WORKROOT/fakephone"; PC="$WORKROOT/phonecore"
(cd "$DOP_SRC" && go build -o "$FP" ./testdata/e2e/fakephone && go build -o "$PC" ./testdata/e2e/phonecore) || fail "build helpers"
pc() { env -u HOME "$PC" -home "$P/dop" -sock "$SOCK" "$@"; }

echo "=== [A0] Mac: admin, vault, a portable bearer, a PIN bearer"
printf "%s\n%s\n" "$PASS" "$APPROVE" | a admin init --passphrase-stdin >/dev/null
echo -n "$PASS" | a admin login --passphrase-stdin >/dev/null
a init --vault "$BARE" >/dev/null 2>&1
A_VAULT="$A/Library/Application Support/dop/vault"
[[ -d "$A_VAULT" ]] || A_VAULT="$A/.config/dop/vault"
cat > "$A_VAULT/vault.yaml" <<'YAML'
schema_version: v1
integrations:
  notion: {metadata: {u: "1"}, tokens: {read: {value: "ntn_phone_secret"}}}
grants:
  notion.read: {integration: notion, token: read, env_prefix: N}
YAML
# A protected integration of the Mac's: the phone must co-own it to lease
# cam-shell (dop-6ll), as with the operator's boiler.superadmin.cam.
echo -n "$APPROVE" | a integration add --name vip --token api=vip_secret:read-only --protected --passphrase-stdin >/dev/null 2>&1 || fail "protected integration"
a grant add --id vip.api --integration vip --token api >/dev/null 2>&1 || fail "protected grant"
out=$(echo -n "$APPROVE" | a token issue --grants notion.read,vip.api --name cam-shell --portable --lease-cap 30m --passphrase-stdin 2>&1)
echo "$out" | grep -qE '^tok_1' || { echo "$out"; fail "issue portable failed"; }
issue=$(a token issue --grants notion.read --name remote-bot 2>&1)
BEARER=$(echo "$issue" | grep -E '^tok_1' | head -1)
BOT_PIN=$(echo "$issue" | grep -E '^[A-Z]{2}-[A-Z]{2}-[A-Z]{2}$' | head -1)
[[ -n "$BEARER" && -n "$BOT_PIN" ]] || { echo "$issue"; fail "issue PIN bearer failed"; }
a push >/dev/null 2>&1 || fail "admin push failed"
s init --cache "$BARE" >/dev/null 2>&1 || fail "server attach failed"
pass "vault ready"

echo "=== [J1] phone: decision key paired by the Mac, core joins as its own admin"
"$FP" relay --port-file "$WORKROOT/relay.url" & RELAY_PID=$!
for i in $(seq 1 50); do [[ -s "$WORKROOT/relay.url" ]] && break; sleep 0.1; done
RELAY=$(cat "$WORKROOT/relay.url"); [[ -n "$RELAY" ]] || fail "relay did not start"
( echo "$APPROVE" | a phone pair --relay "$RELAY" --passphrase-stdin --name "Test iPhone" >"$WORKROOT/pair.out" 2>"$WORKROOT/pair.err" ) & PAIR=$!
LINK=""
for i in $(seq 1 50); do LINK=$(sed -n 's/^link: //p' "$WORKROOT/pair.err" 2>/dev/null); [[ -n "$LINK" ]] && break; sleep 0.1; done
[[ "$LINK" == dopphone://pair\?r=* ]] || { cat "$WORKROOT/pair.err"; fail "no pairing link"; }
"$FP" pair --link "$LINK" --state "$WORKROOT/phone.json" --wait 20s >"$WORKROOT/phone.out" 2>&1 || { cat "$WORKROOT/phone.out"; fail "fake phone pairing"; }
wait $PAIR || { cat "$WORKROOT/pair.err"; fail "dop phone pair"; }
a push >/dev/null 2>&1 || true
[[ $(pc isadmin) == false ]] || fail "core claims to be an admin before joining"
# dop-4rd: pairing makes it an admin; nothing is typed on the phone. The
# Mac sends a signed admin-setup card (vault URL, PIN) through the inbox,
# the phone approves it, joins, and the Mac approves the join.
( echo -n "$APPROVE" | a phone make-admin "Test iPhone" --passphrase-stdin >"$WORKROOT/approve.log" 2>&1 ) & MKADMIN=$!
SETUP=$("$FP" setup --state "$WORKROOT/phone.json" --wait 30s) || { cat "$WORKROOT/approve.log"; fail "no admin-setup card"; }
read -r SETUP_URL PIN SETUP_SSH <<<"$SETUP"
[[ ( "$SETUP_URL" == "$BARE" || "$SETUP_URL" == "file://$BARE" ) && "$PIN" =~ ^[A-Z]{2}-[A-Z]{2}-[A-Z]{2}$ && "$SETUP_SSH" == "-" ]] || fail "setup card: $SETUP"
"$FP" answer --state "$WORKROOT/phone.json" --decision approve --wait 30s >/dev/null || fail "phone did not answer the setup card"
pc join "$SETUP_URL" "$PIN" "$PASS_P" "$APPROVE_P" >"$WORKROOT/join.log" 2>&1 & JOIN=$!
wait $MKADMIN || { cat "$WORKROOT/approve.log"; cat "$WORKROOT/join.log"; fail "phone make-admin"; }
grep -q "Test iPhone is an admin" "$WORKROOT/approve.log" || { cat "$WORKROOT/approve.log"; fail "make-admin did not finish"; }
grep -q "Test iPhone co-owns what you own: vip" "$WORKROOT/approve.log" || { cat "$WORKROOT/approve.log"; fail "device join did not share the Mac's protected integration"; }
a team share-owned --with "Test iPhone" 2>&1 | grep -q "already co-owns" || fail "share-owned is not idempotent"
a phone make-admin "Test iPhone" 2>&1 | grep -q "already an admin" || fail "make-admin does not see the link"
JOIN_RC=0; wait $JOIN || JOIN_RC=$?
[[ $JOIN_RC == 0 ]] || { cat "$WORKROOT/join.log"; fail "join exited $JOIN_RC"; }
[[ -f "$P/dop/keys/admin.age.enc" ]] || fail "phone has no admin key of its own"
[[ $(pc isadmin) == true ]] || fail "core does not see its admin key"
[[ ! -S "$SOCK" ]] || fail "join left a session open"
a admin logout >/dev/null 2>&1
for i in $(seq 1 20); do a admin status 2>&1 | grep -q "^locked" && break; sleep 0.2; done
pass "phone is an admin with its own key; Mac offline"

stage() {
	find "$S" -type d -name leases -exec rm -rf {} + 2>/dev/null || true
	( s use cam-shell --remote --agent-name buzz-reader >"$WORKROOT/use.out" 2>"$WORKROOT/use.err" ) & USE=$!
	REQ=""
	for i in $(seq 1 60); do
		pc pull >/dev/null 2>&1 || true
		REQ=$(pc pending | grep -oE '"id":"lease:[0-9a-f]+"' | head -1 | sed 's/"id":"//; s/"$//' || true)
		[[ -n "$REQ" ]] && break; sleep 0.3
	done
	[[ -n "$REQ" ]] || { cat "$WORKROOT/use.err"; fail "lease request never showed in the core's pending list"; }
}

echo "=== [Q1] pending list without unlocking"
stage
pc pending >"$WORKROOT/pending.json"
grep -q '"kind":"lease"' "$WORKROOT/pending.json" && grep -q '"subject":"cam-shell"' "$WORKROOT/pending.json" && grep -q '"options":\["10m","30m","1h"\]' "$WORKROOT/pending.json" || { cat "$WORKROOT/pending.json"; fail "pending card"; }
grep -q '"issued_at":"0001' "$WORKROOT/pending.json" && fail "no issued_at"
pass "card listed: $REQ"

echo "=== [L0] approve without unlocking fails"
"$FP" sign --state "$WORKROOT/phone.json" --request-id "$REQ" --choice 30m --out "$WORKROOT/d.json"
if pc approve-locked "$REQ" "$WORKROOT/d.json" >"$WORKROOT/l0.log" 2>&1; then cat "$WORKROOT/l0.log"; fail "approved while locked"; fi
grep -q "locked" "$WORKROOT/l0.log" || { cat "$WORKROOT/l0.log"; fail "wrong refusal"; }
if pc approve "wrong-pass-word-long" "$REQ" "$WORKROOT/d.json" >"$WORKROOT/l0b.log" 2>&1; then fail "a wrong passphrase unlocked"; fi
pass "locked: refused; wrong passphrase: refused"

echo "=== [L1] unlock + the phone's 30m"
pc approve "$PASS_P" "$REQ" "$WORKROOT/d.json" >"$WORKROOT/l1.log" 2>&1 || { cat "$WORKROOT/l1.log"; fail "core approve"; }
wait $USE || { cat "$WORKROOT/use.err"; fail "server did not get its lease"; }; USE=""
grep -q '^export DOP_TOKEN=' "$WORKROOT/use.out" || fail "no lease exported"
AUDIT="$P/dop/logs/audit.jsonl"
grep '"use_remote_approved"' "$AUDIT" | grep -q '"via":"phone"' || { cat "$AUDIT"; fail "audit lacks via=phone"; }
grep '"use_remote_approved"' "$AUDIT" | grep -q '"lease":"30m0s"' || fail "lease is not the phone's 30m"
[[ ! -S "$SOCK" ]] || fail "session still open after the answer"
pc pull >"$WORKROOT/sync.log" 2>&1 || { cat "$WORKROOT/sync.log"; fail "sync (pull + push) after the answer"; }
pass "server leased for 30m by the phone alone; sync clean"

echo "=== [L2] a decision signed for another request is refused"
stage
"$FP" sign --state "$WORKROOT/phone.json" --request-id "lease:0000000000000000000000000000000000000000" --choice 10m --out "$WORKROOT/d2.json"
if pc approve "$PASS_P" "$REQ" "$WORKROOT/d2.json" >"$WORKROOT/l2.log" 2>&1; then fail "approved with another request's decision"; fi
grep -q "decision is for" "$WORKROOT/l2.log" || { cat "$WORKROOT/l2.log"; fail "wrong refusal"; }
pass "mismatched decision refused"

echo "=== [L3] reject"
pc reject "$REQ" >"$WORKROOT/l3.log" 2>&1 || { cat "$WORKROOT/l3.log"; fail "reject"; }
if wait $USE; then fail "server got a lease after a reject"; fi; USE=""
grep -q "rejected" "$WORKROOT/use.err" || { cat "$WORKROOT/use.err"; fail "server not told"; }
pass "rejected, server told"

echo "=== [C1] remote claim approved by the core"
out=$(HOME="$S" DOP_TOKEN="$BEARER" "$DOP" claim --remote --key-type p256 "$BOT_PIN" 2>&1)
echo "$out" | grep -q "staged remote-bot for approval" || { echo "$out"; fail "remote claim did not stage"; }
CID=""
for i in $(seq 1 40); do pc pull >/dev/null 2>&1 || true; CID=$(pc pending | grep -oE '"id":"claim:[0-9a-f]+"' | head -1 | sed 's/"id":"//; s/"$//' || true); [[ -n "$CID" ]] && break; sleep 0.3; done
[[ -n "$CID" ]] || fail "claim never listed"
"$FP" sign --state "$WORKROOT/phone.json" --request-id "$CID" --out "$WORKROOT/c.json"
pc approve "$PASS_P" "$CID" "$WORKROOT/c.json" >"$WORKROOT/c1.log" 2>&1 || { cat "$WORKROOT/c1.log"; fail "core approve claim"; }
grep '"claim"' "$AUDIT" | grep -q '"via":"phone"' || { tail -5 "$AUDIT"; fail "claim not approved via phone"; }
pass "remote claim approved by the phone alone"

echo "=== [K1] no session left"
[[ ! -S "$SOCK" ]] || fail "socket left behind"
pass "locked"

echo "=== [R1] removing the phone removes its admin (dop-4rd)"
echo -n "$PASS" | a admin login --passphrase-stdin >/dev/null
a team list 2>&1 | grep -q "Test iPhone" || fail "phone admin missing from team list before removal"
echo -n "$APPROVE" | a phone remove "Test iPhone" --passphrase-stdin >"$WORKROOT/rm.log" 2>&1 || { cat "$WORKROOT/rm.log"; fail "phone remove"; }
grep -q "Test iPhone removed" "$WORKROOT/rm.log" || { cat "$WORKROOT/rm.log"; fail "admin entry not removed with the phone"; }
grep -q "no longer co-owner" "$WORKROOT/rm.log" || { cat "$WORKROOT/rm.log"; fail "co-ownership not dropped"; }
a team list 2>&1 | grep -q "Test iPhone" && fail "phone admin still in team list"
pass "phone, its admin entry and co-ownership removed together"

echo ""
echo "phone admin e2e: PASS"
