#!/usr/bin/env bash
# dop-jhc e2e: approver host. The phone approves while the operator's Mac
# is off: an always-on host with its own admin identity forwards the open
# questions to the phone it paired and acts only on its signed answers.
# Fake relay + software phone (testdata/e2e/fakephone). Everything lives
# under /tmp; the only daemons touched are this script's own.
#
#   A = the operator's Mac (admin, vault, portable bearer)
#   H = the approver host (joins as a separate-identity admin, A approves)
#   S = a server (cache install) asking `dop use --remote`
#
#   [J1] H joins with its own identity; A approves the join
#   [J2] H pairs the phone (paired_by = H); A goes offline (daemon stopped)
#   [R0] set-passphrase checks + writes 0600; run refuses a file readable by others; check passes
#   [R1] run: health endpoint up, session unlocked, host mode
#   [G1] host session refuses token issue, passphrase approvals, logout
#   [L1] server's lease request → H forwards → phone approves 30m → server gets the lease
#   [L2] phone denies → server told rejected
#   [C1] remote claim → phone approves through the host
#   [L3] Mac back online answers first → H withdraws the card, approves nothing
#   [S1] SIGTERM stops the host, socket gone
set -euo pipefail
DOP="${DOP_BIN:-$(pwd)/dop}"
[[ -x "$DOP" ]] || { echo "no dop"; exit 2; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; [[ -f "${WORKROOT:-}/host.log" ]] && { echo "--- host log" >&2; tail -30 "$WORKROOT/host.log" >&2; }; exit 1; }
WORKROOT=$(mktemp -d /tmp/dop-ah-XXXX)
RELAY_PID=""; HOST_PID=""; USE=""
cleanup() {
	[[ -n "$USE" ]] && kill "$USE" 2>/dev/null || true
	[[ -n "$HOST_PID" ]] && { kill "$HOST_PID"; wait "$HOST_PID"; } 2>/dev/null || true
	[[ -n "$RELAY_PID" ]] && { kill "$RELAY_PID"; wait "$RELAY_PID"; } 2>/dev/null || true
	HOME="$WORKROOT/a" "$DOP" admin logout >/dev/null 2>&1 || true
	DOP_HOME="$WORKROOT/h/dop" HOME="$WORKROOT/h" "$DOP" admin logout >/dev/null 2>&1 || true
	rm -rf "$WORKROOT"
}
trap cleanup EXIT
export DOP_NO_TUI=1 DOP_NO_KEYCHAIN=1 DOP_NO_NOTIFY=1 DOP_ALLOW_FILE_KEYS=1 DOP_NO_AUTO_PULL=1 DOP_NO_WATCH=1 DOP_NO_POPUP=1 DOP_PHONE_POLL=200ms
unset DOP_PHONE_RELAY DOP_HOME DOP_APPROVER_PASSPHRASE_FILE DOP_APPROVER_HEALTH_ADDR
BARE="$WORKROOT/bare"; A="$WORKROOT/a"; H="$WORKROOT/h"; S="$WORKROOT/s"; mkdir -p "$A" "$H" "$S"
PASS="pass-word-long-enough"; APPROVE="$PASS-approve"
PASS_H="host-pass-word-long-enough"; APPROVE_H="$PASS_H-approve"
a() { HOME="$A" DOP_APPROVAL_PASSPHRASE="$APPROVE" "$DOP" "$@"; }
h() { HOME="$H" DOP_HOME="$H/dop" "$DOP" "$@"; }
s() { HOME="$S" "$DOP" "$@"; }
H_ROOT="$H/dop"
FP="$WORKROOT/fakephone"
DOP_SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
(cd "$DOP_SRC" && go build -o "$FP" ./testdata/e2e/fakephone) || fail "build fakephone"

echo "=== [A0] Mac: admin, vault, a portable bearer (cap 30m)"
printf "%s\n%s\n" "$PASS" "$APPROVE" | a admin init --passphrase-stdin >/dev/null
echo -n "$PASS" | a admin login --passphrase-stdin >/dev/null
a init --vault "$BARE" >/dev/null 2>&1
A_VAULT="$A/Library/Application Support/dop/vault"
[[ -d "$A_VAULT" ]] || A_VAULT="$A/.config/dop/vault"
cat > "$A_VAULT/vault.yaml" <<'YAML'
schema_version: v1
integrations:
  notion: {metadata: {u: "1"}, tokens: {read: {value: "ntn_host_secret"}}}
grants:
  notion.read: {integration: notion, token: read, env_prefix: N}
YAML
out=$(a token issue --grants notion.read --name cam-shell --portable --lease-cap 30m 2>&1)
echo "$out" | grep -qE '^tok_1' || { echo "$out"; fail "issue portable failed"; }
issue=$(a token issue --grants notion.read --name remote-bot 2>&1)
BEARER=$(echo "$issue" | grep -E '^tok_1' | head -1)
PIN=$(echo "$issue" | grep -E '^[A-Z]{2}-[A-Z]{2}-[A-Z]{2}$' | head -1)
[[ -n "$BEARER" && -n "$PIN" ]] || { echo "$issue"; fail "issue PIN bearer failed"; }
BOT_PIN="$PIN"
a push >/dev/null 2>&1 || fail "admin push failed"
s init --cache "$BARE" >/dev/null 2>&1 || fail "server attach failed"
pass "vault ready"

echo "=== [J1] host joins as a separate-identity admin, Mac approves"
a team invite --name approver-host --pin-ttl 5m >"$WORKROOT/invite.log" 2>&1 || { cat "$WORKROOT/invite.log"; fail "invite"; }
PIN=$( (grep -oE 'PIN:.*[A-Z]{2}-[A-Z]{2}-[A-Z]{2}' "$WORKROOT/invite.log" || true) | head -1 | awk '{print $2}')
INVITE_ID=$( (grep -oE 'invite_id: +[0-9a-f]+' "$WORKROOT/invite.log" || true) | awk '{print $2}')
[[ -n "$PIN" && -n "$INVITE_ID" ]] || { cat "$WORKROOT/invite.log"; fail "no PIN / invite id"; }
printf "%s\n%s\n%s\n" "$PASS_H" "$APPROVE_H" "$PASS_H" | h admin join --passphrase-stdin --timeout 3m "$BARE" "$PIN" >"$WORKROOT/join.log" 2>&1 &
JOIN=$!
for _ in $(seq 1 60); do grep -q "response pushed" "$WORKROOT/join.log" 2>/dev/null && break; kill -0 $JOIN 2>/dev/null || break; sleep 0.5; done
grep -q "response pushed" "$WORKROOT/join.log" || { cat "$WORKROOT/join.log"; fail "join never pushed"; }
echo -n "$APPROVE" | a team approve-invite --passphrase-stdin "$INVITE_ID" >"$WORKROOT/approve.log" 2>&1 || { cat "$WORKROOT/approve.log"; fail "approve-invite"; }
JOIN_RC=0; wait $JOIN || JOIN_RC=$?
[[ $JOIN_RC == 0 ]] || { cat "$WORKROOT/join.log"; fail "join exited $JOIN_RC"; }
[[ -f "$H_ROOT/keys/admin.age.enc" ]] || fail "host has no admin key of its own"
pass "host is an admin with its own key"

echo "=== [P0] fake relay"
"$FP" relay --port-file "$WORKROOT/relay.url" & RELAY_PID=$!
for i in $(seq 1 50); do [[ -s "$WORKROOT/relay.url" ]] && break; sleep 0.1; done
RELAY=$(cat "$WORKROOT/relay.url"); [[ -n "$RELAY" ]] || fail "relay did not start"

echo "=== [J2] host pairs the phone (setup session), Mac goes offline"
echo -n "$PASS_H" | h admin login --passphrase-stdin >/dev/null 2>&1 || fail "host setup login"
( echo "$APPROVE_H" | h phone pair --relay "$RELAY" --passphrase-stdin --name "Test iPhone" >"$WORKROOT/pair.out" 2>"$WORKROOT/pair.err" ) & PAIR=$!
LINK=""
for i in $(seq 1 50); do LINK=$(sed -n 's/^link: //p' "$WORKROOT/pair.err" 2>/dev/null); [[ -n "$LINK" ]] && break; sleep 0.1; done
[[ "$LINK" == dopphone://pair\?r=* ]] || { cat "$WORKROOT/pair.err"; fail "no pairing link"; }
"$FP" pair --link "$LINK" --state "$WORKROOT/phone.json" --wait 20s >"$WORKROOT/phone.out" 2>&1 || { cat "$WORKROOT/phone.out"; fail "fake phone pairing"; }
wait $PAIR || { cat "$WORKROOT/pair.err"; fail "dop phone pair"; }
grep -q "^state confirmed" "$WORKROOT/phone.out" || fail "phone not confirmed"
h admin logout >/dev/null 2>&1
a admin logout >/dev/null 2>&1
locked() { local o; o=$("$@" admin status 2>&1 || true); grep -q "^locked" <<<"$o"; }
for i in $(seq 1 20); do locked a && break; sleep 0.2; done
locked a || fail "Mac session still up"
for i in $(seq 1 20); do locked h && break; sleep 0.2; done
pass "phone paired with the host; Mac offline"

echo "=== [R0] passphrase file must be 0600"
PF="$H_ROOT/approver-host.passphrase"
if echo "wrong-pass-word-long" | h approver-host set-passphrase --passphrase-stdin >/dev/null 2>&1; then fail "set-passphrase took a wrong passphrase"; fi
[[ -e "$PF" ]] && fail "wrong passphrase written"
echo "$PASS_H" | h approver-host set-passphrase --passphrase-stdin >/dev/null 2>&1 || fail "set-passphrase"
[[ $(stat -f %Lp "$PF" 2>/dev/null || stat -c %a "$PF") == 600 ]] || fail "passphrase file not 0600"
chmod 644 "$PF"
if h approver-host run >"$WORKROOT/r0.log" 2>&1; then fail "run accepted a 0644 passphrase file"; fi
grep -q "chmod 600" "$WORKROOT/r0.log" || { cat "$WORKROOT/r0.log"; fail "wrong refusal"; }
chmod 600 "$PF"
h approver-host check >"$WORKROOT/check.log" 2>&1 || { cat "$WORKROOT/check.log"; fail "check"; }
grep -q "phones paired by this admin: Test iPhone" "$WORKROOT/check.log" || { cat "$WORKROOT/check.log"; fail "check: phone"; }
grep -q "$PASS_H" "$WORKROOT/check.log" "$WORKROOT/r0.log" && fail "a passphrase reached the output"
pass "0644 refused, check ok at 0600"

echo "=== [R1] approver-host run"
# Not through h(): HOST_PID must be dop's own pid, not a subshell's.
HOME="$H" DOP_HOME="$H/dop" DOP_APPROVER_INTERVAL=1s "$DOP" approver-host run --health-addr 127.0.0.1:0 >"$WORKROOT/host.log" 2>&1 & HOST_PID=$!
HEALTH=""
for i in $(seq 1 50); do HEALTH=$(sed -n 's/.*health on \(http[^ ]*\).*/\1/p' "$WORKROOT/host.log"); [[ -n "$HEALTH" ]] && grep -q "running as admin" "$WORKROOT/host.log" && break; sleep 0.2; done
[[ -n "$HEALTH" ]] || fail "no health endpoint"
ok=""
for i in $(seq 1 25); do body=$(curl -s "$HEALTH" || true); echo "$body" | grep -q '"watcher":"on"' && { ok=1; break; }; sleep 0.2; done
[[ -n "$ok" ]] || { echo "$body"; fail "health never on"; }
echo "$body" | grep -q '"state":"running"' && echo "$body" | grep -q '"session_unlocked":true' && echo "$body" | grep -q '"host_mode":true' && echo "$body" | grep -q '"phones":1' || { echo "$body"; fail "health body"; }
echo "$body" | grep -qiE 'tok_|age1|inbox|relay|cam-shell' && fail "health leaks: $body"
st=$(h approver-host status 2>&1 || true); grep -q "^running" <<<"$st" || { echo "$st"; fail "approver-host status"; }
pass "running, health: $body"

echo "=== [G1] the host session refuses everything but phone approvals"
if out=$(h token issue --grants notion.read --name sneaky --no-bind 2>&1); then echo "$out"; fail "token issue worked on the host"; fi
echo "$out" | grep -q "approver host" || { echo "$out"; fail "token issue: wrong refusal: $out"; }
if out=$(h phone list 2>&1); then echo "$out"; fail "phone list worked"; fi
if out=$(h admin logout 2>&1); then fail "logout worked"; fi
kill -0 $HOST_PID || fail "host died"
pass "token issue, phone list, logout refused"

# stage → REQ (full request id)
stage() {
	find "$S" -type d -name leases -exec rm -rf {} + 2>/dev/null || true
	( s use cam-shell --remote --agent-name buzz-reader >"$WORKROOT/use.out" 2>"$WORKROOT/use.err" ) & USE=$!
}
echo "=== [L1] server asks, phone approves 30m through the host"
stage
"$FP" answer --state "$WORKROOT/phone.json" --decision approve --choice 30m --wait 60s >"$WORKROOT/ans.out" 2>&1 || { cat "$WORKROOT/ans.out" "$WORKROOT/use.err"; fail "phone saw no card"; }
grep -q "^answered lease:[0-9a-f]* lease approve 30m" "$WORKROOT/ans.out" || { cat "$WORKROOT/ans.out"; fail "card"; }
wait $USE || { cat "$WORKROOT/use.err"; fail "server did not get its lease"; }; USE=""
grep -q '^export DOP_TOKEN=' "$WORKROOT/use.out" || { cat "$WORKROOT/use.out"; fail "no lease exported"; }
AUDIT="$H_ROOT/logs/audit.jsonl"
grep '"use_remote_approved"' "$AUDIT" | grep -q '"via":"approver-host"' || { cat "$AUDIT"; fail "audit lacks via=approver-host"; }
grep '"use_remote_approved"' "$AUDIT" | grep -q '"lease":"30m0s"' || { grep use_remote "$AUDIT"; fail "lease is not the phone's 30m"; }
pass "server leased for the phone's 30m (via=approver-host)"

echo "=== [L2] phone denies"
stage
"$FP" answer --state "$WORKROOT/phone.json" --decision deny --wait 60s >"$WORKROOT/ans.out" 2>&1 || { cat "$WORKROOT/ans.out"; fail "phone saw no card"; }
if wait $USE; then fail "server got a lease after a deny"; fi; USE=""
grep -q "rejected" "$WORKROOT/use.err" || { cat "$WORKROOT/use.err"; fail "server not told rejected"; }
grep '"use_remote_rejected"' "$AUDIT" | grep -q '"via":"approver-host"' || fail "deny audit lacks via"
pass "denied, server told"

echo "=== [C1] remote claim: phone approves through the host"
out=$(HOME="$S" DOP_TOKEN="$BEARER" "$DOP" claim --remote --key-type p256 "$BOT_PIN" 2>&1)
echo "$out" | grep -q "staged remote-bot for approval" || { echo "$out"; fail "remote claim did not stage"; }
"$FP" answer --state "$WORKROOT/phone.json" --decision approve --wait 60s >"$WORKROOT/ans.out" 2>&1 || { cat "$WORKROOT/ans.out"; fail "phone saw no claim card"; }
grep -q "^answered claim:[0-9a-f]* remote-claim approve" "$WORKROOT/ans.out" || { cat "$WORKROOT/ans.out"; fail "claim card"; }
for i in $(seq 1 40); do grep '"claim"' "$AUDIT" 2>/dev/null | grep -q '"via":"approver-host"' && break; sleep 0.5; done
grep '"claim"' "$AUDIT" | grep -q '"via":"approver-host"' || { tail -5 "$AUDIT"; fail "claim not approved via the host"; }
pass "remote claim approved by the phone, via=approver-host"

echo "=== [L3] Mac back online answers first → host withdraws its card"
stage
for i in $(seq 1 60); do n=$("$FP" inbox --state "$WORKROOT/phone.json" | head -1 | awk '{print $1}'); [[ "$n" == 1 ]] && break; sleep 0.5; done
[[ "$n" == 1 ]] || fail "host did not forward"
REQ=$("$FP" inbox --state "$WORKROOT/phone.json" | sed -n 's/^lease://p' | head -1)
echo -n "$PASS" | a admin login --passphrase-stdin >/dev/null
a pull >/dev/null 2>&1 || true
echo "$APPROVE" | a approve-remote --use "$REQ" --lease 10m --passphrase-stdin >"$WORKROOT/mac.log" 2>&1 || { cat "$WORKROOT/mac.log"; fail "Mac approve"; }
wait $USE || { cat "$WORKROOT/use.err"; fail "server did not get the Mac's lease"; }; USE=""
for i in $(seq 1 40); do n=$("$FP" inbox --state "$WORKROOT/phone.json" | head -1 | awk '{print $1}'); [[ "$n" == 0 ]] && break; sleep 0.5; done
[[ "$n" == 0 ]] || fail "host kept the answered card on the phone"
[[ $(grep -c '"use_remote_approved"' "$AUDIT") == 1 ]] || fail "host approved the Mac's question too"
a admin logout >/dev/null 2>&1
pass "card withdrawn after the Mac answered"

echo "=== [S1] stop"
kill -TERM $HOST_PID; wait $HOST_PID || true; HOST_PID=""
grep -q "stopped" "$WORKROOT/host.log" || fail "no clean stop"
[[ ! -S "$H_ROOT/admin.sock" ]] || fail "socket left behind"
pass "stopped"

echo ""
echo "approver host e2e: PASS"
