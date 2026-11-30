# Approver host: approve on the phone while the Mac is off

The phone approver ([Phone approver](07-cli-reference.md#phone-approver)) needs a running admin session to act on the phone's answer: approving a lease mints a bearer, signs it with the admin key and pushes the vault. With the Mac asleep or shut, a server's `dop use --remote` waits and gives up.

An **approver host** is one more admin machine of yours that never sleeps — a small Linux box, a VPS, a container — running `dop approver-host run`. It holds **its own admin identity** (joined like any other machine), unlocks it at start from a passphrase file, and does one thing: when a server asks for a lease or a remote claim, it sends the question to the phone it paired, and when the phone's signed answer comes back, it approves (or rejects) with that answer. No dialog, no approval passphrase, nothing else.

```
server ── dop use --remote ──▶ vault repo ◀── pull every 5 s ── approver host ── card (sealed, signed) ──▶ relay ──▶ phone
                                    ▲                                 │                                              │
                                    └──── lease, pushed ◀── approve-remote --device-decision ◀── signed answer ◀─────┘
```

The Mac keeps doing what it did. When it is on, both machines forward the same question to the phone (each through its own pairing); the app shows it once and answers through one copy. Whichever machine sees the answer first approves; the other pulls, sees the question answered, and takes its card back. Neither approves a question twice: before acting on a phone's answer the host pulls and re-checks that the question is still open, and an approve that fails because someone answered first counts as "answered elsewhere", not as a reason to send a fresh card.

## What the host's session can and cannot do

`dop approver-host run` starts the admin session in **host mode**. The session daemon itself enforces it; the CLI only gives a clearer error.

| | On an approver host |
|---|---|
| Approve a lease request (`dop use --remote`) | Only with a decision signed on a phone **this host paired** (its `paired_by` is the host's key), checked twice: by the watcher against the card it sent (request id, fresh nonce, options, time window) and by `approve-remote --device-decision` against the vault. The lease length is the phone's choice, capped by the bearer's `--lease-cap`. |
| Approve a remote claim (`dop claim --remote`) | Same: phone-signed only. |
| Reject either | When the phone says deny. |
| Approve with the approval passphrase | Refused — `approve-remote` without `--device-decision` stops at once. The approval passphrase is never stored on the host. |
| Local approvals (`dop use`, local `dop claim`, print guards) | Refused — there are no local agents on a host. |
| `dop token issue`, `token show`, `integration …`, `grant …`, `team …`, `vault edit`, `phone pair/list/remove`, `dop use`, `dop env`, any other admin command | Refused: `this machine's admin session is an approver host … nothing else can use it`. |
| Over the socket: `decrypt_vault`, `encrypt_vault`, `sign` | Only with a ticket the daemon process issued (below). |
| Over the socket: `unwrap_portable` (printing a portable bearer), `approval_popup`, `approval_phones`, `shell_trust`, `trust_context`, `set_ttl`, `logout` | Refused, ticket or not. |
| `status`, `keep_alive` | Allowed (`dop admin status`, `dop approver-host status`). |

**Tickets.** The `approver-host run` process holds a random process ticket in memory for its own work (pull and merge, the phone list, card signatures). For each phone answer it has verified, it issues a one-shot ticket, runs `dop approve-remote … --device-decision FILE` (or `--reject`) as a child and hands the ticket over an inherited pipe — not on the command line, not in the environment — and revokes it when the child exits (at most 3 minutes). The runner only starts those two command shapes. Without a valid ticket the daemon answers every key-using request with `approver host: this admin session only approves phone-signed lease requests and remote claims`.

**No idle timeout.** The session lives as long as the process; stop it with Ctrl-C, `SIGTERM` or by stopping the container. `dop admin logout` is refused on a host session.

**Audit.** On the host, every approval and rejection is logged with `via: approver-host` (and `decided_by: phone`, `device_id`, `method` for approvals); the forwards and phone decisions too (`phone_forwarded`, `phone_decision`), and the session start / stop as `admin_login` / `admin_logout` with `via: approver-host`. The lease written to the vault is signed by the host's admin key, so the Mac's TUI shows which admin approved it.

## What someone who takes the host gets

Be clear about this before you deploy one: **the host holds a full admin identity, and its passphrase sits on its disk.** Host mode stops a shell that only reaches the *running session* — someone who gets a command run on the box through some other service, an agent with a shell, a curious co-tenant without root. It does **not** stop an attacker who runs code as the host's user or as root: they can read the passphrase file, unwrap the admin key directly, and from then on they are an admin of your vault —

- decrypt the vault: every credential in it;
- issue bearers, approve their own leases and claims, add admins, re-pair phones;
- push to the vault repo with the host's git credentials.

The phone's signature only protects what the honest host does. Treat the host like a laptop with the admin passphrase taped to it: a box only you can log in to, nothing else running on it, disk encryption if the provider offers it, the passphrase file `0600` (the host refuses any other mode), the git credential scoped to the vault repo alone.

If the host is compromised or retired: on the Mac, Devices › (the host's row) › `r`, or `dop team remove --name <host label>` — the host's age recipient leaves the vault, its key stops signing — then follow the rotation checklist it prints (the host could read every credential), revoke its git deploy key or token, and remove its phone pairing (`dop phone remove` from the Mac lists it; the app also keeps a pairing per admin).

What the host does **not** add: the relay still sees only ciphertext; the phone still drops any card the host's key didn't sign; servers still can't approve themselves.

## Setup, step by step

You need: the Mac with an unlocked admin session, the phone with the DOP app already paired to the Mac (optional but usual), the relay URL you pair with (`<your-relay>`), and a host that can reach the vault repo and the relay over HTTPS.

On the host, `dop` must find its state in one place. In the container image this is `/app/data` (`DOP_HOME=/app/data/dop`, `HOME=/app/data/home`); on a plain Linux box it is `~/.config/dop` of the user that runs it.

1. **Git access to the vault repo** (on the host). Either
   - an HTTPS token with read/write to the vault repo only: `dop vault login <git-host>` and paste it (stored in `$DOP_HOME/repo-credentials.json`, `0600`; `DOP_REPO_TOKEN` in the environment works too), or
   - an SSH deploy key with write access: put the private key at `$HOME/.ssh/id_ed25519` (`0600`, no passphrase) and the server's host key in `$HOME/.ssh/known_hosts` (`ssh-keyscan <git-host>` from a machine you trust, then check the fingerprint).

   dop never prints either.
2. **Add the machine** (on the Mac): TUI Devices › **Add machine**, or `dop team invite --name approver-host --kind device`. Keep the separate identity (do **not** pass `--share-identity`: the host must have its own key so it can be removed on its own). Note the PIN and the invite id.
3. **Join** (on the host): `dop admin join <vault-url> <PIN>`. It creates this host's own admin key — it asks for a new admin passphrase and a new approval passphrase, both for this host only — and waits for the Mac. Without a terminal: `printf '%s\n%s\n%s\n' "$PASS" "$APPROVE" "$PASS" | dop admin join --passphrase-stdin <vault-url> <PIN>`.
4. **Approve the join** (on the Mac): Team › Pending › `a`, or `dop team approve-invite <id>`. The vault is re-encrypted for the host.
5. **Pair the phone with the host** (on the host): `dop admin login`, then `dop phone pair --relay <your-relay>` — a QR and a `dopphone://pair?…` link (in a container shell, paste the link into the app). On the phone, add the pairing; compare the fingerprints; type the **host's** approval passphrase from step 3. Then `dop admin logout`. The phone now has a second pairing, keyed to the host.
6. **Write the passphrase file** (on the host): `dop approver-host set-passphrase` — it asks the host's admin passphrase, checks that it unlocks the key, and writes it to `$DOP_HOME/approver-host.passphrase` with mode `0600` (`--passphrase-file` / `DOP_APPROVER_PASSPHRASE_FILE` for another path).
7. **Check**: `dop approver-host check` — passphrase file, key, vault, the phones this host paired, the vault remote. Nothing secret is printed.
8. **Run**: `dop approver-host run` (foreground; `--health-addr :8000` for the health endpoint). With `--wait` (the container default) it starts by itself once steps 3–6 are done.
9. **Try it**: on a server, `dop use <portable-subject> --remote` with the Mac off. The card arrives on the phone; approve; the server gets its lease.

To pair another phone later: stop the host, `dop admin login`, `dop phone pair …`, `dop admin logout`, start it again.

## Running it

| Where | How |
|---|---|
| Container (Docker, any OCI runtime) | `deploy/approver-host/` — image built from source, `/app/data` volume, health on `:8000`. [README](../deploy/approver-host/README.md). |
| Cloudron | Same image plus `CloudronManifest.json` (localstorage addon = `/app/data`, health check `/healthz`). Same README. |
| A Linux box with systemd | a unit running `dop approver-host run --health-addr 127.0.0.1:8000` as a dedicated user, `Restart=on-failure`. |

```ini
# /etc/systemd/system/dop-approver-host.service
[Service]
User=dop
ExecStart=/usr/local/bin/dop approver-host run --health-addr 127.0.0.1:8000
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/home/dop
[Install]
WantedBy=multi-user.target
```

### Flags and environment

```
dop approver-host run [--passphrase-file F] [--health-addr ADDR] [--interval 5s] [--wait]
dop approver-host set-passphrase [--passphrase-file F] [--passphrase-stdin]
dop approver-host check [--passphrase-file F]
dop approver-host status [--json]
```

| Flag / env | Default | |
|---|---|---|
| `--passphrase-file` / `DOP_APPROVER_PASSPHRASE_FILE` | `$DOP_HOME/approver-host.passphrase` | The admin login passphrase (first line). Regular file, owned by this user, mode `0600` or `0400` — anything else (a symlink, group- or world-readable) is refused. |
| `--health-addr` / `DOP_APPROVER_HEALTH_ADDR` | off | `GET /healthz` (and `/`) on this address. |
| `--interval` / `DOP_APPROVER_INTERVAL` | `5s` | How often to pull the vault, push what is unpushed, poll the relay and forward new questions. At least 1 s. |
| `--wait` / `DOP_APPROVER_WAIT=1` | off | Until setup is complete, serve the health endpoint with `"state":"setup"` and the missing step, and check again every 5 s, instead of exiting. |
| `DOP_NO_PHONE=1` | — | Stops forwarding (the host then does nothing). |

### Health endpoint

`GET /healthz` returns JSON — never a subject, host name, key, token or relay URL:

```json
{"state":"running","session_unlocked":true,"host_mode":true,"watcher":"on","phones":1,"pending":0,
 "last_check":"…","last_pull_ok":"…","pull_failing":false,"version":"v1.23.0"}
```

`200` while running (or while waiting for setup: `"state":"setup","reason":"…"`), `503` when the session is gone or the watcher stopped checking. `phones` is the number of phones paired by this host; `0` means nothing can be approved. `pull_failing: true` usually means the git credential stopped working.

## Troubleshooting

- `passphrase file … mode 0644 — chmod 600`: as it says. `dop approver-host set-passphrase` writes it right.
- `an admin session is running here`: a setup `dop admin login` is still active — `dop admin logout`.
- The phone never gets a card: `dop approver-host check` must list a phone *paired by this admin*. A phone paired only with the Mac trusts the Mac's key, not the host's.
- `pull_failing`: run `dop pull` on the host while the service is stopped, to see the git error.
- `dop watch --filter phone_decision,use_remote_approved,claim` on the host shows what it did and why.
