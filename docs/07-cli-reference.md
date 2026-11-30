# CLI reference

Every `dop` command, grouped by what you're trying to do. Bare `dop` launches the TUI; everything below is the non-interactive surface.

## Contents

- [Top-level](#top-level) — `dop`, `version`, `help`, `uninstall`
- [Admin session](#admin-session) — `init`, `login`, `logout`, `status`, `set-approval`, `join`, `reset`
- [Vault attach + sync](#vault-attach--sync) — `init`, `pull`, `push`, `vault edit`, `doctor`
- [Integrations](#integrations) — `add`, `list`, `remove`, `remove-token`, `set-token`, `rename-token`
- [Grants](#grants) — `add`, `list`, `show`, `rename`, `remove`
- [Tokens](#tokens-bearers) — `issue`, `list`, `show`, `revoke`, `prune`, `repin`, `reseal`, `add-grant`, `remove-grant`, `rotate`
- [Claim + approval](#claim--approval) — `claim`, `pending`, `approve`, `reject`, `approve-remote`
- [Phone approver](#phone-approver) — `phone pair`, `phone list`, `phone remove`, `phone test`
- [Approver host](#approver-host) — `approver-host run`, `set-passphrase`, `check`, `status`
- [Agent keys](#agent-keys) — `list`, `info`, `migrate`, `sweep`, `delete`
- [Execution plane](#execution-plane) — `exec`, `whoami`, `env`
- [Team](#team) — `invite`, `add-key`, `list`, `remove`
- [Audit + git credentials](#audit--git-credentials) — `watch`, `credential-helper`
- [Environment variables](#environment-variables)

---

## Top-level

### `dop`

Launch the TUI when stdin and stdout are TTYs; otherwise print usage. `--no-tui` or `DOP_NO_TUI=1` suppresses the TUI.

### `dop version`

Print version, commit, build date. Aliases: `-v`, `--version`.

### `dop help`

Print the long usage block. Aliases: `-h`, `--help`.

### `dop uninstall`

Alias for [`dop admin reset`](#dop-admin-reset).

```
dop uninstall [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--force` | false | Skip the typed `RESET` confirmation. |

---

## Admin session

All admin-plane mutations require an unlocked session.

### `dop admin init`

Generate the admin keypair (age + ed25519), wrap with a passphrase, set a separate approval passphrase. One-shot per machine.

```
dop admin init [--force] [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--force` | false | Overwrite an existing admin key. Destroys access to any vault it decrypts. |
| `--passphrase-stdin` | false | Read passphrases from stdin. Expects two lines: admin, then approval. |

Admin passphrase ≥ 8 chars, approval ≥ 10. Failures roll back so retry works without `--force`.

### `dop admin login`

Prompt for the admin passphrase, unwrap keys, fork the session daemon. Runs a silent pull + merge so your next action sees the latest team state.

```
dop admin login [--passphrase-stdin]
```

Session idle TTL defaults to 15m, absolute to 60m. Override with `DOP_ADMIN_TTL` / `DOP_ADMIN_MAX_TTL`.

### `dop admin logout`

End the current session. No-op if none active.

```
dop admin logout
```

### `dop admin status`

Print session state, admin pubkey, age recipient, remaining TTLs, and an agent-key backend summary.

```
dop admin status
```

Prints `locked` with no session; `unlocked` plus details otherwise. Two lines matter after an upgrade: `daemon version` appears when the running session was started by another dop build (`dop admin login` restarts it on this build, and a daemon ends its own session within 30 s of its binary being replaced), and `approval dialogs` says whether the native dialog for remote requests is on, or why not.

### `dop admin set-approval`

Rotate the approval passphrase without touching the admin key. Requires an active session.

```
dop admin set-approval [--passphrase-stdin]
```

### `dop admin join`

Attach a new admin device to an existing vault using a PIN from `dop team invite`.

```
dop admin join <VAULT-URL> <PIN> [--timeout 30m] [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--timeout` | `30m` | How long to wait for the original admin to approve. |
| `--passphrase-stdin` | false | Read passphrase from stdin. |

Clones the vault if not attached; otherwise pulls. Supports both per-device and shared-identity invite kinds.

### `dop admin reset`

Wipe all local DOP state (admin keys, approval hash, vault clone, agent keys, caches, audit log, credential map). Binary is not touched. Prints paths to be deleted and requires typing `RESET`.

```
dop admin reset [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--force` | false | Skip the typed confirmation. |

Nothing on other admin machines is affected. If this machine has a vault admin entry, run `dop team remove --name <label> --force` from another machine to prune it.

---

## Vault attach + sync

### `dop init`

Attach a vault. Exactly one of `--vault` (admin install) or `--cache` (agent install).

```
dop init --vault <url|path>
dop init --cache <url|path>
```

| Flag | Default | Description |
|---|---|---|
| `--vault` | "" | Admin install. Requires an existing admin key on this machine. |
| `--cache` | "" | Agent install. Refuses if an admin key exists. |

Local paths that don't exist are bootstrapped as bare git repos. URLs are cloned as-is.

### `dop pull`

Fetch and merge the vault. If both sides moved, DOP does a real three-way merge on the decrypted plaintext.

```
dop pull [--keep-mine|--keep-team] [--no-merge]
```

| Flag | Default | Description |
|---|---|---|
| `--keep-team` | false | Overwrite your local with the team's. |
| `--keep-mine` | false | Keep yours; prints how to force-push. |
| `--no-merge` | false | Diagnose and stop. |
| `--take-theirs` | false | Alias for `--keep-team`. |
| `--take-ours` | false | Alias for `--keep-mine`. |

Smart-merge needs an active admin session (decrypt required). Conflicts drop you back with a plain-English list and the one-shot flags above.

### `dop push`

Stage, commit (if dirty), push.

```
dop push [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--force` | false | `--force-with-lease`. Pair with `dop pull --keep-mine`. Not reversible from the team side. |

### `dop vault edit`

Open the decrypted vault in `$EDITOR` and re-encrypt on save. Plaintext lives in a mode-0600 tempfile scrubbed on close. Admin session required.

```
dop vault edit [--editor <bin>]
```

| Flag | Default | Description |
|---|---|---|
| `--editor` | `$EDITOR` or `vi` | Override the editor binary. |

Sidecar records are rewritten on save; orphaned or revoked capabilities are cleaned up.

### `dop vault login` / `dop vault logout`

DOP syncs the vault repo itself — git doesn't need to be installed. For an `https://` vault it logs in with, in order: `DOP_REPO_TOKEN`, a token saved with `dop vault login`, then git's own saved logins (credential helpers such as the macOS keychain) when git happens to be installed, then no login (public or local repos). `ssh://` / `git@` vaults use the SSH agent, then `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa`. The server is checked against `~/.ssh/known_hosts`; when that file doesn't list it (a fresh machine), GitHub's and GitLab's published host keys are built in. An entry in `known_hosts` that disagrees is always refused.

```
dop vault login [--user <name>] [<host>]   # token on stdin, or typed hidden
dop vault logout <host>
```

`<host>` defaults to the vault remote's host (e.g. `github.com`). The token is stored in `repo-credentials.json` in the DOP folder, mode 0600. On GitHub, a fine-grained token with *Contents: read and write* on the vault repo is enough.

### `dop doctor`

Health check across binaries, admin install, vault attach, trust list, agent keys, codesign posture, sidecars, audit log, gen cache, pending claims, prefix collisions.

```
dop doctor [--security]
```

| Flag | Default | Description |
|---|---|---|
| `--security` | false | Add paranoia-mode checks: bundle perms, shell-history leaks, vault.yaml perms, long TTLs. |

Non-zero exit if any check hard-fails.

---

## Integrations

Admin-session required for mutations.

### `dop integration add`

Add or update an integration. Merges into an existing entry: metadata keys update, untouched tokens stay.

```
dop integration add --name <N> --token NAME=VALUE[:SCOPE_NOTE] [...]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Integration name (required). Normalized: `Notion` and `notion` collide to one key. |
| `--token` | — | `NAME=VALUE:SCOPE_NOTE` (repeatable). Required on create, optional on update. The scope note reaches the agent as `<PREFIX>_SCOPE_NOTE`. |
| `--description` | "" | Free-text description. |
| `--base-url` | "" | Base URL for the service. |
| `--metadata` | — | Extra `KEY=VALUE` (repeatable). |
| `--kind` | "" | `api` (default) · `cli` · `mcp` · `other`. |
| `--endpoints-url` | "" | api — URL where the service documents its endpoints. |
| `--auth-header` | "" | api — auth-header template (defaults to `Bearer`). |
| `--auth-style` | "" | api — e.g. `bearer-header`, `basic`, `query-param`. |
| `--cmd` | "" | cli — binary name the agent should invoke. |
| `--args-hint` | "" | cli — free-form usage snippet. |
| `--cli-auth-env` | "" | cli — `KEY=VAL;KEY=VAL` template; substitutes `$TOKEN`, `$SERVER_ROOT`, `$BASE_URL`. |
| `--cli-install` | "" | cli — install hint for the binary. |
| `--cli-install-verify` | "" | cli — pinned version or `sha256:<hex>` the agent checks after installing (`<PREFIX>_CLI_INSTALL_VERIFY`). |

Next to every `<PREFIX>_CLI_INSTALL`, `dop exec` adds `<PREFIX>_CLI_INSTALL_NOTE` in dop's own words: if the agent's harness blocks the command, it stops and asks you to run it or to allow it (with a ready-to-paste Claude Code `Bash(<command>)` allow rule), and it asks for a pinned version when no `_VERIFY` is set. dop never applies a rule and never claims a command was reviewed.
| `--cli-help` | "" | cli — command the agent runs to self-discover the CLI. |
| `--mcp-url` | "" | mcp — HTTP URL for the MCP server. |
| `--mcp-cmd` | "" | mcp — stdio launcher command. |
| `--server-root` | "" | Server root distinct from `base_url`. |
| `--allowed` | "" | Scope allowlist hint (free-form, non-enforced). |
| `--probe-endpoints` | false | Opt-in: scan common OpenAPI paths (api) or `tools/list` (mcp) and stamp the result. |
| `--protected` | false | Owner-lock to the current admin. Prompts the approval passphrase. |
| `--passphrase-stdin` | false | Read approval passphrase from stdin (with `--protected`). |

### `dop integration list`

List integrations with their tokens, metadata, kind, and lock status. Admins see all; non-admin bearers see only integrations their grants reference.

```
dop integration list
```

### `dop integration protect`

Who may act on a protected integration. The admin who protected it is the *protector* and stays an owner; this adds or removes *co-owners*. Every owner can modify the integration, add grants, issue and `dop use` bearers that carry its grants, each gated by their own approval passphrase. A grant's lock is resolved from its integration at check time, so unprotecting, re-protecting or changing owners applies to the grants at once; a grant can also carry a lock of its own (`dop grant add --protected`). Protection is a convention enforced by the CLI and the daemon's save guard, not a cryptographic wall: every admin can decrypt the vault.

```
dop integration protect --name <N>                       # show the owners
dop integration protect --name <N> --add-owner bob       # team name or pubkey prefix
dop integration protect --name <N> --remove-owner bob
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Required. Must already be protected. |
| `--add-owner` | "" | Comma-separated admins to add. |
| `--remove-owner` | "" | Comma-separated admins to remove. The protector cannot be removed; unprotect instead. |
| `--passphrase-stdin` | false | Read the approval passphrase from stdin. |

Only a current owner may run it. In the TUI: Integrations › open one › **Owners**.

### `dop integration remove`

```
dop integration remove --name <N> [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Required. |
| `--force` | false | Also remove grants referencing it. |

### `dop integration remove-token`

Remove one or more tokens and cascade through grants + active capabilities. Empties the integration if no tokens remain.

In the TUI: Integrations › open one › **Credentials**, `space` ticks credentials and `r` removes the ticked ones (or the one under the cursor). Every removal, including `r` on an integration row, first shows the preview: the grants that go, the bearers resealed live (P-256), the ed25519 bearers that keep the old env until re-issued, and the bearers left with no grant, which are revoked.

```
dop integration remove-token --name <N> --token <T> [--token <T2>...]
  [--force-revoke-ed25519]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Required. |
| `--token` | — | Upstream token name (repeatable, required). |
| `--force-revoke-ed25519` | false | Revoke ed25519 bearers whose bundle env can't be resealed. |

### `dop integration set-token`

Rotate a token's value, edit its scope note (the level: read-only, read-write, admin, or your own words) and/or its note for agents (free context such as "accept only video ids"). At least one of `--value`, `--value-stdin`, `--scope-note`, `--note` is required.

```
dop integration set-token --name <N> --token-name <T>
  [--value <V>|--value-stdin] [--scope-note <S>] [--note <text>]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Integration (required). |
| `--token-name` | "" | Upstream token (required). |
| `--value` | "" | New value. |
| `--value-stdin` | false | Read value from stdin (keeps secrets off the command line). |
| `--scope-note` | "" | New scope note (level). Reaches the agent as `<PREFIX>_SCOPE_NOTE`. |
| `--note` | — | Note for agents: free context the agent reads next to the key, as `<PREFIX>_NOTE`. Pass `""` to clear. TUI: credential → `t`. |

P-256 bearers see the new value on next `dop exec`. ed25519 bearers need `dop token reseal <subject>`.

### `dop integration rename-token`

Rename a credential on an integration. Every grant on that integration that uses the old name is rewritten to the new one, in the same save. Refuses when the new name already exists. A protected integration takes its owner's session and the approval passphrase.

```
dop integration rename-token --integration <N> --from <OLD> --to <NEW> [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--integration` | "" | Integration (required). |
| `--from` | "" | Current credential name (required). |
| `--to` | "" | New credential name (required). |
| `--passphrase-stdin` | false | Read the approval passphrase from stdin (protected integrations). |

Prints `dop integration rename-token: <integration>: "<old>" → "<new>" (updated <n> grant reference(s))` on stderr and logs a `token_rename` audit event. Bearers keep working: they resolve the credential through the grant at exec.

---

## Grants

A grant maps `integration.token` to an env var prefix. Issued tokens bundle grants.

### `dop grant add`

Add or update a grant.

```
dop grant add --id <ID> --integration <N> --token <T>
  [--env-prefix <P>] [--projects CSV] [--tags CSV]
```

| Flag | Default | Description |
|---|---|---|
| `--id` | "" | Grant id, e.g. `notion.read` (required). |
| `--integration` | "" | Integration name (required). |
| `--token` | "" | Upstream token name (required). |
| `--env-prefix` | "" | Env var prefix. Default `<INTEGRATION>_<TOKEN>`, sanitized; just `<INTEGRATION>` when the token is named like its integration. |
| `--projects` | "" | Comma-separated project tags (cosmetic grouping). |
| `--tags` | "" | Comma-separated free-form tags. |

Grants inherit `protected` + `owner` from their parent integration.

### `dop grant list`

List grouped by project. Non-admin bearers see only grants on their own capability.

```
dop grant list [--project <P>] [--tag <T>]
```

| Flag | Default | Description |
|---|---|---|
| `--project` | "" | Only grants in this project. |
| `--tag` | "" | Only grants with this tag. |

### `dop grant show`

Grant metadata plus every active token referencing it.

```
dop grant show <grant-id> [--all] [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--all` | false | Include revoked tokens. |
| `--json` | false | JSON instead of human-readable. |

### `dop grant rename`

Rename a grant id. Every active bearer whose record lists the old id gets the new id and a fresh signature.

```
dop grant rename --from <ID> --to <ID> [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--from` | "" | Current grant id (required; must exist). |
| `--to` | "" | New grant id (required; must not exist). |
| `--passphrase-stdin` | false | Read the approval passphrase from stdin (protected grants: owner only). |

Prints `dop grant rename: "<from>" → "<to>" (updated <n> bearer(s))` on stderr and logs a `grant_rename` audit event. Bearers of every key type keep working without a reseal or re-issue: the env holds no grant ids (env keys come from the grant's prefix, which defaults to integration + credential), so the bundle env and `env_wrapped` stay valid and the generation is not bumped.

### `dop grant remove`

Remove a grant and cascade through active capabilities.

```
dop grant remove --id <ID> [--force-revoke-ed25519]
```

| Flag | Default | Description |
|---|---|---|
| `--id` | "" | Grant id (required). |
| `--force-revoke-ed25519` | false | Revoke ed25519 bearers whose bundle env can't be resealed; otherwise they're left stale with a warning. |

---

## Tokens (bearers)

A token is a bearer secret paired with a signed capability record. Admin session required.

### `dop token issue`

Mint a capability + bearer.

```
dop token issue --grants CSV --name <L> [flags]
dop token issue --project <P> [--tags CSV] --name <L> [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--grants` | "" | CSV of grant IDs. Required unless `--project` is set. |
| `--project` | "" | Bundles all grants tagged with this project. |
| `--tags` | "" | Keep only grants carrying ALL these tags. |
| `--name` | "" | Human-readable subject/label. |
| `--expires` | `72h` | Duration (`72h`, `30d`, `4w`) or the literal `never`. |
| `--note` | "" | Free-text note (unused). |
| `--bind-pubkey` | "" | Pre-bind to this ed25519 pubkey (hex) instead of PIN. |
| `--no-bind` | false | Unbound bearer — bearer alone grants access. Unsafe outside local tests. |
| `--pin-ttl` | `1h` | PIN validity window when default-bound. Use `dop token repin` if it expires. |
| `--passphrase-stdin` | false | Read approval passphrase from stdin (required when any grant is protected). |

Prints bearer + PIN exactly once on stdout. Env-prefix collisions in the grant set are refused up front.

### `dop token list`

```
dop token list [--all]
```

| Flag | Default | Description |
|---|---|---|
| `--all` | false | Include revoked capabilities. |

An active bearer whose expiry has passed (a lease from `dop use --remote`, a short `--expires` bearer) is shown as `expired`, hidden without `--all`, left out of the TUI Active tab (it sits under Revoked), and pruned by `dop token prune` once older than the cutoff.

### `dop token show`

Detail view for one token.

```
dop token show <lookup|subject> [--json]
```

Argument is a lookup-id prefix (min 6), cap-id prefix, or exact subject. Rotated-plus-active pair prefers active.

### `dop token revoke`

Revoke by subject, cap-id prefix, or lookup-id prefix.

```
dop token revoke <subject|cap-id-prefix|lookup-prefix>
```

Deletes bundle, record sidecar, local agent key file. Bumps generation.

### `dop token prune`

Delete old revoked and rotated records.

```
dop token prune [--older-than 30d] [--dry-run] [--yes]
```

| Flag | Default | Description |
|---|---|---|
| `--older-than` | `30d` | Cutoff. Go durations plus `d` and `w`. |
| `--dry-run` | false | Print the candidates (subject, status, age, lookup id) and change nothing. |
| `--yes` | false | Skip the `prune N records? [y/N]` prompt (`DOP_FROM_TUI=1` skips it too). |

A record is a candidate when it is revoked or rotated and it was revoked (`revoked_at`) or rotated (the rotation seal) longer ago than the cutoff, so a rotated bearer's agent keeps the full cutoff to pick up the new bearer. Records revoked before `revoked_at` existed age from their newest creation, claim or seal time. Active records are never pruned. Removes the records from the vault, deletes their bundle, record and local agent key files, saves the vault once and writes one `prune` audit event. Generation counters stay. Prints `pruned N records (older than 30d)`, or `nothing to prune`.

### `dop token repin`

Give an unclaimed PIN-bound bearer a new PIN, for example when the first one expired before the agent claimed.

```
dop token repin --subject <S> [--pin-ttl 1h] [--reclaim] [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--subject` | "" | Required. |
| `--pin-ttl` | `1h` | New PIN window. |
| `--reclaim` | false | Also accept a **claimed** bearer: retire it and issue a fresh PIN-bound one — the agent claims again (and you approve it). Works for any key type, so it's the way out for ed25519 bearers that can't rotate. |
| `--passphrase-stdin` | false | Read the approval passphrase from stdin (asked only when the bearer holds a protected grant). |

DOP never keeps a bearer it has handed out, so repin re-issues it the way `dop token portable --on` does for an unclaimed bearer: a new bearer with the same subject, grants, expiry and binding policy and a new PIN, the old record revoked in the same save (its bundle and record files removed). A portable copy, when the old bearer had one, is stored again from the new bearer. Prints the bearer and PIN once, like `dop token issue`; hand both to the agent.

Refuses a claimed bearer unless `--reclaim` (otherwise use `dop token rotate` to keep the agent's key), a bearer that is not PIN-bound, and a revoked or expired one.

In the TUI both live behind one **Re-issue** entry on the bearer detail: an unclaimed bearer gets a new PIN; a claimed one offers **Keep the agent's key** (rotate, P-256 only) or **New claim** (`--reclaim`).

### `dop token portable`

Make a bearer portable (`--on`) or remove its portable copy (`--off`), the copy wrapped to your admin age key that `dop use` reads.

DOP never keeps a bearer it has handed out, so `--on` re-issues it with the same subject, grants, expiry and binding, and stores the portable copy from the fresh value:

- **Claimed** (bound pubkey): rotated exactly like `dop token rotate`. The old record becomes `rotated` with the new bearer sealed to the agent's key; the agent switches on its next `dop exec`, nothing to hand over.
- **Unclaimed** (PIN, or unbound): a new bearer is issued (with a new PIN, valid `1h`) and the old one is revoked. The new bearer and PIN print once, same format as `dop token issue`.
- **Revoked or expired**: refused.

`--on` asks the approval passphrase only when the bearer holds a protected grant; `--off` always asks it.

```
dop token portable --subject <S> (--on | --off) [--passphrase-stdin]
```

### `dop token reseal`

Regenerate `EnvWrapped` from current vault grants using the agent's P-256 pubkey. Needed to push grant-list changes to a bound bearer when `token add-grant` / `remove-grant` isn't an option.

```
dop token reseal <lookup|subject>
```

### `dop token add-grant`

Add a grant to an existing bearer and reseal `EnvWrapped`. Agent's next `dop exec` sees the new env; no re-claim.

```
dop token add-grant [--passphrase-stdin] <lookup|subject> <grant-id>
```

P-256-bound only. Ed25519 bearers get a clear "migrate first, or revoke + reissue" error. Prompts the approval passphrase for protected grants.

### `dop token remove-grant`

Symmetric to `add-grant`.

```
dop token remove-grant [--passphrase-stdin] <lookup|subject> <grant-id>
```

### `dop token rotate`

Rotate the bearer in place for a P-256-bound capability. Writes a fresh bundle + record under a new lookup id, marks the old record `status=rotated`, and attaches a `BearerWrapped` envelope so the agent's next exec picks up the new bearer transparently.

```
dop token rotate <lookup|subject>
```

Ed25519 bearers cannot rotate — migrate first with `dop agent migrate`.

---

## Claim + approval

### `dop claim`

Agent-side: bind a PIN-issued bearer to a local agent key. Default flow shows a QR, starts a Cloudflare quick tunnel, and blocks until the admin approves on their phone with the approval passphrase. The phone page is the same approval card as the native dialog, the TUI pending screens and `dop approve`: what happens if you say yes, who asks and from where, what it touches, the code to compare with the agent's screen, how long you have. Printing a bearer or keys through the tunnel uses the same page in red.

```
dop claim <PIN> [flags]
dop claim --cancel
dop claim --status [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--token-file` | "" | Read bearer from file: the bare bearer, or the JSON `dop use --token-file` writes (`{token, subject, expires_at}`). |
| `--shell` | false | Also print `export DOP_TOKEN=...`. |
| `--skip-approval` | false | Finalize without out-of-band approval. Unsafe for chat handoff. |
| `--no-tunnel` | false | Serve the approval page on LAN only; bind to `0.0.0.0`. |
| `--bind` | `127.0.0.1` with tunnel, `0.0.0.0` without | Interface to bind the approval server. |
| `--remote` | false | No admin daemon here — stage the claim in the vault for `dop approve-remote`. Needs push on the vault remote. `--key-type` applies. Implied on a host without the admin key (Server install, agent machine). |
| `--key-type` | "" (auto) | `p256` or `ed25519`. Auto = Secure Enclave P-256 on a Mac that has one, else a P-256 file. P-256 is required for direct grant edits, bearer rotation and bearer-free exec. |
| `--cancel` | false | Delete the in-flight pending claim for `$DOP_TOKEN` and exit. |
| `--status` | false | Print the pending-claim state and exit. |
| `--json` | false | Emit JSONL events on stdout. |

With `--cancel` or `--status` and no bearer, DOP scans the local pending-claims directory and acts on the one entry (or lists them if ambiguous).

### `dop pending`

List all pending PIN claims on this machine.

```
dop pending
```

### `dop approve`

Approve a pending claim. Prompts the approval passphrase; wrong passphrases burn one of the claim's attempts.

```
dop approve <SAS> [--passphrase-stdin]
```

### `dop reject`

Reject a pending claim. No passphrase (rejecting is safe).

```
dop reject <SAS>
```

### `dop use --remote`

Server-side (no admin key): ask the admin for a **lease** of a portable bearer. dop makes a one-shot key, stages the request in the vault repo and waits up to 15 minutes. The admin picks the duration (never the agent); the server receives a fresh unbound bearer with the same grants that dies at that expiry, prints `export DOP_TOKEN=…` and deletes the request. When the lease ends the next `dop exec` fails; ask again.

```
dop use <subject> --remote [--agent-name X] [--token-file FILE]
```

Local `dop use` is unchanged: admin key, approval dialog, the bearer lives with the shell. On a Server install the `--remote` flag is implied: `dop use <subject>` sees there is no admin key and asks for a lease.

Agents on a server can skip the export line altogether: `dop exec --use <subject> --agent-name <you> -- <cmd>` takes the lease (or reuses it) and runs the command in one go, so no bearer ever reaches a shell variable or a file.

The server syncs its vault copy before staging the request and retries once on a refused push (a cache install owns nothing in the repo, so it follows the team). A granted lease is kept on the server for its lifetime (`leases/<subject>.json` in the DOP folder, mode 0600): every later `dop use <subject>` in that window reuses it instead of asking the operator again, the way local shells reuse a trusted grant. It is forgotten 2 minutes before expiry, and the next call asks again.

On the admin's Mac the session daemon watches the vault repo while it runs (every 20 s, `DOP_WATCH_INTERVAL`) and puts up the native dialog for remote claims and lease requests, so nothing has to be open. The lease dialog has three buttons: **Deny · 10 min ▸ · Approve**; the middle one cycles 10 min → 30 min → 1 hour, Approve grants the duration shown, Escape and the timeout leave the request pending for the TUI. `DOP_NO_WATCH=1` turns the watcher off. The dialog comes to the front, and the first time a question shows up a notification (with a sound) names it too, in case the dialog lands where you aren't looking (`DOP_NO_NOTIFY=1` turns that off). A dialog nobody answers closes on its timeout (the Settings value, at least 2 minutes for these remote questions) and comes back 3 minutes later (`DOP_WATCH_REASK`) while the request lives; a dialog answered elsewhere (another device of yours, the TUI, the CLI) closes by itself within a few seconds (`DOP_WATCH_CLOSE_CHECK`); with `DOP_APPROVER=window` in the daemon's environment (`DOP_APPROVER=window dop admin login`) the question opens in **dop's own window** instead of the system alert — the card on the left, the DOP character on the right (calm, attentive while you type, warning on red cards, happy or sad on your answer), Deny · duration ▸ · Approve; the alert stays the fallback. `dop admin __approver --demo [--mood routine|amber|red]` shows the window with a sample card for a look; Deny settles it for the dialog (the TUI still lists it). Every outcome is an `approval_dialog` audit event (`dop watch --filter approval_dialog`), and `dop admin status` shows the watcher's last check, how many dialogs it showed and the last result. The longest lease an admin may hand out is set when the bearer is made portable: `dop token issue --portable --lease-cap 30m` (default 1h).

### `dop approve-remote`

Admin-side: accept a `dop claim --remote` staged in the vault, or answer a `dop use --remote` lease request. Verifies the agent's signature, prompts the passphrase, swaps the bundle, writes an updated signed record (with the agent's `key_type`; P-256 bindings get `env_wrapped` sealed on the spot), pushes. The TUI's pending-claims banner lists remote claims next to local ones.

```
dop approve-remote --subject <S> [--passphrase-stdin]
dop approve-remote --subject <S> --reject
dop approve-remote --use <id|subject> --lease 10m [--passphrase-stdin]
dop approve-remote --use <id|subject> --reject
dop approve-remote --subject <S> | --use <id> --device-decision FILE
dop approve-remote --list
```

| Flag | Default | Description |
|---|---|---|
| `--subject` | "" | Required unless `--list`. |
| `--list` | false | List pending remote claims (subject, host, key type, pubkey, state). |
| `--reject` | false | Drop the staged claim (or lease request), commit, push. No passphrase. |
| `--use` | "" | Answer a lease request, by id prefix or subject. Mints a fresh unbound bearer with the portable bearer's grants, sealed to the server's one-shot key. |
| `--lease` | 10m | With `--use`: how long the lease lives. Clamped to the bearer's `--lease-cap`. The TUI offers 10 min / 30 min / 1 h. |
| `--passphrase-stdin` | false | Read passphrase from stdin. |
| `--device-decision` | "" | A paired phone's signed answer (JSON) instead of the passphrase. Checked here against the vault: the phone is paired, the signature verifies with its key, the request id is this request, the choice is a lease option (then clamped to the cap like `--lease`), `decided_at` falls in the request's life. Must say approve. The approval watcher writes it; not with `--passphrase-stdin` or `--reject`. |

---

## Phone approver

An iPhone running DOP can answer lease requests and remote claims, and the daemon's local questions (below). The approval watcher seals each open question to every paired phone and posts it to the phone's relay inbox; the phone shows it, you approve with Face ID, the phone signs the answer, and the watcher runs `approve-remote --device-decision` with it. The Mac still executes with the admin key; the session must be unlocked. The native dialog, the TUI and the passphrase keep working — the first answer wins, and a card answered elsewhere is taken back from the relay.

A phone's signature stands in for the approval passphrase only because pairing the phone took that passphrase. Every card is signed with the admin's key (inside the session daemon); the phone learns that key from the pairing QR and drops any card it did not sign, so whoever holds the inbox token (the relay included) cannot slip in a fake question. The relay never sees a question or the keys and cannot forge an answer. A phone trusts the admin that paired it: another admin's Mac doesn't forward to it. Phones live in the encrypted vault (`phones:`); an older dop build that saves the vault drops them.

**Local questions too.** When the session daemon asks at the Mac itself — the dialog behind `dop use <subject>` (a local agent getting its bearer, which also opens the trust context for the next calls) and behind a local `dop claim` — the same question goes to every phone this admin paired, in parallel with the dialog. The card uses the dialog's kind (`print-bearer`, red, for `dop use`; `claim` for a claim, with the SAS in the *who* line). A phone in a pocket needs longer than the dialog, so the question stays open for the phones for 5 minutes (the `phone_local_wait` preference, in seconds, in `tui-prefs.yaml`; `DOP_PHONE_LOCAL_WAIT` overrides it, e.g. `2m` or `120`; at most 30m, `0` = only as long as the dialog), and the card expires then. The asking command says so on stderr: `waiting for approval on the Mac or a paired phone (up to 5m)`. First answer wins: a phone's verified approve or deny decides exactly as the dialog's buttons would and closes the dialog; an answer at the dialog wins at once and takes the card back from the relay. A dialog that times out unanswered does not end the question while a phone card is open; only when the phone window ends does the old timeout path follow (the print guard's tunnel fallback, the claim page). With no phone paired the timing is the dialog's, as before. The daemon checks the answer itself before acting on it — paired key in the vault, signature, the card's request id and fresh nonce, no stray choice, `decided_at` inside the card's window — and uses each answer once; a bad one is logged and ignored, and the dialog still decides. Without a dialog (`DOP_NO_POPUP=1`, no GUI) the phones alone may answer until the phone window ends, then the usual fallback follows. `dop env` (keys into a transcript), the bearer + PIN printed by `dop token issue` and `dop claim`'s export line stay at the dialog with the typed passphrase: nothing on the remote path hands those out on a phone tap. The output says `approved on a paired phone` / `denied on a paired phone`; the grant is audited with `channel: phone_device`.

`DOP_NO_PHONE=1` (in the daemon's environment) stops the forwarding, remote and local. Audit events: `phone_paired`, `phone_removed`, `phone_forwarded`, `phone_decision` (`dop watch --filter phone_decision`; local questions carry `surface: local`).

### `dop phone pair`

Shows a QR code and a `dopphone://pair?…` link for the app (it carries this admin's public key, the card signer), waits for the phone, checks its proof, shows its name and fingerprint, asks the approval passphrase, stores it in the vault and tells the phone. Compare the fingerprint with the one on the phone before you type the passphrase. The TUI does the same from Devices › **Pair phone** (it asks for the relay URL when none is set, prefilled with the relay of a phone already paired), and lists and removes paired phones there. A relay passed with `--relay` or typed in the TUI is saved as the `phone_relay` preference once the pairing succeeds, so the next pairing needs neither; one from `DOP_PHONE_RELAY` is not written back.

The passphrase is asked after the phone answers, so without a terminal (a script, an agent's shell) `dop phone pair` and `dop phone remove` stop before anything else with `run this in a terminal, or pass --passphrase-stdin`. Every passphrase prompt says the same when it has no terminal to read from.

```
dop phone pair [--relay URL] [--name LABEL] [--passphrase-stdin] [--wait 10m]
```

| Flag | Default | Description |
|---|---|---|
| `--relay` | `DOP_PHONE_RELAY`, else the `phone_relay` preference | Relay base URL. Saved as `phone_relay` after a successful pairing when it differs. |
| `--name` | the phone's own name | Label kept in the vault. |
| `--passphrase-stdin` | false | Read the approval passphrase from stdin. |
| `--wait` | 10m | How long to wait for the phone (the relay keeps the slot 10 minutes). |

### `dop phone list`

Device id, name, fingerprint, relay, when it was paired. `--json` for scripts; never the inbox token.

### `dop phone remove`

```
dop phone remove <id|name> [--passphrase-stdin]
```

Asks the approval passphrase, removes the phone from the vault. Its answers stop counting at once. Delete the pairing in the app as well.

### `dop phone test`

```
dop phone test [<id|name>] [--wait 5m]
```

Sends a `test` card (to every paired phone when none is named), waits for the answer, verifies it and prints the result. Nothing is approved.

---

## Approver host

An always-on server that acts as one more admin machine with **its own identity** and approves lease requests and remote claims only with a decision signed on a phone it paired — so the phone can approve while the Mac is off. Setup, what its session can and cannot do, and what someone who takes the host gets: [Approver host](09-approver-host.md). Packaging (container, Cloudron): `deploy/approver-host/`.

### `dop approver-host run`

```
dop approver-host run [--passphrase-file F] [--health-addr ADDR] [--interval 5s] [--wait]
```

Unlocks the admin key from the passphrase file (regular file owned by this user, mode `0600` / `0400`, else refused), starts the admin session in host mode with no idle timeout, and in the foreground: every `--interval` pulls the vault (and pushes anything left unpushed), forwards open lease requests and remote claims to the phones whose `paired_by` is this host's key, polls the relay, and on a verified answer pulls again, checks the question is still open, then runs `approve-remote --device-decision` (approve) or `--reject` (deny). A question answered elsewhere meanwhile is settled, its card withdrawn, nothing approved. No dialog, no notification, no passphrase approval, on any platform.

The host-mode session serves `sign` / `decrypt_vault` / `encrypt_vault` only to callers holding a ticket the run process issued (its own watcher; one `approve-remote` child per verified answer, ticket on an inherited pipe, revoked on exit), refuses everything else (`unwrap_portable`, local approvals, trust caches, `set_ttl`, `logout`), and every admin command on the host fails with `this machine's admin session is an approver host …`. Audit: `via: approver-host`. Stop with Ctrl-C / `SIGTERM`.

| Flag | Default | Description |
|---|---|---|
| `--passphrase-file` | `DOP_APPROVER_PASSPHRASE_FILE`, else `<dop home>/approver-host.passphrase` | The admin login passphrase, first line. |
| `--health-addr` | `DOP_APPROVER_HEALTH_ADDR`, else off | Serve `GET /healthz`: state, session unlocked, host mode, watcher on/off, phones paired by this host, pending count, last check / pull. No secret, no subject. `503` when the session is gone or the watcher stalled. |
| `--interval` | `DOP_APPROVER_INTERVAL`, else `5s` | Pull / poll / forward cadence (min 1 s). |
| `--wait` | `DOP_APPROVER_WAIT=1` | Until setup is done (key, vault clone, no setup session running, passphrase file), serve the health endpoint with `"state":"setup"` and the missing step and check every 5 s, instead of exiting. |

### `dop approver-host set-passphrase`

```
dop approver-host set-passphrase [--passphrase-file F] [--passphrase-stdin]
```

Asks the admin passphrase, checks that it unlocks this machine's admin key, writes it to the passphrase file with mode `0600` (atomically). The last setup step; a `run --wait` starts on it.

### `dop approver-host check`

```
dop approver-host check [--passphrase-file F]
```

Checks the setup without starting a session: admin key, vault clone and its remote host, the passphrase file (mode, unlocks the key), that this admin decrypts the vault, the phones paired by this admin, and that no normal admin session is running. Prints no secret; exit 1 on any problem.

### `dop approver-host status`

```
dop approver-host status [--json]
```

What the running host session reports: admin pubkey, the watcher line, start time, version. Exit 1 when no host session runs here.

---

## Agent keys

Per-bearer key material. On macOS, new keys land in the Secure Enclave (any build — the key stays in the chip, DOP keeps its handle in `agent-keys/<lookup>.se`); without one (Linux, CI, Macs without the chip) they're P-256 files. `--key-type ed25519` still makes a legacy file key.

### `dop agent list`

Enumerate agent keys with backend, type, status (active · grace-delete · orphan).

```
dop agent list [--json]
```

### `dop agent info`

Lookup id, type, backend, extractability, storage path, pubkey.

```
dop agent info <lookup-id-or-prefix>
```

Prefix must be ≥ 4 characters.

### `dop agent migrate`

Re-enroll a legacy ed25519 key as SE-backed P-256. Admin session required. Keeps the old `.key` file 12h as a safety net.

```
dop agent migrate <lookup-id-or-prefix>
```

### `dop agent sweep`

Remove expired legacy keys past their 12h window, and any orphan agent-key files (post-revoke leftovers).

```
dop agent sweep
```

### `dop agent delete`

Delete the key for a lookup id from every backend (Keychain + file). Idempotent.

```
dop agent delete <lookup-id-or-prefix>
```

Pass a full 32+ char lookup id to also delete a Keychain entry that doesn't surface in `list`.

---

## Execution plane

Read a capability bundle and never open the vault.

### `dop exec`

Resolve the bearer (or local agent key), inject the scoped env, exec the child. `DOP_TOKEN` / `DOP_TOKEN_FILE` are always stripped from the child's env.

```
dop exec [--agent-name X] [--token-file PATH] [--use SUBJECT] [--inherit-env] [--no-pull] -- CMD [ARGS...]
```

| Flag | Default | Description |
|---|---|---|
| `--agent-name` | "" | Self-reported label for audit. Disambiguates when multiple agent keys are present. |
| `--token-file` | "" | Read bearer from file: the bare bearer, or the JSON `dop use --token-file` writes (`{token, subject, expires_at}`). |
| `--use` | "" | On a host without the admin key: lease this portable bearer (or reuse the lease already granted, same rules as `dop use`) and run the command with it. The bearer never leaves dop: no export line, no file. On the admin's machine it refuses and points at `eval "$(dop use …)"`. |
| `--inherit-env` | false | Let the child see the parent's env. Default is clean-env (keeps only `PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `LANG`). |
| `--no-pull` | false | Skip the silent auto-pull. |
| `--clean-env` | — | Deprecated no-op. |

When the child is `git`, DOP strips `GIT_SSH_COMMAND` / `GIT_EXTERNAL_DIFF` / `GIT_ASKPASS` and disables hooks + ext protocols before injecting env.

Bearer-free mode: with no bearer supplied, DOP scans local P-256 agent keys and resolves env via ECDH over the record's `EnvWrapped`. Ambiguous → pass `--agent-name`.

**Masked output.** Every injected key value is replaced by `‹NAME›` before it reaches the screen — so `printenv`, `curl -v` or an error dump can't put a key in an agent transcript. This holds for pipes (Claude Code) **and terminals**: agent harnesses such as Cursor or VS Code run commands in a pseudo-terminal and send what it shows to the model, so a terminal doesn't mean a person is reading. In a terminal, DOP gives the command its own pseudo-terminal and relays it through the mask — interactive tools, colours, window size, `ctrl+c`, `ctrl+z` / `fg` and `/dev/tty` keep working. Pipes stay plain pipes (stdout and stderr separate, bytes untouched apart from exact key values), so stdio protocols like MCP aren't disturbed. The child itself gets the real values; metadata (`*_KIND`, URLs, CLI hints) stays readable. This stops accidents, not a child that transforms or sends a key on purpose. Write commands so the shell expands the key, never the model: `dop exec -- sh -c 'curl -H "Authorization: Bearer $NOTION_TOKEN" …'`.

### `dop skill check` / `dop skill refresh`

The skill carries a stamp under its header, `dop-skill: <version> sha:<id>`; the id changes only when the text does. `dop skill install` records every file it writes (in `skill-installs.json` under the dop root). `dop skill check` prints the current stamp and each recorded file as `current`, `outdated (<version>)`, `edited by hand` or `missing`. Read-only.

When a recorded file is older than this dop's skill, `dop exec` and `dop whoami` say so on stderr, at most once an hour, and point the agent at `dop skill show` until the operator reinstalls. `dop update` runs the new binary's `dop skill refresh`, which rewrites every outdated file nobody edited since dop wrote it, and leaves an edited one alone with a notice. Files an older dop wrote at the default locations without a record are adopted on first sight; refresh keeps their old text beside them as `<file>.before-refresh`.

```
dop skill check
dop skill refresh
```

### `dop skill rules`

Print the seven standing rules an agent carries in its always-on instructions (agent config, CLAUDE.md, AGENTS.md): no admin commands, no bearer on a command line, `dop whoami` / `dop exec` only, wait for approvals, reference keys by name, report refusals, hand a blocked install back to the operator. `dop claim` prints them when it completes. `--ack` records that this host has them, stops the hourly `dop exec` reminder, and pushes the host's entry to the vault repo when one is present so `dop token list` and the TUI show `rules=confirmed` on that agent's bearers.

```
dop skill rules
dop skill rules --ack
```

### `dop whoami`

Fingerprint, subject, generation, expiry, binding, the grants, and the variable names a `dop exec` child gets (names only — values are never printed).

```
dop whoami
```

With no `DOP_TOKEN` / `DOP_TOKEN_FILE`, it lists the claimed agent keys on this host instead (`claimed on this host`), each with its grants, its variable names and the `dop exec --agent-name <subject> -- <cmd>` line to use it. A claimed agent drops its bearer on purpose, so this is how it confirms its access. The names come from the sealed env, which only this host's agent key opens; values are never printed. With neither a bearer nor a claimed key it exits 1 with `no DOP access here`.

### `dop env`

Shell-eval-able `export KEY='value'` lines for the current bearer's scoped env. Same binding check as `exec`.

```
dop env
```

It prints raw keys, so it's an approval-gated surface. For a **claimed or bound bearer** it is **refused outright**, wherever its output goes — a terminal proves nothing, agent harnesses use them too — and points to `dop exec` (masked). Audited as `env_denied` (`bound_bearer_print_refused`). Only an explicit scripted admin approval (`DOP_APPROVAL_PASSPHRASE`, CI / tests — never give it to an agent) goes through approval. Unbound (`--no-bind`) bearers keep the approval gate.

Auto-pull applies; opt out with `DOP_NO_AUTO_PULL=1`.

---

## Team

### `dop team invite`

Open an admin invite. Polls the vault until the joining machine responds, then prompts for the approval passphrase and completes the add.

```
dop team invite --name <L> [--kind device|team_member]
  [--pin-ttl 30m] [--timeout 30m] [--share-identity] [--passphrase-stdin]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Label for the new admin device (required). |
| `--kind` | `device` | `device` (another machine of yours) or `team_member`. |
| `--pin-ttl` | `30m` | Invite validity window. |
| `--timeout` | `30m` | How long to wait for the response. |
| `--share-identity` | false | Flavor Y — hand the joining machine THIS machine's admin identity (one revocation surface across devices). |
| `--passphrase-stdin` | false | Read passphrase(s) from stdin. |

Prints the PIN + vault URL + the exact `dop admin join` command for the other machine.

**Machine records.** A machine invite (`--kind device`) records the joining machine in the vault under the inviting admin (`machines:` — name, hostname, joined at; for its own identity also its team entry and ed25519 key). A machine joined with `--share-identity` has no session to save the vault yet: it leaves a signed note in `pending-admin-invites/`, and the next TUI visit to Devices from a session of that identity records it. The TUI lists them under Devices: `r` on a machine with its own identity is the team removal below (rotation checklist), on a shared-identity one it only drops the record — that machine holds your admin key, so forgetting it does not cut it off; rotate your admin identity for that. A machine that joined before records existed is marked from Team (`m` on its member row). `dop team remove` drops the removed entry's record, and the shared-identity records of its key. Like phones, the records live in the encrypted vault; an older dop build that saves the vault drops them.

### `dop team add-key`

Add an admin by pubkey directly (no interactive invite). Rare; most flows use `invite`.

```
dop team add-key --name <L> --pubkey <age1...> [--ed25519 <hex>] [--note <N>]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Admin label (required). |
| `--pubkey` | "" | Age recipient (required). Must start with `age1`. |
| `--ed25519` | "" | Admin ed25519 pubkey (optional; needed for signature verification). |
| `--note` | "" | Free-text. |

### `dop team list`

List admins with age recipient, ed25519 pubkey, note.

```
dop team list
```

### `dop team remove`

Remove an admin and revoke every capability they issued. Dry-run by default — prints the upstream-token rotation checklist first.

```
dop team remove --name <L> [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--name` | "" | Admin to remove (required). |
| `--force` | false | Actually remove. Otherwise prints the checklist and exits. |

Refuses to remove the only admin, and refuses to remove yourself. Drops the removed entry's machine record (and the shared-identity machine records of its key).

---

## Audit + git credentials

### `dop watch`

Live-tail the audit log. Backfills from `--since`, then follows.

```
dop watch [--since 24h] [--all] [--filter K,K] [--no-color] [--follow=true]
```

| Flag | Default | Description |
|---|---|---|
| `--since` | `24h` | Backfill window. |
| `--all` | false | Print the entire log before following. |
| `--filter` | "" | Comma-separated event kinds (`issue`, `claim`, `claim_denied`, `repin`, `revoke`, …). |
| `--no-color` | false | Disable ANSI. Automatic when stdout isn't a TTY. |
| `--follow` | true | Keep tailing after backfill. |

Admin session unlocks the full feed; otherwise `$DOP_TOKEN` filters to events for that bearer's lookup id. No admin + no bearer → refused.

### `dop credential-helper map`

Add/update a `host → grant` mapping consumed by `dop-credential-git`.

```
dop credential-helper map --host <H> --grant <ID> [--username dop] [--env-prefix <P>]
```

| Flag | Default | Description |
|---|---|---|
| `--host` | "" | Host (required). |
| `--grant` | "" | Grant id whose `_TOKEN` env var is returned (required). |
| `--username` | `dop` | Username field returned to git. |
| `--env-prefix` | "" | Override auto-derived env prefix. |

Wire into git with `git config --global credential.helper 'dop-credential-git'`.

### `dop credential-helper list`

```
dop credential-helper list
```

### `dop credential-helper remove`

```
dop credential-helper remove --host <H>
```

---

## Environment variables

| Var | Default | Description |
|---|---|---|
| `DOP_TOKEN` | — | Bearer for `exec`, `whoami`, `env`, `claim`, `watch`. |
| `DOP_TOKEN_FILE` | — | Path to a file containing a bearer. Writable targets auto-rotate on bearer rotation. |
| `DOP_HOME` | OS config dir (`~/Library/Application Support/dop` on macOS) | For recording, demos, tests and CI — not everyday use. Runs a fully separate install (own keys, vault, session, settings); the default one is never read or touched. Only lasts for that command/shell: a new terminal or `unset DOP_HOME` returns to the default. The TUI shows a red `DOP_HOME` badge and `dop doctor` an `install:home` line while it's set. Keep it short — macOS caps the session socket path at ~100 chars. |
| `DOP_RECORDING` | — | `1` hides the TUI `DOP_HOME` badge (VHS recordings only). |
| `DOP_VAULT` | — | Override the vault path. |
| `DOP_NO_TUI` | — | `1` makes bare `dop` print usage instead of launching the TUI. |
| `DOP_PHONE_RELAY` | — | Relay for `dop phone pair` when `--relay` isn't given (else the `phone_relay` preference in `tui-prefs.yaml`). |
| `DOP_NO_PHONE` | — | `1` in the session daemon's environment: no question — remote (the approval watcher) or local (the `dop use` / `dop claim` dialog) — goes to paired phones. |
| `DOP_PHONE_LOCAL_WAIT` | `5m` (or `phone_local_wait`) | In the session daemon's environment: how long a local question (`dop use`, `dop claim`) stays open for paired phones after the dialog gave up. A duration or seconds; at most 30m; `0` = as long as the dialog. |
| `DOP_APPROVER_PASSPHRASE_FILE` | `<dop home>/approver-host.passphrase` | `dop approver-host`: the admin passphrase file (mode `0600`). |
| `DOP_APPROVER_HEALTH_ADDR` | — | `dop approver-host run`: serve `GET /healthz` on this address. |
| `DOP_APPROVER_INTERVAL` | `5s` | `dop approver-host run`: pull / poll / forward cadence. |
| `DOP_APPROVER_WAIT` | — | `1`: `dop approver-host run --wait`. |
| `DOP_PHONE_VAULT_LABEL` | host name | The name the phone shows for this Mac / vault on pairing and on every card. |
| `DOP_ADMIN_TTL` | `15m` | Admin session idle timeout. |
| `DOP_ADMIN_MAX_TTL` | `60m` | Admin session absolute timeout. |
| `DOP_AUTO_PULL` | `5m` | Max staleness before `dop exec` auto-pulls. |
| `DOP_AUTOPULL_MAX_AGE_SEC` | `15` | Freshness window for every silent auto-pull (exec/env, admin loads, TUI screen entry). |
| `DOP_NO_AUTO_PULL` | — | `1` disables every auto-pull: login, exec/env, admin loads, TUI screen entry. |
| `DOP_NO_AUTO_PUSH` | — | `1` disables the auto-push after admin-plane saves. |
| `DOP_ALLOW_FILE_KEYS` | — | `1` silences the "Secure Enclave unavailable" warning when a claim falls back to a P-256 file key. |
| `DOP_REPO_TOKEN` | — | Token for an `https://` vault repo; tried before the one saved with `dop vault login`. |
| `DOP_NO_GIT_CREDENTIAL` | — | `1` never asks git's credential helpers for a login, even when git is installed. |
| `DOP_GIT_BINARY` | — | `1` uses the installed `git` for vault sync instead of the built-in one (transition fallback). |
| `DOP_SOPS_BINARY` | — | `1` uses the installed `sops` to encrypt/decrypt the vault instead of the built-in one (transition fallback). |
| `DOP_ALLOW_ADMIN_SHRINK` | — | Internal: lets `dop team remove` bypass the admin-shrink save guard. Do not set manually. |
