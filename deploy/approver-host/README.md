# Approver host — container and Cloudron package

`dop approver-host run` in a container: an always-on admin machine that approves lease requests and remote claims **only** with a decision signed on a phone it paired, so the phone can approve while your Mac is off. Read [docs/09-approver-host.md](../../docs/09-approver-host.md) first — especially *What someone who takes the host gets*: the container holds a full admin identity and its passphrase.

Nothing in here names a registry, a domain, a relay or an account. Replace the placeholders:

| Placeholder | What |
|---|---|
| `<registry>/<image>:<tag>` | where you push the image (your registry, your namespace) |
| `<your-relay>` | the phone relay URL you pair with (`https://…`) |
| `<vault-url>` | the vault repo URL (`https://<git-host>/<owner>/<repo>.git` or `git@<git-host>:<owner>/<repo>.git`) |
| `<git-host>` | its host name, e.g. the forge your vault lives on |
| `<app>` | the Cloudron app's location / id |

## Files

| File | |
|---|---|
| `Dockerfile` | Two stages: builds `dop` from this repo (`CGO_ENABLED=0`, `linux/amd64` by default, like the goreleaser linux build), then an Alpine image with `tini` and `su-exec`. Runs as uid 1000 `dop`. |
| `Dockerfile.dockerignore` | Keeps `.git`, docs and tests out of the build context. |
| `start.sh` | Entrypoint: owns `/app/data`, drops root, `dop approver-host run --wait` with the health endpoint on `:8000`. |
| `dop-wrapper.sh` | `/app/code/dop` on the PATH: runs dop as the `dop` user, so setup commands through `docker exec` / `cloudron exec` (root by default) create files the host can read. |
| `CloudronManifest.json` | Cloudron package: `localstorage` addon (= `/app/data`), `httpPort` 8000, health check `/healthz`. Change `id` to your own reverse-domain id. |

State lives under `/app/data` only: `/app/data/dop` (`DOP_HOME`: admin key, vault clone, audit log, repo token, passphrase file) and `/app/data/home` (`HOME`: `.ssh/` for a deploy key). Back it up like you would the admin key — it *is* the admin key plus its passphrase.

## Build

From the repository root (the build context needs `go.mod`, `cmd/`, `internal/`):

```bash
docker build --platform linux/amd64 -f deploy/approver-host/Dockerfile \
  --build-arg VERSION="$(git describe --tags --always)" \
  --build-arg COMMIT="$(git rev-parse --short HEAD)" \
  -t <registry>/<image>:<tag> .
docker push <registry>/<image>:<tag>        # only when you mean to deploy it
```

## Run with Docker

```bash
docker volume create dop-approver-data
docker run -d --name dop-approver-host --restart unless-stopped \
  -v dop-approver-data:/app/data \
  -p 127.0.0.1:8000:8000 \
  <registry>/<image>:<tag>
curl -s http://127.0.0.1:8000/healthz      # {"state":"setup","reason":"no admin key yet — …"}
```

Until setup is done the container only serves the health endpoint (`"state":"setup"` and the missing step); it starts approving by itself once the passphrase file appears.

### Setup (once)

Each command runs inside the container (`docker exec -it dop-approver-host …`); `dop` there always acts as the `dop` user.

```bash
# 1. git access to the vault repo — one of:
docker exec -it dop-approver-host dop vault login <git-host>           # paste a token scoped to the vault repo
#    or an SSH deploy key (write access) + the forge's host key:
docker cp ./deploy_key dop-approver-host:/app/data/home/.ssh/id_ed25519
docker cp ./known_hosts dop-approver-host:/app/data/home/.ssh/known_hosts
docker exec dop-approver-host sh -c 'chown -R dop:dop /app/data/home/.ssh && chmod 600 /app/data/home/.ssh/*'

# 2. on the Mac: Devices › Add machine (own identity), or
#      dop team invite --name approver-host --kind device
#    → PIN + invite id

# 3. join (new admin + approval passphrase for this host; waits for the Mac)
docker exec -it dop-approver-host dop admin join <vault-url> <PIN>

# 4. on the Mac: Team › Pending › a, or  dop team approve-invite <id>

# 5. pair the phone with the host: prints a QR + a dopphone:// link — paste the link
#    into the app, compare fingerprints, type the HOST's approval passphrase
docker exec -it dop-approver-host dop admin login
docker exec -it dop-approver-host dop phone pair --relay <your-relay>
docker exec -it dop-approver-host dop admin logout

# 6. the passphrase file (checked against the key, written 0600) — the host starts on it
docker exec -it dop-approver-host dop approver-host set-passphrase

# 7. check
docker exec dop-approver-host dop approver-host check
curl -s http://127.0.0.1:8000/healthz      # "state":"running", "phones":1
```

Then, with the Mac off, `dop use <portable-subject> --remote` on a server: the card reaches the phone, approve, the server gets its lease. `docker logs dop-approver-host` shows the host's lines (no secrets); `docker exec dop-approver-host dop watch --since 1h` the audit log.

## Cloudron

Build and push the image as above, then from this directory (it holds `CloudronManifest.json`; set your own `id` first):

```bash
cd deploy/approver-host
cloudron install --image <registry>/<image>:<tag> --location <app>
cloudron logs --app <app>                   # "health on http://[::]:8000/healthz"
```

Setup is the same, through `cloudron exec`:

```bash
cloudron exec --app <app> -- dop vault login <git-host>
cloudron exec --app <app> -- dop admin join <vault-url> <PIN>
cloudron exec --app <app> -- dop admin login
cloudron exec --app <app> -- dop phone pair --relay <your-relay>
cloudron exec --app <app> -- dop admin logout
cloudron exec --app <app> -- dop approver-host set-passphrase
cloudron exec --app <app> -- dop approver-host check
```

Updates: rebuild, push a new tag, `cloudron update --app <app> --image <registry>/<image>:<newtag>`. `/app/data` is kept (and in Cloudron's backups — which therefore hold the admin key and its passphrase; encrypt your backups).

The health endpoint is reachable at the app's URL. It shows only the state, counters and the dop version — no subject, host, key or relay — but you can still restrict access to the app in Cloudron if you prefer.

## Removing the host

Stop and delete the container / app **and** its volume, then on the Mac remove it from the team (Devices › its row › `r`, or `dop team remove --name approver-host`) and follow the rotation checklist; revoke its deploy key or token; `dop phone remove` the phone pairing it made.
