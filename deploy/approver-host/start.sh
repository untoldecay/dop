#!/bin/sh
# Approver host entrypoint (Docker and Cloudron). /app/data is the
# persistent volume; dop's home, the vault clone, the admin key and the
# passphrase file live under it. Runs dop as the unprivileged `dop` user.
#
# Until setup is done (no key, no vault clone, a setup session still
# logged in, or no passphrase file) `run --wait` only serves the health
# endpoint ({"state":"setup", "reason": …}) and checks again every 5 s,
# so the operator can set the host up with `docker exec` / `cloudron exec`
# (deploy/approver-host/README.md). Nothing here prints a secret.
set -eu
DATA=/app/data
mkdir -p "$DATA/dop" "$DATA/home/.ssh"
if [ "$(id -u)" = 0 ]; then
	# Files written during setup by `docker exec` as root belong to dop.
	chown -R dop:dop "$DATA"
fi
chmod 700 "$DATA/dop" "$DATA/home" "$DATA/home/.ssh"
if [ -f "$DOP_APPROVER_PASSPHRASE_FILE" ]; then
	# Refused unless 0600 / 0400 — say so before dop does.
	case "$(stat -c %a "$DOP_APPROVER_PASSPHRASE_FILE")" in
	600 | 400) ;;
	*) echo "start.sh: $DOP_APPROVER_PASSPHRASE_FILE must be mode 600 (chmod 600 it) — dop will refuse it" >&2 ;;
	esac
fi
if [ "$(id -u)" = 0 ]; then
	exec su-exec dop /app/code/bin/dop approver-host run --wait
fi
exec /app/code/bin/dop approver-host run --wait
