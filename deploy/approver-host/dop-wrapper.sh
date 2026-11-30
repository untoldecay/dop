#!/bin/sh
# `dop` on the image's PATH: always runs as the unprivileged `dop` user,
# so files made during setup (`docker exec <ctr> dop admin join …`, run as
# root by default) are owned by the user the host runs as.
if [ "$(id -u)" = 0 ]; then
	exec su-exec dop /app/code/bin/dop "$@"
fi
exec /app/code/bin/dop "$@"
