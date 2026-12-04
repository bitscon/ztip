#!/bin/sh
# Run a command with no network: in a new network namespace the only device is a
# loopback that is down, so nothing can be reached, not even 127.0.0.1.
#
#     scripts/ci-offline.sh python -m pytest ...
#
# The repository's workflow runs every step after installing the dependencies this
# way. It needs either unprivileged user namespaces (unshare -rn) or sudo, as on
# GitHub's hosted runners; it refuses to run the command with the network on.
set -eu
if unshare --net --map-root-user true 2>/dev/null; then
    exec unshare --net --map-root-user -- "$@"
fi
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    exec sudo -n unshare --net -- sudo -n -u "$(id -un)" -- \
        env "PATH=$PATH" "HOME=$HOME" "$@"
fi
echo "ci-offline: cannot make a network namespace here; not running $*" >&2
exit 1
