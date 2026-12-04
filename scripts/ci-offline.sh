#!/bin/sh
# Run a command with the network blocked, with no privilege of any kind.
#
#     scripts/ci-offline.sh python -m pytest ...
#
# Offline is enforced inside each Python process. This wrapper puts
# scripts/offline first on PYTHONPATH and sets ZTIP_OFFLINE=1, so every Python it
# starts, and every Python child that inherits the environment, loads
# scripts/offline/sitecustomize.py at start-up. Its audit hook refuses every
# connection, datagram and name lookup that is not local, before the system call
# is made (that file says what counts as local and what the block does not cover).
#
# Before it runs the command the wrapper proves that the block is in force; when
# the proof fails it runs nothing. The repository's workflow runs every step after
# the installation of its dependencies this way.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: ci-offline.sh COMMAND [ARGUMENT ...]" >&2
    exit 2
fi
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PYTHONPATH="$here/offline${PYTHONPATH:+:$PYTHONPATH}"
ZTIP_OFFLINE=1
export PYTHONPATH ZTIP_OFFLINE

# The proof runs in the interpreter the command names, or else the one on PATH.
case "$(basename -- "$1")" in
    python*) prover=$1 ;;
    *) prover=$(command -v python3 || command -v python || true) ;;
esac
if [ -z "$prover" ] || ! "$prover" "$here/offline/prove_offline.py"; then
    echo "ci-offline: the network block is not in force; not running $*" >&2
    exit 1
fi
exec "$@"
