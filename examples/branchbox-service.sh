#!/bin/sh
# Launcher for the guest/host proof services inside virtax slots.
#
# Why this exists (measured shape, docs.virtax.dev/setup/services):
# neither the worker nor init changes the program's root. A host
# service's image files land in
# /var/lib/virtax/services/host/NAME/files and the program runs
# there as a plain process on the worker; a guest service's files
# land in /virtax/services/NAME/ inside the machine. The command
# path is taken inside the image's files, but every other absolute
# path in argv is resolved in the worker's / machine's own root.
# So command = ["/usr/local/bin/python3",
# "/opt/branchbox/examples/guest_host_live_slot.py", "guest"]
# starts the image's python with a script path that does not exist
# in that root: python exits at once, init/worker restart it with
# backoff, and every caller sees connection refused (guest socket
# unanswered, host address RST) while both services still list.
#
# This wrapper is the command instead: ["/branchbox-service",
# "guest"] / ["/branchbox-service", "host"]. Its shebang resolves
# /bin/sh in the ambient root (worker / proof machine, both have
# one), then it locates the service-files root -- cwd first (both
# slots start the program from its files directory), then its own
# directory, then the documented absolute locations, then the
# container root for plain `docker run` -- and execs the image's
# own python on the script under that root, with the image's
# libraries on LD_LIBRARY_PATH/PYTHONPATH (the slot environment
# holds PATH and variables only; the image's ENV does not apply).
set -u

mode=${1:-}
case "$mode" in
  guest|host) shift ;;
  *)
    echo "branchbox-service: usage: branchbox-service guest|host [service args...]" >&2
    exit 2
    ;;
esac

self_dir=$(dirname -- "$0")
root=""
for cand in "." "$self_dir" \
    "/virtax/services/branchbox-echo" \
    "/var/lib/virtax/services/host/branchbox-whois/files" \
    ""; do
  if [ -f "$cand/opt/branchbox/examples/guest_host_live_slot.py" ] \
     && [ -f "$cand/opt/branchbox/src/virtax/descriptor.bin" ] \
     && [ -x "$cand/usr/local/bin/python3" ]; then
    root=$cand
    break
  fi
done

if [ -z "$root" ] && [ ! -f "/opt/branchbox/examples/guest_host_live_slot.py" ]; then
  echo "branchbox-service: cannot locate proof image files (cwd=$(pwd) self=$0); expected opt/branchbox + usr/local/bin/python3 under the service files root" >&2
  exit 127
fi

script="$root/opt/branchbox/examples/guest_host_live_slot.py"
python="$root/usr/local/bin/python3"

# The image's python links libpython from its own prefix; the
# ambient root's loader cache knows nothing about it.
LD_LIBRARY_PATH="$root/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LD_LIBRARY_PATH
PYTHONPATH="$root/opt/branchbox/src"
for site in "$root"/usr/local/lib/python3.*/site-packages; do
  if [ -d "$site" ]; then
    PYTHONPATH="$PYTHONPATH:$site"
  fi
done
export PYTHONPATH
# Service files may be read-only for the service user; never let
# bytecode caching matter, and never pick up ambient user site.
PYTHONDONTWRITEBYTECODE=1
PYTHONNOUSERSITE=1
export PYTHONDONTWRITEBYTECODE PYTHONNOUSERSITE

if [ "${BRANCHBOX_SERVICE_DRY_RUN:-}" = "1" ]; then
  # Diagnostics only: prints the resolved launch, serves nothing.
  # Slot environments hold PATH/variables only, so this cannot
  # trigger live unless an operator sets it on purpose -- and then
  # the proof fails closed (no listener), never a false pass.
  echo "branchbox-service dry-run root=${root:-/} python=$python script=$script mode=$mode args=$*"
  exit 0
fi

exec "$python" "$script" "$mode" "$@"
