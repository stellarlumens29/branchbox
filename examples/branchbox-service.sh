#!/bin/sh
# Launcher for the guest/host proof services inside virtax slots.
#
# Why this exists (docs.virtax.dev/setup/services, "Build the
# image"): neither the worker nor init changes the program's
# root. A host service's image files land in
# /var/lib/virtax/services/host/NAME/files and the program runs
# there as a plain process on the worker; a guest service's files
# land in /virtax/services/NAME/ inside the machine. The command
# path is taken inside the image's files, but every other
# absolute path in argv is resolved in the worker's / machine's
# own root, the slot environment holds PATH/variables only (the
# image's ENV never applies), and -- the part that kept both
# legs connection-refused after the first launcher -- the
# program loads its libraries from the worker / machine, not
# from its image. Upstream's own advice is a static program.
# Python is not static: the image's interpreter needs its own
# libpython, its stdlib extension modules need the image's
# libssl/libcrypto/libexpat/... (Debian trixie in
# python:3.12-slim), and the worker is a different distro
# (Ubuntu nested VM) whose loader cache and glibc/OpenSSL
# versions are not the image's. Pointing LD_LIBRARY_PATH at
# usr/local/lib alone leaves that closure to the ambient root,
# and adding the image's multiarch lib dir there would put the
# image's newer libc under the ambient loader, which is fatal.
#
# So this wrapper is the command instead: ["/branchbox-service",
# "guest"] / ["/branchbox-service", "host"]. Its shebang resolves
# /bin/sh in the ambient root (worker / proof machine, both have
# one), it locates the service-files root -- cwd first (both
# slots start the program from its files directory), then its
# own directory, then the documented absolute locations, then
# the container root for plain `docker run` -- canonicalises it
# to an absolute path, and execs the image's OWN dynamic loader
# with --library-path over the image's lib dirs on the image's
# python and the script under that root. That makes the whole
# library closure (loader, libc, libpython, extension deps,
# grpcio) the image's, exactly as inside the container, without
# a chroot. PYTHONHOME pins the stdlib prefix: under an explicit
# loader /proc/self/exe is the loader, so prefix detection from
# the executable path cannot be trusted. If no image loader is
# present (fake test layout, static image), it falls back to
# execing the python directly with LD_LIBRARY_PATH=usr/local/lib.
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
    "/"; do
  if [ -f "$cand/opt/branchbox/examples/guest_host_live_slot.py" ] \
     && [ -f "$cand/opt/branchbox/src/virtax/descriptor.bin" ] \
     && [ -x "$cand/usr/local/bin/python3" ]; then
    # Canonical absolute root: relative "." / self_dir would make
    # PYTHONHOME, --library-path and PYTHONPATH depend on a cwd
    # the service may not keep, and "/" must stay "/" (not "").
    root=$(CDPATH= cd -- "$cand" 2>/dev/null && pwd)
    [ -n "$root" ] && break
  fi
done

if [ -z "$root" ]; then
  echo "branchbox-service: cannot locate proof image files (cwd=$(pwd) self=$0); expected opt/branchbox + usr/local/bin/python3 under the service files root" >&2
  exit 127
fi
# Join without doubling the slash at the container root.
prefix=$root
[ "$prefix" = "/" ] && prefix=""
script="$prefix/opt/branchbox/examples/guest_host_live_slot.py"
python="$prefix/usr/local/bin/python3"

# The image's own loader, as a real file under the root. The
# lib64/ld-linux-*.so.* entry is a symlink whose target may be
# absolute (ambient root), so prefer the multiarch paths, whose
# symlinks stay inside their own directory. x86_64 and aarch64.
loader=""
for cand in \
    "$prefix/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" \
    "$prefix/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" \
    "$prefix/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1" \
    "$prefix/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"; do
  if [ -x "$cand" ]; then
    loader=$cand
    break
  fi
done
libpath="$prefix/usr/local/lib:$prefix/usr/lib/x86_64-linux-gnu:$prefix/lib/x86_64-linux-gnu:$prefix/usr/lib/aarch64-linux-gnu:$prefix/lib/aarch64-linux-gnu"

PYTHONHOME="$prefix/usr/local"
export PYTHONHOME
# Vendor first-class: grpcio/protobuf live under opt/branchbox/vendor
# in the proof image (a slot run reported grpcio missing from
# site-packages), so never rely on site-packages alone.
PYTHONPATH="$prefix/opt/branchbox/src:$prefix/opt/branchbox/vendor"
for site in "$prefix"/usr/local/lib/python3.*/site-packages; do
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
# Belt for the direct-exec fallback only: usr/local/lib holds
# libpython and nothing that can shadow the ambient libc.
LD_LIBRARY_PATH="$prefix/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LD_LIBRARY_PATH

if [ "${BRANCHBOX_SERVICE_DRY_RUN:-}" = "1" ]; then
  # Diagnostics only: prints the resolved launch, serves nothing.
  # Slot environments hold PATH/variables only, so this cannot
  # trigger live unless an operator sets it on purpose -- and then
  # the proof fails closed (no listener), never a false pass.
  echo "branchbox-service dry-run root=$root loader=${loader:-none} python=$python pythonpath=$PYTHONPATH script=$script mode=$mode args=$*"
  exit 0
fi

# One startup line in the service log (host:
# /var/lib/virtax/services/host/NAME/log on the worker) so a
# refused leg is diagnosable from the log alone: which root and
# loader actually ran, instead of guessing from the client side.
echo "branchbox-service: mode=$mode root=$root loader=${loader:-direct} python=$python pythonpath=$PYTHONPATH" >&2

if [ -n "$loader" ]; then
  exec "$loader" --library-path "$libpath" "$python" "$script" \
    "$mode" "$@"
fi
exec "$python" "$script" "$mode" "$@"
