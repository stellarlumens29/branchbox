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
# running the python directly with LD_LIBRARY_PATH=usr/local/lib.
#
# It deliberately does NOT exec the child (tag :7 diagnosis):
# when the loader/python/script died at startup, exec left no
# one to record why, the client saw only connection-refused,
# and the exact reason sat in a service log the operator could
# not read back. The launcher now runs the child, captures its
# stderr, and on a nonzero exit classifies the failure into a
# short sanitized reason token, writes the diag JSON the client
# reads in-band (guest: /tmp inside the machine, read via exec;
# host: re-served over /diag by the stdlib-only diag-host mode
# for a bounded TTL), prints one BRANCHBOX-SERVICE-RESULT line
# to the service log, and exits with the child's code so the
# init/worker restart cycle is unchanged. No raw log line and
# no secret ever enters the diag file or the result line.
set -u

# Mode: explicit guest|host wins. Otherwise NEVER exit 2 --
# live 31 Dec: virtax init passed argv without guest|host first,
# the usage exit was Code(2) "command ended", guest never served.
# Infer host if any arg mentions --listen/host/whois, or cwd/$0
# path is the host service (branchbox-whois or /host/); else
# default guest (the service inside the machine). All original
# args are preserved and passed to python after the mode.
argc=$#
mode=${1:-}
inferred=0
case "$mode" in
  guest|host) shift ;;
  *)
    inferred=1
    mode=guest
    for arg in "$@"; do
      case "$arg" in
        --listen|--listen=*|host|whois|branchbox-whois) mode=host ;;
      esac
    done
    if [ "$mode" = guest ]; then
      case "$(pwd)/$0" in
        *branchbox-whois*|*/host/*) mode=host ;;
      esac
    fi
    echo "branchbox-service: mode=$mode inferred=1 argc=$argc" >&2
    ;;
esac

# Classified diag file: /tmp first (guest = inside the proof
# machine, exactly where the client exec leg reads it), cwd belt.
diag_file="/tmp/branchbox-$mode-diag.json"
err_file="/tmp/branchbox-$mode-stderr.log"
if ! ( : >>"$diag_file" ) 2>/dev/null; then
  diag_file="./.branchbox-$mode-diag.json"
  err_file="./.branchbox-$mode-stderr.log"
fi

write_diag() {
  # $1 stage, $2 reason token or empty, $3 exit code or empty.
  # Tokens are [a-z0-9:._-] by construction (classify below), so
  # plain printf JSON cannot break out or carry a secret.
  # Write BOTH /tmp and cwd: the guest service mount namespace
  # /tmp may not be the machine /tmp the client exec reads,
  # while cwd (service files root) is shared.
  if [ -n "$2" ]; then reason_json="\"$2\""; else reason_json="null"; fi
  if [ -n "$3" ]; then exit_json="$3"; else exit_json="null"; fi
  for target in "$diag_file" "./.branchbox-$mode-diag.json"; do
    printf '{"argc":%s,"exit":%s,"inferred":%s,"mode":"%s","reason":%s,"stage":"%s"}\n' \
      "$argc" "$exit_json" "$inferred" "$mode" "$reason_json" "$1" >"$target" 2>/dev/null || true
  done
}

classify_stderr() {
  # Exact startup failure as one sanitized token, from the
  # child's captured stderr ($1 file, $2 exit code). Known
  # classes keep the module / library / basename detail.
  f=$1
  mod=$(grep -aoi "no module named '[^']*'" "$f" 2>/dev/null | head -n 1 \
        | sed "s/^[^']*'//;s/'.*//;s/\..*//" | tr 'A-Z' 'a-z' \
        | tr -cd 'a-z0-9_-')
  if [ -n "$mod" ]; then echo "launcher:module-not-found:$mod"; return; fi
  lib=$(grep -aoiE '(error while loading shared libraries|cannot open shared object file)[: ]*[a-z0-9._+-]+\.so[0-9.]*' "$f" 2>/dev/null \
        | head -n 1 | sed 's/.*[: ]//' | tr 'A-Z' 'a-z' \
        | tr -cd 'a-z0-9._-')
  if [ -n "$lib" ]; then echo "launcher:shared-library:$lib"; return; fi
  if grep -aqi 'cannot locate proof image files' "$f" 2>/dev/null; then
    echo "launcher:layout-not-found"; return; fi
  if grep -aqi 'exec format error' "$f" 2>/dev/null; then
    echo "launcher:exec-format"; return; fi
  if grep -aqiE 'permission denied|privileged port|cap_net_bind_service' "$f" 2>/dev/null; then
    echo "launcher:permission-denied"; return; fi
  if grep -aqi 'cannot assign requested address' "$f" 2>/dev/null; then
    echo "launcher:address-not-available"; return; fi
  if grep -aqi 'address already in use' "$f" 2>/dev/null; then
    echo "launcher:address-in-use"; return; fi
  if grep -aqi 'connection refused' "$f" 2>/dev/null; then
    echo "launcher:connection-refused"; return; fi
  for code in not-a-guest-service not-a-host-service \
      unreadable-config cannot-bind socket-path-too-long no-grpcio; do
    if grep -aqi "$code" "$f" 2>/dev/null; then
      echo "launcher:$code"; return; fi
  done
  base=$(grep -aoiE "no such file or directory[: ]*'?[^ ']+" "$f" 2>/dev/null \
         | head -n 1 | sed "s/.*[: ]'//;s|.*/||" | tr 'A-Z' 'a-z' \
         | tr -cd 'a-z0-9._-')
  if [ -n "$base" ]; then echo "launcher:no-such-file:$base"; return; fi
  echo "launcher:exit-$2"
}

# No dirname binary in the proof image (live Code(1)); shell only.
case "$0" in
  */*) self_dir=${0%/*}; [ -n "$self_dir" ] || self_dir=/ ;;
  *) self_dir=. ;;
esac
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
  write_diag failed "launcher:layout-not-found" 127
  echo "BRANCHBOX-SERVICE-RESULT mode=$mode stage=failed reason=launcher:layout-not-found exit=127" >&2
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
echo "branchbox-service: mode=$mode inferred=$inferred argc=$argc root=$root loader=${loader:-direct} python=$python pythonpath=$PYTHONPATH" >&2
write_diag starting "" ""

# Run, do not exec: capture stderr so a startup death is
# classified into the diag file / result line instead of
# vanishing into connection-refused. Signals forward to the
# child; the exit code is the child's, unchanged.
if [ -n "$loader" ]; then
  "$loader" --library-path "$libpath" "$python" "$script" \
    "$mode" "$@" 2>"$err_file" &
else
  "$python" "$script" "$mode" "$@" 2>"$err_file" &
fi
child=$!
trap 'kill -TERM "$child" 2>/dev/null' TERM
trap 'kill -INT "$child" 2>/dev/null' INT
code=0
while kill -0 "$child" 2>/dev/null; do
  wait "$child" 2>/dev/null
  code=$?
done
trap - TERM INT
# Child stderr reaches the service log on exit (bounded tail;
# the classified reason is the part the client reads in-band).
tail -n 20 "$err_file" >&2 2>/dev/null || true
if [ "$code" -eq 0 ]; then
  write_diag exited "" 0
  exit 0
fi
reason=$(classify_stderr "$err_file" "$code")
# The python leg may already have written a more precise diag
# (stage+reason) before exiting; keep it when it says failed.
if ! grep -aq '"stage":"failed"' "$diag_file" 2>/dev/null; then
  write_diag failed "$reason" "$code"
fi
echo "BRANCHBOX-SERVICE-RESULT mode=$mode stage=failed reason=$reason exit=$code" >&2
if [ "$mode" = "host" ]; then
  # Re-serve the reason over /diag (declared address, fallback
  # port inside diag-host) for a bounded TTL, then exit with
  # the child's code so the worker restart cycle resumes. If
  # python/loader is itself the failure this also fails and
  # the exit code still propagates.
  listen=""
  for arg in "$@"; do
    case "$arg" in --listen=*) listen=${arg#--listen=} ;; esac
  done
  if [ -n "$listen" ]; then
    if [ -n "$loader" ]; then
      "$loader" --library-path "$libpath" "$python" "$script" \
        diag-host "--listen=$listen" "--reason=$reason" \
        "--exit=$code" 2>/dev/null
    else
      "$python" "$script" diag-host "--listen=$listen" \
        "--reason=$reason" "--exit=$code" 2>/dev/null
    fi
  fi
fi
exit "$code"
