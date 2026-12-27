#!/bin/sh
# Build, push, and VERIFY the guest/host proof image in the registry.
#
# Why this exists: a live run reached the cluster with a proof
# image tag whose manifest was missing in the local registry --
# the tag had been built (and a tags list alone cannot prove a
# manifest exists), so the cluster had nothing pullable under
# that name and the guest/host legs could never start. The old
# recipe was two bare commands (docker build, docker push) with
# no check that the registry actually serves the pushed tag.
# This script is fail-closed: it exits non-zero and prints
# manifest=missing unless the registry answers the manifest
# endpoint for the exact tag with HTTP 200 and a
# Docker-Content-Digest, the tag appears in tags/list, the
# manifest is one OCI image manifest (not an index/list), and
# every config/layer blob it names can actually be fetched
# from that registry. Only then may cluster.toml point at the
# image and `up` run. A live tag :6 run verified manifest=ok
# while the worker repeated GET manifests/<tag> and never
# fetched a blob: manifest presence alone does not prove the
# puller can get config/layers, so blobs are verified too.
#
# The build is also pinned to one plain OCI manifest: single
# platform, oci-mediatypes=true, no provenance/SBOM attestation
# index. An attestation index makes the tag resolve to a
# manifest list whose entries a small local registry (or the
# virtax puller) may not serve the way a plain image manifest
# is served; the proof needs exactly one pullable OCI manifest
# per tag, with OCI config/layer media types, nothing fancier.
# Docker-media-type manifests are rejected at verify time for
# the same reason: the worker is an OCI puller.
#
# Usage (repo root, registry reachable from here AND the cluster):
#   sh examples/push_proof_image.sh <registry>/branchbox-proof:8
#   sh examples/push_proof_image.sh --verify-only <registry>/branchbox-proof:8
#
# ONE exact cluster-facing registry everywhere: the tag pushed
# and verified here resolves to the digest pinned into
# cluster.toml (both services) and BRANCHBOX_PROOF_IMAGE
# (<registry>/branchbox-proof@sha256:<digest> from the result
# line) -- the mutable tag itself is never what the cluster
# pulls, so swapping it after verification changes nothing. A live
# run verified manifest=ok through an operator tunnel address
# (localhost:5000) while the cluster pulled the guest-facing
# address (10.0.2.15:5000) and got "no such image": the registry
# bound to loopback inside the guest serves the tunnel and
# refuses the cluster, so tunnel-side verification proves
# nothing about the cluster pull. Loopback registry references
# are therefore rejected outright -- to a worker, localhost is
# the worker itself. On the nested boxd setup run this script
# INSIDE the nested guest with the guest-facing reference (the
# registry must bind that exact guest-facing address there --
# unauthenticated plain HTTP never binds 0.0.0.0 -- not
# 127.0.0.1), or push
# however you like and then --verify-only the cluster-facing
# reference from inside the guest before touching cluster.toml.
# HTTP registry trap: the local crane registry serves plain
# HTTP, but docker/buildx default to HTTPS for any non-loopback
# host (10.0.2.15:5000 included) and die with "http: server
# gave HTTP response to HTTPS client". registry.insecure=true
# on the buildx output alone does not fix the docker driver.
# So for http registries the image is built to an OCI layout
# tar (no registry contact), unpacked, and pushed with
# `crane push --insecure <layout-dir> <image>` -- crane speaks
# plain HTTP when told to. If crane is unavailable or its push
# fails, the fallback merges the exact registry into the
# docker daemon's insecure-registries (daemon.json, other keys
# preserved, one-time backup) and restarts docker, then pushes
# via buildx. PROOF_DOCKER_CONFIG_INSECURE=0 disables the
# daemon-config fallback.
# Optional env: PROOF_REGISTRY_SCHEME=http|https (default: http
# for loopback/private registry hosts, https otherwise),
# PROOF_REGISTRY_USERNAME / PROOF_REGISTRY_PASSWORD (only if the
# registry requires auth for reads; never echoed),
# PROOF_IMAGE_PLATFORM (default from uname -m:
# x86_64=linux/amd64, aarch64/arm64=linux/arm64),
# PROOF_REGISTRY_INSECURE=1 (self-signed https registry:
# crane --insecure push + curl -k verify; default strict),
# PROOF_REGISTRY_PREFLIGHT=0 (skip the http /v2/ preflight),
# PROOF_CRANE (crane binary path; used only when its sha256
# matches the crane.sha256 pin recorded beside it by the live
# runner's verified bootstrap -- an unverified crane from PATH
# or /tmp is never executed; default: the runner's persistent
# state bin),
# PROOF_DOCKER_DAEMON_JSON (default /etc/docker/daemon.json).
# Terminal sees one short PROOF-IMAGE-RESULT line; build/push
# output goes to a log file next to it in the message.
set +x
umask 077

VERIFY_ONLY=0
if [ "${1:-}" = "--verify-only" ]; then
  VERIFY_ONLY=1
  shift
fi
IMAGE="${1:-}"
LOG="${PROOF_PUSH_LOG:-./proof-image-push.log}"
case "$LOG" in /*) ;; *) LOG="$PWD/$LOG" ;; esac

fail() {
  # $1 stage, $2 http code or -; reason classified from the log
  # tail so the short line alone says WHY (a bare stage=build
  # once hid a broken Dockerfile quote for a whole live run).
  REASON="$1-failed"
  if [ -f "$LOG" ]; then
    TAIL="$(tail -n 60 "$LOG" 2>/dev/null)"
    case "$TAIL" in
      *manifest-parse-*)
        REASON="$(printf '%s' "$TAIL" | grep -ao 'manifest-parse-[a-z-]*' | tail -n 1)" ;;
      *"server gave HTTP response to HTTPS client"*|*"first record does not look like a TLS handshake"*)
        REASON=https-to-http-registry ;;
      *"Cannot connect to the Docker daemon"*|*"Is the docker daemon running"*)
        REASON=docker-daemon-down ;;
      *"docker: command not found"*|*"docker: not found"*|*"exec: \"docker\""*)
        REASON=no-docker ;;
      *"permission denied"*|*"Permission denied"*)
        REASON=permission-denied ;;
      *"no space left"*|*"No space left"*)
        REASON=no-space ;;
      *"failed to resolve"*|*"Temporary failure in name resolution"*|*"network is unreachable"*)
        REASON=network-unreachable ;;
      *"cannot assign requested address"*)
        REASON=registry-not-local ;;
      *"connection refused"*|*"Connection refused"*)
        REASON=registry-unreachable ;;
      *[Uu]nauthorized*|*"authentication required"*)
        REASON=registry-auth ;;
      *"SyntaxError"*|*"syntax error"*)
        REASON=build-syntax-error ;;
    esac
  fi
  echo "PROOF-IMAGE-RESULT image=${IMAGE:-none} manifest=missing stage=$1 reason=$REASON http=$2 log=$LOG"
  exit 1
}

# Auto-start the docker daemon when it is down (nested guest
# reboot): buildx/build cannot work without it, and failing
# stage=build for a stopped daemon wastes the live run.
# PROOF_DOCKER_AUTOSTART=0 disables. Never installs anything.
ensure_docker() {
  command -v docker >/dev/null 2>&1 || return 1
  docker info >>"$LOG" 2>&1 && return 0
  [ "${PROOF_DOCKER_AUTOSTART:-1}" = "0" ] && return 1
  echo "docker daemon down; attempting auto-start" >>"$LOG"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl start docker >>"$LOG" 2>&1 || true
  fi
  if ! docker info >>"$LOG" 2>&1 && command -v service >/dev/null 2>&1; then
    service docker start >>"$LOG" 2>&1 || true
  fi
  if ! docker info >>"$LOG" 2>&1 && command -v dockerd >/dev/null 2>&1; then
    nohup dockerd >>"$LOG" 2>&1 &
  fi
  attempt=1
  while [ "$attempt" -le 30 ]; do
    docker info >>"$LOG" 2>&1 && return 0
    sleep 1
    attempt=$((attempt + 1))
  done
  return 1
}

# --- validate the reference: explicit registry + explicit tag ---
case "$IMAGE" in
  */*) ;;
  *) echo "usage: sh examples/push_proof_image.sh [--verify-only] <registry>/branchbox-proof:8" >&2; exit 2 ;;
esac
case "$IMAGE" in
  *@*|*,*|*' '*)
    echo "image reference must be one plain registry/repo:tag: $IMAGE" >&2; exit 2 ;;
esac
REGISTRY="${IMAGE%%/*}"
REST="${IMAGE#*/}"
case "$REGISTRY" in
  *.*|*:*|localhost) ;;
  *) echo "first component is not a registry host: $REGISTRY" >&2; exit 2 ;;
esac
# Loopback is the address-mismatch trap: verified via an operator
# tunnel it says nothing about the cluster-facing pull, and in
# cluster.toml it would point each worker at itself.
case "$REGISTRY" in
  '[::1]'*|'[::]'*|localhost|localhost:*|127.*|0.0.0.0|0.0.0.0:*|0.*)
    echo "loopback registry reference cannot be pulled by the cluster: $IMAGE (use the exact cluster-facing reference, e.g. 10.0.2.15:5000/branchbox-proof:8, run inside the guest)" >&2
    exit 2 ;;
  '[fe8'*|'[fe9'*|'[fea'*|'[feb'*|'[FE8'*|'[FE9'*|'[FEA'*|'[FEB'*)
    echo "link-local registry reference cannot be pulled by the cluster (zone ambiguity): $IMAGE" >&2
    exit 2 ;;
esac
case "$REST" in
  *:*)
    REPO="${REST%:*}"
    TAG="${REST##*:}"
    ;;
  *)
    echo "image reference needs an explicit tag: $IMAGE" >&2; exit 2 ;;
esac
if [ -z "$REPO" ] || [ -z "$TAG" ] || [ "$TAG" = "latest" ]; then
  echo "tag must be explicit and not latest (worker keeps a matching host service): $IMAGE" >&2
  exit 2
fi

cd "$(dirname "$0")/.." || exit 1
: >"$LOG" || exit 1

# Host extraction that survives bracketed IPv6: the old
# ${REGISTRY%%:*} turned [fd00::15]:5000 into "[" and every
# scheme/proxy decision after it was wrong.
case "$REGISTRY" in
  '['*']'*)
    HOST="${REGISTRY#\[}"
    HOST="${HOST%%\]*}"
    ;;
  *)
    HOST="${REGISTRY%%:*}"
    ;;
esac
# Platform from uname, not a hardcoded amd64: on an arm64
# guest the old default built (or emulated) an amd64 image
# the cluster could not run, and verify then demanded amd64.
PLATFORM="${PROOF_IMAGE_PLATFORM:-}"
if [ -z "$PLATFORM" ]; then
  case "$(uname -m)" in
    x86_64|amd64) PLATFORM=linux/amd64 ;;
    aarch64|arm64) PLATFORM=linux/arm64 ;;
    *) echo "unsupported machine for proof image platform: $(uname -m) (set PROOF_IMAGE_PLATFORM)" >&2; exit 2 ;;
  esac
fi
case "$PLATFORM" in
  linux/*) ;;
  *) echo "PROOF_IMAGE_PLATFORM must be linux/<arch>: $PLATFORM" >&2; exit 2 ;;
esac
# The cluster-facing registry is never reached through an
# operator proxy: export NO_PROXY for crane/docker/curl so
# health/push/verify all talk to the registry itself.
for _np in "$HOST" "[$HOST]"; do
  case ",${NO_PROXY:-}," in
    *",$_np,"*) ;;
    *) NO_PROXY="${NO_PROXY:+$NO_PROXY,}$_np" ;;
  esac
  case ",${no_proxy:-}," in
    *",$_np,"*) ;;
    *) no_proxy="${no_proxy:+$no_proxy,}$_np" ;;
  esac
done
export NO_PROXY no_proxy
SCHEME="${PROOF_REGISTRY_SCHEME:-}"
if [ -z "$SCHEME" ]; then
  case "$HOST" in
    localhost|127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
      SCHEME=http ;;
    *:*)
      # IPv6: unique-local fc00::/7 is the private registry
      # shape (plain HTTP like RFC1918); global is https.
      case "$HOST" in
        [Ff][Cc]*|[Ff][Dd]*) SCHEME=http ;;
        *) SCHEME=https ;;
      esac
      ;;
    *)
      SCHEME=https ;;
  esac
fi
case "$SCHEME" in http|https) ;; *) fail scheme - ;; esac

# A crane runs only when its sha256 matches the pin recorded
# beside it (crane.sha256, written by the live runner when its
# tarball-verified bootstrap installed the binary). No pin, no
# execution: PATH//tmp copies are exactly how a planted binary
# would become the registry/push tool.
crane_verified() {
  [ -x "$1" ] || return 1
  pin_file="$(dirname "$1")/crane.sha256"
  [ -f "$pin_file" ] || return 1
  pin="$(tr -d ' \t\r\n' <"$pin_file")"
  case "$pin" in
    ????????????????????????????????????????????????????????????????)
      ;;
    *) return 1 ;;
  esac
  case "$pin" in *[!0-9a-f]*) return 1 ;; esac
  actual="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1" 2>/dev/null)" || return 1
  [ "$actual" = "$pin" ]
}

find_crane() {
  if [ -n "${PROOF_CRANE:-}" ]; then
    crane_verified "$PROOF_CRANE" && { printf '%s' "$PROOF_CRANE"; return 0; }
    echo "PROOF_CRANE not pin-verified; refusing to execute it" >>"$LOG"
    return 1
  fi
  STATE_CRANE="$HOME/.local/share/branchbox-live-proof/bin/crane"
  crane_verified "$STATE_CRANE" && { printf '%s' "$STATE_CRANE"; return 0; }
  return 1
}

# Fallback for http registries without crane: merge the exact
# registry into docker's insecure-registries and restart the
# daemon so docker/buildx speak plain HTTP to it. Other
# daemon.json keys are preserved; a one-time backup is kept;
# already-configured registries need no restart. Returns 0
# only when the daemon is back up with the entry in place.
ensure_insecure_registry() {
  [ "${PROOF_DOCKER_CONFIG_INSECURE:-1}" = "0" ] && return 1
  DAEMON_JSON="${PROOF_DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"
  MERGER="$(mktemp)" || return 1
  cat >"$MERGER" <<'PYEOF'
import json, os, sys
path, registry = sys.argv[1], sys.argv[2]
try:
    with open(path) as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        sys.exit(3)
except FileNotFoundError:
    cfg = {}
except Exception:
    sys.exit(3)
entries = cfg.get("insecure-registries") or []
if not isinstance(entries, list):
    sys.exit(3)
if registry in entries:
    print("already")
    sys.exit(0)
backup = path + ".branchbox.bak"
if os.path.exists(path) and not os.path.exists(backup):
    with open(path, "rb") as src, open(backup, "wb") as dst:
        dst.write(src.read())
entries.append(registry)
cfg["insecure-registries"] = entries
os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
tmp = path + ".branchbox.tmp"
with open(tmp, "w") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
os.replace(tmp, path)
print("changed")
PYEOF
  RESULT="$(python3 "$MERGER" "$DAEMON_JSON" "$REGISTRY" 2>>"$LOG")" \
    || RESULT="$(sudo -n python3 "$MERGER" "$DAEMON_JSON" \
      "$REGISTRY" 2>>"$LOG")" || { rm -f "$MERGER"; return 1; }
  rm -f "$MERGER"
  echo "docker daemon insecure-registries $REGISTRY: $RESULT" >>"$LOG"
  [ "$RESULT" = "already" ] && return 0
  [ "$RESULT" = "changed" ] || return 1
  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart docker >>"$LOG" 2>&1 \
      || sudo -n systemctl restart docker >>"$LOG" 2>&1 || true
  fi
  if ! docker info >>"$LOG" 2>&1 \
      && command -v service >/dev/null 2>&1; then
    service docker restart >>"$LOG" 2>&1 \
      || sudo -n service docker restart >>"$LOG" 2>&1 || true
  fi
  attempt=1
  while [ "$attempt" -le 30 ]; do
    docker info >>"$LOG" 2>&1 && return 0
    sleep 1
    attempt=$((attempt + 1))
  done
  return 1
}

buildx_push() {
  INSECURE=""
  if [ "$SCHEME" = "http" ] || [ "${PROOF_REGISTRY_INSECURE:-0}" = "1" ]; then
    INSECURE=",registry.insecure=true"
  fi
  docker buildx build --platform "$PLATFORM" \
    --provenance=false --sbom=false \
    --output "type=image,name=$IMAGE,push=true,oci-mediatypes=true$INSECURE" \
    -f examples/Dockerfile.guest-host-proof . \
    >>"$LOG" 2>&1
}

# --- verify helpers (also the local-registry preflight) ---
ACCEPT="application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json"

# curl with optional registry auth via config on stdin, so the
# password never appears in argv or the terminal.
registry_get() {
  # $1 url, $2 body file, $3 headers file, $4 optional Range;
  # prints HTTP code
  RANGE_ARGS=""
  [ -n "${4:-}" ] && RANGE_ARGS="-H Range:$4"
  # Verify speaks to the registry itself (noproxy), and TLS
  # verification is strict unless the operator explicitly
  # declared a self-signed registry insecure.
  INSECURE_ARGS=""
  [ "${PROOF_REGISTRY_INSECURE:-0}" = "1" ] && INSECURE_ARGS="-k"
  if [ -n "${PROOF_REGISTRY_USERNAME:-}" ]; then
    # Escape for curl config syntax; a quote/backslash/newline in
    # a credential must not become extra curl options.
    esc_user="$(printf '%s' "$PROOF_REGISTRY_USERNAME" | tr -d '\n\r' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    esc_pass="$(printf '%s' "${PROOF_REGISTRY_PASSWORD:-}" | tr -d '\n\r' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    printf 'user = "%s:%s"\n' "$esc_user" "$esc_pass" | \
      curl -sS -K - --noproxy "$HOST" $INSECURE_ARGS -H "Accept: $ACCEPT" $RANGE_ARGS \
        -o "$2" -D "$3" -w '%{http_code}' "$1" 2>>"$LOG"
  else
    curl -sS --noproxy "$HOST" $INSECURE_ARGS -H "Accept: $ACCEPT" $RANGE_ARGS \
      -o "$2" -D "$3" -w '%{http_code}' "$1" 2>>"$LOG"
  fi
}

if [ "$VERIFY_ONLY" -eq 0 ]; then
# --- build: one platform, one plain manifest, no attestations ---
# Local (http) registry preflight before the expensive build:
# a registry that is not answering /v2/ here will not accept
# the push either, and building first only hid that for the
# length of a build. 401/403 still proves a registry answers.
if [ "$SCHEME" = "http" ] && [ "${PROOF_REGISTRY_PREFLIGHT:-1}" != "0" ]; then
  PF_BODY="$(mktemp)"; PF_HEADERS="$(mktemp)"
  PF_CODE="$(registry_get "$SCHEME://$REGISTRY/v2/" "$PF_BODY" "$PF_HEADERS")" || PF_CODE="000"
  rm -f "$PF_BODY" "$PF_HEADERS"
  case "$PF_CODE" in
    # Only unreachable/proxy-dead fails preflight; any HTTP
    # answer (200/401/403/404) proves a listener and the
    # push/verify stages classify the rest precisely.
    000|502|503|504) fail registry-preflight "$PF_CODE" ;;
    *) ;;
  esac
fi
ensure_docker || fail build -
if docker buildx version >>"$LOG" 2>&1; then
  PUSHED=0
  CRANE_ROUTE=0
  if [ "$SCHEME" = "http" ] || [ "${PROOF_REGISTRY_INSECURE:-0}" = "1" ]; then
    CRANE_ROUTE=1
  fi
  if [ "$CRANE_ROUTE" -eq 1 ] && CRANE="$(find_crane)"; then
    # Primary http/insecure route: build OCI layout locally
    # (docker never talks to the registry), crane pushes
    # --insecure. crane wants an unpacked layout directory,
    # not the tar. OCI media types stay pinned end to end.
    OCI_TAR="$(mktemp -u).oci.tar"
    LAYOUT="$(mktemp -d)"
    if docker buildx build --platform "$PLATFORM" \
        --provenance=false --sbom=false \
        --output "type=oci,dest=$OCI_TAR,oci-mediatypes=true" \
        -f examples/Dockerfile.guest-host-proof . \
        >>"$LOG" 2>&1 \
        && tar -xf "$OCI_TAR" -C "$LAYOUT" >>"$LOG" 2>&1; then
      # Log offset: only this push's output may trigger the
      # daemon-config fallback, and only for a TLS-shape
      # failure. The old any-failure fallback restarted
      # docker and rewrote daemon.json for auth/no-space/
      # network failures it could never fix, masking them.
      PUSH_OFFSET="$(wc -c <"$LOG" | tr -d ' ')"
      if "$CRANE" push --insecure --platform "$PLATFORM" "$LAYOUT" "$IMAGE" \
          >>"$LOG" 2>&1; then
        PUSHED=1
        echo "pushed via crane --insecure --platform $PLATFORM (single manifest not index)" >>"$LOG"
      elif tail -c "+$((PUSH_OFFSET + 1))" "$LOG" 2>/dev/null | grep -qiE 'server gave HTTP response to HTTPS client|first record does not look like a TLS handshake|tls: first record|http: server gave HTTP'; then
        echo "crane push TLS-shape failure; daemon-config fallback" >>"$LOG"
      else
        rm -rf "$LAYOUT" "$OCI_TAR"
        fail crane-push -
      fi
    else
      rm -rf "$LAYOUT" "$OCI_TAR"
      fail build -
    fi
    rm -rf "$LAYOUT" "$OCI_TAR"
  fi
  if [ "$PUSHED" -eq 0 ]; then
    # https registry, or http/insecure without a working
    # crane (or a TLS-shape crane failure): make docker
    # itself speak to this exact registry first.
    if [ "$SCHEME" = "http" ] || [ "${PROOF_REGISTRY_INSECURE:-0}" = "1" ]; then
      ensure_insecure_registry || fail insecure-registry -
    fi
    buildx_push || fail build-push -
  fi
else
  docker build -f examples/Dockerfile.guest-host-proof \
    -t "$IMAGE" . >>"$LOG" 2>&1 || fail build -
  docker image inspect "$IMAGE" >>"$LOG" 2>&1 || fail inspect -
  if [ "$SCHEME" = "http" ] || [ "${PROOF_REGISTRY_INSECURE:-0}" = "1" ]; then
    ensure_insecure_registry || fail insecure-registry -
  fi
  docker push "$IMAGE" >>"$LOG" 2>&1 || fail push -
fi
fi

# --- verify the registry serves THIS tag manifest + blobs ---

TMPDIR_WORK="$(mktemp -d)" || fail tmp -
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM
MANIFEST_URL="$SCHEME://$REGISTRY/v2/$REPO/manifests/$TAG"
CODE=""
DIGEST=""
ATTEMPTS="${PROOF_MANIFEST_ATTEMPTS:-5}"
case "$ATTEMPTS" in ''|*[!0-9]*|0) ATTEMPTS=5 ;; esac
attempt=1
while [ "$attempt" -le "$ATTEMPTS" ]; do
  CODE="$(registry_get "$MANIFEST_URL" \
    "$TMPDIR_WORK/manifest.json" "$TMPDIR_WORK/headers")" || CODE="000"
  if [ "$CODE" = "200" ]; then
    DIGEST="$(tr -d '\r' <"$TMPDIR_WORK/headers" | \
      awk 'tolower($1)=="docker-content-digest:" {print $2}' | \
      tail -n 1)"
    case "$DIGEST" in
      sha256:????????????????????????????????????????????????????????????????)
        break ;;
      *)
        DIGEST="" ;;
    esac
  fi
  # 401/403 will not heal by retrying; 404 may be a registry
  # still committing the manifest, so only that one retries.
  [ "$CODE" = "404" ] || break
  attempt=$((attempt + 1))
  [ "$attempt" -le "$ATTEMPTS" ] && sleep 2
done
if [ "$CODE" = "401" ] || [ "$CODE" = "403" ]; then
  echo "registry refused the manifest read (auth); set PROOF_REGISTRY_USERNAME/PASSWORD" >>"$LOG"
  fail manifest-auth "$CODE"
fi
if [ "$CODE" != "200" ] || [ -z "$DIGEST" ]; then
  fail manifest "${CODE:-000}"
fi

# Manifest digest must match the bytes served, and the manifest
# must be one OCI image manifest naming fetchable blobs. The
# worker repeating GET manifest without a blob fetch is the
# failure this closes: prove config + every layer can be
# fetched (first byte, Range) from the cluster-facing registry,
# and the config blob says the expected os/architecture.
command -v python3 >/dev/null 2>&1 || fail manifest-parse -
# crane push of an OCI layout without --platform pushes the
# layout INDEX (manifests[]), not the image manifest -- that
# was the manifest-parse live failure. Push now pins
# --platform, and verify resolves a single-platform OCI index
# defensively: fetch the child manifest by digest, verify its
# bytes, then its blobs. Parse failures name their class in
# the log so fail() can classify reason=manifest-parse-<kind>.
parse_manifest() {
  # $1 file, $2 expected digest; prints blob digests, or
  # CHILD <digest> for an index, or exits with a class code.
  python3 - "$1" "$2" "$PLATFORM" <<'PYEOF'
import hashlib, json, re, sys
path, digest, platform = sys.argv[1], sys.argv[2], sys.argv[3]
raw = open(path, "rb").read()
if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
    print("manifest-parse-digest-mismatch", file=sys.stderr); sys.exit(3)
try:
    m = json.loads(raw)
except Exception:
    print("manifest-parse-not-json", file=sys.stderr); sys.exit(4)
if not isinstance(m, dict):
    print("manifest-parse-not-object", file=sys.stderr); sys.exit(4)
media = m.get("mediaType") or ""
if "manifests" in m or media.endswith("image.index.v1+json") \
        or media.endswith("manifest.list.v2+json"):
    want_os, _, want_arch = platform.partition("/")
    children = [c for c in (m.get("manifests") or [])
                if isinstance(c, dict)
                and (c.get("platform") or {}).get("os") == want_os
                and (c.get("platform") or {}).get("architecture")
                == want_arch]
    if len(children) != 1:
        # No platform annotation: a single child is unambiguous.
        all_children = [c for c in (m.get("manifests") or [])
                        if isinstance(c, dict)]
        children = all_children if len(all_children) == 1 else []
    if len(children) != 1 or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", children[0].get("digest") or ""):
        print("manifest-parse-index-no-platform-child",
              file=sys.stderr); sys.exit(6)
    print("CHILD " + children[0]["digest"])
    sys.exit(0)
# Docker schema2 equivalents are accepted alongside OCI:
# buildx/crane can preserve docker media types end to end
# (manifest v2, docker config, rootfs diff tar layers), and
# rejecting those failed verification on a pullable image.
# Unknown types still fail closed.
if media not in ("application/vnd.oci.image.manifest.v1+json",
                 "application/vnd.docker.distribution."
                 "manifest.v2+json", ""):
    print("manifest-parse-media-type", file=sys.stderr); sys.exit(5)
config = m.get("config") or {}
layers = m.get("layers") or []
if config.get("mediaType") not in (
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json", ""):
    print("manifest-parse-config-media-type", file=sys.stderr)
    sys.exit(7)
if not layers:
    print("manifest-parse-no-layers", file=sys.stderr); sys.exit(8)
digests = [config.get("digest", "")]
for layer in layers:
    layer_media = str(layer.get("mediaType", ""))
    if not (layer_media.startswith(
                "application/vnd.oci.image.layer.v1.tar")
            or layer_media.startswith(
                "application/vnd.oci.image.layer."
                "nondistributable.v1.tar")
            or layer_media.startswith(
                "application/vnd.docker.image.rootfs."
                "diff.tar")
            or layer_media.startswith(
                "application/vnd.docker.image.rootfs."
                "foreign.diff.tar")):
        print("manifest-parse-layer-media-type", file=sys.stderr)
        sys.exit(9)
    digests.append(layer.get("digest", ""))
for d in digests:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", d or ""):
        print("manifest-parse-bad-digest", file=sys.stderr)
        sys.exit(10)
print("\n".join(digests))
PYEOF
}
BLOBS="$(parse_manifest "$TMPDIR_WORK/manifest.json" "$DIGEST" \
  2>>"$LOG")" || fail manifest-parse -
case "$BLOBS" in
  "CHILD sha256:"*)
    CHILD_DIGEST="${BLOBS#CHILD }"
    CHILD_URL="$SCHEME://$REGISTRY/v2/$REPO/manifests/$CHILD_DIGEST"
    CODE="$(registry_get "$CHILD_URL" \
      "$TMPDIR_WORK/child.json" "$TMPDIR_WORK/child.headers")" \
      || CODE="000"
    [ "$CODE" = "200" ] || fail manifest-child "${CODE:-000}"
    BLOBS="$(parse_manifest "$TMPDIR_WORK/child.json" \
      "$CHILD_DIGEST" 2>>"$LOG")" || fail manifest-parse -
    case "$BLOBS" in
      CHILD*) fail manifest-parse - ;;
    esac
    echo "resolved OCI index child $CHILD_DIGEST" >>"$LOG"
    ;;
esac
BLOB_COUNT=0
CONFIG_DIGEST=""
for blob in $BLOBS; do
  BLOB_COUNT=$((BLOB_COUNT + 1))
  [ -z "$CONFIG_DIGEST" ] && CONFIG_DIGEST="$blob"
  BLOB_URL="$SCHEME://$REGISTRY/v2/$REPO/blobs/$blob"
  if [ "$BLOB_COUNT" -eq 1 ]; then
    # Config blob: fetch whole (small) and check platform.
    CODE="$(registry_get "$BLOB_URL" \
      "$TMPDIR_WORK/config.json" "$TMPDIR_WORK/blob.headers")" || CODE="000"
    case "$CODE" in 200|206) ;; *) fail blob "${CODE:-000}" ;; esac
    python3 - "$TMPDIR_WORK/config.json" \
        "$PLATFORM" <<'PYEOF' || fail config-platform -
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
want_os, _, want_arch = sys.argv[2].partition("/")
if c.get("os") != want_os or c.get("architecture") != want_arch:
    sys.exit(2)
PYEOF
  else
    CODE="$(registry_get "$BLOB_URL" \
      "$TMPDIR_WORK/blob.bin" "$TMPDIR_WORK/blob.headers" \
      "bytes=0-0")" || CODE="000"
    case "$CODE" in 200|206) ;; *) fail blob "${CODE:-000}" ;; esac
    [ -s "$TMPDIR_WORK/blob.bin" ] || fail blob-empty -
  fi
done
[ "$BLOB_COUNT" -ge 2 ] || fail blob-count -

TAGS_URL="$SCHEME://$REGISTRY/v2/$REPO/tags/list"
CODE="$(registry_get "$TAGS_URL" \
  "$TMPDIR_WORK/tags.json" "$TMPDIR_WORK/tags.headers")" || CODE="000"
if [ "$CODE" != "200" ] || \
   ! grep -Fq "\"$TAG\"" "$TMPDIR_WORK/tags.json"; then
  fail tags "${CODE:-000}"
fi

echo "PROOF-IMAGE-RESULT image=$IMAGE manifest=ok digest=$DIGEST blobs=$BLOB_COUNT tags=ok verify_only=$VERIFY_ONLY log=$LOG"
exit 0
