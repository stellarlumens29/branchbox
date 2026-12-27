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
# ONE exact cluster-facing reference everywhere: the string pushed
# and verified here must be byte-identical to the image in
# cluster.toml (both services) and BRANCHBOX_PROOF_IMAGE. A live
# run verified manifest=ok through an operator tunnel address
# (localhost:5000) while the cluster pulled the guest-facing
# address (10.0.2.15:5000) and got "no such image": the registry
# bound to loopback inside the guest serves the tunnel and
# refuses the cluster, so tunnel-side verification proves
# nothing about the cluster pull. Loopback registry references
# are therefore rejected outright -- to a worker, localhost is
# the worker itself. On the nested boxd setup run this script
# INSIDE the nested guest with the guest-facing reference (the
# registry must bind 0.0.0.0:5000 there, not 127.0.0.1), or push
# however you like and then --verify-only the cluster-facing
# reference from inside the guest before touching cluster.toml.
# Optional env: PROOF_REGISTRY_SCHEME=http|https (default: http
# for loopback/private registry hosts, https otherwise),
# PROOF_REGISTRY_USERNAME / PROOF_REGISTRY_PASSWORD (only if the
# registry requires auth for reads; never echoed),
# PROOF_IMAGE_PLATFORM (default linux/amd64).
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
  '[::1]'*|localhost|localhost:*|127.*|0.0.0.0|0.0.0.0:*)
    echo "loopback registry reference cannot be pulled by the cluster: $IMAGE (use the exact cluster-facing reference, e.g. 10.0.2.15:5000/branchbox-proof:8, run inside the guest)" >&2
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

HOST="${REGISTRY%%:*}"
SCHEME="${PROOF_REGISTRY_SCHEME:-}"
if [ -z "$SCHEME" ]; then
  case "$HOST" in
    localhost|127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
      SCHEME=http ;;
    *)
      SCHEME=https ;;
  esac
fi
case "$SCHEME" in http|https) ;; *) fail scheme - ;; esac

if [ "$VERIFY_ONLY" -eq 0 ]; then
# --- build: one platform, one plain manifest, no attestations ---
PLATFORM="${PROOF_IMAGE_PLATFORM:-linux/amd64}"
ensure_docker || fail build -
if docker buildx version >>"$LOG" 2>&1; then
  # Push straight from buildx with OCI media types pinned: a
  # --load + docker push round trip can re-emit Docker media
  # types, which the OCI puller then refuses before blobs.
  INSECURE=""
  [ "$SCHEME" = "http" ] && INSECURE=",registry.insecure=true"
  docker buildx build --platform "$PLATFORM" \
    --provenance=false --sbom=false \
    --output "type=image,name=$IMAGE,push=true,oci-mediatypes=true$INSECURE" \
    -f examples/Dockerfile.guest-host-proof . \
    >>"$LOG" 2>&1 || fail build-push -
else
  docker build -f examples/Dockerfile.guest-host-proof \
    -t "$IMAGE" . >>"$LOG" 2>&1 || fail build -
  docker image inspect "$IMAGE" >>"$LOG" 2>&1 || fail inspect -
  docker push "$IMAGE" >>"$LOG" 2>&1 || fail push -
fi
fi

# --- verify the registry serves THIS tag manifest + blobs ---

ACCEPT="application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json"

# curl with optional registry auth via config on stdin, so the
# password never appears in argv or the terminal.
registry_get() {
  # $1 url, $2 body file, $3 headers file, $4 optional Range;
  # prints HTTP code
  RANGE_ARGS=""
  [ -n "${4:-}" ] && RANGE_ARGS="-H Range:$4"
  if [ -n "${PROOF_REGISTRY_USERNAME:-}" ]; then
    # Escape for curl config syntax; a quote/backslash/newline in
    # a credential must not become extra curl options.
    esc_user="$(printf '%s' "$PROOF_REGISTRY_USERNAME" | tr -d '\n\r' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    esc_pass="$(printf '%s' "${PROOF_REGISTRY_PASSWORD:-}" | tr -d '\n\r' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    printf 'user = "%s:%s"\n' "$esc_user" "$esc_pass" | \
      curl -sS -K - -H "Accept: $ACCEPT" $RANGE_ARGS \
        -o "$2" -D "$3" -w '%{http_code}' "$1" 2>>"$LOG"
  else
    curl -sS -H "Accept: $ACCEPT" $RANGE_ARGS \
      -o "$2" -D "$3" -w '%{http_code}' "$1" 2>>"$LOG"
  fi
}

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
BLOBS="$(python3 - "$TMPDIR_WORK/manifest.json" "$DIGEST" <<'PYEOF'
import hashlib, json, re, sys
path, digest = sys.argv[1], sys.argv[2]
raw = open(path, "rb").read()
if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
    sys.exit(3)
try:
    m = json.loads(raw)
except Exception:
    sys.exit(4)
if m.get("mediaType") != "application/vnd.oci.image.manifest.v1+json":
    sys.exit(5)
if "manifests" in m:
    sys.exit(6)
config = m.get("config") or {}
layers = m.get("layers") or []
if config.get("mediaType") != "application/vnd.oci.image.config.v1+json":
    sys.exit(7)
if not layers:
    sys.exit(8)
digests = [config.get("digest", "")]
for layer in layers:
    if not str(layer.get("mediaType", "")).startswith(
            "application/vnd.oci.image.layer.v1.tar"):
        sys.exit(9)
    digests.append(layer.get("digest", ""))
for d in digests:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", d or ""):
        sys.exit(10)
print("\n".join(digests))
PYEOF
)" || fail manifest-parse -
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
        "${PROOF_IMAGE_PLATFORM:-linux/amd64}" <<'PYEOF' || fail config-platform -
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
