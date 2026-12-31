"""One-command live proof runner (nested VM on boxd).

Why this exists: the guest/host, Postgres-fork and eBPF proofs
were each runnable, but the operator glue around them was ad hoc
shell history -- a crane binary downloaded into /tmp (gone after
reboot, registry contents with it), a registry started by hand
with in-memory storage, cluster.toml edited by hand (one run
lost an opening quote), and three separate commands whose long
JSON output had to be eyeballed in the terminal. Every one of
those glue failures cost a live run that proved nothing.

This runner is the whole recipe in one command, run inside the
nested guest from the repo root:

    python3 examples/live_proof_runner.py

No env ritual: VIRTAX_API / VIRTAX_API_KEY are auto-discovered
as one pair from one trusted source -- both explicit env, both
in a single env file, or cluster.toml plus the operator key
the installer minted into ``.virtax-state/api-key`` next to
that same file. A lone value is never paired with a value
from another source (a planted env file must not redirect a
real key to its endpoint), and only the *source* is ever
printed, never a value. The eBPF leg attaches live by
default on its disposable veth lane; a real operator interface
still needs explicit BRANCHBOX_EBPF_CONFIRM=1.

It, in order:

1. Resolves persistent state under
   ``~/.local/share/branchbox-live-proof`` (override
   ``BRANCHBOX_PROOF_STATE``). State under /tmp or /var/tmp is
   refused: tmp state is exactly what kept disappearing.
2. Ensures hash-verified persistent binaries. A binary is
   executed only when its sha256 matches a pin: the
   virtax-install pin below, or -- for crane, whose pin covers
   the release tarball -- the binary hash recorded in state
   when that tarball-verified bootstrap installed it. Adopted
   copies (PATH, cwd, beside cluster.toml, home, /tmp, explicit
   override) and the persistent copy alike are hash-checked
   before any execution and never run on a mismatch; with no
   pin to check against, adoption is refused and only the
   pinned bootstrap may install the binary. Opt out with
   ``BRANCHBOX_CRANE_BOOTSTRAP=0`` /
   ``BRANCHBOX_VIRTAX_INSTALL_BOOTSTRAP=0`` (fails closed).
3. Ensures the proof registry is serving on the cluster-facing
   reference (default ``10.0.2.15:5000``, the nested-guest
   address; override ``BRANCHBOX_PROOF_REGISTRY``): binds
   that exact address only -- never ``0.0.0.0``, the registry
   is unauthenticated plain HTTP -- with ``crane registry
   serve --disk $STATE/registry-data`` so pushed tags survive
   reboot, waits for ``GET /v2/`` + catalog 200 on the exact
   reference, and stops the daemon when the run ends instead
   of leaving an unauthenticated registry listening.
4. Builds/pushes/verifies the proof image via
   ``examples/push_proof_image.sh`` (manifest + blobs, fail
   closed) and only then touches cluster.toml. The verified
   manifest digest is required: cluster.toml and
   ``BRANCHBOX_PROOF_IMAGE`` get the digest-pinned reference
   (``<registry>/branchbox-proof@sha256:...``), never the
   mutable tag, so a tag swapped after verification cannot
   change what the cluster pulls.
5. Rewrites the two Branchbox service blocks in cluster.toml
   (``BRANCHBOX_CLUSTER_TOML``, default ./cluster.toml then
   ~/cluster.toml) to the digest-pinned reference -- other
   blocks untouched, original backed up into state, result
   validated with tomllib before an atomic replace -- and
   converges the cluster with ``virtax-install up`` (binary
   hash-verified like crane).
6. Sweeps leaked Branchbox proof assets (machines/points/
   disks/networks named branchbox-guest-host-proof*/branchbox-
   pg-*) so leaks from failed runs cannot hold worker room
   and kill later legs no-worker-room; counts fold into
   CLUSTER-RESULT. Then runs guest/host, Postgres fork and
   eBPF legs, capturing each
   leg's full output to a 0600 log in state and printing only
   its short result line. eBPF attaches live by default on
   the disposable veth lane (``BRANCHBOX_EBPF_CONFIRM=0`` or
   ``--no-confirm-ebpf`` forces ``--dry-run``, labelled and
   never counted); on a real operator interface
   (``BRANCHBOX_EBPF_INTERFACE`` set) default-deny is an
   operator decision, so live attach still needs explicit
   ``BRANCHBOX_EBPF_CONFIRM=1`` / ``--confirm-ebpf``.

Terminal contract: short lines only
(REGISTRY-RESULT / PROOF-IMAGE-RESULT / CLUSTER-RESULT /
BRANCHBOX-PROOF-RESULT / POSTGRES-FORK-RESULT /
EBPF-LOAD-RESULT / LIVE-PROOF-RESULT), no raw logs, no ids, no
secrets. A results file with the same short lines plus exit
codes lands in ``$STATE/results/`` (0600) and its sha256 prefix
is printed in the final line. Exit 0 only when every live leg
passed; 1 a leg failed; 2 bad config (nothing run).

Honesty: this runner proves nothing by existing. Until a run
exits 0 on the real cluster/host, guest/host, Postgres fork and
eBPF host loading stay labelled pending in the docs.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import io
import platform
import tarfile
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
import pathlib
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 operator host
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY = "10.0.2.15:5000"
DEFAULT_TAG = "24"  # proof97 image tag, ported 1 Jan
TMP_ROOTS = ("/tmp", "/var/tmp")
# Pinned crane bootstrap (go-containerregistry release asset
# digests, verified against the GitHub release API). A fresh
# nested guest has no crane anywhere; without bootstrap the
# registry leg -- and with it image/cluster/guest-host -- dies
# before proving anything. Pin + sha256 or nothing.
CRANE_VERSION = "v0.22.1"
CRANE_SHA256 = {
    "x86_64": "0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0",
    "arm64": "898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110",
}
CRANE_ARCH = {"x86_64": "x86_64", "amd64": "x86_64",
              "aarch64": "arm64", "arm64": "arm64"}
# Pinned virtax-install bootstrap, same pattern as crane.
# Pinned to the latest official virtax release 0.1.27
# (30 Dec 2026, cluster rules 15, irreversible once raised;
# release notes: upgrade from 0.1.26 with virtax-install up,
# so a 0.1.25 proof cluster must go 0.1.25 -> 0.1.26 ->
# 0.1.27, never skip, and the live legs are NOT yet proven
# on 0.1.27). Never "latest" floating. Digests from the
# release SHA256SUMS at
# storage.googleapis.com/virtax-releases/releases/0.1.27/
# (x86_64 binary downloaded and sha256-verified 30 Dec 2026;
# aarch64 from the same SHA256SUMS). A fresh nested guest
# has no virtax-install anywhere the runner looked, so the
# cluster leg died not-found before converging services.
VIRTAX_INSTALL_VERSION = "0.1.27"
VIRTAX_INSTALL_SHA256 = {
    "x86_64": "8effa1890d49fe3a1490805761eccfdb0b20040fc9b2c67538a7976b8d211bdd",
    "aarch64": "9c015de681dd0b80ff262bee30dec314dfa13db3aca1e496a3a1642defee1095",
}
VIRTAX_INSTALL_ARCH = {"x86_64": "x86_64", "amd64": "x86_64",
                       "aarch64": "aarch64", "arm64": "aarch64"}
SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|token|secret|password|authorization|"
    r"bearer)\b\s*[:=]\s*\S+")


@dataclass
class Config:
    registry: str = DEFAULT_REGISTRY
    tag: str = DEFAULT_TAG
    state: Path = field(default_factory=lambda: Path.home() /
                        ".local/share/branchbox-live-proof")
    cluster_toml: Path | None = None
    ebpf_confirm: bool = True
    ebpf_confirm_explicit: bool = False
    # Default eBPF lane is the self-contained veth proof:
    # external probes were unreachable inside the nested guest
    # (positive control failed, nothing proven). Setting
    # BRANCHBOX_EBPF_INTERFACE switches to an operator iface
    # with external probes.
    ebpf_interface: str = "bbveth0"
    ebpf_veth: bool = True
    ebpf_allow: str = ""
    ebpf_probe_allow: str = ""
    ebpf_probe_deny: str = ""

    @property
    def image(self) -> str:
        return f"{self.registry}/branchbox-proof:{self.tag}"

    @property
    def registry_host(self) -> str:
        return _split_registry(self.registry)[0]

    @property
    def registry_port(self) -> int:
        return _split_registry(self.registry)[1] or 5000

    @property
    def registry_address(self) -> str:
        """Bind address: the cluster-facing reference itself.

        The registry is unauthenticated plain HTTP, so it
        binds exactly the address the cluster pulls from --
        never 0.0.0.0 (every interface) and never loopback
        (the cluster could not pull). IPv6 hosts stay
        bracketed so the port is unambiguous."""
        host, port = _split_registry(self.registry)
        authority = f"[{host}]" if ":" in host else host
        return f"{authority}:{port or 5000}"

    def pinned_image(self, digest: str) -> str:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
            raise ValueError("image digest must be sha256:<64 hex>")
        return f"{self.registry}/branchbox-proof@{digest}"


def _is_tmp(path: Path) -> bool:
    resolved = str(path.expanduser().resolve())
    return any(resolved == root or resolved.startswith(root + "/")
               for root in TMP_ROOTS)


def _split_registry(registry: str):
    """(host, port|None) for host[:port] / [ipv6][:port].

    Bare IPv6 is refused by validate_config: without brackets
    the port boundary is ambiguous in an image reference.
    This splitter only parses shape; classification of the
    host (loopback/unspecified/link-local) is validate's job.
    """
    text = (registry or "").strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]{1,5}))?",
                             text)
        if not match:
            return text, None
        return match.group(1), int(match.group(2)) \
            if match.group(2) else None
    if text.count(":") == 1:
        host, _, port = text.rpartition(":")
        return host, int(port) if port.isdigit() else None
    return text, None


def validate_config(cfg: Config) -> None:
    if "://" in cfg.registry or "@" in cfg.registry or \
            any(ch.isspace() for ch in cfg.registry):
        raise ValueError(
            "registry-invalid: registry must be host[:port] "
            "or [ipv6][:port], no scheme or credentials")
    host, port = _split_registry(cfg.registry)
    lowered = host.lower()
    # Classify the host before shape checks so the short line
    # names the actual trap (loopback tunnel, unspecified
    # wildcard, link-local zone) instead of a generic invalid.
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if lowered == "localhost" or \
            (address is not None and address.is_loopback):
        raise ValueError(
            "registry-loopback: registry must be the "
            "cluster-facing reference, not loopback")
    if address is not None and address.is_unspecified:
        raise ValueError(
            "registry-unspecified: registry must be the "
            "cluster-facing reference, not the wildcard")
    if address is not None and address.is_link_local:
        raise ValueError(
            "registry-link-local: link-local registry needs a "
            "zone the cluster cannot pull; use the "
            "cluster-facing address")
    if cfg.registry.count(":") > 1 and \
            not cfg.registry.startswith("["):
        raise ValueError(
            "registry-ipv6-brackets: IPv6 registry must be "
            "[address]:port")
    if address is not None:
        if address.version == 6 and \
                not cfg.registry.startswith("["):
            raise ValueError(
                "registry-ipv6-brackets: IPv6 registry must "
                "be [address]:port")
    elif not re.fullmatch(r"[A-Za-z0-9._-]+", host):
        raise ValueError("registry-invalid: registry must be "
                         "host[:port] or [ipv6][:port]")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(
            "registry-port: registry port out of range")
    if ":" in cfg.registry and port is None and \
            not cfg.registry.startswith("["):
        raise ValueError("registry-invalid: registry must be "
                         "host[:port] or [ipv6][:port]")
    if cfg.registry.startswith("[") and (
            address is None or address.version != 6 or
            not re.fullmatch(r"\[[^\]]+\](?::[0-9]{1,5})?",
                             cfg.registry)):
        raise ValueError("registry-invalid: registry must be "
                         "host[:port] or [ipv6][:port]")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}",
                        cfg.tag) or cfg.tag == "latest":
        raise ValueError(
            "tag-invalid: tag must be explicit and not latest")
    if _is_tmp(cfg.state):
        raise ValueError(
            "state-tmp: state dir must be persistent, "
            "not under /tmp")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",
                        cfg.ebpf_interface):
        raise ValueError(
            "ebpf-interface-invalid: ebpf interface must be "
            "a plain ifname")


def config_from_env(env=None, argv=None) -> Config:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(
        description="One-command Branchbox live proof runner")
    parser.add_argument("--registry", default=None)
    parser.add_argument("--tag", default=None)
    parser.add_argument("--state", default=None)
    parser.add_argument("--cluster-toml", default=None)
    parser.add_argument("--confirm-ebpf", action="store_true")
    parser.add_argument("--no-confirm-ebpf", action="store_true")
    args = parser.parse_args(argv)
    home = Path(env.get("HOME") or Path.home())
    state = Path(args.state or env.get("BRANCHBOX_PROOF_STATE")
                 or home / ".local/share/branchbox-live-proof")
    cluster = args.cluster_toml or env.get("BRANCHBOX_CLUSTER_TOML")
    # eBPF confirm resolution: explicit flag/env wins; else
    # the disposable veth lane attaches live by default (a
    # forgotten env var once turned the whole run into a dry
    # run that proved nothing), while a real operator
    # interface stays dry until explicitly confirmed.
    confirm_env = env.get("BRANCHBOX_EBPF_CONFIRM")
    # bbveth0 is our disposable veth name, not a real operator
    # interface: an env file naming it must stay on the veth
    # lane instead of probing a nonexistent real iface.
    ebpf_veth = env.get("BRANCHBOX_EBPF_INTERFACE") in (
        None, "", "bbveth0")
    if args.no_confirm_ebpf or confirm_env == "0":
        ebpf_confirm, confirm_explicit = False, True
    elif args.confirm_ebpf or confirm_env == "1":
        ebpf_confirm, confirm_explicit = True, True
    else:
        ebpf_confirm, confirm_explicit = ebpf_veth, False
    cfg = Config(
        registry=args.registry or env.get(
            "BRANCHBOX_PROOF_REGISTRY") or DEFAULT_REGISTRY,
        tag=args.tag or env.get("BRANCHBOX_PROOF_TAG")
        or DEFAULT_TAG,
        state=state.expanduser(),
        cluster_toml=Path(cluster).expanduser() if cluster else None,
        ebpf_confirm=ebpf_confirm,
        ebpf_confirm_explicit=confirm_explicit,
        ebpf_interface=env.get("BRANCHBOX_EBPF_INTERFACE")
        or "bbveth0",
        ebpf_veth=ebpf_veth,
        ebpf_allow=env.get("BRANCHBOX_EBPF_ALLOW") or "",
        ebpf_probe_allow=env.get("BRANCHBOX_EBPF_PROBE_ALLOW")
        or "",
        ebpf_probe_deny=env.get("BRANCHBOX_EBPF_PROBE_DENY")
        or "",
    )
    validate_config(cfg)
    return cfg


def classify_reason(error) -> str:
    """One short classified token for a failure short line.

    The old slugified-error reason truncated mid-path and hid
    the actual cause (a registry that never answered, an
    external in-memory registry, a missing crane all looked
    alike). Errors raised with a ``token:`` prefix keep it;
    known shapes map to a token; anything else is ``failed``
    and the full text stays in the state log, not terminal.
    """
    text = str(error)
    match = re.match(r"^([a-z][a-z0-9-]{2,40}):", text)
    if match:
        return match.group(1)
    lowered = text.lower()
    for token, needles in (
            ("crane-not-found", ("crane not found",)),
            ("external-registry", ("external registry",)),
            ("registry-not-answering",
             ("did not answer", "not answering")),
            ("registry-not-local",
             ("cannot assign requested address",
              "address not available", "not a local address")),
            ("address-in-use", ("address already in use",)),
            ("permission-denied", ("permission denied",)),
            ("cluster-toml-not-found",
             ("cluster.toml not found",)),
            ("no-worker-room",
             ("no worker has room", "no-room", "pool has no room")),
            # Only a real TOML mention is toml-invalid: the
            # old "invalid"/"expected" needles relabelled any
            # invalid registry/platform as a cluster.toml bug.
            ("toml-invalid", ("toml",)),
            ("not-found", ("not found", "no such file"))):
        if any(needle in lowered for needle in needles):
            return token
    return "failed"


def find_cluster_toml(cfg: Config, cwd=None, home=None):
    """Locate cluster.toml beyond ./ and ~/ only.

    The nested guest keeps it wherever virtax-install was run
    from -- repo root, home, or one level under home -- and a
    runner that only checked two paths reported not-found
    while the file (and its .virtax-state/api-key) sat one
    directory away. Bounded, deterministic, first hit wins;
    explicit config always wins.
    """
    if cfg.cluster_toml is not None:
        return cfg.cluster_toml if cfg.cluster_toml.is_file() \
            else None
    cwd = Path.cwd() if cwd is None else Path(cwd)
    home = Path.home() if home is None else Path(home)
    candidates = [cwd / "cluster.toml", ROOT / "cluster.toml",
                  home / "cluster.toml",
                  cwd.parent / "cluster.toml"]
    try:
        candidates += sorted(home.glob("*/cluster.toml"))
    except OSError:
        pass
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


_ENV_FILE_KEYS = ("VIRTAX_API", "VIRTAX_API_KEY")


def _parse_env_file(path: Path) -> dict:
    """Parse KEY=VALUE lines without executing the file."""
    found = {}
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return found
    for line in lines:
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].strip()
        match = re.match(r"^([A-Z_][A-Z0-9_]*)=(.*)$", line)
        if not match or match.group(1) not in _ENV_FILE_KEYS:
            continue
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] \
                and value[0] in "\"'":
            value = value[1:-1]
        if value and not any(ch.isspace() for ch in value):
            found[match.group(1)] = value
    return found


def _api_from_cluster_toml(path: Path):
    """API address from cluster.toml, or None.

    Order: [cluster.api] hostname (https ingress name), a
    control node's api_listen, control listen/at, [cluster]
    at, then the ssh host -- control API port 7400 unless
    api_listen says otherwise. Values are validated as plain
    host[:port] / https names; nothing is printed by callers
    except the source label.
    """
    if tomllib is None:
        return None
    try:
        parsed = tomllib.loads(path.read_text(errors="replace"))
    except Exception:  # noqa: BLE001 - discovery is best-effort
        return None
    cluster = parsed.get("cluster") or {}
    hostname = (cluster.get("api") or {}).get("hostname")
    if isinstance(hostname, str) and re.fullmatch(
            r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", hostname):
        return f"https://{hostname}"
    controls = parsed.get("control") or []
    control = controls[0] if controls and \
        isinstance(controls[0], dict) else {}
    for value in (control.get("api_listen"),):
        if isinstance(value, str) and re.fullmatch(
                r"[A-Za-z0-9._-]+:[0-9]{1,5}", value):
            return value
        if isinstance(value, str):
            host, port = _split_registry(value)
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                address = None
            if address is not None and address.version == 6 \
                    and port and value.startswith("["):
                return value
    hosts = [control.get("listen"), control.get("at"),
             cluster.get("at"), cluster.get("listen")]
    ssh = cluster.get("ssh") or control.get("ssh")
    if isinstance(ssh, str) and "@" in ssh:
        hosts.append(ssh.rsplit("@", 1)[1])
    for host in hosts:
        if not isinstance(host, str):
            continue
        host = host.strip()
        # Bracketed or bare IPv6: the API authority brackets
        # it and the control port is appended outside.
        bare = host.strip("[]")
        try:
            address = ipaddress.ip_address(bare)
        except ValueError:
            address = None
        if address is not None and address.version == 6:
            if address.is_unspecified or address.is_loopback:
                continue
            _, port = _split_registry(host) \
                if host.startswith("[") else (bare, None)
            return f"[{bare}]:{port or 7400}"
        if ":" in host:  # listen may carry a port already
            name, _, port = host.rpartition(":")
            if port.isdigit() and name not in ("", "0.0.0.0"):
                if re.fullmatch(r"[A-Za-z0-9._-]+", name):
                    return host
            host = name
        if host and host != "0.0.0.0" and re.fullmatch(
                r"[A-Za-z0-9._-]+", host):
            return f"{host}:7400"
    return None


def _trusted_file(path: Path) -> bool:
    """Owner-held, not world-writable, not a symlink.

    Discovery reads credentials and the endpoint they will be
    sent to; a file another local user can rewrite (or a
    symlink planted where one is expected) is not a trusted
    source for either half of the pair."""
    try:
        info = path.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    if info.st_mode & 0o002:
        return False
    return info.st_uid == os.geteuid()


def discover_virtax_env(cfg: Config, env, cwd=None, home=None):
    """Fill VIRTAX_API / VIRTAX_API_KEY from ONE trusted source.

    The pair is accepted only whole, from a single source:
    both explicit env, both in one env file
    (BRANCHBOX_PROOF_ENV, ./.bug-hunt.env -- the bug-hunt
    convention -- ./.branchbox.env, ~/.branchbox.env,
    $STATE/env), or cluster.toml for the address plus
    ``.virtax-state/api-key`` beside that same cluster.toml.
    Values are never combined across sources: pairing a real
    key with an endpoint from a planted env file would send
    the key to that endpoint, and pairing a planted key with
    the real endpoint is the same confusion reversed. A lone
    explicit value therefore stays lone (the other half is
    reported missing, legs fail closed). Env/key files must
    be owner-held and not world-writable. Returns
    (env, sources); values are never printed, logged, or
    copied into state.
    """
    env = dict(env)
    cwd = Path.cwd() if cwd is None else Path(cwd)
    home = Path.home() if home is None else Path(home)
    sources = {
        "api": "env" if env.get("VIRTAX_API") else "missing",
        "key": "env" if env.get("VIRTAX_API_KEY") else "missing",
    }
    if "missing" not in sources.values():
        return env, sources
    if "missing" in sources.values() and \
            sources != {"api": "missing", "key": "missing"}:
        return env, sources  # lone explicit half: never pair it
    env_files = []
    if env.get("BRANCHBOX_PROOF_ENV"):
        env_files.append(Path(env["BRANCHBOX_PROOF_ENV"])
                         .expanduser())
    env_files += [cwd / ".bug-hunt.env", cwd / ".branchbox.env",
                  home / ".branchbox.env", cfg.state / "env"]
    for env_file in env_files:
        if not _trusted_file(env_file):
            continue
        found = _parse_env_file(env_file)
        if found.get("VIRTAX_API") and found.get("VIRTAX_API_KEY"):
            env["VIRTAX_API"] = found["VIRTAX_API"]
            env["VIRTAX_API_KEY"] = found["VIRTAX_API_KEY"]
            return env, {"api": "env-file", "key": "env-file"}
    toml_path = find_cluster_toml(cfg, cwd=cwd, home=home)
    if toml_path is not None:
        api = _api_from_cluster_toml(toml_path)
        key_path = toml_path.parent / ".virtax-state" / "api-key"
        if api and _trusted_file(key_path):
            try:
                value = key_path.read_text(
                    errors="replace").strip().splitlines()
            except OSError:
                value = []
            if value and value[0].strip() and not any(
                    ch.isspace() for ch in value[0].strip()):
                env["VIRTAX_API"] = api
                env["VIRTAX_API_KEY"] = value[0].strip()
                return env, {"api": "cluster-toml",
                             "key": "virtax-state"}
    return env, sources

def ensure_state(cfg: Config) -> None:
    for sub in ("", "bin", "registry-data", "logs", "results"):
        path = cfg.state / sub if sub else cfg.state
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)


def _install_persistent(source: Path, dest: Path) -> Path:
    """Copy a binary into persistent state atomically."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + f".tmp-{os.getpid()}")
    shutil.copyfile(source, tmp)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    return dest



def _sha256_file(path: Path):
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _binary_pin_path(name: str, cfg: Config) -> Path:
    return cfg.state / "bin" / f"{name}.sha256"


def _record_binary_pin(name: str, cfg: Config, digest: str) -> None:
    """Record a bootstrap-verified binary hash in state (0600).

    Crane's upstream pin covers the release tarball, not the
    extracted binary, so the hash recorded here -- taken from
    the tarball-verified extraction -- is the pin every later
    persistent/adopted crane is checked against."""
    path = _binary_pin_path(name, cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(digest + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _binary_pin(name: str, cfg: Config, machine=None):
    """The sha256 a binary must match before it may run, or
    None when there is no pin to check against (bootstrap-only
    then: an unverifiable binary is never adopted)."""
    if name == "virtax-install":
        arch = VIRTAX_INSTALL_ARCH.get(
            (machine or platform.machine()).lower())
        return VIRTAX_INSTALL_SHA256.get(arch) if arch else None
    if name == "crane":
        path = _binary_pin_path(name, cfg)
        if not _trusted_file(path):
            return None
        try:
            value = path.read_text(errors="replace").strip()
        except OSError:
            return None
        return value if re.fullmatch(r"[0-9a-f]{64}", value) \
            else None
    return None


def _probe_binary(name: str, path: Path, runner) -> bool:
    probes = ("version",) if name == "crane" else \
        ("--version", "--help")
    for probe in probes:
        try:
            check = runner([str(path), probe],
                           capture_output=True, text=True,
                           timeout=30)
        except Exception:  # noqa: BLE001 - try next probe
            continue
        if check.returncode == 0:
            return True
    return False

def bootstrap_crane(cfg: Config, env=None, opener=None,
                    runner=subprocess.run, machine=None) -> Path:
    """Download pinned crane into persistent state, or fail
    closed with a classified token. Only the ``crane`` regular
    file is extracted (no paths, no links, size-capped), the
    tarball sha256 must match the pin, and the installed copy
    must answer ``crane version`` -- same bar as a migrated
    tmp copy, so bootstrap cannot smuggle a broken binary in.
    """
    arch = CRANE_ARCH.get((machine or platform.machine()).lower())
    if arch is None:
        raise RuntimeError(
            "crane-bootstrap-failed: unsupported-arch "
            f"{machine or platform.machine()}")
    url = ("https://github.com/google/go-containerregistry/"
           f"releases/download/{CRANE_VERSION}/"
           f"go-containerregistry_Linux_{arch}.tar.gz")
    opener = opener or urllib.request.urlopen
    try:
        with opener(url, timeout=120) as response:
            blob = response.read(64 * 1024 * 1024 + 1)
    except Exception as error:  # noqa: BLE001 - classified
        raise RuntimeError(
            "crane-bootstrap-failed: download "
            f"{type(error).__name__}") from error
    if len(blob) > 64 * 1024 * 1024:
        raise RuntimeError("crane-bootstrap-failed: oversize")
    if hashlib.sha256(blob).hexdigest() != CRANE_SHA256[arch]:
        raise RuntimeError("crane-bootstrap-failed: sha256-mismatch")
    try:
        with tarfile.open(fileobj=io.BytesIO(blob),
                          mode="r:gz") as tar:
            member = next(
                (m for m in tar.getmembers()
                 if m.isfile()
                 and pathlib.PurePosixPath(m.name).name == "crane"
                 and 0 < m.size <= 128 * 1024 * 1024), None)
            if member is None:
                raise RuntimeError(
                    "crane-bootstrap-failed: no-crane-member")
            handle = tar.extractfile(member)
            data = handle.read() if handle else b""
    except RuntimeError:
        raise
    except Exception as error:  # noqa: BLE001 - classified
        raise RuntimeError(
            "crane-bootstrap-failed: extract "
            f"{type(error).__name__}") from error
    dest = cfg.state / "bin" / "crane"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + f".tmp-{os.getpid()}")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    check = runner([str(dest), "version"], capture_output=True,
                   text=True, timeout=30)
    if check.returncode != 0:
        dest.unlink(missing_ok=True)
        raise RuntimeError(
            "crane-bootstrap-failed: version-check")
    _record_binary_pin("crane", cfg, _sha256_file(dest))
    return dest


def bootstrap_virtax_install(cfg: Config, env=None, opener=None,
                             runner=subprocess.run,
                             machine=None) -> Path:
    """Download pinned virtax-install into persistent state.

    Raw release binary (no tarball): size-capped, sha256 must
    match the pin before it lands, installed copy must answer
    --version or --help. Failures classified one token, same
    bar as crane bootstrap -- a truncated download must not
    become the persistent installer that converges the cluster.
    """
    arch = VIRTAX_INSTALL_ARCH.get(
        (machine or platform.machine()).lower())
    if arch is None:
        raise RuntimeError(
            "virtax-install-bootstrap-failed: unsupported-arch "
            f"{machine or platform.machine()}")
    url = ("https://storage.googleapis.com/virtax-releases/"
           f"releases/{VIRTAX_INSTALL_VERSION}/"
           f"virtax-install-linux-{arch}")
    opener = opener or urllib.request.urlopen
    try:
        with opener(url, timeout=120) as response:
            blob = response.read(128 * 1024 * 1024 + 1)
    except Exception as error:  # noqa: BLE001 - classified
        raise RuntimeError(
            "virtax-install-bootstrap-failed: download "
            f"{type(error).__name__}") from error
    if len(blob) > 128 * 1024 * 1024:
        raise RuntimeError(
            "virtax-install-bootstrap-failed: oversize")
    if hashlib.sha256(blob).hexdigest() != \
            VIRTAX_INSTALL_SHA256[arch]:
        raise RuntimeError(
            "virtax-install-bootstrap-failed: sha256-mismatch")
    dest = cfg.state / "bin" / "virtax-install"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + f".tmp-{os.getpid()}")
    tmp.write_bytes(blob)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    for probe in ("--version", "--help"):
        try:
            check = runner([str(dest), probe],
                           capture_output=True, text=True,
                           timeout=30)
        except Exception:  # noqa: BLE001 - try next probe
            continue
        if check.returncode == 0:
            _record_binary_pin(
                "virtax-install", cfg, _sha256_file(dest))
            return dest
    dest.unlink(missing_ok=True)
    raise RuntimeError(
        "virtax-install-bootstrap-failed: version-check")


def resolve_binary(name: str, cfg: Config, env=None,
                   which=shutil.which, runner=subprocess.run,
                   opener=None, machine=None, cwd=None,
                   home=None) -> Path:
    """Hash-verified persistent binary or fail closed.

    A binary runs only when its sha256 matches a pin (see
    _binary_pin): the persistent copy, an explicit override,
    PATH, ./<name>, beside cluster.toml, ~/<name> and
    /tmp/<name> are all checked the same way, and a mismatch
    is never executed -- the old resolve adopted whatever it
    found first (a planted /tmp/crane became the persistent
    registry daemon; virtax-install was not even probed).
    With no pin to check against (crane before its first
    bootstrap, an arch with no pinned release) adoption is
    refused outright and only the pinned bootstrap may
    install the binary. A persistent copy that fails its pin
    is deleted, never run, and replaced by bootstrap.
    """
    env = os.environ if env is None else env
    dest = cfg.state / "bin" / name
    pin = _binary_pin(name, cfg, machine)
    if dest.is_symlink():
        dest.unlink()  # never execute through a planted link
    elif dest.is_file():
        if pin and os.access(dest, os.X_OK) and \
                _sha256_file(dest) == pin:
            return dest
        # Unverifiable or tampered persistent copy: remove it
        # (and a crane record that no longer describes a
        # trusted binary) and fall through to bootstrap.
        dest.unlink(missing_ok=True)
        if name == "crane":
            _binary_pin_path(name, cfg).unlink(missing_ok=True)
            pin = None
    if pin:
        override = env.get(
            f"BRANCHBOX_{name.upper().replace('-', '_')}_BIN")
        candidates = []
        if override:
            candidates.append(Path(override).expanduser())
        found = which(name)
        if found:
            candidates.append(Path(found))
        cwd = Path.cwd() if cwd is None else Path(cwd)
        home = Path.home() if home is None else Path(home)
        candidates.append(cwd / name)
        toml_path = find_cluster_toml(cfg, cwd=cwd, home=home)
        if toml_path is not None:
            candidates.append(toml_path.parent / name)
        candidates += [home / name, Path("/tmp") / name]
        for candidate in candidates:
            if not (candidate.is_file()
                    and os.access(candidate, os.X_OK)):
                continue
            if _sha256_file(candidate) != pin:
                continue  # unverified: never copied, never run
            installed = _install_persistent(candidate, dest)
            # Re-hash the installed copy: the candidate could
            # have been swapped between check and copy.
            if _sha256_file(installed) != pin or \
                    not _probe_binary(name, installed, runner):
                installed.unlink(missing_ok=True)
                raise RuntimeError(
                    f"{name}-broken: hash-verified copy failed "
                    f"its version probe; bootstrap or place a "
                    f"pin-matching {name} at {dest}")
            return installed
    if name == "crane" and \
            env.get("BRANCHBOX_CRANE_BOOTSTRAP") != "0":
        return bootstrap_crane(cfg, env, opener, runner, machine)
    if name == "virtax-install" and env.get(
            "BRANCHBOX_VIRTAX_INSTALL_BOOTSTRAP") != "0":
        return bootstrap_virtax_install(
            cfg, env, opener, runner, machine)
    raise RuntimeError(
        f"{name}-not-found: no pin-verified {name} and "
        f"bootstrap disabled; place a pin-matching copy at "
        f"{dest} (persistent, not /tmp) and re-run")

def registry_healthy(registry: str, opener=None,
                     timeout=2.0) -> bool:
    """Both /v2/ and the catalog must answer 200.

    /v2/ alone is just a listener: a wedged daemon (or some
    other HTTP service squatting the port) can answer it while
    every push hangs. The catalog walks the --disk storage,
    so it only answers when the registry can actually serve
    the proof image. Any failure = not healthy.
    """
    if opener is None:
        # The registry is cluster-facing plain HTTP: a proxy
        # from the operator env must never answer (or refuse)
        # for it, or health proves the proxy, not the daemon.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({})).open
    host, port = _split_registry(registry)
    authority = f"[{host}]" if ":" in host else host
    authority = f"{authority}:{port or 5000}"
    try:
        for path in ("/v2/", "/v2/_catalog?n=1"):
            with opener(f"http://{authority}{path}",
                        timeout=timeout) as response:
                if getattr(response, "status", 200) != 200:
                    return False
        return True
    except Exception:  # noqa: BLE001 - any failure = not healthy
        return False


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except (OSError, ValueError):
        return False
    return True


def _pid_cmdline(pid: int):
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    return [part.decode(errors="replace")
            for part in raw.split(b"\0") if part]


def _pid_is_registry(pid: int, cfg: Config) -> bool:
    """Our crane --disk daemon, bound to the exact
    cluster-facing address. A daemon bound wider (the old
    0.0.0.0 bind) is ours by disk but not reusable: it is
    stopped and restarted on the exact address."""
    if not _pid_alive(pid):
        return False
    argv = _pid_cmdline(pid)
    if argv is None:
        return False  # cannot identify it: never reuse/kill
    def flag_value(flag):
        return argv[argv.index(flag) + 1] \
            if flag in argv and argv.index(flag) + 1 < len(argv) \
            else None
    return "registry" in argv and "serve" in argv and \
        flag_value("--disk") == str(cfg.state / "registry-data") \
        and flag_value("--address") == cfg.registry_address


def _pid_is_our_disk_daemon(pid: int, cfg: Config) -> bool:
    """Our --disk daemon whatever address it bound (used only
    to stop a legacy wide-bound daemon before restarting)."""
    if not _pid_alive(pid):
        return False
    argv = _pid_cmdline(pid)
    if argv is None:
        return False
    return "registry" in argv and "serve" in argv and \
        str(cfg.state / "registry-data") in argv


def stop_registry(cfg: Config, killer=None, pid_alive=None,
                  pid_checker=None, sleep=time.sleep) -> bool:
    """Stop the pidfile registry daemon; True when none runs.

    The registry is unauthenticated, so a run must not leave
    it listening. Only a pid identified as our --disk daemon
    is signalled; an unidentified pid is left alone and
    reported unstopped (False) rather than killed blind."""
    killer = killer or os.kill
    pid_alive = pid_alive or _pid_alive
    pid_checker = pid_checker or _pid_is_our_disk_daemon
    pidfile = cfg.state / "registry.pid"
    try:
        pid = int(pidfile.read_text().strip())
    except (OSError, ValueError):
        return True
    if not pid or not pid_alive(pid):
        pidfile.unlink(missing_ok=True)
        return True
    if not pid_checker(pid, cfg):
        return False
    stopped = _stop_daemon(pid, killer, pid_alive, sleep)
    if stopped:
        pidfile.unlink(missing_ok=True)
    return stopped


def _stop_daemon(pid: int, killer, pid_alive, sleep) -> bool:
    """SIGTERM, grace, SIGKILL. True once the pid is gone."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            killer(pid, sig)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        except OSError:
            return not pid_alive(pid)
        for _ in range(20):
            if not pid_alive(pid):
                return True
            sleep(0.25)
    return not pid_alive(pid)


def _registry_local_preflight(cfg: Config, binder=None) -> None:
    """The bind address must be local before crane starts.

    A registry reference that is not assigned to this guest
    (stale DHCP address, wrong interface) made crane exit
    cannot-assign and the short line hid it as exited. A
    throwaway bind names it up front: not-local, in-use (an
    unidentified squatter -- never killed), or permission.
    Hostnames are left to crane/DNS; only IP literals, the
    cluster-facing shape, can be bind-checked honestly.
    """
    host, port = cfg.registry_host, cfg.registry_port
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return
    family = socket.AF_INET6 if address.version == 6 \
        else socket.AF_INET
    sock = (binder or socket.socket)(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as error:
        if error.errno in (99, 49):  # EADDRNOTAVAIL
            raise RuntimeError(
                "registry-not-local: registry address is not "
                "assigned to this host; use the exact "
                "cluster-facing address of this guest") from None
        if error.errno == 98:  # EADDRINUSE
            raise RuntimeError(
                "registry-address-in-use: registry port is "
                "held by a process this runner does not own; "
                "stop it and re-run") from None
        if error.errno in (13, 1):  # EACCES/EPERM
            raise RuntimeError(
                "registry-permission-denied: cannot bind the "
                "registry address") from None
        raise RuntimeError(
            "registry-bind-failed: cannot bind the registry "
            f"address ({type(error).__name__})") from None
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001 - preflight only
            pass


def ensure_registry(cfg: Config, crane: Path, opener=None,
                    popen=subprocess.Popen, sleep=time.sleep,
                    wait_seconds=30.0, pid_checker=None,
                    killer=None, pid_alive=None,
                    preflight=None) -> str:
    """Start (or reuse/restart) the persistent crane registry.

    Returns "reused", "started" or "restarted". A healthy
    registry this runner did not start (no pidfile, or pidfile
    process is not our crane --disk daemon on the exact
    cluster-facing address) is refused: the old hand-started
    in-memory registry answered /v2/ exactly like a persistent
    one, right up until reboot ate every tag. Our own daemon
    bound wider than the cluster-facing address (legacy
    0.0.0.0) is stopped and restarted bound exactly. The
    caller stops the daemon when the run ends (stop_registry):
    unauthenticated plain HTTP must not be left listening,
    and a reboot only costs a restart because binary and
    --disk data persist.

    A pidfile daemon that is ours but not answering is stale
    (wedged listener, dead disk path): it still owns the
    port, so starting a fresh one only dies address-in-use
    and every later run repeats that. Confirm the silence
    with extra health probes, stop exactly that pid (never a
    pid the checker cannot identify as our --disk daemon),
    then start fresh on the same --disk data. A daemon this
    run started that never answers gets the same treatment
    once, instead of being left wedged for the next run.
    """
    pid_checker = pid_checker or _pid_is_registry
    killer = killer or os.kill
    pid_alive = pid_alive or _pid_alive
    pidfile = cfg.state / "registry.pid"

    def read_pid() -> int:
        try:
            return int(pidfile.read_text().strip())
        except (OSError, ValueError):
            return 0

    restarted = False
    if registry_healthy(cfg.registry, opener):
        pid = read_pid()
        if pid and pid_checker(pid, cfg):
            return "reused"
        if pid and _pid_is_our_disk_daemon(pid, cfg):
            # Ours by disk, bound wider than the exact
            # cluster-facing address: stop and restart bound
            # exactly instead of reusing the wide bind.
            if not _stop_daemon(pid, killer, pid_alive, sleep):
                raise RuntimeError(
                    "registry-stale-unstoppable: wide-bound "
                    f"registry pid {pid} could not be stopped; "
                    "stop it and re-run")
            pidfile.unlink(missing_ok=True)
            restarted = True
        else:
            raise RuntimeError(
                "external-registry: already serving on the "
                "reference but not the persistent crane --disk "
                "daemon; stop it and re-run")
    pid = read_pid()
    if pid and (pid_checker(pid, cfg)
                or _pid_is_our_disk_daemon(pid, cfg)):
        # Ours but silent -- exact-bound or legacy wide-bound
        # alike: the wide-bound unhealthy daemon used to fall
        # through, hold the port, and kill every fresh start
        # address-in-use. One failed probe could be a slow
        # catalog walk; only a confirmed-silent daemon dies.
        for _ in range(2):
            sleep(0.5)
            if registry_healthy(cfg.registry, opener) \
                    and pid_checker(pid, cfg):
                return "reused"
        if not _stop_daemon(pid, killer, pid_alive, sleep):
            raise RuntimeError(
                "registry-stale-unstoppable: persistent "
                f"registry pid {pid} is not answering and "
                "could not be stopped; stop it and re-run")
        pidfile.unlink(missing_ok=True)
        restarted = True
    elif pid and not pid_alive(pid):
        pidfile.unlink(missing_ok=True)  # stale pidfile only
    # Local preflight only once reuse/external/stale-ours are
    # settled: a healthy daemon legitimately holds the port,
    # and an external one is refused by identity, not bind.
    (preflight or _registry_local_preflight)(cfg)
    for attempt in (1, 2):
        log_path = cfg.state / "logs" / "registry.log"
        # Offset into the appended log: classifying this
        # daemon's exit from the whole tail let a previous
        # run's address-in-use misname a permission failure.
        try:
            log_offset = log_path.stat().st_size
        except OSError:
            log_offset = 0
        log = open(log_path, "ab")
        os.chmod(log_path, 0o600)
        try:
            proc = popen(
                [str(crane), "registry", "serve",
                 "--address", cfg.registry_address,
                 "--disk", str(cfg.state / "registry-data")],
                stdout=log, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, start_new_session=True,
                close_fds=True)
        finally:
            log.close()  # child keeps its inherited fd
        pidfile.write_text(str(proc.pid))
        os.chmod(pidfile, 0o600)
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            # Poll before health: a daemon that already exited
            # must not be reported started because something
            # else answered the health probe in its place.
            if proc.poll() is not None:
                break
            if registry_healthy(cfg.registry, opener):
                if proc.poll() is not None:
                    break
                return "restarted" if restarted else "started"
            sleep(0.5)
        if proc.poll() is not None:
            # Name why the daemon died from its own log tail --
            # address-in-use (a stale registry on the port) and
            # permission-denied need different operator fixes
            # and a bare "failed" once hid both for a whole run.
            try:
                with open(log_path, "rb") as handle:
                    handle.seek(log_offset)
                    tail = handle.read()[-4096:].decode(
                        errors="replace").lower()
            except OSError:
                tail = ""
            kind = ("address-in-use"
                    if "address already in use" in tail else
                    "not-local"
                    if "cannot assign requested address" in tail
                    else "permission-denied"
                    if "permission denied" in tail else "exited")
            raise RuntimeError(
                f"registry-{kind}: crane registry exited "
                f"{proc.poll()}; see "
                f"{cfg.state}/logs/registry.log")
        # Alive but never answered: do not leave it wedged on
        # the port for the next run to trip over. Stop it
        # (reaping our own child so the pid really clears)
        # and retry the start exactly once.
        stopped = _stop_daemon(proc.pid, killer,
                               lambda p: proc.poll() is None
                               if p == proc.pid
                               else pid_alive(p), sleep)
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001 - already classified
            pass
        pidfile.unlink(missing_ok=True)
        if not stopped or attempt == 2:
            raise RuntimeError(
                "registry-not-answering: no /v2/ + catalog "
                "200 on the cluster-facing reference; see "
                f"{cfg.state}/logs/registry.log")
        restarted = True
    raise AssertionError("unreachable")  # pragma: no cover


_SERVICE_BLOCKS = (
    ("cluster.guest_services", "branchbox-echo"),
    ("cluster.host_services", "branchbox-whois"),
)


def _sections(lines):
    """(kind, name, start, end) per TOML header, text-level."""
    header_re = re.compile(r"^\s*(\[\[?)([^\]]+)\]\]?\s*(?:#.*)?$")
    sections = []
    start, kind, name = 0, "", ""
    for index, line in enumerate(lines):
        match = header_re.match(line)
        if match:
            sections.append((kind, name, start, index))
            kind = "array" if match.group(1) == "[[" else "table"
            name, start = match.group(2).strip().strip("\"'"), index
    sections.append((kind, name, start, len(lines)))
    return sections


def _drop_managed(lines):
    """Line indexes of the managed Branchbox service blocks.

    Covers every shape the blocks can already be in on the
    guest: [[cluster.guest_services]] array entries named
    branchbox-*, a [cluster.guest_services] table, subtables
    under either, and single-line inline
    guest_services = [...] keys inside [cluster]. Leaving any
    of those behind makes the appended blocks a duplicate
    definition -- cluster.toml invalid at cluster-up time,
    which is exactly how a hand-edited guest file wedged
    every later run. Other services (metrics etc.) stay.
    """
    name_re = re.compile(
        r"^\s*name\s*=\s*[\"']([^\"']+)[\"']\s*(?:#.*)?$")
    drop = set()
    managed = dict(_SERVICE_BLOCKS)
    prev_dropped = False
    for kind, name, begin, end in _sections(lines):
        before = len(drop)
        if name in managed:
            if kind == "array":
                for line in lines[begin:end]:
                    found = name_re.match(line)
                    if found and found.group(1) == managed[name]:
                        drop.update(range(begin, end))
            else:
                # [cluster.guest_services] table form: the
                # whole table is the managed slot.
                drop.update(range(begin, end))
        elif any(name.startswith(key + ".") for key in managed):
            # Subtable of a service entry: orphaned only when
            # its parent entry was dropped. A subtable after a
            # kept entry (metrics variables) stays with it.
            if prev_dropped:
                drop.update(range(begin, end))
        elif (name == "cluster" and kind == "table") or name == "":
            # Inline guest_services = [...] inside [cluster],
            # or dotted cluster.guest_services = [...] at root.
            # The value may span lines: dropping only the first
            # line left the array tail behind and the result
            # was toml-invalid at cluster-up, wedging the run.
            for index, _key, span in _inline_service_spans(
                    lines, begin, end, root=(name == "")):
                drop.update(range(index, index + span))
        prev_dropped = len(drop) > before
    return drop


def _inline_service_spans(lines, begin, end, root=False):
    """(index, key, span) for inline service assignments.

    Span covers every line of a multiline array value (bracket
    balance, strings/comments ignored for balance). A damaged
    value with no closing bracket spans to the section end so
    the managed damage is dropped, not kept as invalid TOML.
    """
    pattern = re.compile(
        r"^\s*cluster\s*\.\s*"
        r"(guest_services|host_services)\s*=") if root else \
        re.compile(r"^\s*(guest_services|host_services)\s*=")
    spans = []
    index = begin
    while index < end:
        found = pattern.match(lines[index])
        if not found:
            index += 1
            continue
        depth = 0
        seen_open = False
        cursor = index
        while cursor < end:
            text = re.sub(r'"(?:[^"\\]|\\.)*"', '""',
                          lines[cursor])
            text = re.sub(r"'(?:[^'\\]|\\.)*'", "''", text)
            text = text.split("#", 1)[0]
            depth += text.count("[") + text.count("{")
            depth -= text.count("]") + text.count("}")
            seen_open = seen_open or "[" in text or "{" in text
            cursor += 1
            if seen_open and depth <= 0:
                break
            if not seen_open:
                break
        spans.append((index, found.group(1), cursor - index))
        index = cursor
    return spans


def _toml_value(value) -> str:
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(
            f"{key} = {_toml_value(val)}"
            for key, val in value.items()) + " }"
    raise RuntimeError(f"toml-invalid: cannot re-render {value!r}")


def _inline_kept_services(lines):
    """Non-Branchbox entries from inline service keys.

    guest_services = [{name = "metrics", ...}] inside
    [cluster] cannot coexist with the appended array blocks,
    but dropping the line would silently delete the operator's
    other services. Parse the single-line value and re-render
    the entries that are not ours as array blocks."""
    managed = {"guest_services": "branchbox-echo",
               "host_services": "branchbox-whois"}
    blocks = []
    for kind, name, begin, end in _sections(lines):
        if not ((name == "cluster" and kind == "table")
                or name == ""):
            continue
        for index, key, span in _inline_service_spans(
                lines, begin, end, root=(name == "")):
            raw = "".join(lines[index:index + span])
            raw = raw.split("=", 1)[1].strip()
            try:
                entries = tomllib.loads(f"x = {raw}")["x"]
            except Exception:
                continue  # damaged: drop-only, render classifies
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict) \
                        or entry.get("name") == managed[key]:
                    continue
                body = "\n".join(
                    f"{k} = {_toml_value(v)}"
                    for k, v in entry.items())
                blocks.append(f"[[cluster.{key}]]\n{body}\n")
    return blocks


def _render_cluster_toml(original: str, image: str) -> str:
    """Replace the two Branchbox service blocks, keep the rest.

    Text-level block surgery (comments and unrelated blocks are
    preserved byte-for-byte), then tomllib validation of the
    result. A malformed input whose damage is inside the
    managed Branchbox blocks (the hand-edit that lost an
    opening quote) is repaired by dropping those blocks and
    re-rendering -- refusing forever wedged every run on a
    file only this runner manages. Damage outside the
    managed blocks still raises toml-invalid and the caller
    leaves the file untouched.
    """
    if tomllib is None:
        raise RuntimeError(
            "tomllib unavailable; use Python >= 3.11 for the "
            "runner so cluster.toml edits are validated")
    lines = original.splitlines(keepends=True)
    drop = _drop_managed(lines)
    kept = "".join(line for index, line in enumerate(lines)
                   if index not in drop).rstrip("\n")
    try:
        tomllib.loads(kept)
    except Exception as error:  # noqa: BLE001 - classified
        raise RuntimeError(
            f"toml-invalid: cluster.toml outside the managed "
            f"Branchbox blocks does not parse: {error}") from None
    extra = "".join("\n" + block
                    for block in _inline_kept_services(lines))
    # Schema gate before writing: tomllib-valid is not
    # virtax-valid. No [[worker]] means every machine dies
    # no-worker-room; no [[control]] means up cannot converge;
    # duplicate service names / host addresses are refused by
    # the installer. All carry toml-invalid so apply falls
    # back to the last good backup instead of writing a file
    # that wedges cluster-up.
    base = tomllib.loads(kept + extra)
    if not isinstance(base, dict) or \
            not isinstance(base.get("cluster"), dict):
        raise RuntimeError(
            "toml-invalid: cluster.toml has no [cluster] table")
    if not isinstance(base.get("control"), list) or \
            not base.get("control") or not all(
                isinstance(node, dict)
                for node in base["control"]):
        raise RuntimeError(
            "toml-invalid: cluster.toml has no [[control]] node")
    if not isinstance(base.get("worker"), list) or \
            not base.get("worker") or not all(
                isinstance(node, dict)
                for node in base["worker"]):
        raise RuntimeError(
            "toml-invalid: cluster.toml has no [[worker]] node "
            "(no worker has room for any machine)")
    for key in ("guest_services", "host_services"):
        entries = base["cluster"].get(key)
        if entries is not None and (
                not isinstance(entries, list) or not all(
                    isinstance(entry, dict)
                    and isinstance(entry.get("name"), str)
                    for entry in entries)):
            raise RuntimeError(
                f"toml-invalid: cluster.{key} must be a list "
                "of named service tables")
    host_at = _host_service_address(base)
    # Pin the release, staged: official 0.1.27 notes say
    # upgrade FROM 0.1.26, so an explicit older pin renders
    # only the next step (0.1.25 -> 0.1.26), never a skip to
    # 0.1.27. Fresh/latest/absent pins render the latest pin.
    target_version = _target_release_version(base)
    kept = _pin_release_version(kept, target_version)
    rendered = kept + extra + f"""

# Branchbox live proof services (managed by
# examples/live_proof_runner.py; image must match the verified
# proof image reference byte-for-byte).
[[cluster.guest_services]]
name = "branchbox-echo"
image = {json.dumps(image)}
command = ["/branchbox-service", "guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]

[[cluster.host_services]]
name = "branchbox-whois"
at = {json.dumps(host_at)}
image = {json.dumps(image)}
command = ["/branchbox-service", "host"]
"""
    parsed = tomllib.loads(rendered)
    cluster = parsed.get("cluster", {})
    for key, service in (("guest_services", "branchbox-echo"),
                         ("host_services", "branchbox-whois")):
        entries = cluster.get(key, [])
        names = [entry.get("name") for entry in entries
                 if isinstance(entry, dict)]
        if len(names) != len(set(names)):
            raise RuntimeError(
                f"toml-invalid: duplicate {key} name in "
                "cluster.toml")
        ours = [entry for entry in entries
                if isinstance(entry, dict)
                and entry.get("name") == service]
        if len(ours) != 1 or ours[0].get("image") != image:
            raise RuntimeError(
                f"toml-invalid: cluster.toml render lost "
                f"{service}; refusing")
    ats = [entry.get("at") for entry in
           cluster.get("host_services", [])
           if isinstance(entry, dict) and entry.get("at")]
    if len(ats) != len(set(ats)):
        raise RuntimeError(
            "toml-invalid: duplicate host_services at address "
            "in cluster.toml")
    if (parsed.get("release") or {}).get("version") != \
            target_version:
        raise RuntimeError(
            "toml-invalid: release version not pinned to "
            + target_version)
    return rendered


def render_cluster_toml(original: str, image: str) -> str:
    """Render, with every failure classified toml-invalid.

    The backup fallback in apply_cluster_toml keys on that
    token; a raw TOMLDecodeError/TypeError escaping from a
    later parse or a wrong-typed table bypassed the fallback
    and wedged the cluster leg on a file with a known-good
    backup sitting in state.
    """
    try:
        return _render_cluster_toml(original, image)
    except RuntimeError as error:
        if "toml-invalid" in str(error):
            raise
        raise RuntimeError(
            f"toml-invalid: cluster.toml render failed "
            f"({type(error).__name__})") from None
    except Exception as error:  # noqa: BLE001 - classified
        raise RuntimeError(
            f"toml-invalid: cluster.toml does not parse "
            f"({type(error).__name__})") from None


def _target_release_version(base) -> str:
    """Next staged release for an explicit older pin.

    0.1.27 official upgrade path is from 0.1.26 only; a
    cluster.toml still naming 0.1.25 (or older 0.1.x) must
    converge one step at a time. Non-0.1.x / latest / absent
    is a fresh pin to the latest verified release.
    """
    raw = (base.get("release") or {}).get("version")
    # Hold an explicit older pin by default: a proof run must
    # never silently start a staged cluster upgrade (0.1.25 ->
    # 0.1.26 hits the first-second exec race and invalidates
    # the same-cluster streak). Upgrade only on explicit opt-in.
    if isinstance(raw, str) and raw.strip() not in ("", "latest") \
            and os.environ.get("BRANCHBOX_VIRTAX_UPGRADE") != "1":
        return raw.strip()
    if isinstance(raw, str):
        parts = raw.strip().split(".")
        if len(parts) == 3 and parts[:2] == ["0", "1"] \
                and parts[2].isdigit():
            current = int(parts[2])
            latest = int(VIRTAX_INSTALL_VERSION.split(".")[2])
            if current < latest:
                return f"0.1.{current + 1}"
    return VIRTAX_INSTALL_VERSION


def _pin_release_version(kept: str, target: str) -> str:
    """Force [release] version to the staged target."""
    lines = kept.splitlines(keepends=True)
    for kind, name, begin, end in _sections(lines):
        if name == "release" and kind == "table":
            for index in range(begin + 1, end):
                if re.match(r"^\s*version\s*=", lines[index]):
                    lines[index] = (
                        f'version = "{target}"'
                        "  # pinned by live_proof_runner\n")
                    return "".join(lines)
            lines.insert(begin + 1,
                         f'version = "{target}"'
                         "  # pinned by live_proof_runner\n")
            return "".join(lines)
    return (kept + "\n[release]\n"
            f'version = "{target}"'
            "  # pinned by live_proof_runner\n")


def _host_service_address(base) -> str:
    """Whois host address inside the cluster overlay CIDR.

    Default overlay 10.64.0.0/10 holds 10.64.0.10; a custom
    [cluster] addresses CIDR that excludes it made the
    installer refuse the host service (toml-invalid at up).
    Candidates iterate -- preferred .10 first, then upward,
    then the low offsets for small CIDRs -- skipping taken
    addresses instead of refusing when .10 alone is taken by
    another host service. IPv6 overlays iterate the same way.
    The client probes the listed address, so a moved address
    still verifies.
    """
    cluster = base.get("cluster") or {}
    taken = {str(entry.get("at"))
             for entry in cluster.get("host_services", [])
             if isinstance(entry, dict) and entry.get("at")}
    raw = cluster.get("addresses") or "10.64.0.0/10"
    try:
        network = ipaddress.ip_network(str(raw), strict=False)
    except ValueError:
        raise RuntimeError(
            "toml-invalid: [cluster] addresses is not a CIDR") \
            from None
    preferred = None
    if network.version == 4:
        candidate = ipaddress.ip_address("10.64.0.10")
        if candidate in network:
            preferred = candidate
    limit = min(network.num_addresses, 100000)
    offsets = list(range(10, limit)) + list(range(1, 10))
    ordered = ([preferred] if preferred is not None else []) + [
        network.network_address + offset for offset in offsets]
    seen = set()
    for candidate in ordered:
        if candidate in seen or candidate not in network:
            continue
        seen.add(candidate)
        if network.version == 4 and network.num_addresses > 2 \
                and candidate in (network.network_address,
                                  network.broadcast_address):
            continue
        if str(candidate) not in taken:
            return str(candidate)
    raise RuntimeError(
        "toml-invalid: no free host service address in "
        "[cluster] addresses")

def apply_cluster_toml(cfg: Config, image: str, cwd=None,
                       home=None) -> Path:
    # Digest-pinned only: a mutable tag in cluster.toml could
    # be swapped in the unauthenticated registry between
    # verification and the cluster pull.
    if not re.fullmatch(
            re.escape(cfg.registry)
            + r"/branchbox-proof@sha256:[0-9a-f]{64}", image or ""):
        raise RuntimeError(
            "image-not-pinned: cluster.toml image must be "
            f"{cfg.registry}/branchbox-proof@sha256:<digest>")
    path = find_cluster_toml(cfg, cwd=cwd, home=home)
    if path is None:
        raise RuntimeError(
            "cluster-toml-not-found: set "
            "BRANCHBOX_CLUSTER_TOML")
    original = path.read_text()
    try:
        rendered = render_cluster_toml(original, image)
    except RuntimeError as error:
        # Last resort: the state backup from a previous good
        # apply. A guest file damaged outside the managed
        # blocks must not wedge the cluster leg forever when
        # a known-good copy is already in persistent state.
        backup = cfg.state / "cluster.toml.bak"
        if "toml-invalid" not in str(error) \
                or not backup.is_file():
            raise
        rendered = render_cluster_toml(
            backup.read_text(), image)
    if rendered != original:
        backup = cfg.state / "cluster.toml.bak"
        # Only a parseable original becomes the backup; a
        # repaired-from-backup write must not overwrite the
        # good copy with the damaged file it replaced.
        try:
            tomllib.loads(original)
            backup.write_text(original)
            os.chmod(backup, 0o600)
        except Exception:  # noqa: BLE001 - keep good backup
            pass
        tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
        tmp.write_text(rendered)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    return path


def short_line(output: str, prefix: str, stage: str) -> str:
    for line in (output or "").splitlines():
        line = line.strip()
        if line.startswith(prefix + " "):
            clean = SECRET_RE.sub(r"\1=<redacted>", line)
            return "".join(ch for ch in clean
                           if ch.isprintable())[:320]
    return (f"{prefix} passed=false failed=runner "
            f"reason={stage}:no-short-line cleanup=false")


def run_leg(name: str, argv, prefix: str, cfg: Config,
            env=None, runner=subprocess.run, timeout=900,
            cwd=None):
    """Run one leg; log full output, return (short, exit, ok)."""
    log_path = cfg.state / "logs" / f"{name}.log"
    try:
        done = runner(argv, capture_output=True, text=True,
                      timeout=timeout, env=env, cwd=cwd)
        output = (done.stdout or "") + (done.stderr or "")
        code = done.returncode
    except subprocess.TimeoutExpired as error:
        def _part(value):
            return (value.decode(errors="replace")
                    if isinstance(value, bytes)
                    else (value or ""))
        output = _part(error.stdout) + _part(error.stderr)
        code = 124
    except OSError as error:
        output, code = f"{type(error).__name__}: {error}", 127
    log_path.write_text(output)
    os.chmod(log_path, 0o600)
    line = short_line(output, prefix, name)
    if code == 124 and "no-short-line" in line:
        # A killed leg must say timeout, not no-short-line:
        # the two need opposite fixes (raise budget vs crash).
        line = (f"{prefix} passed=false failed=runner "
                f"reason={name}:timeout-{int(timeout)}s "
                "cleanup=false")
    if prefix == "PROOF-IMAGE-RESULT":
        # manifest=ok without the verified digest cannot pin
        # cluster.toml/env, so it does not count as verified.
        ok = code == 0 and "manifest=ok" in line and bool(
            re.search(r"\bdigest=sha256:[0-9a-f]{64}\b", line))
    elif prefix == "LIVE-REPEAT-RESULT":
        ok = code == 0 and "gate_3x=true" in line \
            and "cleanup=true" in line
    elif prefix == "CLUSTER-RESULT":
        ok = code == 0
        # exit=4 alone hid the cause for a whole live run:
        # virtax-install up failing on service machine create
        # must name that class in the short line, not only in
        # the state log nobody can scrape from the terminal.
        reason = "" if ok else \
            f" reason={classify_cluster_up(output)}"
        line = (f"CLUSTER-RESULT up={'ok' if ok else 'failed'} "
                f"exit={code}{reason}")
    else:
        ok = code == 0 and " passed=true" in line \
            and "dry_run=true" not in line
    return line, code, ok


def classify_cluster_up(output: str) -> str:
    """One-token reason for a failed ``virtax-install up``."""
    text = (output or "").lower()
    for needles, code in (
            (("no worker has room", "no-room",
              "pool has no room", "no worker"),
             "no-worker-room"),
            (("machine create", "create machine",
              "creating machine", "machine-create"),
             "machine-create"),
            (("no such image", "manifest unknown",
              "pull access denied", "failed to pull",
              "image pull"), "image-pull"),
            (("connection refused",), "connection-refused"),
            (("permission denied",), "permission-denied"),
            (("already exists",), "already-exists"),
            (("timed out", "deadline"), "timed-out"),
            (("toml", "parse error", "invalid config"),
             "toml-invalid"),
            (("no space", "disk full"), "assets-no-room"),
            (("unauthorized", "authentication"),
             "auth-failed")):
        if any(needle in text for needle in needles):
            return f"cluster:{code}"
    return "cluster:up-failed"

def proof_image_digest(line: str):
    match = re.search(r"\bdigest=(sha256:[0-9a-f]{64})\b",
                      line or "")
    return match.group(1) if match else None


MIRROR_IMAGES = (
    ("public.ecr.aws/docker/library/postgres:17-alpine", "postgres:17-alpine"),
    ("public.ecr.aws/docker/library/python:3.12-slim", "python:3.12-slim"),
)


def ensure_registry_credential(cfg: Config, env) -> bool:
    """Register the local mirror registry with the cluster.

    A disk is fetched only from a public address or a
    registry the cluster keeps a credential for (measured
    29 Dec 2026: private mirror without credential =
    unavailable/not-made on every machine create). Crane
    itself is unauthenticated plain HTTP bound to the
    cluster-facing address only.
    """
    if not (env and env.get("VIRTAX_API")
            and env.get("VIRTAX_API_KEY")):
        return False
    try:
        sys.path.insert(0, str(ROOT / "src"))
        for key in ("VIRTAX_API", "VIRTAX_API_KEY"):
            os.environ[key] = env[key]
        from virtax import connect
        client = connect(timeout=60)
        creds = client.registry_credential.list()
        if not any(c.registry == cfg.registry for c in creds):
            client.registry_credential.create(
                registry=cfg.registry, username="branchbox",
                password="branchbox-local",
                name="branchbox-local-registry")
        return True
    except Exception:  # noqa: BLE001 - classified by caller
        return False


def mirror_leg_images(cfg: Config, crane, runner,
                      env=None) -> bool:
    """Mirror leg base images into the local registry.

    Direct docker.io pulls from the cluster repeatedly died
    layer-incomplete / source-stopped (29 Dec 2026); the one
    captured Postgres pass used a local-registry mirror +
    pre-pull. Crane copy is idempotent on the persistent
    --disk registry, so every run re-asserts the mirror.
    """
    if crane is None:
        return False
    if not ensure_registry_credential(cfg, env):
        return False
    ok = True
    for src, dst in MIRROR_IMAGES:
        try:
            # Skip the copy when the mirror already serves the
            # manifest: crane copy re-fetches from docker.io
            # every run and unauthenticated pulls rate-limit
            # (measured 29 Dec 2026 TOOMANYREQUESTS), which
            # would fail a mirror that is already complete.
            have = runner(
                [str(crane), "manifest",
                 f"{cfg.registry}/{dst}", "--insecure"],
                capture_output=True, text=True, timeout=60)
            if have.returncode == 0:
                continue
            proc = runner(
                [str(crane), "copy", src,
                 f"{cfg.registry}/{dst}", "--insecure"],
                capture_output=True, text=True, timeout=600)
            ok = ok and proc.returncode == 0
        except Exception:  # noqa: BLE001 - classified by caller
            ok = False
    return ok


def run_all(cfg: Config, env=None, runner=subprocess.run,
            opener=None, popen=subprocess.Popen,
            which=shutil.which, out=print, cwd=None,
            home=None, registry_killer=None,
            registry_pid_alive=None) -> int:
    env = dict(os.environ if env is None else env)
    ensure_state(cfg)
    # Auto-discover API address/key (env file, cluster.toml,
    # .virtax-state/api-key) so a fresh terminal with no env
    # ritual still runs the live legs; only sources print.
    env, api_sources = discover_virtax_env(
        cfg, env, cwd=cwd, home=home)
    lock = cfg.state / "run.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                     0o600)
    except FileExistsError:
        try:
            pid = int(lock.read_text().strip())
        except (OSError, ValueError):
            pid = 0
        if pid and _pid_alive(pid):
            out("LIVE-PROOF-RESULT passed=false "
                "reason=runner:locked")
            return 1
        lock.unlink(missing_ok=True)
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                     0o600)
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)
    lines, exits, verdicts = [], {}, {}
    crane = None
    registry_running = False
    pinned = None
    try:
        # --- persistent registry -------------------------------
        try:
            crane = resolve_binary("crane", cfg, env, which, runner)
            state = ensure_registry(cfg, crane, opener, popen)
            registry_running = True
            line = (f"REGISTRY-RESULT state={state} "
                    f"ref={cfg.registry} disk=persistent "
                    "crane=persistent")
            verdicts["registry"] = True
        except Exception as error:  # noqa: BLE001 - classified
            line = ("REGISTRY-RESULT state=failed "
                    f"ref={cfg.registry} "
                    f"reason={classify_reason(error)}")
            verdicts["registry"] = False
        lines.append(line)
        out(line)

        # --- proof image (only then cluster.toml) --------------
        push_env = dict(env)
        # The push/build leg never needs the cluster credential;
        # do not hand it to docker/buildx or the push script.
        push_env.pop("VIRTAX_API_KEY", None)
        push_env.pop("VIRTAX_API", None)
        push_env["PROOF_PUSH_LOG"] = str(
            cfg.state / "logs" / "proof-image-push.log")
        # The registry is plain HTTP; docker/buildx would
        # speak HTTPS to it and die. Hand the push script
        # the persistent crane so it can `crane push
        # --insecure` the OCI layout instead.
        if verdicts.get("registry") and crane is not None:
            push_env["PROOF_CRANE"] = str(crane)
        if verdicts.get("registry"):
            line, code, ok = run_leg(
                "proof-image",
                ["sh", str(ROOT / "examples" /
                           "push_proof_image.sh"),
                 cfg.image],
                "PROOF-IMAGE-RESULT", cfg, push_env, runner)
        else:
            # No registry, no push: building/pushing against a
            # failed or external registry wastes the run and
            # can verify an image the cluster cannot pull.
            line = (f"PROOF-IMAGE-RESULT image={cfg.image} "
                    "manifest=missing stage=skipped "
                    "reason=registry-failed http=- log="
                    + push_env["PROOF_PUSH_LOG"])
            code, ok = 1, False
        if ok:
            pinned = cfg.pinned_image(proof_image_digest(line))
        lines.append(line)
        exits["proof-image"] = code
        verdicts["image"] = ok
        out(line)

        if verdicts.get("registry"):
            # Mirror is best-effort preparation for the legs;
            # a mirror miss must not flip the registry verdict
            # (registry itself already answered) -- the legs
            # report their own classified failure if the image
            # is truly absent.
            mirror_leg_images(cfg, crane, runner, env)
        # Leaked proof assets from earlier failed runs hold
        # worker room; sweep Branchbox-named assets before the
        # converge so service-machine create and the legs do not
        # die no-worker-room on
        # machines nothing is using. Counts fold into the
        # cluster line (terminal contract stays seven lines);
        # a failed sweep fails the cluster verdict but the
        # independent legs still run.
        sweep_env = dict(env)
        sweep_line, sweep_code, sweep_ok = run_leg(
            "assets-sweep",
            [sys.executable,
             str(ROOT / "examples" / "cleanup_leaked_assets.py")],
            "ASSETS-RESULT", cfg, sweep_env, runner, timeout=300)
        removed = sum(int(value) for value in re.findall(
            r"removed_\w+=(\d+)", sweep_line))
        # --- cluster converge ----------------------------------
        if ok:
            try:
                toml_path = apply_cluster_toml(cfg, pinned, cwd=cwd,
                                          home=home)
                install = resolve_binary(
                    "virtax-install", cfg, env, which, runner,
                    cwd=cwd, home=home)
                line, code, ok_up = run_leg(
                    "cluster-up",
                    [str(install), "up", str(toml_path)],
                    "CLUSTER-RESULT", cfg, env, runner,
                    cwd=str(toml_path.parent))
                if not ok_up:
                    # Converge is idempotent; a service
                    # machine-create error on first up (leaked
                    # half-created service machine, registry
                    # pull race) must not wedge the whole run
                    # when a second converge can finish it.
                    line, code, ok_up = run_leg(
                        "cluster-up",
                        [str(install), "up", str(toml_path)],
                        "CLUSTER-RESULT", cfg, env, runner,
                        cwd=str(toml_path.parent))
                    line += " attempts=2"
            except Exception as error:  # noqa: BLE001
                line = ("CLUSTER-RESULT up=failed exit=1 "
                        f"reason={classify_reason(error)}")
                code, ok_up = 1, False
        else:
            line = ("CLUSTER-RESULT up=skipped exit=1 "
                    "reason=cluster:image-unverified")
            code, ok_up = 1, False
        line += (f" api={api_sources['api']} "
                 f"key={api_sources['key']} "
                 f"assets_removed={removed} "
                 f"assets_sweep="
                 f"{'ok' if sweep_ok else 'failed'}")
        lines.append(line)
        exits["cluster-up"] = code
        exits["assets-sweep"] = sweep_code
        verdicts["cluster"] = ok_up and sweep_ok
        out(line)

        # --- live legs (independent; all attempted) ------------
        leg_env = dict(env)
        leg_env.pop("PROOF_REGISTRY_PASSWORD", None)
        leg_env["BRANCHBOX_PROOF_IMAGE"] = pinned or cfg.image
        leg_env["BRANCHBOX_PROOF_QUIET"] = "1"
        leg_env["BRANCHBOX_PG_QUIET"] = "1"
        leg_env.setdefault(
            "BRANCHBOX_PG_IMAGE",
            f"{cfg.registry}/postgres:17-alpine")
        leg_env.setdefault(
            "BRANCHBOX_PROBE_IMAGE",
            f"{cfg.registry}/python:3.12-slim")
        # Postgres overall deadline must land before the
        # runner's 900s leg kill, or cleanup eats the margin
        # and the leg dies with no short line at all.
        # Repeat leg runs Postgres 3x inside the 900s leg
        # budget: per-run deadline must fit three runs.
        leg_env.setdefault("BRANCHBOX_PG_TIMEOUT", "260")
        leg_env["BRANCHBOX_EBPF_QUIET"] = "1"
        legs = [
            ("guest-host",
             [sys.executable,
              str(ROOT / "examples" / "guest_host_live_slot.py"),
              "client"],
             "BRANCHBOX-PROOF-RESULT", 600),
            # 3x consecutive, never single dressed as gate:
            # repeat wrapper aggregates LIVE-REPEAT-RESULT.
            ("postgres-fork",
             [sys.executable,
              str(ROOT / "examples" /
                  "postgres_fork_repeat.py"),
              "--runs", "3"],
             "LIVE-REPEAT-RESULT", 900),
        ]
        ebpf_argv = [sys.executable,
                     str(ROOT / "examples" /
                         "ebpf_host_load_proof.py"),
                     "--interface", cfg.ebpf_interface]
        if cfg.ebpf_veth:
            ebpf_argv.append("--setup-veth")
        for allow in cfg.ebpf_allow.split(","):
            if allow.strip():
                ebpf_argv += ["--allow", allow.strip()]
        # Live attach: veth lane by default; a real interface
        # only on explicit confirm, however cfg was built.
        ebpf_live = cfg.ebpf_confirm and (
            cfg.ebpf_veth or cfg.ebpf_confirm_explicit)
        if ebpf_live:
            if cfg.ebpf_probe_allow:
                ebpf_argv += ["--probe-allow",
                              cfg.ebpf_probe_allow]
            if cfg.ebpf_probe_deny:
                ebpf_argv += ["--probe-deny", cfg.ebpf_probe_deny]
            ebpf_argv.append("--confirm-attach")
            if os.geteuid() != 0 and \
                    env.get("BRANCHBOX_EBPF_SUDO") != "0":
                ebpf_argv = ["sudo", "-n"] + ebpf_argv
        else:
            ebpf_argv.append("--dry-run")
        # 900s: a fresh guest may apt-install clang/iproute2
        # inside the leg before it can compile anything.
        legs.append(("ebpf-load", ebpf_argv,
                     "EBPF-LOAD-RESULT", 900))
        for name, argv, prefix, timeout in legs:
            if name in ("guest-host", "postgres-fork") and not ok_up:
                # Cluster never converged: running the leg only
                # burns the leg timeout and leaks cleanup=false.
                line = (f"{prefix} passed=false "
                        f"reason=cluster-up-failed cleanup=true")
                code, ok_leg = 1, False
                lines.append(line); exits[name] = code
                verdicts[name] = ok_leg; out(line)
                continue
            line, code, ok_leg = run_leg(
                name, argv, prefix, cfg, leg_env, runner,
                timeout=timeout)
            if name == "ebpf-load" and not ebpf_live:
                ok_leg = False  # dry-run never counts as live
            lines.append(line)
            exits[name] = code
            verdicts[name] = ok_leg
            out(line)

        # Unauthenticated registry must not outlive the run.
        registry_stopped = True
        if registry_running:
            registry_stopped = stop_registry(
                cfg, killer=registry_killer,
                pid_alive=registry_pid_alive)
            registry_running = False
            if not registry_stopped:
                verdicts["registry"] = False
        passed = all(verdicts.values())
        stamp = time.strftime("%Y%m%d-%H%M%S")
        results = cfg.state / "results" / \
            f"live-proof-{stamp}-{os.getpid()}.txt"
        body = "\n".join(lines) + "\n" + "".join(
            f"exit {name}={code}\n"
            for name, code in exits.items())
        results.write_text(body)
        os.chmod(results, 0o600)
        digest = hashlib.sha256(body.encode()).hexdigest()[:16]
        flags = " ".join(
            f"{label}={str(verdicts[key]).lower()}"
            for label, key in (
                ("registry", "registry"), ("image", "image"),
                ("cluster", "cluster"),
                ("guest_host", "guest-host"),
                ("postgres", "postgres-fork"),
                ("ebpf", "ebpf-load")))
        out(f"LIVE-PROOF-RESULT passed={str(passed).lower()} "
            f"{flags} registry_stopped="
            f"{str(registry_stopped).lower()} "
            f"results={results} sha256={digest}")
        return 0 if passed else 1
    finally:
        if registry_running:
            stop_registry(cfg, killer=registry_killer,
                          pid_alive=registry_pid_alive)
        lock.unlink(missing_ok=True)


def main(argv=None) -> int:
    try:
        cfg = config_from_env(argv=argv)
    except (ValueError, SystemExit) as error:
        if isinstance(error, SystemExit) and error.code == 0:
            raise
        # Token only: slugifying the raw message echoed
        # operator values (a token pasted into --registry
        # rode the short line into logs/results).
        token = classify_reason(error)
        if token == "failed":
            token = "config-invalid"
        print("LIVE-PROOF-RESULT passed=false "
              f"reason=config:{token}")
        return 2
    return run_all(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
