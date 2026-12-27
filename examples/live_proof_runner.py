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
(explicit env wins, then an env file, then cluster.toml plus
the operator key the installer minted into
``.virtax-state/api-key`` next to it) and only the *source* is
ever printed, never a value. The eBPF leg attaches live by
default on its disposable veth lane; a real operator interface
still needs explicit BRANCHBOX_EBPF_CONFIRM=1.

It, in order:

1. Resolves persistent state under
   ``~/.local/share/branchbox-live-proof`` (override
   ``BRANCHBOX_PROOF_STATE``). State under /tmp or /var/tmp is
   refused: tmp state is exactly what kept disappearing.
2. Ensures a persistent crane: ``$STATE/bin/crane`` wins; a crane
   found on PATH or in /tmp is copied there atomically first
   (migrating the old tmp download instead of depending on it),
   then verified with ``crane version``. If no crane exists
   anywhere (fresh nested guest: the tmp download died with the
   reboot and nothing replaced it), a pinned go-containerregistry
   release is bootstrapped into persistent state instead --
   exact version, sha256 verified against the pin below before
   anything is extracted, only the ``crane`` member taken, then
   ``crane version`` verified like a migrated copy. Opt out with
   ``BRANCHBOX_CRANE_BOOTSTRAP=0`` (fails closed naming the exact
   persistent path to place one by hand).
3. Ensures the proof registry is serving on the cluster-facing
   reference (default ``10.0.2.15:5000``, the nested-guest
   address; override ``BRANCHBOX_PROOF_REGISTRY``): binds
   ``0.0.0.0:<port>`` with ``crane registry serve --disk
   $STATE/registry-data`` so pushed tags survive reboot, waits
   for ``GET /v2/`` 200 on the exact reference, and leaves it
   running (pidfile in state) for the next run to reuse.
4. Builds/pushes/verifies the proof image via
   ``examples/push_proof_image.sh`` (manifest + blobs, fail
   closed) and only then touches cluster.toml.
5. Rewrites the two Branchbox service blocks in cluster.toml
   (``BRANCHBOX_CLUSTER_TOML``, default ./cluster.toml then
   ~/cluster.toml) to the exact image reference -- other blocks
   untouched, original backed up into state, result validated
   with tomllib before an atomic replace -- and converges the
   cluster with ``virtax-install up`` (binary resolved like
   crane, tmp copies migrated to persistent state).
6. Runs guest/host, Postgres fork and eBPF legs, capturing each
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
import json
import io
import platform
import tarfile
import os
import re
import shutil
import signal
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
DEFAULT_TAG = "8"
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
# Pinned virtax-install bootstrap, same pattern as crane. The
# proof cluster runs virtax 0.1.21 and must NOT be upgraded
# casually (0.1.22 raises cluster rules irreversibly), so the
# installer is pinned to the cluster's own release -- never
# "latest". Digests from the release SHA256SUMS at
# storage.googleapis.com/virtax-releases/releases/0.1.21/
# (verified 27 Dec 2026). A fresh nested guest has no
# virtax-install anywhere the runner looked, so the cluster
# leg died not-found before converging the services.
VIRTAX_INSTALL_VERSION = "0.1.21"
VIRTAX_INSTALL_SHA256 = {
    "x86_64": "dbb0571fd39cd406c2f942604082dab9ca03817319a75e8f544c7a84ae52b7fb",
    "aarch64": "d7a3a0f9ac9713f7ad82cf39721f4feacbf0c0022aa56e1e26dd897eb6af111b",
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


def _is_tmp(path: Path) -> bool:
    resolved = str(path.expanduser().resolve())
    return any(resolved == root or resolved.startswith(root + "/")
               for root in TMP_ROOTS)


def validate_config(cfg: Config) -> None:
    host = cfg.registry.rsplit(":", 1)[0].strip("[]").lower()
    if host in ("localhost", "::1", "0.0.0.0") or \
            host.startswith("127."):
        raise ValueError(
            "registry must be the cluster-facing reference, "
            "not loopback")
    if not re.fullmatch(r"[A-Za-z0-9._-]+(?::[0-9]{1,5})?",
                        cfg.registry):
        raise ValueError("registry must be host[:port]")
    if ":" in cfg.registry:
        port = int(cfg.registry.rsplit(":", 1)[1])
        if not 1 <= port <= 65535:
            raise ValueError("registry port out of range")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}",
                        cfg.tag) or cfg.tag == "latest":
        raise ValueError("tag must be explicit and not latest")
    if _is_tmp(cfg.state):
        raise ValueError(
            "state dir must be persistent, not under /tmp")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",
                        cfg.ebpf_interface):
        raise ValueError("ebpf interface must be a plain ifname")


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
            ("address-in-use", ("address already in use",)),
            ("permission-denied", ("permission denied",)),
            ("cluster-toml-not-found",
             ("cluster.toml not found",)),
            ("toml-invalid", ("toml", "expected", "invalid")),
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
    hosts = [control.get("listen"), control.get("at"),
             cluster.get("at"), cluster.get("listen")]
    ssh = cluster.get("ssh") or control.get("ssh")
    if isinstance(ssh, str) and "@" in ssh:
        hosts.append(ssh.rsplit("@", 1)[1])
    for host in hosts:
        if not isinstance(host, str):
            continue
        host = host.strip()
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


def discover_virtax_env(cfg: Config, env, cwd=None, home=None):
    """Fill missing VIRTAX_API / VIRTAX_API_KEY by discovery.

    Explicit env wins. Then an env file (BRANCHBOX_PROOF_ENV,
    ./.bug-hunt.env -- the bug-hunt convention -- ./.branchbox.env, ~/.branchbox.env, $STATE/env). Then cluster.toml for
    the address and ``.virtax-state/api-key`` next to it (the
    operator key virtax-install mints) for the key. Returns
    (env, sources) where sources labels each value's origin
    for the short line; values themselves are never printed,
    logged, or copied into state.
    """
    env = dict(env)
    cwd = Path.cwd() if cwd is None else Path(cwd)
    home = Path.home() if home is None else Path(home)
    sources = {
        "api": "env" if env.get("VIRTAX_API") else "missing",
        "key": "env" if env.get("VIRTAX_API_KEY") else "missing",
    }
    if sources["api"] != "missing" and sources["key"] != "missing":
        return env, sources
    env_files = []
    if env.get("BRANCHBOX_PROOF_ENV"):
        env_files.append(Path(env["BRANCHBOX_PROOF_ENV"])
                         .expanduser())
    env_files += [cwd / ".bug-hunt.env", cwd / ".branchbox.env",
                  home / ".branchbox.env", cfg.state / "env"]
    for env_file in env_files:
        if not env_file.is_file():
            continue
        found = _parse_env_file(env_file)
        for key, label in (("VIRTAX_API", "api"),
                           ("VIRTAX_API_KEY", "key")):
            if sources[label] == "missing" and found.get(key):
                env[key] = found[key]
                sources[label] = "env-file"
        if sources["api"] != "missing" and \
                sources["key"] != "missing":
            return env, sources
    toml_path = find_cluster_toml(cfg, cwd=cwd, home=home)
    if sources["api"] == "missing" and toml_path is not None:
        api = _api_from_cluster_toml(toml_path)
        if api:
            env["VIRTAX_API"] = api
            sources["api"] = "cluster-toml"
    if sources["key"] == "missing":
        key_paths = []
        if toml_path is not None:
            key_paths.append(toml_path.parent /
                             ".virtax-state" / "api-key")
        key_paths += [cwd / ".virtax-state" / "api-key",
                      home / ".virtax-state" / "api-key"]
        for key_path in key_paths:
            try:
                value = key_path.read_text(
                    errors="replace").strip().splitlines()
            except OSError:
                continue
            if value and value[0].strip() and not any(
                    ch.isspace() for ch in value[0].strip()):
                env["VIRTAX_API_KEY"] = value[0].strip()
                sources["key"] = "virtax-state"
                break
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
            return dest
    dest.unlink(missing_ok=True)
    raise RuntimeError(
        "virtax-install-bootstrap-failed: version-check")


def resolve_binary(name: str, cfg: Config, env=None,
                   which=shutil.which, runner=subprocess.run,
                   opener=None, machine=None, cwd=None,
                   home=None) -> Path:
    """Persistent binary or fail closed.

    Order: $STATE/bin/<name>, explicit env override, PATH,
    ./<name>, beside cluster.toml (where virtax-install is
    documented to live -- the runner never looked there and
    reported not-found with the binary one directory away),
    ~/<name>, /tmp/<name>. Anything found outside
    persistent state is copied in first, so a reboot (or a tmp
    cleanup) cannot take the runner's tools with it. The copy
    is verified by running `<name> version` when the tool has
    one (crane) -- a truncated tmp download must not become
    the persistent copy.
    """
    env = os.environ if env is None else env
    dest = cfg.state / "bin" / name
    if dest.is_file() and os.access(dest, os.X_OK):
        return dest
    override = env.get(f"BRANCHBOX_{name.upper().replace('-', '_')}_BIN")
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
        if candidate.is_file() and os.access(candidate, os.X_OK):
            installed = _install_persistent(candidate, dest)
            if name == "crane":
                check = runner([str(installed), "version"],
                               capture_output=True, text=True,
                               timeout=30)
                if check.returncode != 0:
                    installed.unlink(missing_ok=True)
                    raise RuntimeError(
                        "crane-broken: copy failed "
                        "`crane version`; place a working "
                        f"crane at {dest}")
            return installed
    if name == "crane" and \
            env.get("BRANCHBOX_CRANE_BOOTSTRAP") != "0":
        return bootstrap_crane(cfg, env, opener, runner, machine)
    if name == "virtax-install" and env.get(
            "BRANCHBOX_VIRTAX_INSTALL_BOOTSTRAP") != "0":
        return bootstrap_virtax_install(
            cfg, env, opener, runner, machine)
    raise RuntimeError(
        f"{name}-not-found: place it at {dest} (persistent, "
        "not /tmp) and re-run")


def registry_healthy(registry: str, opener=None,
                     timeout=2.0) -> bool:
    """Both /v2/ and the catalog must answer 200.

    /v2/ alone is just a listener: a wedged daemon (or some
    other HTTP service squatting the port) can answer it while
    every push hangs. The catalog walks the --disk storage,
    so it only answers when the registry can actually serve
    the proof image. Any failure = not healthy.
    """
    opener = opener or urllib.request.urlopen
    try:
        for path in ("/v2/", "/v2/_catalog?n=1"):
            with opener(f"http://{registry}{path}",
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


def _pid_is_registry(pid: int, cfg: Config) -> bool:
    if not _pid_alive(pid):
        return False
    try:
        cmdline = pathlib.Path(
            f"/proc/{pid}/cmdline").read_bytes() \
            .replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return True  # no /proc to check against; alive is enough
    return "registry" in cmdline and "serve" in cmdline and \
        str(cfg.state / "registry-data") in cmdline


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


def ensure_registry(cfg: Config, crane: Path, opener=None,
                    popen=subprocess.Popen, sleep=time.sleep,
                    wait_seconds=30.0, pid_checker=None,
                    killer=None, pid_alive=None) -> str:
    """Start (or reuse/restart) the persistent crane registry.

    Returns "reused", "started" or "restarted". A healthy
    registry this runner did not start (no pidfile, or pidfile
    process is not our crane --disk daemon) is refused: the
    old hand-started in-memory registry answered /v2/ exactly
    like a persistent one, right up until reboot ate every
    tag. The daemon is deliberately left running with its
    pidfile in state; the next run reuses it, and a reboot
    only costs a restart because binary and --disk data
    persist.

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

    if registry_healthy(cfg.registry, opener):
        pid = read_pid()
        if pid and pid_checker(pid, cfg):
            return "reused"
        raise RuntimeError(
            "external-registry: already serving on the "
            "reference but not the persistent crane --disk "
            "daemon; stop it and re-run")
    restarted = False
    pid = read_pid()
    if pid and pid_checker(pid, cfg):
        # Ours but silent. One failed probe could be a slow
        # catalog walk; only a confirmed-silent daemon dies.
        for _ in range(2):
            sleep(0.5)
            if registry_healthy(cfg.registry, opener):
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
    port = cfg.registry.rsplit(":", 1)[1] \
        if ":" in cfg.registry else "5000"
    for attempt in (1, 2):
        log = open(cfg.state / "logs" / "registry.log", "ab")
        os.chmod(cfg.state / "logs" / "registry.log", 0o600)
        try:
            proc = popen(
                [str(crane), "registry", "serve",
                 "--address", f"0.0.0.0:{port}",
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
            if registry_healthy(cfg.registry, opener):
                return "restarted" if restarted else "started"
            if proc.poll() is not None:
                break
            sleep(0.5)
        if proc.poll() is not None:
            # Name why the daemon died from its own log tail --
            # address-in-use (a stale registry on the port) and
            # permission-denied need different operator fixes
            # and a bare "failed" once hid both for a whole run.
            try:
                tail = (cfg.state / "logs" / "registry.log") \
                    .read_bytes()[-4096:].decode(
                        errors="replace").lower()
            except OSError:
                tail = ""
            kind = ("address-in-use"
                    if "address already in use" in tail else
                    "permission-denied"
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
    inline_re = re.compile(
        r"^\s*(guest_services|host_services)\s*=")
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
        elif name == "cluster" and kind == "table":
            for index in range(begin, end):
                if inline_re.match(lines[index]):
                    drop.add(index)
        prev_dropped = len(drop) > before
    return drop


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
    inline_re = re.compile(
        r"^\s*(guest_services|host_services)\s*=\s*(.+?)\s*(?:#.*)?$")
    managed = {"guest_services": "branchbox-echo",
               "host_services": "branchbox-whois"}
    blocks = []
    for kind, name, begin, end in _sections(lines):
        if name != "cluster" or kind != "table":
            continue
        for line in lines[begin:end]:
            found = inline_re.match(line)
            if not found:
                continue
            key, raw = found.group(1), found.group(2)
            try:
                entries = tomllib.loads(f"x = {raw}")["x"]
            except Exception:
                continue  # multiline/damaged: render() classifies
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


def render_cluster_toml(original: str, image: str) -> str:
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
at = "10.64.0.10"
image = {json.dumps(image)}
command = ["/branchbox-service", "host"]
"""
    parsed = tomllib.loads(rendered)
    cluster = parsed.get("cluster", {})
    for key, service in (("guest_services", "branchbox-echo"),
                         ("host_services", "branchbox-whois")):
        entries = [entry for entry in cluster.get(key, [])
                   if isinstance(entry, dict)
                   and entry.get("name") == service]
        if len(entries) != 1 or entries[0].get("image") != image:
            raise RuntimeError(
                f"cluster.toml render lost {service}; refusing")
    return rendered


def apply_cluster_toml(cfg: Config, cwd=None, home=None) -> Path:
    path = find_cluster_toml(cfg, cwd=cwd, home=home)
    if path is None:
        raise RuntimeError(
            "cluster-toml-not-found: set "
            "BRANCHBOX_CLUSTER_TOML")
    original = path.read_text()
    try:
        rendered = render_cluster_toml(original, cfg.image)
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
            backup.read_text(), cfg.image)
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
        ok = code == 0 and "manifest=ok" in line
    elif prefix == "CLUSTER-RESULT":
        ok = code == 0
        reason = "" if ok else \
            f" reason={classify_cluster_up(output)}"
        line = (f"CLUSTER-RESULT up={'ok' if ok else 'failed'} "
                f"exit={code}{reason}")
    else:
        ok = code == 0 and " passed=true" in line \
            and "dry_run=true" not in line
    return line, code, ok


def run_all(cfg: Config, env=None, runner=subprocess.run,
            opener=None, popen=subprocess.Popen,
            which=shutil.which, out=print, cwd=None,
            home=None) -> int:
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
    try:
        # --- persistent registry -------------------------------
        try:
            crane = resolve_binary("crane", cfg, env, which, runner)
            state = ensure_registry(cfg, crane, opener, popen)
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
        push_env["PROOF_PUSH_LOG"] = str(
            cfg.state / "logs" / "proof-image-push.log")
        # The registry is plain HTTP; docker/buildx would
        # speak HTTPS to it and die. Hand the push script
        # the persistent crane so it can `crane push
        # --insecure` the OCI layout instead.
        if verdicts.get("registry") and crane is not None:
            push_env["PROOF_CRANE"] = str(crane)
        line, code, ok = run_leg(
            "proof-image",
            ["sh", str(ROOT / "examples" / "push_proof_image.sh"),
             cfg.image],
            "PROOF-IMAGE-RESULT", cfg, push_env, runner)
        lines.append(line)
        exits["proof-image"] = code
        verdicts["image"] = ok
        out(line)

        # --- cluster converge ----------------------------------
        if ok:
            try:
                toml_path = apply_cluster_toml(cfg, cwd=cwd, home=home)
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
                    # machine-create error on first up must
                    # not wedge the whole run.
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
                 f"key={api_sources['key']}")
        lines.append(line)
        exits["cluster-up"] = code
        verdicts["cluster"] = ok_up
        out(line)

        # --- live legs (independent; all attempted) ------------
        leg_env = dict(env)
        leg_env.pop("PROOF_REGISTRY_PASSWORD", None)
        leg_env["BRANCHBOX_PROOF_IMAGE"] = cfg.image
        leg_env["BRANCHBOX_PROOF_QUIET"] = "1"
        leg_env["BRANCHBOX_PG_QUIET"] = "1"
        # Postgres overall deadline must land before the
        # runner's 900s leg kill, or cleanup eats the margin
        # and the leg dies with no short line at all.
        leg_env.setdefault("BRANCHBOX_PG_TIMEOUT", "780")
        leg_env["BRANCHBOX_EBPF_QUIET"] = "1"
        legs = [
            ("guest-host",
             [sys.executable,
              str(ROOT / "examples" / "guest_host_live_slot.py"),
              "client"],
             "BRANCHBOX-PROOF-RESULT", 600),
            ("postgres-fork",
             [sys.executable,
              str(ROOT / "examples" / "postgres_fork_live.py")],
             "POSTGRES-FORK-RESULT", 900),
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
            line, code, ok_leg = run_leg(
                name, argv, prefix, cfg, leg_env, runner,
                timeout=timeout)
            if name == "ebpf-load" and not ebpf_live:
                ok_leg = False  # dry-run never counts as live
            lines.append(line)
            exits[name] = code
            verdicts[name] = ok_leg
            out(line)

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
            f"{flags} results={results} sha256={digest}")
        return 0 if passed else 1
    finally:
        lock.unlink(missing_ok=True)


def main(argv=None) -> int:
    try:
        cfg = config_from_env(argv=argv)
    except (ValueError, SystemExit) as error:
        if isinstance(error, SystemExit) and error.code == 0:
            raise
        print("LIVE-PROOF-RESULT passed=false reason=config:"
              + re.sub(r"[^a-z0-9:._-]+", "-",
                       str(error).lower())[:80])
        return 2
    return run_all(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
