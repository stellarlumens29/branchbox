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

    VIRTAX_API=<cluster> VIRTAX_API_KEY=<key> \
      BRANCHBOX_EBPF_CONFIRM=1 \
      python3 examples/live_proof_runner.py

It, in order:

1. Resolves persistent state under
   ``~/.local/share/branchbox-live-proof`` (override
   ``BRANCHBOX_PROOF_STATE``). State under /tmp or /var/tmp is
   refused: tmp state is exactly what kept disappearing.
2. Ensures a persistent crane: ``$STATE/bin/crane`` wins; a crane
   found on PATH or in /tmp is copied there atomically first
   (migrating the old tmp download instead of depending on it),
   then verified with ``crane version``. No binary is downloaded
   -- an unverified download would be a worse failure mode; if
   no crane exists anywhere the run fails closed naming the
   exact persistent path to place one.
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
   its short result line. eBPF attaches live only with
   ``BRANCHBOX_EBPF_CONFIRM=1`` (default-deny on a real
   interface is an operator decision); without it the leg runs
   ``--dry-run``, is labelled, and does NOT count as passed.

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
import os
import re
import shutil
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
    ebpf_confirm: bool = False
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
    args = parser.parse_args(argv)
    home = Path(env.get("HOME") or Path.home())
    state = Path(args.state or env.get("BRANCHBOX_PROOF_STATE")
                 or home / ".local/share/branchbox-live-proof")
    cluster = args.cluster_toml or env.get("BRANCHBOX_CLUSTER_TOML")
    cfg = Config(
        registry=args.registry or env.get(
            "BRANCHBOX_PROOF_REGISTRY") or DEFAULT_REGISTRY,
        tag=args.tag or env.get("BRANCHBOX_PROOF_TAG")
        or DEFAULT_TAG,
        state=state.expanduser(),
        cluster_toml=Path(cluster).expanduser() if cluster else None,
        ebpf_confirm=bool(args.confirm_ebpf or
                          env.get("BRANCHBOX_EBPF_CONFIRM") == "1"),
        ebpf_interface=env.get("BRANCHBOX_EBPF_INTERFACE")
        or "bbveth0",
        ebpf_veth=not env.get("BRANCHBOX_EBPF_INTERFACE"),
        ebpf_allow=env.get("BRANCHBOX_EBPF_ALLOW") or "",
        ebpf_probe_allow=env.get("BRANCHBOX_EBPF_PROBE_ALLOW")
        or "",
        ebpf_probe_deny=env.get("BRANCHBOX_EBPF_PROBE_DENY")
        or "",
    )
    validate_config(cfg)
    return cfg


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


def resolve_binary(name: str, cfg: Config, env=None,
                   which=shutil.which, runner=subprocess.run) -> Path:
    """Persistent binary or fail closed.

    Order: $STATE/bin/<name>, explicit env override, PATH,
    ./<name>, ~/<name>, /tmp/<name>. Anything found outside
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
    candidates += [Path.home() / name, Path("/tmp") / name]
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
                        "crane copy failed `crane version`; "
                        f"place a working crane at {dest}")
            return installed
    raise RuntimeError(
        f"{name} not found; place it at {dest} (persistent, "
        "not /tmp) and re-run")


def registry_healthy(registry: str, opener=None,
                     timeout=2.0) -> bool:
    opener = opener or urllib.request.urlopen
    try:
        with opener(f"http://{registry}/v2/",
                    timeout=timeout) as response:
            return getattr(response, "status", 200) == 200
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


def ensure_registry(cfg: Config, crane: Path, opener=None,
                    popen=subprocess.Popen, sleep=time.sleep,
                    wait_seconds=30.0, pid_checker=None) -> str:
    """Start (or reuse) the persistent crane registry.

    Returns "reused" or "started". A healthy registry this
    runner did not start (no pidfile, or pidfile process is
    not our crane --disk daemon) is refused: the old
    hand-started in-memory registry answered /v2/ exactly like
    a persistent one, right up until reboot ate every tag.
    The daemon is deliberately left running with its pidfile
    in state; the next run reuses it, and a reboot only costs
    a restart because binary and --disk data persist.
    """
    pid_checker = pid_checker or _pid_is_registry
    pidfile = cfg.state / "registry.pid"
    if registry_healthy(cfg.registry, opener):
        try:
            pid = int(pidfile.read_text().strip())
        except (OSError, ValueError):
            pid = 0
        if pid and pid_checker(pid, cfg):
            return "reused"
        raise RuntimeError(
            "external registry already serving on the reference "
            "but not the persistent crane --disk daemon; stop "
            "it and re-run")
    port = cfg.registry.rsplit(":", 1)[1] \
        if ":" in cfg.registry else "5000"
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
            return "started"
        if proc.poll() is not None:
            break
        sleep(0.5)
    raise RuntimeError(
        "registry did not answer /v2/ on the cluster-facing "
        f"reference; see {cfg.state}/logs/registry.log")


_SERVICE_BLOCKS = (
    ("cluster.guest_services", "branchbox-echo"),
    ("cluster.host_services", "branchbox-whois"),
)


def render_cluster_toml(original: str, image: str) -> str:
    """Replace the two Branchbox service blocks, keep the rest.

    Text-level block surgery (comments and unrelated blocks are
    preserved byte-for-byte), then tomllib validation of both
    the input and the result. A malformed input raises and the
    caller leaves the file untouched -- the hand-edit that lost
    an opening quote must fail here, not at cluster-up time.
    """
    if tomllib is None:
        raise RuntimeError(
            "tomllib unavailable; use Python >= 3.11 for the "
            "runner so cluster.toml edits are validated")
    tomllib.loads(original)
    lines = original.splitlines(keepends=True)
    header_re = re.compile(r"^\s*(\[\[?)([^\]]+)\]\]?\s*(?:#.*)?$")
    name_re = re.compile(
        r"^\s*name\s*=\s*[\"']([^\"']+)[\"']\s*(?:#.*)?$")
    sections = []  # (header_kind, header_name, start, end)
    start, kind, name = 0, "", ""
    for index, line in enumerate(lines):
        match = header_re.match(line)
        if match:
            sections.append((kind, name, start, index))
            kind = "array" if match.group(1) == "[[" else "table"
            name, start = match.group(2).strip(), index
    sections.append((kind, name, start, len(lines)))
    drop = set()
    for kind, name, begin, end in sections:
        if kind != "array" or name not in (
                "cluster.guest_services",
                "cluster.host_services"):
            continue
        for line in lines[begin:end]:
            found = name_re.match(line)
            if found and (name, found.group(1)) in _SERVICE_BLOCKS:
                drop.update(range(begin, end))
    kept = "".join(line for index, line in enumerate(lines)
                   if index not in drop).rstrip("\n")
    rendered = kept + f"""

# Branchbox live proof services (managed by
# examples/live_proof_runner.py; image must match the verified
# proof image reference byte-for-byte).
[[cluster.guest_services]]
name = "branchbox-echo"
image = "{image}"
command = ["/branchbox-service", "guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]

[[cluster.host_services]]
name = "branchbox-whois"
at = "10.64.0.10"
image = "{image}"
command = ["/branchbox-service", "host"]
"""
    parsed = tomllib.loads(rendered)
    cluster = parsed.get("cluster", {})
    for key, service in (("guest_services", "branchbox-echo"),
                         ("host_services", "branchbox-whois")):
        entries = [entry for entry in cluster.get(key, [])
                   if entry.get("name") == service]
        if len(entries) != 1 or entries[0].get("image") != image:
            raise RuntimeError(
                f"cluster.toml render lost {service}; refusing")
    return rendered


def apply_cluster_toml(cfg: Config) -> Path:
    path = cfg.cluster_toml
    if path is None:
        for candidate in (Path.cwd() / "cluster.toml",
                          Path.home() / "cluster.toml"):
            if candidate.is_file():
                path = candidate
                break
    if path is None or not path.is_file():
        raise RuntimeError(
            "cluster.toml not found; set BRANCHBOX_CLUSTER_TOML")
    original = path.read_text()
    rendered = render_cluster_toml(original, cfg.image)
    if rendered != original:
        backup = cfg.state / "cluster.toml.bak"
        backup.write_text(original)
        os.chmod(backup, 0o600)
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
        output = ((error.stdout or b"").decode(errors="replace")
                  if isinstance(error.stdout, bytes)
                  else (error.stdout or ""))
        code = 124
    except OSError as error:
        output, code = f"{type(error).__name__}: {error}", 127
    log_path.write_text(output)
    os.chmod(log_path, 0o600)
    line = short_line(output, prefix, name)
    if prefix == "PROOF-IMAGE-RESULT":
        ok = code == 0 and "manifest=ok" in line
    elif prefix == "CLUSTER-RESULT":
        ok = code == 0
        line = (f"CLUSTER-RESULT up={'ok' if ok else 'failed'} "
                f"exit={code}")
    else:
        ok = code == 0 and " passed=true" in line \
            and "dry_run=true" not in line
    return line, code, ok


def run_all(cfg: Config, env=None, runner=subprocess.run,
            opener=None, popen=subprocess.Popen,
            which=shutil.which, out=print) -> int:
    env = dict(os.environ if env is None else env)
    ensure_state(cfg)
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
                    f"ref={cfg.registry} reason=registry:"
                    + re.sub(r"[^a-z0-9:._-]+", "-",
                             str(error).lower())[:80])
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
                toml_path = apply_cluster_toml(cfg)
                install = resolve_binary(
                    "virtax-install", cfg, env, which, runner)
                line, code, ok_up = run_leg(
                    "cluster-up",
                    [str(install), "up", str(toml_path)],
                    "CLUSTER-RESULT", cfg, env, runner,
                    cwd=str(toml_path.parent))
            except Exception as error:  # noqa: BLE001
                line = ("CLUSTER-RESULT up=failed exit=1 "
                        "reason=cluster:"
                        + re.sub(r"[^a-z0-9:._-]+", "-",
                                 str(error).lower())[:80])
                code, ok_up = 1, False
        else:
            line = ("CLUSTER-RESULT up=skipped exit=1 "
                    "reason=cluster:image-unverified")
            code, ok_up = 1, False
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
        if cfg.ebpf_confirm:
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
        legs.append(("ebpf-load", ebpf_argv,
                     "EBPF-LOAD-RESULT", 300))
        for name, argv, prefix, timeout in legs:
            line, code, ok_leg = run_leg(
                name, argv, prefix, cfg, leg_env, runner,
                timeout=timeout)
            if name == "ebpf-load" and not cfg.ebpf_confirm:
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
