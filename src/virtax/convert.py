"""Python options -> wire dicts, mirroring TS internal/convert + machines.

Security defaults diverge from a naive TS mirror where the wire default
is fail-open: a net device with no egress stated is egress=False (the
cluster default lets everything out), an allow rule list is closed with
deny catch-alls (virtax egress is default-allow: traffic no rule
matches leaves), and ingress allow-lists must name explicit CIDR
blocks (an absent/empty ``from`` is everyone on the wire).
"""
from __future__ import annotations

import ipaddress
import math
import re
from typing import Any

from .ids import ref


# -- shared strict validators -------------------------------------------------
# One rule everywhere: a value the caller did not quite say is refused,
# never coerced into a different one. bool("false") is True, list("prod")
# is ['p','r','o','d'], int(80.9) is 80 -- each silently rewrites intent
# on a wire that can publish ports, widen egress or delete recursively.

def strict_bool(value, what):
    if not isinstance(value, bool):
        raise ValueError(f"{what} must be True or False, not {value!r}")
    return value

def opt_bool(value, what):
    return None if value is None else strict_bool(value, what)

def _short(value) -> str:
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def bounded_str(value, what, *, max_len=256, allow_empty=False,
                allow_newlines=False):
    # Command argv legitimately carries multi-line scripts
    # (python3 -c <probe>); newline/tab are not injection
    # there, they are the program. Other control chars and
    # surrogates stay refused everywhere.
    allowed = "\n\t" if allow_newlines else ""
    if not isinstance(value, str) or len(value) > max_len \
            or (not allow_empty and not value) \
            or any((ord(c) < 32 and c not in allowed)
                   or ord(c) == 127
                   or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError(f"bad {what}: {_short(value)}")
    return value

def str_list(value, what, *, max_items=1024, max_len=512,
             allow_empty=True, allow_newlines=False):
    """List/tuple of strings; a bare string is refused, never shredded
    into characters, and generators are bounded during iteration."""
    if isinstance(value, (str, bytes)) or value is None \
            or not hasattr(value, "__iter__"):
        raise ValueError(f"{what} must be a list of strings")
    out = []
    for item in value:
        if len(out) >= max_items:
            raise ValueError(f"too many {what} (max {max_items})")
        out.append(bounded_str(item, what, max_len=max_len,
                               allow_newlines=allow_newlines))
    if not out and not allow_empty:
        raise ValueError(f"{what} must not be empty")
    return out

def opt_str_list(value, what, **kw):
    return None if value is None else str_list(value, what, **kw)

_HOST_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z")

def hostname(value, what="hostname", *, allow_wildcard=False):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError(f"bad {what}: {value!r}")
    host = value[:-1] if value.endswith(".") else value
    if allow_wildcard and host.startswith("*."):
        host = host[2:]
    labels = host.split(".")
    if not host or not all(_HOST_LABEL.match(x) for x in labels) \
            or all(x.isdigit() for x in labels):
        raise ValueError(f"bad {what}: {value!r}")
    return value

def ip_address_str(value, what="address"):
    if not isinstance(value, str) or "%" in value:
        raise ValueError(f"bad {what}: {value!r}")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError(f"bad {what}: {value!r}") from None

def wait_params(timeout, poll_interval):
    """(deadline-offset, poll) validated: a negative/NaN timeout or a
    zero/negative poll interval must not busy-loop the control API."""
    if timeout is not None and (isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout != timeout or timeout in (float("inf"), float("-inf"))
            or not 0 <= timeout <= 7 * 86400):
        raise ValueError("timeout must be a finite number in 0..604800 or None")
    if isinstance(poll_interval, bool) \
            or not isinstance(poll_interval, (int, float)) \
            or poll_interval != poll_interval \
            or poll_interval in (float("inf"), float("-inf")) \
            or not 0.01 <= poll_interval <= 3600:
        raise ValueError("poll_interval must be a finite number in 0.01..3600")
    return timeout, float(poll_interval)


def _described_in(name, labels, tags):
    out: dict[str, Any] = {}
    if name is not None:
        out["name"] = bounded_str(name, "name")
    if labels is not None:
        if not isinstance(labels, dict) or len(labels) > 128:
            raise ValueError("labels must be a dict of at most 128 entries")
        out["labels"] = {bounded_str(k, "label name", max_len=128):
                         bounded_str(v, "label value", max_len=512,
                                     allow_empty=True)
                         for k, v in labels.items()}
    if tags is not None:
        out["tags"] = str_list(tags, "tags", max_items=128, max_len=128)
    return out


def describing(name=None, labels=None, tags=None) -> dict:
    inner = _described_in(name, labels, tags)
    out: dict[str, Any] = {}
    if "name" in inner:
        out["name"] = inner["name"]
    if "labels" in inner:
        out["labels"] = {"labels": inner["labels"]}
    if "tags" in inner:
        out["tags"] = {"tags": inner["tags"]}
    return {"described": out}


def matching(name=None, labels=None, tags=None) -> dict:
    return {"matching": _described_in(name, labels, tags)}


def enum_value(value: str, prefix: str) -> str:
    """Canonical wire enum; anything that is not a plain word is
    refused -- an unknown/garbled enum may decode as the proto
    default on the server, which must never be guessed at."""
    if not isinstance(value, str):
        raise ValueError(f"bad {prefix}: {value!r}")
    v = value.strip().upper().replace("-", "_")
    head = prefix.upper() + "_"
    if v.startswith(head):
        v = v[len(head):]
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", v):
        raise ValueError(f"bad {prefix}: {value!r}")
    return f"{head}{v}"


def _egress_word(value, prefix, allowed):
    # Canonicalise case/prefix like Branchbox, but reject anything else:
    # an unknown enum on the wire may decode as the proto default, which
    # must never be guessed at for a firewall rule.
    if not isinstance(value, str):
        raise ValueError(f"bad egress {prefix}: {value!r}")
    v = value.strip().lower().replace("-", "_")
    if v.startswith(prefix + "_"):
        v = v[len(prefix) + 1:]
    if v not in allowed:
        raise ValueError(f"bad egress {prefix}: {value!r}")
    return v


_MAX_EGRESS_RULES = 1024
_MAX_ADDRESS_BLOCKS = 1024
_DENY_CATCHALLS = (ipaddress.ip_network("0.0.0.0/0"),
                   ipaddress.ip_network("::/0"))


def _cidr(value, what="egress rule"):
    """One CIDR block, validated and canonicalised.

    Host bits are REJECTED (10.0.0.1/8 raises: silently widening to
    10.0.0.0/8 is exactly the allowlist footgun SECURITY.md bans) and
    a bare address becomes a host route, so the wire carries exactly the range
    that was validated -- never a string the server might parse wider
    (hostname, netmask spelling, scoped IPv6 whose scope ipaddress
    would silently drop)."""
    if not isinstance(value, str) or not value \
            or value != value.strip() or "%" in value:
        raise ValueError(f"{what} is not a CIDR range: {value!r}")
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"{what} is not a CIDR range: {value!r}") from exc


def _ports_cover_all(intervals) -> bool:
    covered_to = 0
    for lo, hi in sorted(intervals):
        if lo > covered_to + 1:
            return False
        covered_to = max(covered_to, hi)
    return covered_to >= 65535


def egress_in(egress) -> dict:
    """True/False = everything/nothing; a list of Rule dicts = allow/deny.

    Rules must name action, to, and a non-empty ports list explicitly;
    defaults here would silently widen a firewall rule. ``to`` is
    validated as a CIDR and canonicalised. Because virtax egress is
    default-allow (traffic no rule matches leaves), a list carrying
    allow rules is closed with deny catch-alls for both families
    (all ports, both protocols) appended after the last allow unless
    such catch-alls already follow it -- an allow list must never ride
    on the fail-open wire default. Deny-only lists stay as written
    (explicit open-minus-a-range); everything-out is egress=True.
    """
    if isinstance(egress, bool):
        return {"everything": egress}
    if isinstance(egress, (str, bytes)) or not hasattr(egress, "__iter__"):
        raise ValueError(f"bad egress: {egress!r}")
    rules = []
    parsed = []  # (action, network, protocol|None, [(lo, hi), ...])
    for rule in egress:
        if len(rules) >= _MAX_EGRESS_RULES:
            raise ValueError(
                f"too many egress rules (max {_MAX_EGRESS_RULES})")
        if not isinstance(rule, dict) or set(rule) - {"action", "to", "ports", "protocol"}:
            raise ValueError(f"bad egress rule: {rule!r}")
        if "action" not in rule or "to" not in rule:
            raise ValueError(f"egress rule needs action and to: {rule!r}")
        raw_ports = rule.get("ports")
        if isinstance(raw_ports, int) and not isinstance(raw_ports, bool):
            raw_ports = [raw_ports]
        if isinstance(raw_ports, (str, bytes, dict)) \
                or not hasattr(raw_ports, "__iter__"):
            raise ValueError(f"egress rule needs explicit ports: {rule!r}")
        bounded_ports = []
        for port in raw_ports:
            if len(bounded_ports) >= _MAX_EGRESS_RULES:
                raise ValueError(
                    f"too many egress port ranges (max {_MAX_EGRESS_RULES})")
            bounded_ports.append(port)
        raw_ports = bounded_ports
        if not raw_ports:
            raise ValueError(f"egress rule needs explicit ports: {rule!r}")
        ports = []
        intervals = []
        for p in raw_ports:
            if isinstance(p, dict):
                if set(p) - {"from", "to"} or not p:
                    raise ValueError(f"bad egress port range: {p!r}")
                lo, hi = p.get("from", p.get("to")), p.get("to", p.get("from"))
            elif isinstance(p, (tuple, list)):
                if len(p) != 2:
                    raise ValueError(f"bad egress port range: {p!r}")
                lo, hi = p
            else:
                lo = hi = p
            if isinstance(lo, bool) or isinstance(hi, bool) \
                    or not isinstance(lo, int) or not isinstance(hi, int) \
                    or not 1 <= lo <= hi <= 65535:
                raise ValueError(f"bad egress port range: {p!r}")
            intervals.append((lo, hi))
            ports.append({"ports": {"from": lo, "to": hi}} if lo != hi
                         else {"port": lo})
        action = _egress_word(rule["action"], "action", ("allow", "deny"))
        network = _cidr(rule["to"])
        protocol = None
        wire = {"action": enum_value(action, "action"),
                "to": str(network), "ports": ports}
        if rule.get("protocol") is not None:
            protocol = _egress_word(
                rule["protocol"], "protocol", ("tcp", "udp"))
            wire["protocol"] = enum_value(protocol, "protocol")
        rules.append(wire)
        parsed.append((action, network, protocol, intervals))
    if not rules:
        raise ValueError("empty egress rule list; use False for nothing out")
    # An allow union covering every address of a family (0.0.0.0/0, or
    # split 0.0.0.0/1 + 128.0.0.0/1 across ports/protocols) is open
    # egress in a costume: the deny catch-alls appended below would be
    # unreachable behind it. Everything out is egress=True, said out
    # loud -- same rule Branchbox.normalize_egress enforces, so the
    # raw SDK lane cannot bypass the preset lane.
    allows = [network for action, network, _p, _i in parsed
              if action == "allow"]
    for family in (4, 6):
        fam = [n for n in allows if n.version == family]
        if fam and any(n.prefixlen == 0
                       for n in ipaddress.collapse_addresses(fam)):
            raise ValueError(
                "egress allow rules together cover every address; "
                "use egress=True if you really mean everything out")
    # IPv6 spaces embedding the whole IPv4 space (v4-mapped, NAT64
    # well-known + local-use): a broad allow there is open v4 egress
    # on stacks that translate them. A specific embedded host route
    # (prefix at/near the embedded-address width) stays legal.
    for space, min_prefix in (
            (ipaddress.ip_network("::ffff:0:0/96"), 121),
            (ipaddress.ip_network("64:ff9b::/96"), 121),
            (ipaddress.ip_network("64:ff9b:1::/48"), 73)):
        for network in allows:
            if network.version == 6 and network.prefixlen < min_prefix \
                    and network.overlaps(space):
                raise ValueError(
                    "egress allow rule covers IPv4-embedded space "
                    "(::ffff:0:0/96, 64:ff9b::/96 or 64:ff9b:1::/48); "
                    "name the IPv4 range directly")
        pieces = [n for n in allows
                  if n.version == 6 and n.subnet_of(space)]
        if pieces and any(n == space
                          for n in ipaddress.collapse_addresses(pieces)):
            raise ValueError(
                "egress allow rules together cover IPv4-embedded "
                "space; name the IPv4 range directly")
    if any(action == "allow" for action, *_ in parsed):
        last_allow = max(i for i, (action, *_) in enumerate(parsed)
                         if action == "allow")
        for catchall in _DENY_CATCHALLS:
            closed = any(
                action == "deny" and network == catchall
                and protocol is None and _ports_cover_all(intervals)
                for action, network, protocol, intervals
                in parsed[last_allow + 1:])
            if not closed:
                rules.append({
                    "action": enum_value("deny", "action"),
                    "to": str(catchall),
                    "ports": [{"ports": {"from": 1, "to": 65535}}]})
    return {"rules": {"rules": rules}}


def device_in(device: dict) -> dict:
    if not isinstance(device, dict):
        raise ValueError(f"bad device: {device!r}")
    kind = device.get("kind")
    if kind == "block":
        if set(device) - {"kind", "name", "disk", "mount_at"}:
            raise ValueError(f"unknown block device keys: {sorted(set(device) - {'kind', 'name', 'disk', 'mount_at'})}")
        block = {"name": bounded_str(device.get("name"), "device name", max_len=128),
                 "disk": ref(device.get("disk"))}
        if device.get("mount_at") is not None:
            mount = bounded_str(device["mount_at"], "mount_at", max_len=4096)
            if not mount.startswith("/") or "\x00" in mount:
                raise ValueError(f"mount_at must be an absolute path: {mount!r}")
            block["mount_at"] = mount
        return {"block": block}
    if kind != "net":
        # An unknown kind used to fall through to the net branch: a
        # typo'd "blockk" silently became a network device.
        raise ValueError(f"bad device kind: {kind!r} (want 'block' or 'net')")
    if set(device) - {"kind", "name", "network", "ip", "egress", "names"}:
        raise ValueError(f"unknown net device keys: {sorted(set(device) - {'kind', 'name', 'network', 'ip', 'egress', 'names'})}")
    net: dict[str, Any] = {
        "name": bounded_str(device.get("name"), "device name", max_len=128),
        "network": ref(device.get("network"))}
    if device.get("ip") is not None:
        net["address"] = ip_address_str(device["ip"], "device ip")
    # No egress stated = nothing out. Omitting the field is the wire's
    # everything-out default, so an unstated egress must be restated
    # as False here, never left to fail open (fork/add-net included).
    egress = device.get("egress")
    net["egress"] = egress_in(False if egress is None else egress)
    if device.get("names") is not None:
        net["names"] = [hostname(n, "net name") for n in
                        str_list(device["names"], "net names",
                                 max_items=128, max_len=253)]
    return {"net": net}


def block_device(disk, name: str = "data", mount_at: str | None = None) -> dict:
    return {"kind": "block", "name": name, "disk": ref(disk), "mount_at": mount_at}


def net_device(network, name: str = "main", ip: str | None = None,
               egress=False, names=None) -> dict:
    """Net device dict; egress defaults to False (nothing out) and an
    explicit egress=None is also closed by device_in -- everything out
    must be stated as egress=True."""
    return {"kind": "net", "name": name, "network": ref(network),
            "ip": ip, "egress": egress, "names": names}


def _named(device: dict, index: int, devices: list[dict]) -> dict:
    if not isinstance(device, dict):
        raise ValueError(f"bad device: {_short(device)}")
    device = dict(device)
    if not device.get("name"):
        device["name"] = f"{device['kind']}{index}"
    return device


def _size_int(value, what, lo, hi):
    if isinstance(value, bool) or not isinstance(value, int) \
            or not lo <= value <= hi:
        raise ValueError(f"{what} must be an int in {lo}..{hi}, not {value!r}")
    return value


def create_machine_request(*, from_, name=None, labels=None, tags=None,
                           devices=None, on=None, cpus=None, memory=None,
                           most=None, command=None, args=None, workdir=None,
                           user=None, when_it_ends=None, stop_signal=None,
                           env=None, architecture=None, services=None) -> dict:
    from .errors import fail
    if devices is None:
        devices = []
    if isinstance(devices, (str, bytes, dict)) \
            or not hasattr(devices, "__iter__"):
        raise ValueError("devices must be a list of device dicts")
    bounded_devices = []
    for device in devices:
        if len(bounded_devices) >= 64:
            raise ValueError("too many devices (max 64)")
        bounded_devices.append(device)
    wire_devices = [device_in(_named(d, i, bounded_devices))
                    for i, d in enumerate(bounded_devices)]
    device_names = [next(iter(d.values()))["name"] for d in wire_devices]
    if len(set(device_names)) != len(device_names):
        # Two devices answering to one name makes set_egress /
        # remove_device ambiguous -- which net gets widened?
        raise ValueError(f"duplicate device names: {device_names}")
    request: dict[str, Any] = {
        **describing(name, labels, tags),
        "devices": wire_devices,
    }
    if on is not None:
        request["on"] = bounded_str(on, "on (node name)")
    if getattr(from_, "is_resume", False):
        # Every inapplicable option is refused, never silently
        # dropped: a caller who set workdir/env/args on a resume
        # must learn it does not apply, not discover it later.
        for field_name, value in (
                ("cpus", cpus), ("memory", memory), ("most", most),
                ("command", command), ("args", args),
                ("workdir", workdir), ("user", user),
                ("when_it_ends", when_it_ends),
                ("stop_signal", stop_signal), ("env", env),
                ("architecture", architecture),
                ("services", services)):
            if value is not None:
                raise fail("invalid", "not-from-a-point",
                           f"a machine from a point takes no {field_name}")
        request["start"] = {"point": {"point": ref(from_.point),
                                      "disk": ref(from_.disk)}}
        return request
    kind = getattr(from_, "kind", None)
    if kind not in ("oci", "efi"):
        raise ValueError(
            f"from_ must be an Image (kind oci/efi), not {from_!r}")
    # cpus=0/memory=0 used to become 1/1GiB via `or`: a size nobody
    # asked for. Defaults apply only when unstated (None).
    size: dict[str, Any] = {
        "cpus": 1 if cpus is None else _size_int(cpus, "cpus", 1, 1024),
        "memory": 1024 ** 3 if memory is None
        else _size_int(memory, "memory", 1, 16 * 1024 ** 4)}
    if most is not None:
        if not isinstance(most, dict) or set(most) != {"cpus", "memory"}:
            raise ValueError("most must be exactly {'cpus': n, 'memory': bytes}")
        size["most"] = {
            "cpus": _size_int(most["cpus"], "most.cpus", 1, 1024),
            "memory": _size_int(most["memory"], "most.memory",
                                1, 16 * 1024 ** 4)}
        if size["most"]["cpus"] < size["cpus"] \
                or size["most"]["memory"] < size["memory"]:
            raise ValueError("most must be >= the requested size")
    if kind == "efi":
        for field_name, value in (
                ("command", command), ("args", args),
                ("workdir", workdir), ("user", user),
                ("when_it_ends", when_it_ends),
                ("stop_signal", stop_signal), ("env", env),
                ("services", services)):
            if value is not None:
                raise fail("invalid", "not-an-oci-machine",
                           f"an efi machine takes no {field_name}")
        efi: dict[str, Any] = {"disk": ref(from_.disk), "size": size}
        if architecture is not None:
            efi["architecture"] = enum_value(architecture, "architecture")
        request["start"] = {"efi": efi}
    else:
        if architecture is not None:
            raise fail("invalid", "not-an-efi-machine",
                       "architecture applies to efi machines only")
        run: dict[str, Any] = {}
        if command is not None:
            run["command"] = str_list(command, "command", max_items=1024,
                                      max_len=131072, allow_empty=False)
        if args is not None:
            run["args"] = str_list(args, "args", max_items=1024,
                                   max_len=131072)
        if workdir is not None:
            run["workdir"] = bounded_str(workdir, "workdir", max_len=4096)
        if user is not None:
            run["user"] = bounded_str(user, "user", max_len=128)
        if when_it_ends is not None:
            run["when_it_ends"] = enum_value(when_it_ends, "when_it_ends")
        if stop_signal is not None:
            run["stop_signal"] = _size_int(stop_signal, "stop_signal", 1, 64)
        environment: dict[str, Any] = {}
        if env is not None:
            if not isinstance(env, dict) or len(env) > 1024:
                raise ValueError("env must be a dict of at most 1024 entries")
            environment["env"] = {
                bounded_str(k, "env name", max_len=256):
                ({"value": bounded_str(v, "env value", max_len=131072,
                                       allow_empty=True)}
                 if isinstance(v, str)
                 else {"secret": secret_ref_in(v)})
                for k, v in env.items()}
        inside: dict[str, Any] = {"run": run, "environment": environment}
        if services is not None:
            # Slot services declared AT CREATE (proof97): init
            # starts them in the boot shape; attaching into a
            # running init (add_service) left guest ping
            # unreachable. services_in validates/bounds entries.
            inside["services"] = services_in(services)
        request["start"] = {"oci": {"disk": ref(from_.disk), "size": size,
                                    "inside": inside}}
    return request


def _ingress_port(value, what="port") -> int:
    """One ingress port, strictly: a real int in 1..65535.

    bool/float/str ports are refused, never coerced -- int(True)==1,
    int(80.9)==80 and int("80")==80 would each silently publish a
    port nobody named, and 0/>65535/from>to must fail here with a
    ValueError, not as a wire error or a KeyError on missing keys."""
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= 65535:
        raise ValueError(f"bad ingress {what}: {value!r} "
                         "(want int in 1..65535)")
    return value


def port_or_range_in(port) -> dict:
    """int -> {port}, {from,to}/(from,to) -> {ports:{from,to}} (PortOrRange).

    Strict like egress ports: exact keys, int bounds in 1..65535,
    from <= to; anything else raises ValueError."""
    if isinstance(port, dict):
        if set(port) != {"from", "to"}:
            raise ValueError(f"bad ingress port range: {port!r} "
                             "(want exactly {'from', 'to'})")
        lo, hi = port["from"], port["to"]
    elif isinstance(port, (tuple, list)):
        if len(port) != 2:
            raise ValueError(f"bad ingress port range: {port!r} "
                             "(want a (from, to) pair)")
        lo, hi = port
    else:
        return {"port": _ingress_port(port)}
    lo = _ingress_port(lo, "port range from")
    hi = _ingress_port(hi, "port range to")
    if lo > hi:
        raise ValueError(f"bad ingress port range: {port!r} (from > to)")
    return {"ports": {"from": lo, "to": hi}}


def address_blocks_in(blocks) -> dict:
    """AddressBlocks wrapper for the `from` allow-list fields.

    Fail-closed: absent, empty, a bare string (which list() would
    shred into characters), or a non-CIDR entry all raise instead of
    reaching the wire, where no ``from`` restriction means everyone.
    Blocks are validated and canonicalised like egress CIDRs;
    everyone must be stated explicitly as
    ``["0.0.0.0/0", "::/0"]``."""
    if isinstance(blocks, (str, bytes)) or blocks is None \
            or not hasattr(blocks, "__iter__"):
        raise ValueError(
            "ingress allow-list needs explicit from_=[cidr, ...]; "
            "for everyone pass ['0.0.0.0/0', '::/0']")
    out = []
    seen = 0
    for block in blocks:
        seen += 1
        if seen > _MAX_ADDRESS_BLOCKS:
            raise ValueError(
                f"too many address blocks (max {_MAX_ADDRESS_BLOCKS})")
        canonical = str(_cidr(block, "address block"))
        if canonical not in out:
            out.append(canonical)
    if not out:
        raise ValueError(
            "ingress allow-list needs explicit from_=[cidr, ...]; "
            "for everyone pass ['0.0.0.0/0', '::/0']")
    return {"from": {"blocks": out}}


def publish_from_in(to, from_) -> dict:
    """Ingress publish gate for allocate/create.

    ``allow()`` already refuses an absent ``from_`` (everyone on
    the wire), but allocate/create with a target and no ``from_``
    published to everyone silently -- the same fail-open through
    the front door. Publishing (``to`` given) therefore requires
    explicit blocks here too; everyone is stated out loud as
    ``["0.0.0.0/0", "::/0"]``. Reserving without a target may
    still omit ``from_`` (nothing is reachable yet), and a
    supplied ``from_`` is always validated."""
    if to is not None or from_ is not None:
        return address_blocks_in(from_)
    return {}


def _target_fields(to, keys, what) -> dict:
    """Exact-key dict / attribute object -> {key: value}.

    Missing or extra keys and missing attributes raise ValueError
    here, never a bare KeyError/AttributeError from deep in a
    request builder, and an unknown key is never silently dropped
    (a typo'd 'nets' must not publish to a default net)."""
    if isinstance(to, dict):
        if set(to) != set(keys):
            raise ValueError(f"bad {what} target: {to!r} "
                             f"(want exactly {sorted(keys)})")
        return {key: to[key] for key in keys}
    fields = {}
    for key in keys:
        if not hasattr(to, key):
            raise ValueError(f"bad {what} target: {to!r} "
                             f"(missing {key!r})")
        fields[key] = getattr(to, key)
    return fields


def _strict_machine_ref(value, what) -> str:
    # Strict id shape like ref(), but convert-layer callers expect
    # ValueError for bad input, not a wire VirtaxError.
    try:
        return ref(value)
    except Exception as exc:
        raise ValueError(
            f"bad {what} target machine: {value!r:.80}") from exc


def _machine_ref(value, what) -> str:
    machine = value if isinstance(value, str) \
        else getattr(value, "id", None)
    if not isinstance(machine, str) or not machine:
        raise ValueError(f"bad {what} target machine: {value!r}")
    return machine


def target_in(to) -> dict:
    """Port target {machine, net, port} (dict or object attrs).

    Strict: exact keys, net a non-empty str name, port an int in
    1..65535 (see _ingress_port)."""
    fields = _target_fields(to, ("machine", "net", "port"), "ingress")
    net = bounded_str(fields["net"], "ingress target net", max_len=128)
    return {"machine": _strict_machine_ref(fields["machine"], "ingress"),
            "net": net, "port": _ingress_port(fields["port"])}


def host_target_in(to) -> dict:
    """Host target {machine, port}; strict like target_in."""
    fields = _target_fields(to, ("machine", "port"), "host")
    return {"machine": _strict_machine_ref(fields["machine"], "host"),
            "port": _ingress_port(fields["port"])}


def certificate_choice_in(certificate) -> dict:
    """Certificate ref/id, or {issuer: name} -> CertificateChoice oneof."""
    if isinstance(certificate, dict):
        if set(certificate) != {"issuer"}:
            raise ValueError(
                "certificate dict must be exactly {'issuer': name}")
        return {"issuer": bounded_str(certificate["issuer"], "issuer")}
    return {"certificate": ref(certificate)}


def secret_ref_in(secret) -> dict:
    """SecretRef / {store,name} / (store,name) -> wire SecretRef."""
    if isinstance(secret, dict):
        if set(secret) != {"store", "name"}:
            raise ValueError(
                "secret ref dict must be exactly {'store': ..., 'name': ...}")
        store, name = secret["store"], secret["name"]
    elif isinstance(secret, (tuple, list)):
        if len(secret) != 2:
            raise ValueError("secret ref tuple must be (store, name)")
        store, name = secret
    else:
        store = getattr(secret, "store", None)
        name = getattr(secret, "name", None)
        if store is None or name is None:
            raise ValueError(f"bad secret ref: {secret!r}")
    return {"store": ref(store),
            "name": bounded_str(name, "secret name", max_len=512)}


def password_in(password) -> dict:
    """Registry password: text, or a secret ref read at fetch time."""
    if isinstance(password, str):
        if not password or len(password) > 8192:
            raise ValueError("password text must be 1..8192 chars")
        return {"text": password}
    return {"secret": secret_ref_in(password)}


def bytes_in(value, what="value") -> bytes:
    """str/bytes-like -> bytes. An int must never silently become that
    many zero bytes (bytes(5) == b'\\x00'*5) for exec input, file
    contents or secret values."""
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ValueError(f"{what} must be str or bytes, not {type(value).__name__}")


def secret_value_in(value) -> bytes:
    return bytes_in(value, "secret value")


def secrets_in(secrets) -> dict:
    if not isinstance(secrets, dict) or len(secrets) > 1024:
        raise ValueError("secrets must be a dict of at most 1024 entries")
    return {bounded_str(name, "secret name", max_len=512):
            secret_value_in(value) for name, value in secrets.items()}


def timestamp_in(value) -> dict:
    """datetime / epoch seconds / wire dict -> {seconds, nanos}.

    Strict: bool/str coercion, NaN/inf and out-of-proto-range values
    are refused instead of becoming a timestamp nobody named."""
    from datetime import datetime, timezone
    if isinstance(value, dict):
        if set(value) - {"seconds", "nanos"} or "seconds" not in value:
            raise ValueError("timestamp dict must carry seconds[, nanos]")
        seconds, nanos = value["seconds"], value.get("nanos", 0)
        for part in (seconds, nanos):
            if isinstance(part, bool) or not isinstance(part, int):
                raise ValueError("timestamp seconds/nanos must be ints")
        if not 0 <= nanos <= 999_999_999:
            raise ValueError("timestamp nanos out of range 0..999999999")
    elif isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        seconds = int(value.timestamp() // 1)
        nanos = value.microsecond * 1000
    elif isinstance(value, bool) or not isinstance(value, (int, float)) \
            or value != value or value in (float("inf"), float("-inf")):
        raise ValueError(f"bad timestamp: {_short(value)}")
    else:
        # Floor, not trunc: -0.0001s is second -1 + 999900000ns.
        import math as _math
        seconds = _math.floor(value)
        nanos = round((value - seconds) * 1_000_000_000)
        if nanos >= 1_000_000_000:
            seconds, nanos = seconds + 1, nanos - 1_000_000_000
    # google.protobuf.Timestamp range: 0001-01-01 .. 9999-12-31.
    if not -62135596800 <= seconds <= 253402300799:
        raise ValueError("timestamp out of range")
    return {"seconds": seconds, "nanos": nanos}


def env_value_in(value) -> dict:
    """str -> {value}; SecretRef/{store,name}/(store,name) -> {secret}."""
    if isinstance(value, str):
        return {"value": bounded_str(value, "env value",
                                     max_len=131072, allow_empty=True)}
    return {"secret": secret_ref_in(value)}


def environment_in(environment: dict | None) -> dict:
    """{env, env_from, files} (TS Environment, snake_case) -> wire.

    Unknown keys are refused: a typo'd 'env_fromm' must not silently
    drop the secret stores the caller meant to attach."""
    if environment is None:
        environment = {}
    if not isinstance(environment, dict) \
            or set(environment) - {"env", "env_from", "files"}:
        raise ValueError(
            "environment must be a dict with only env/env_from/files")
    out: dict[str, Any] = {}
    if environment.get("env") is not None:
        env = environment["env"]
        if not isinstance(env, dict) or len(env) > 1024:
            raise ValueError("environment.env must be a dict of <=1024 entries")
        out["env"] = {bounded_str(k, "env name", max_len=256):
                      env_value_in(v) for k, v in env.items()}
    if environment.get("env_from") is not None:
        stores = environment["env_from"]
        if isinstance(stores, (str, bytes)) \
                or not hasattr(stores, "__iter__"):
            raise ValueError("environment.env_from must be a list of stores")
        bounded = []
        for store in stores:
            if len(bounded) >= 256:
                raise ValueError("too many env_from stores (max 256)")
            bounded.append(ref(store))
        out["env_from"] = bounded
    if environment.get("files") is not None:
        raw_files = environment["files"]
        if isinstance(raw_files, (str, bytes, dict)) \
                or not hasattr(raw_files, "__iter__"):
            raise ValueError("environment.files must be a list")
        files = []
        for f in raw_files:
            if len(files) >= 256:
                raise ValueError("too many environment files (max 256)")
            if not isinstance(f, dict) \
                    or set(f) - {"path", "secret", "mode", "user"} \
                    or "path" not in f or "secret" not in f:
                raise ValueError(f"bad environment file: {f!r}")
            path = bounded_str(f["path"], "environment file path",
                               max_len=4096)
            if not path.startswith("/"):
                raise ValueError(
                    f"environment file path must be absolute: {path!r}")
            wire = {"path": path, "secret": secret_ref_in(f["secret"])}
            if f.get("mode") is not None:
                wire["mode"] = _size_int(f["mode"], "file mode", 0, 0o7777)
            if f.get("user") is not None:
                wire["user"] = bounded_str(f["user"], "file user",
                                           max_len=128)
            files.append(wire)
        out["files"] = files
    return out


def environment_out(inside: dict | None) -> dict:
    """Wire inside.environment -> {env, env_from, files} for set_env.
    Tolerant of malformed wire shapes: degrade, never crash."""
    environment = (inside or {}).get("environment") \
        if isinstance(inside, dict) else None
    if not isinstance(environment, dict):
        environment = {}
    env = {}
    raw_env = environment.get("env")
    if isinstance(raw_env, dict):
        for name, value in list(raw_env.items())[:1024]:
            if isinstance(value, str):
                env[name] = value
            elif isinstance(value, dict) and isinstance(
                    value.get("secret"), dict):
                env[name] = dict(value["secret"])
            elif isinstance(value, dict):
                env[name] = value.get("value", "")
    files = []
    raw_files = environment.get("files")
    if isinstance(raw_files, list):
        for f in raw_files[:256]:
            if not isinstance(f, dict):
                continue
            secret = f.get("secret")
            entry = {"path": f.get("path", ""),
                     "secret": dict(secret) if isinstance(secret, dict)
                     else {}}
            if "mode" in f:
                entry["mode"] = f["mode"]
            if "user" in f:
                entry["user"] = f["user"]
            files.append(entry)
    env_from = environment.get("env_from")
    return {"env": env,
            "env_from": list(env_from[:256])
            if isinstance(env_from, list) else [],
            "files": files}


def services_in(services) -> list:
    """[{service, config?}] -> wire; config rides as a JSON string."""
    import json as _json
    if services is None:
        return []
    if isinstance(services, (str, bytes, dict)) \
            or not hasattr(services, "__iter__"):
        raise ValueError("services must be a list of {service, config?}")
    out = []
    for used in services:
        if len(out) >= 256:
            raise ValueError("too many services (max 256)")
        if not isinstance(used, dict) \
                or set(used) - {"service", "config"} \
                or "service" not in used:
            raise ValueError(f"bad service entry: {used!r}")
        wire = {"service": bounded_str(used["service"], "service name")}
        if used.get("config") is not None:
            config = used["config"]
            if isinstance(config, str):
                if len(config) > 1 << 20:
                    raise ValueError("service config too large (max 1MiB)")
                wire["config"] = config
            else:
                try:
                    wire["config"] = _json.dumps(config, allow_nan=False)
                except (TypeError, ValueError, RecursionError) as exc:
                    raise ValueError(
                        f"service config is not JSON-serialisable: {exc}"
                    ) from exc
                if len(wire["config"]) > 1 << 20:
                    raise ValueError("service config too large (max 1MiB)")
        if any(e["service"] == wire["service"] for e in out):
            raise ValueError(f"duplicate service names: {wire['service']}")
        out.append(wire)
    return out


def services_out(wire_services) -> list:
    import json as _json
    out = []
    if not isinstance(wire_services, list):
        return out
    for used in wire_services[:256]:
        if not isinstance(used, dict):
            continue
        entry = {"service": used.get("service", "")}
        if "config" in used:
            cfg = used["config"]
            if isinstance(cfg, str) and cfg and len(cfg) <= 1 << 20:
                try:
                    cfg = _json.loads(cfg)
                except (ValueError, RecursionError):
                    pass
            entry["config"] = cfg
        out.append(entry)
    return out
