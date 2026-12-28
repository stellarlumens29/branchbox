"""One egress policy, two enforcement targets, proven equivalent.

Branchbox enforces an allowlist in two places that must never drift:
the virtax egress rules on the branch network, and the default-deny
eBPF TC classifier below them.  Historically each target had its own
validator, so a policy could in principle compile to two different
allow sets -- the exact costume failure the rest of Branchbox refuses.

``EgressPolicy`` is the single canonical form.  It merges overlapping
and adjacent CIDRs per (port, protocol), binds the result into a
sha256 digest, compiles to both targets through the existing
validators (``normalize_egress`` and ``compile_ebpf_egress`` -- no
second rule parser), and then *proves* equivalence by parsing both
compiled artefacts back and comparing their allow sets against the
canonical form.  A tampered or drifted artefact fails the proof
instead of being trusted because it was generated here.

Scope, honestly: IPv4 allowlists only, because the eBPF compiler is
IPv4-only and silently dropping an IPv6 rule would widen the gap
between what was asked and what is enforced.  IPv6, catch-alls,
split catch-alls, and ambiguous entries are refused, never dropped.
An empty policy is egress-off on both targets.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass

from .core import normalize_egress
from .systems import compile_ebpf_egress, verify_ebpf_source

__all__ = ["EgressPolicy", "policy_equivalence"]

_MAX_ENTRIES = 1024
# One generated eBPF allow line; mirrors the shape verify_ebpf_source
# accepts, with captures so the rule can be read back.
_EBPF_RULE = re.compile(
    r"^    if \(proto == (6|17) && \(iph->daddr & "
    r"htonl\(0x([0-9a-f]{8})u\)\) == htonl\(0x([0-9a-f]{8})u\) "
    r"&& dport == htons\((\d{1,5})\)\) return TC_ACT_OK;$")


def _entry(item):
    """One entry -> (network, port, protocol), fail-closed."""
    if isinstance(item, dict):
        if set(item) - {"to", "port", "protocol"}:
            raise ValueError(
                f"unknown policy entry keys: "
                f"{sorted(set(item) - {'to', 'port', 'protocol'})}")
        cidr, port = item.get("to"), item.get("port", 443)
        proto = item.get("protocol", "tcp")
    elif isinstance(item, (tuple, list)) and 2 <= len(item) <= 3:
        cidr, port = item[0], item[1]
        proto = item[2] if len(item) > 2 else "tcp"
    else:
        raise ValueError(
            f"bad policy entry {item!r}: want (cidr, port[, proto]) "
            f"or {{'to': cidr, 'port': int, 'protocol': 'tcp'|'udp'}}")
    if proto not in ("tcp", "udp"):
        raise ValueError("protocol must be tcp or udp")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not 1 <= port <= 65535:
        raise ValueError("port must be an int in 1..65535")
    if not isinstance(cidr, str) or "%" in cidr or len(cidr) > 64:
        raise ValueError(f"policy cidr must be a CIDR string: {cidr!r}")
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"policy cidr is not a CIDR range: {cidr!r}") from exc
    if net.version != 4:
        raise ValueError(
            "IPv6 policy entries refused: the eBPF target is IPv4-only "
            "and a silently dropped rule would make the two targets "
            "enforce different policies")
    if net.prefixlen == 0:
        raise ValueError(
            "catch-all allow refused: an allowlist must name specific "
            "ranges (open egress is a different, explicit preset)")
    return net, port, proto


def _canonical(entries):
    """Merge overlapping/adjacent CIDRs per (port, protocol).

    Returns a sorted tuple of (cidr, port, protocol).  Merging is
    semantics-preserving (collapse_addresses only joins ranges whose
    union is exactly the merged range), so two spellings of the same
    allow set canonicalise -- and digest -- identically.
    """
    grouped = {}
    for net, port, proto in entries:
        grouped.setdefault((port, proto), []).append(net)
    out = []
    for (port, proto), nets in grouped.items():
        for net in ipaddress.collapse_addresses(nets):
            if net.prefixlen == 0:
                raise ValueError(
                    "allow rules together cover every IPv4 address "
                    "(split catch-all refused)")
            out.append((str(net), port, proto))
    return tuple(sorted(out, key=lambda r: (r[2], r[1], r[0])))


@dataclass(frozen=True)
class EgressPolicy:
    """Canonical IPv4 egress allowlist; empty means egress off."""

    rules: tuple = ()          # ((cidr, port, protocol), ...) canonical

    @classmethod
    def from_entries(cls, entries=()):
        if isinstance(entries, (str, bytes)) \
                or not hasattr(entries, "__iter__"):
            raise ValueError("entries must be a list of policy entries")
        parsed = []
        for item in entries:
            parsed.append(_entry(item))
            if len(parsed) > _MAX_ENTRIES:
                raise ValueError(
                    f"too many policy entries (max {_MAX_ENTRIES})")
        policy = cls(rules=_canonical(parsed))
        # Cross-check through both existing validators at build time:
        # a policy neither target accepts must not exist as an object
        # a caller could mistake for enforceable.  This is where the
        # split-catch-all-across-ports costume is refused, by the same
        # code that guards branch creation.
        policy.to_virtax_rules()
        policy.to_ebpf_source()
        return policy

    @property
    def digest(self) -> str:
        payload = json.dumps(
            {"rules": [list(r) for r in self.rules]},
            sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()

    def allows(self, ip, port, protocol="tcp") -> bool:
        """Pure decision function over the canonical form."""
        if protocol not in ("tcp", "udp"):
            return False
        if isinstance(port, bool) or not isinstance(port, int):
            return False
        if not isinstance(ip, str):
            return False    # ip_address(int) would invent an address
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        if addr.version != 4:
            return False
        return any(
            proto == protocol and p == port
            and addr in ipaddress.ip_network(cidr)
            for cidr, p, proto in self.rules)

    def to_virtax_rules(self):
        """Wire value for a branch: False (off) or closed rule list."""
        if not self.rules:
            return False
        allow = [{"to": cidr, "ports": [port], "protocol": proto}
                 for cidr, port, proto in self.rules]
        _label, value = normalize_egress("allowlist", allow=allow)
        return value

    def to_ebpf_source(self) -> str:
        return compile_ebpf_egress(
            [(cidr, port, proto) for cidr, port, proto in self.rules])

    def explain(self) -> list:
        """Human-readable lines a reviewer can approve verbatim."""
        if not self.rules:
            return ["egress off: nothing leaves the branch"]
        lines = [f"allow {proto} to {cidr} port {port}"
                 for cidr, port, proto in self.rules]
        lines.append("deny everything else (both targets, default deny)")
        return lines

    def equivalence(self) -> dict:
        """Prove both compiled targets enforce exactly this policy."""
        return policy_equivalence(
            self, self.to_virtax_rules(), self.to_ebpf_source())


def _virtax_allow_set(value):
    """Allow set read back from compiled virtax rules, or None.

    None means the artefact is not a closed allowlist shape at all
    (unclosed allows, unknown actions, malformed ports) -- a failed
    proof, never a partial one.  False is the egress-off wire value.
    """
    if value is False:
        return ()
    if not isinstance(value, list) or not value:
        return None
    entries, denies = [], []
    for index, rule in enumerate(value):
        if not isinstance(rule, dict) \
                or set(rule) - {"action", "to", "ports", "protocol"}:
            return None
        action, to = rule.get("action"), rule.get("to")
        ports, proto = rule.get("ports"), rule.get("protocol")
        if action == "allow" and proto is None:
            return None    # protocol-less allow means tcp+udp, not tcp
        if action not in ("allow", "deny") \
                or proto not in ("tcp", "udp", None) \
                or not isinstance(ports, list) or not ports:
            return None
        if action == "deny":
            # Only the two closing catch-alls are readable: any other
            # deny narrows the enforced set in a way the allow readback
            # would not see, so it fails the proof instead.
            if to not in ("0.0.0.0/0", "::/0") or proto is not None \
                    or ports != [{"from": 1, "to": 65535}]:
                return None
            if index < len(value) - 2:
                return None    # catch-alls close the list, never open it
            denies.append((to, ports, proto))
            continue
        try:
            net = ipaddress.ip_network(to, strict=False)
        except (ValueError, TypeError):
            return None
        if net.version != 4:
            return None
        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int):
                return None        # ranges are not single-port rules
            entries.append((net, port, proto))
    # Closed means both deny catch-alls, all ports, after the allows:
    # without them virtax default-allow leaves the rest open.
    for catch_all in ("0.0.0.0/0", "::/0"):
        if not any(to == catch_all and proto is None
                   and ports == [{"from": 1, "to": 65535}]
                   for to, ports, proto in denies):
            return None
    try:
        return _canonical(entries)
    except ValueError:
        return None


def _ebpf_allow_set(source):
    """Allow set read back from generated classifier source, or None."""
    if not verify_ebpf_source(source)["passed"]:
        return None
    entries = []
    for line in source.splitlines():
        match = _EBPF_RULE.match(line)
        if not match:
            continue
        proto = "tcp" if match.group(1) == "6" else "udp"
        mask = int(match.group(2), 16)
        addr = int(match.group(3), 16)
        port = int(match.group(4))
        # Mask must be a contiguous prefix and the address its base,
        # else the line matches a set no CIDR names.
        prefix = bin(mask).count("1")
        if mask != (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF \
                or addr & ~mask or not 1 <= port <= 65535:
            return None
        entries.append(
            (ipaddress.ip_network(f"{ipaddress.IPv4Address(addr)}/{prefix}"),
             port, proto))
    try:
        return _canonical(entries)
    except ValueError:
        return None


def policy_equivalence(policy, virtax_value, ebpf_source) -> dict:
    """Compare both artefacts against the canonical policy.

    Answers False on any malformed, unclosed, tampered, or drifted
    artefact; never raises on artefact shape (same rule as
    verify_attestation / verify_ebpf_source).
    """
    if not isinstance(policy, EgressPolicy):
        return {"passed": False, "digest": None,
                "virtax_matches": False, "ebpf_matches": False,
                "rules": 0}
    virtax_set = _virtax_allow_set(virtax_value)
    ebpf_set = _ebpf_allow_set(ebpf_source)
    virtax_ok = virtax_set is not None and virtax_set == policy.rules
    ebpf_ok = ebpf_set is not None and ebpf_set == policy.rules
    return {"passed": bool(virtax_ok and ebpf_ok),
            "digest": policy.digest,
            "virtax_matches": bool(virtax_ok),
            "ebpf_matches": bool(ebpf_ok),
            "rules": len(policy.rules)}
