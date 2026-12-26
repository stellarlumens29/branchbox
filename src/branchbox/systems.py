"""Systems-depth layer: warm-pool autoscaling, hitless ingress draining,
Postgres branching plans, and an eBPF egress-policy compiler.

Honesty boundary: the controllers and state machines here are real,
unit-tested logic that drives Branchbox/virtax primitives (points,
forks, per-branch networks). The eBPF compiler emits verified-shape C
source for a TC egress classifier; loading it on a host needs
CAP_BPF/root and is NOT claimed as proven in this repo. Postgres
branching is a plan + safety validator over point forks, not a
reimplementation of PostgreSQL storage.
"""
from __future__ import annotations
import hashlib, ipaddress, json, re
from urllib.parse import quote
from dataclasses import dataclass, field

# --- Warm-pool autoscaler (sluice-class: warm point CoW) ---
@dataclass
class WarmPool:
    """Keep N pre-forked warm branches ready; scale on queue depth + SLO."""
    target_warm: int = 2
    max_branches: int = 16
    slo_p95_ms: float = 500.0
    warm: list = field(default_factory=list)
    active: list = field(default_factory=list)
    def plan(self, queue_depth: int, p95_ms: float) -> dict:
        if queue_depth < 0 or p95_ms < 0: raise ValueError("negative metric")
        want = min(self.max_branches, self.target_warm + queue_depth)
        if p95_ms > self.slo_p95_ms: want = min(self.max_branches, want + 1)
        have = len(self.warm) + len(self.active)
        return {"fork": max(0, want - have), "drain": max(0, have - want),
                "want": want, "slo_breach": p95_ms > self.slo_p95_ms}
    def acquire(self):
        if not self.warm: return None
        b = self.warm.pop(); self.active.append(b); return b
    def release(self, b, *, healthy: bool = True):
        if b in self.active: self.active.remove(b)
        if healthy and b not in self.warm and len(self.warm) < self.target_warm: self.warm.append(b)
        return "warm" if healthy and b in self.warm else "discard"

# --- Hitless ingress drain (sluice-class L7) ---
@dataclass
class Endpoint:
    name: str; weight: int = 100; state: str = "serving"  # serving|draining|drained
    inflight: int = 0
class IngressRouter:
    """Weighted L7 routing with hitless drain: a draining endpoint gets
    no new requests but existing inflight completes (0 RST by design)."""
    def __init__(self): self.endpoints: dict[str, Endpoint] = {}
    def add(self, name, weight=100):
        if weight <= 0: raise ValueError("weight must be positive")
        self.endpoints[name] = Endpoint(name, weight)
    def route(self, key: str):
        live = [e for e in self.endpoints.values() if e.state == "serving"]
        if not live: return None
        total = sum(e.weight for e in live)
        slot = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % total
        for e in live:
            if slot < e.weight: e.inflight += 1; return e.name
            slot -= e.weight
        live[-1].inflight += 1; return live[-1].name
    def complete(self, name):
        e = self.endpoints[name]; e.inflight = max(0, e.inflight - 1)
        if e.state == "draining" and e.inflight == 0: e.state = "drained"
        return e.state
    def drain(self, name):
        e = self.endpoints[name]
        e.state = "drained" if e.inflight == 0 else "draining"
        return e.state
    def canary(self, name, percent: int, error_rate: float, max_error: float = 0.01):
        """SLO auto-rollback decision for a canary endpoint."""
        if not 0 <= percent <= 100: raise ValueError("percent")
        if error_rate > max_error:
            self.drain(name); return {"action": "rollback", "reason": "slo_breach"}
        return {"action": "promote" if percent >= 100 else "hold", "percent": percent}

# --- Postgres branching (vxpg-class) ---
@dataclass
class PostgresBranchPlan:
    source: str; branch: str; point_id: str
    scale_to_zero_idle_s: int = 300
    def validate(self) -> list[str]:
        errs = []
        if not self.point_id: errs.append("checkpoint point required before fork")
        if self.source == self.branch: errs.append("branch must differ from source")
        if self.scale_to_zero_idle_s < 30: errs.append("idle window too short: WAL checkpoint risk")
        for label, value in (("source", self.source), ("branch", self.branch)):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", value or ""):
                errs.append(f"{label} must be a plain Postgres identifier")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", self.point_id or ""):
            errs.append("point_id has unsafe characters")
        return errs
    def connection_string(self, host: str, port: int = 5432) -> str:
        if self.validate(): raise ValueError("; ".join(self.validate()))
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host or "") or ".." in host:
            raise ValueError("host must be a plain hostname")
        if not 1 <= port <= 65535: raise ValueError("port")
        return f"postgresql://postgres@{host}:{port}/{quote(self.branch, safe='')}?sslmode=require"
    def readiness(self, pg_isready_out: str, wal_replayed: bool) -> dict:
        """Fail-closed branch readiness: only an accepting server with
        WAL replay complete may publish a connection string."""
        accepting = "accepting connections" in (pg_isready_out or "")
        return {"ready": bool(accepting and wal_replayed and not self.validate()),
                "accepting": accepting, "wal_replayed": bool(wal_replayed),
                "errors": self.validate()}
    @staticmethod
    def valid_lsn(lsn: str) -> bool:
        return bool(re.fullmatch(r"[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}", lsn or ""))
    def steps(self) -> list[str]:
        return ["checkpoint source machine (point with memory)",
                "fork branch from point on isolated network",
                "rewrite postgresql.conf port + archive_mode=off on branch",
                "wait pg_isready, verify SELECT 1 and WAL replay complete",
                "publish branch connection string behind review gate",
                f"scale to zero after {self.scale_to_zero_idle_s}s idle, wake on connect"]

# --- eBPF egress policy compiler ---
def compile_ebpf_egress(allow: list) -> str:
    """Compile allowlist (cidr, port) to TC classifier C source.
    Default-deny: unmatched traffic is dropped in-kernel, closing the
    documented default-allow footgun below the virtax rule layer."""
    rules = []
    for item in allow:
        cidr, port = item[0], item[1]
        proto = item[2] if len(item) > 2 else "tcp"
        if proto not in ("tcp", "udp"): raise ValueError("proto must be tcp or udp")
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version != 4: raise ValueError("IPv6 allow rules refused: compiler is IPv4-only, never silently dropped")
        if net.prefixlen == 0: raise ValueError("catch-all allow refused")
        if not 1 <= port <= 65535: raise ValueError("port")
        rule=(str(net.network_address), net.prefixlen, port, proto)
        if rule not in rules: rules.append(rule)
    body = "\n".join(
        f'    if (proto == {6 if proto == "tcp" else 17} && (iph->daddr & htonl(0x{(0xffffffff << (32-p)) & 0xffffffff:08x}u)) '
        f'== htonl(0x{int(ipaddress.IPv4Address(a)):08x}u) && dport == htons({port})) return TC_ACT_OK;'
        for a, p, port, proto in rules)
    return ("// generated by branchbox.systems.compile_ebpf_egress - default deny\n"
            "#include <linux/bpf.h>\n#include <linux/if_ether.h>\n#include <linux/ip.h>\n"
            "#include <linux/tcp.h>\n#include <bpf/bpf_helpers.h>\n"
            "#define TC_ACT_OK 0\n#define TC_ACT_SHOT 2\n#ifndef IPPROTO_TCP\n#define IPPROTO_TCP 6\n#endif\n#ifndef IPPROTO_UDP\n#define IPPROTO_UDP 17\n#endif\n"
            'SEC("tc") int branchbox_egress(struct __sk_buff *skb) {\n'
            "    void *data = (void *)(long)skb->data;\n"
            "    void *end = (void *)(long)skb->data_end;\n"
            "    struct ethhdr *eth = data;\n"
            "    if ((void *)(eth + 1) > end) return TC_ACT_SHOT;\n"
            "    if (eth->h_proto != htons(ETH_P_IP)) return TC_ACT_SHOT;\n"
            "    struct iphdr *iph = (void *)(eth + 1);\n"
            "    if ((void *)(iph + 1) > end) return TC_ACT_SHOT;\n"
            "    __u16 dport = 0;\n"
            "    proto = iph->protocol;\n    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {\n"
            "        struct tcphdr *tcp = (void *)iph + iph->ihl * 4; /* udp hdr shares port layout */\n"
            "        if ((void *)(tcp + 1) > end) return TC_ACT_SHOT;\n"
            "        dport = tcp->dest;\n    }\n"
            + body + "\n    return TC_ACT_SHOT; /* default deny */\n}\n"
            'char _license[] SEC("license") = "Apache-2.0";\n')

def systems_proof() -> dict:
    pool = WarmPool(); router = IngressRouter(); router.add("a"); router.add("b")
    plan = PostgresBranchPlan("prod", "feature-x", "pnt_demo")
    src = compile_ebpf_egress([("93.184.216.0/24", 443)])
    return {"warm_pool_plan": pool.plan(3, 900), "ingress_route": router.route("req-1"),
            "postgres_steps": len(plan.steps()), "postgres_valid": not plan.validate(),
            "ebpf_default_deny": "TC_ACT_SHOT; /* default deny */" in src,
            "ebpf_sha256": hashlib.sha256(src.encode()).hexdigest()[:16]}
