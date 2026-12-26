"""Python options -> wire dicts, mirroring TS internal/convert + machines."""
from __future__ import annotations

from typing import Any

from .ids import ref


def describing(name=None, labels=None, tags=None) -> dict:
    out: dict[str, Any] = {}
    if name is not None:
        out["name"] = name
    if labels is not None:
        out["labels"] = {"labels": dict(labels)}
    if tags is not None:
        out["tags"] = {"tags": list(tags)}
    return {"described": out}


def matching(name=None, labels=None, tags=None) -> dict:
    out: dict[str, Any] = {}
    if name is not None:
        out["name"] = name
    if labels is not None:
        out["labels"] = dict(labels)
    if tags is not None:
        out["tags"] = list(tags)
    return {"matching": out}


def enum_value(value: str, prefix: str) -> str:
    v=str(value).strip().upper().replace('-', '_')
    head=prefix.upper()+'_'
    if v.startswith(head): v=v[len(head):]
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


def egress_in(egress) -> dict:
    """True/False = everything/nothing; a list of Rule dicts = allow/deny.

    Rules must name action, to, and a non-empty ports list explicitly;
    defaults here would silently widen a firewall rule.
    """
    if isinstance(egress, bool):
        return {"everything": egress}
    if isinstance(egress, (str, bytes)) or not hasattr(egress, "__iter__"):
        raise ValueError(f"bad egress: {egress!r}")
    rules = []
    for rule in egress:
        if not isinstance(rule, dict) or set(rule) - {"action", "to", "ports", "protocol"}:
            raise ValueError(f"bad egress rule: {rule!r}")
        if "action" not in rule or "to" not in rule:
            raise ValueError(f"egress rule needs action and to: {rule!r}")
        raw_ports = rule.get("ports")
        if not raw_ports:
            raise ValueError(f"egress rule needs explicit ports: {rule!r}")
        ports = []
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
            ports.append({"ports": {"from": lo, "to": hi}} if lo != hi
                         else {"port": lo})
        wire = {"action": enum_value(
                    _egress_word(rule["action"], "action", ("allow", "deny")),
                    "action"),
                "to": rule["to"], "ports": ports}
        if rule.get("protocol") is not None:
            wire["protocol"] = enum_value(
                _egress_word(rule["protocol"], "protocol", ("tcp", "udp")),
                "protocol")
        rules.append(wire)
    if not rules:
        raise ValueError("empty egress rule list; use False for nothing out")
    return {"rules": {"rules": rules}}


def device_in(device: dict) -> dict:
    if device["kind"] == "block":
        block = {"name": device["name"], "disk": ref(device["disk"])}
        if device.get("mount_at") is not None:
            block["mount_at"] = device["mount_at"]
        return {"block": block}
    net: dict[str, Any] = {"name": device["name"], "network": ref(device["network"])}
    if device.get("ip") is not None:
        net["address"] = device["ip"]
    if device.get("egress") is not None:
        net["egress"] = egress_in(device["egress"])
    if device.get("names") is not None:
        net["names"] = list(device["names"])
    return {"net": net}


def block_device(disk, name: str = "data", mount_at: str | None = None) -> dict:
    return {"kind": "block", "name": name, "disk": ref(disk), "mount_at": mount_at}


def net_device(network, name: str = "main", ip: str | None = None,
               egress=None, names=None) -> dict:
    return {"kind": "net", "name": name, "network": ref(network),
            "ip": ip, "egress": egress, "names": names}


def _named(device: dict, index: int, devices: list[dict]) -> dict:
    device = dict(device)
    if not device.get("name"):
        device["name"] = f"{device['kind']}{index}"
    return device


def create_machine_request(*, from_, name=None, labels=None, tags=None,
                           devices=None, on=None, cpus=None, memory=None,
                           most=None, command=None, args=None, workdir=None,
                           user=None, when_it_ends=None, stop_signal=None,
                           env=None, architecture=None) -> dict:
    from .errors import fail
    devices = devices or []
    request: dict[str, Any] = {
        **describing(name, labels, tags),
        "devices": [device_in(_named(d, i, devices)) for i, d in enumerate(devices)],
    }
    if on is not None:
        request["on"] = on
    if getattr(from_, "is_resume", False):
        for field_name, value in (("cpus", cpus), ("memory", memory),
                                  ("command", command), ("env", env)):
            if value is not None:
                raise fail("invalid", "not-from-a-point",
                           f"a machine from a point takes no {field_name}")
        request["start"] = {"point": {"point": from_.point, "disk": from_.disk}}
        return request
    size: dict[str, Any] = {"cpus": cpus or 1, "memory": memory or 1024 ** 3}
    if most is not None:
        size["most"] = {"cpus": most["cpus"], "memory": most["memory"]}
    if from_.kind == "efi":
        efi: dict[str, Any] = {"disk": from_.disk, "size": size}
        if architecture is not None:
            efi["architecture"] = enum_value(architecture, "architecture")
        request["start"] = {"efi": efi}
    else:
        run: dict[str, Any] = {}
        if command is not None:
            run["command"] = list(command)
        if args is not None:
            run["args"] = list(args)
        if workdir is not None:
            run["workdir"] = workdir
        if user is not None:
            run["user"] = user
        if when_it_ends is not None:
            run["when_it_ends"] = enum_value(when_it_ends, "when_it_ends")
        if stop_signal is not None:
            run["stop_signal"] = stop_signal
        environment: dict[str, Any] = {}
        if env is not None:
            environment["env"] = {
                k: ({"value": v} if isinstance(v, str)
                    else {"secret": {"store": ref(v["store"]), "name": v["name"]}})
                for k, v in env.items()}
        request["start"] = {"oci": {"disk": from_.disk, "size": size,
                                    "inside": {"run": run, "environment": environment}}}
    return request


def port_or_range_in(port) -> dict:
    """int -> {port}, {from,to}/(from,to) -> {ports:{from,to}} (PortOrRange)."""
    if isinstance(port, dict):
        return {"ports": {"from": port["from"], "to": port["to"]}}
    if isinstance(port, (tuple, list)):
        return {"ports": {"from": port[0], "to": port[1]}}
    return {"port": int(port)}


def address_blocks_in(blocks) -> dict:
    """AddressBlocks wrapper for the `from` allow-list fields."""
    return {"from": {"blocks": list(blocks)}}


def target_in(to) -> dict:
    """Port target {machine, net, port} (dict or object attrs)."""
    if isinstance(to, dict):
        return {"machine": ref(to["machine"]), "net": to["net"],
                "port": int(to["port"])}
    return {"machine": ref(to.machine), "net": to.net, "port": int(to.port)}


def host_target_in(to) -> dict:
    if isinstance(to, dict):
        return {"machine": ref(to["machine"]), "port": int(to["port"])}
    return {"machine": ref(to.machine), "port": int(to.port)}


def certificate_choice_in(certificate) -> dict:
    """Certificate ref/id, or {issuer: name} -> CertificateChoice oneof."""
    if isinstance(certificate, dict) and "issuer" in certificate \
            and "id" not in certificate:
        return {"issuer": certificate["issuer"]}
    return {"certificate": ref(certificate)}


def secret_ref_in(secret) -> dict:
    """SecretRef / {store,name} / (store,name) -> wire SecretRef."""
    if isinstance(secret, dict):
        return {"store": ref(secret["store"]), "name": secret["name"]}
    if isinstance(secret, (tuple, list)):
        return {"store": ref(secret[0]), "name": secret[1]}
    return {"store": ref(secret.store), "name": secret.name}


def password_in(password) -> dict:
    """Registry password: text, or a secret ref read at fetch time."""
    if isinstance(password, str):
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
    return {name: secret_value_in(value) for name, value in dict(secrets).items()}


def timestamp_in(value) -> dict:
    """datetime / epoch seconds / wire dict -> {seconds, nanos}."""
    from datetime import datetime, timezone
    if isinstance(value, dict):
        return {"seconds": int(value["seconds"]),
                "nanos": int(value.get("nanos", 0))}
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        ms = int(value.timestamp() * 1000)
    else:
        ms = int(float(value) * 1000)
    seconds, rem_ms = divmod(ms, 1000)
    return {"seconds": seconds, "nanos": rem_ms * 1_000_000}


def env_value_in(value) -> dict:
    """str -> {value}; SecretRef/{store,name}/(store,name) -> {secret}."""
    if isinstance(value, str):
        return {"value": value}
    return {"secret": secret_ref_in(value)}


def environment_in(environment: dict | None) -> dict:
    """{env, env_from, files} (TS Environment, snake_case) -> wire."""
    environment = environment or {}
    out: dict[str, Any] = {}
    if environment.get("env") is not None:
        out["env"] = {k: env_value_in(v)
                      for k, v in environment["env"].items()}
    if environment.get("env_from") is not None:
        out["env_from"] = [ref(s) for s in environment["env_from"]]
    if environment.get("files") is not None:
        files = []
        for f in environment["files"]:
            wire = {"path": f["path"], "secret": secret_ref_in(f["secret"])}
            if f.get("mode") is not None:
                wire["mode"] = f["mode"]
            if f.get("user") is not None:
                wire["user"] = f["user"]
            files.append(wire)
        out["files"] = files
    return out


def environment_out(inside: dict | None) -> dict:
    """Wire inside.environment -> {env, env_from, files} for set_env."""
    environment = (inside or {}).get("environment") or {}
    env = {}
    for name, value in (environment.get("env") or {}).items():
        if isinstance(value, str):
            env[name] = value
        elif isinstance(value, dict) and "secret" in value:
            env[name] = dict(value["secret"])
        elif isinstance(value, dict):
            env[name] = value.get("value", "")
    files = []
    for f in environment.get("files") or []:
        entry = {"path": f.get("path", ""), "secret": dict(f.get("secret") or {})}
        if "mode" in f:
            entry["mode"] = f["mode"]
        if "user" in f:
            entry["user"] = f["user"]
        files.append(entry)
    return {"env": env,
            "env_from": list(environment.get("env_from") or []),
            "files": files}


def services_in(services) -> list:
    """[{service, config?}] -> wire; config rides as a JSON string."""
    import json as _json
    out = []
    for used in services or []:
        wire = {"service": used["service"]}
        if used.get("config") is not None:
            wire["config"] = (used["config"] if isinstance(used["config"], str)
                              else _json.dumps(used["config"]))
        out.append(wire)
    return out


def services_out(wire_services) -> list:
    import json as _json
    out = []
    for used in wire_services or []:
        entry = {"service": used.get("service", "")}
        if "config" in used:
            cfg = used["config"]
            if isinstance(cfg, str) and cfg:
                try:
                    cfg = _json.loads(cfg)
                except ValueError:
                    pass
            entry["config"] = cfg
        out.append(entry)
    return out
