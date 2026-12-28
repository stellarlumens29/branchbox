"""Sync namespaces beyond the core: ingress (range/port/gateway/host/zone),
issuer/certificate, secret, registry credential, guest/host services,
access, node/cluster, events, usage reports.

Names mirror the TypeScript SDK in snake_case; one SDK call is one
control-API call except node.list/get/leader (Cluster.Nodes), node.drain
wait (polling fallback, like machine.until) and node.machines
(Machine.List on=). Request shapes follow the control protos and the TS
internal converters; responses parse into tolerant typed models.
"""
from __future__ import annotations

import time

from .convert import (address_blocks_in, bounded_str, certificate_choice_in,
                      describing, hostname as _hostname_check, ip_address_str, publish_from_in,
                      enum_value, host_target_in, matching, password_in,
                      port_or_range_in, secret_ref_in, secret_value_in,
                      secrets_in, str_list, strict_bool, target_in,
                      timestamp_in, wait_params)
from .errors import fail
from .ids import checked, ref
from .models import (ApiKey, Certificate, ClusterEvent, ClusterVersion,
                     GuestService, Host, HostService, Issuer, Node, Person,
                     Pool, PublicPort, PublicRange, RegistryCredential,
                     Reporting, Secret, SecretRef, SecretStore, Session,
                     LicenseSeen, SshGateway, SshKey, Totals, Zone, _time)


def _bounded_keys(keys):
    if keys is None:
        return []
    if isinstance(keys, (str, bytes, dict)) or not hasattr(keys, "__iter__"):
        raise ValueError("keys must be a list of {key, users?, name?}")
    out = []
    for key in keys:
        if len(out) >= 256:
            raise ValueError("too many gateway keys (max 256)")
        out.append(key)
    return out


def _gateway_key(k):
    if not isinstance(k, dict) or set(k) - {"key", "users", "name"} \
            or "key" not in k:
        raise ValueError(f"bad gateway key entry: {k!r}")
    wire = {"key": bounded_str(k["key"], "ssh key", max_len=16384),
            "users": str_list([] if k.get("users") is None else k.get("users"), "users",
                              max_items=256, max_len=128)}
    if k.get("name") is not None:
        wire["name"] = bounded_str(k["name"], "key name")
    return wire


class Ranges:
    def __init__(self, t):
        self._t = t

    def get(self, range):
        return PublicRange.from_wire(self._t.unary("Range", "Get", {"range": bounded_str(range, "range")}))

    def list(self):
        ans = self._t.unary("Range", "List", {})
        return [PublicRange.from_wire(w) for w in ans.get("ranges") or []]


class Ports:
    def __init__(self, t):
        self._t = t

    def allocate(self, *, range, protocol, address=None, port=None, to=None,
                 from_=None, name=None, labels=None, tags=None):
        if protocol not in ("tcp", "udp"):
            raise ValueError(f"bad protocol: {protocol!r} (want tcp or udp)")
        req = {**describing(name, labels, tags),
               "range": bounded_str(range, "range"),
               "protocol": enum_value(protocol, "protocol")}
        if address is not None:
            req["address"] = ip_address_str(address)
        if port is not None:
            req["port"] = port_or_range_in(port)
        if to is not None:
            req["to"] = target_in(to)
        req.update(publish_from_in(to, from_))
        return PublicPort.from_wire(self._t.unary("Port", "Allocate", req))

    def get(self, port):
        return PublicPort.from_wire(self._t.unary(
            "Port", "Get", {"port": checked("port", ref(port))}))

    def list(self, *, range=None, machine=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if range is not None:
            req["range"] = bounded_str(range, "range")
        if machine is not None:
            req["machine"] = ref(machine)
        ans = self._t.unary("Port", "List", req)
        return [PublicPort.from_wire(w) for w in ans.get("ports") or []]

    def update(self, port, *, name=None, labels=None, tags=None):
        return PublicPort.from_wire(self._t.unary("Port", "Update", {
            "port": ref(port), **describing(name, labels, tags)}))

    def point(self, port, to=None, from_=None):
        # Publishing via point() is the same fail-open as
        # allocate(to=...) with no from_: require explicit blocks
        # (applied first, so a failure leaves it unpublished), or
        # an existing restriction read back from the cluster.
        validated_to = target_in(to) if to is not None else None
        if from_ is not None:
            # Applied even without to=: from_ alone is a restriction
            # change, never silently ignored while an existing
            # publish stays open to everyone. Target validated
            # first: a bad target must not leave a changed
            # restriction behind a failed publish.
            self.allow(port, from_)
        if to is not None:
            if from_ is None and not self.get(port).from_:
                raise ValueError(
                    "point(to=...) publishes ingress: pass "
                    "from_=[cidr, ...] (everyone is "
                    "['0.0.0.0/0', '::/0'] stated out loud) or "
                    "allow() first")
        req = {"port": ref(port)}
        if to is not None:
            req["to"] = validated_to
        return PublicPort.from_wire(self._t.unary("Port", "Point", req))

    def allow(self, port, from_=None):
        req = {"port": ref(port)}
        # No from_ is everyone on the wire: allow() must
        # name its blocks explicitly (address_blocks_in
        # raises on None/empty/non-CIDR, fail-closed).
        req.update(address_blocks_in(from_))
        return PublicPort.from_wire(self._t.unary("Port", "Allow", req))

    def release(self, port):
        self._t.unary("Port", "Release", {"port": ref(port)})


class Gateways:
    def __init__(self, t):
        self._t = t

    def create(self, *, range, address=None, port=None, to=None, from_=None,
               keys=None, name=None, labels=None, tags=None):
        req = {**describing(name, labels, tags),
               "range": bounded_str(range, "range"),
               "keys": [_gateway_key(k) for k in _bounded_keys(keys)]}
        if address is not None:
            req["address"] = ip_address_str(address)
        if port is not None:
            req["port"] = port_or_range_in(port)
        if to is not None:
            req["to"] = ref(to)
        req.update(publish_from_in(to, from_))
        return SshGateway.from_wire(self._t.unary("Gateway", "Create", req))

    def get(self, gateway):
        return SshGateway.from_wire(self._t.unary(
            "Gateway", "Get", {"gateway": checked("gateway", ref(gateway))}))

    def list(self, *, range=None, machine=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if range is not None:
            req["range"] = bounded_str(range, "range")
        if machine is not None:
            req["machine"] = ref(machine)
        ans = self._t.unary("Gateway", "List", req)
        return [SshGateway.from_wire(w) for w in ans.get("gateways") or []]

    def update(self, gateway, *, name=None, labels=None, tags=None):
        return SshGateway.from_wire(self._t.unary("Gateway", "Update", {
            "gateway": ref(gateway), **describing(name, labels, tags)}))

    def point(self, gateway, to=None, from_=None):
        validated_to = ref(to) if to is not None else None
        if from_ is not None:
            self.allow(gateway, from_)
        if to is not None:
            if from_ is None and not self.get(gateway).from_:
                raise ValueError(
                    "point(to=...) publishes ingress: pass "
                    "from_=[cidr, ...] (everyone is "
                    "['0.0.0.0/0', '::/0'] stated out loud) or "
                    "allow() first")
        req = {"gateway": ref(gateway)}
        if to is not None:
            req["to"] = validated_to
        return SshGateway.from_wire(self._t.unary("Gateway", "Point", req))

    def allow(self, gateway, from_=None):
        req = {"gateway": ref(gateway)}
        # No from_ is everyone on the wire: allow() must
        # name its blocks explicitly (address_blocks_in
        # raises on None/empty/non-CIDR, fail-closed).
        req.update(address_blocks_in(from_))
        return SshGateway.from_wire(self._t.unary("Gateway", "Allow", req))

    def authorize(self, gateway, key, *, users=None, name=None, labels=None,
                  tags=None):
        return SshKey.from_wire(self._t.unary("Gateway", "Authorize", {
            "gateway": ref(gateway),
            "key": bounded_str(key, "ssh key", max_len=16384),
            "users": str_list([] if users is None else users, "users", max_items=256,
                              max_len=128),
            **describing(name, labels, tags)}))

    def revoke(self, gateway, key):
        self._t.unary("Gateway", "Revoke",
                      {"gateway": ref(gateway), "key": ref(key)})

    def remove(self, gateway):
        self._t.unary("Gateway", "Remove", {"gateway": ref(gateway)})


class Hosts:
    def __init__(self, t):
        self._t = t

    def create(self, *, hostname, mode=None, to=None, certificate=None,
               from_=None, proxy_protocol=None, wakes=None, name=None,
               labels=None, tags=None):
        req = {**describing(name, labels, tags),
               "hostname": _hostname_check(hostname, allow_wildcard=True)}
        if mode is not None:
            req["mode"] = enum_value(mode, "mode")
        if to is not None:
            req["to"] = host_target_in(to)
        if certificate is not None:
            req["certificate"] = certificate_choice_in(certificate)
        req.update(publish_from_in(to, from_))
        if proxy_protocol is not None:
            req["proxy_protocol"] = strict_bool(proxy_protocol,
                                                "proxy_protocol")
        if wakes is not None:
            req["wakes"] = strict_bool(wakes, "wakes")
        return Host.from_wire(self._t.unary("Host", "Create", req))

    def get(self, host):
        return Host.from_wire(self._t.unary(
            "Host", "Get", {"host": checked("host", ref(host))}))

    def list(self, *, machine=None, certificate=None, name=None, labels=None,
             tags=None):
        req = matching(name, labels, tags)
        if machine is not None:
            req["machine"] = ref(machine)
        if certificate is not None:
            req["certificate"] = ref(certificate)
        ans = self._t.unary("Host", "List", req)
        return [Host.from_wire(w) for w in ans.get("hosts") or []]

    def update(self, host, *, name=None, labels=None, tags=None):
        return Host.from_wire(self._t.unary("Host", "Update", {
            "host": ref(host), **describing(name, labels, tags)}))

    def point(self, host, to=None, from_=None):
        validated_to = host_target_in(to) if to is not None else None
        if from_ is not None:
            self.allow(host, from_)
        if to is not None:
            if from_ is None and not self.get(host).from_:
                raise ValueError(
                    "point(to=...) publishes ingress: pass "
                    "from_=[cidr, ...] (everyone is "
                    "['0.0.0.0/0', '::/0'] stated out loud) or "
                    "allow() first")
        req = {"host": ref(host)}
        if to is not None:
            req["to"] = validated_to
        return Host.from_wire(self._t.unary("Host", "Point", req))

    def certify(self, host, certificate):
        return Host.from_wire(self._t.unary("Host", "Certify", {
            "host": ref(host), "certificate": certificate_choice_in(certificate)}))

    def allow(self, host, from_=None):
        req = {"host": ref(host)}
        # No from_ is everyone on the wire: allow() must
        # name its blocks explicitly (address_blocks_in
        # raises on None/empty/non-CIDR, fail-closed).
        req.update(address_blocks_in(from_))
        return Host.from_wire(self._t.unary("Host", "Allow", req))

    def proxy_protocol(self, host, on):
        # bool("false") is True: a string must never enable it.
        return Host.from_wire(self._t.unary("Host", "ProxyProtocol", {
            "host": ref(host), "on": strict_bool(on, "on")}))

    def ready(self, host):
        """Host.Ready: the API itself waits until the name resolves and the
        certificate is issued."""
        return Host.from_wire(self._t.unary("Host", "Ready", {"host": ref(host)}))

    def remove(self, host):
        self._t.unary("Host", "Remove", {"host": ref(host)})


class Zones:
    def __init__(self, t):
        self._t = t

    def create(self, *, domain, name=None, labels=None, tags=None):
        return Zone.from_wire(self._t.unary("Zone", "Create", {
            "domain": _hostname_check(domain, "domain"),
            **describing(name, labels, tags)}))

    def get(self, zone):
        return Zone.from_wire(self._t.unary(
            "Zone", "Get", {"zone": checked("zone", ref(zone))}))

    def list(self, *, name=None, labels=None, tags=None):
        ans = self._t.unary("Zone", "List", matching(name, labels, tags))
        return [Zone.from_wire(w) for w in ans.get("zones") or []]

    def update(self, zone, *, name=None, labels=None, tags=None):
        return Zone.from_wire(self._t.unary("Zone", "Update", {
            "zone": ref(zone), **describing(name, labels, tags)}))

    def set(self, zone, record=None, *, name=None, kind=None, values=None,
            ttl=None):
        if record is not None:
            if name is not None or kind is not None or values is not None:
                raise ValueError(
                    "zone set takes record= or name/kind/values, not both")
            if isinstance(record, dict):
                if set(record) - {"name", "kind", "values", "ttl"} \
                        or not {"name", "kind", "values"} <= set(record):
                    raise ValueError(f"bad dns record: {record!r}")
                name, kind, values = (record["name"], record["kind"],
                                      record["values"])
                if ttl is None:
                    ttl = record.get("ttl")
            else:
                name, kind, values = record.name, record.kind, record.values
                if ttl is None:
                    ttl = record.ttl
        if ttl is not None and (isinstance(ttl, bool)
                or not isinstance(ttl, int) or not 0 <= ttl <= 2147483647):
            raise ValueError("ttl must be an int in 0..2147483647")
        return Zone.from_wire(self._t.unary("Zone", "Set", {
            "zone": ref(zone),
            "name": bounded_str(name, "record name", max_len=253),
            "kind": enum_value(kind, "record_kind"),
            "values": str_list(values, "record values", max_items=256,
                               max_len=4096, allow_empty=False),
            "ttl": 300 if ttl is None else ttl}))

    def unset(self, zone, name, kind):
        return Zone.from_wire(self._t.unary("Zone", "Unset", {
            "zone": ref(zone),
            "name": bounded_str(name, "record name", max_len=253),
            "kind": enum_value(kind, "record_kind")}))

    def remove(self, zone):
        self._t.unary("Zone", "Remove", {"zone": ref(zone)})


class Issuers:
    def __init__(self, t):
        self._t = t

    def get(self, issuer):
        ans = self._t.unary("Issuer", "Get",
                            {"issuer": bounded_str(issuer, "issuer")})
        return Issuer.from_wire(ans.get("issuer") or ans,
                                default=ans.get("default") is True)

    def list(self):
        ans = self._t.unary("Issuer", "List", {})
        out = {"issuers": [Issuer.from_wire(w) for w in ans.get("issuers") or []]}
        if ans.get("default"):
            out["default"] = ans["default"]
        return out


class Certificates:
    def __init__(self, t):
        self._t = t

    def given(self, *, certificate, key, name=None, labels=None, tags=None):
        return Certificate.from_wire(self._t.unary("Certificate", "Given", {
            **describing(name, labels, tags),
            "certificate": secret_ref_in(certificate),
            "key": secret_ref_in(key)}))

    def issue(self, *, hostnames, issuer, name=None, labels=None, tags=None):
        return Certificate.from_wire(self._t.unary("Certificate", "Issue", {
            **describing(name, labels, tags),
            "hostnames": [_hostname_check(h, allow_wildcard=True) for h in
                          str_list(hostnames, "hostnames", max_items=256,
                                   max_len=253, allow_empty=False)],
            "issuer": bounded_str(issuer, "issuer")}))

    def get(self, certificate):
        return Certificate.from_wire(self._t.unary("Certificate", "Get", {
            "certificate": checked("certificate", ref(certificate))}))

    def list(self, *, issuer=None, covering=None, name=None, labels=None,
             tags=None):
        req = matching(name, labels, tags)
        if issuer is not None:
            req["issuer"] = bounded_str(issuer, "issuer")
        if covering is not None:
            req["covering"] = _hostname_check(covering, "covering",
                                       allow_wildcard=True)
        ans = self._t.unary("Certificate", "List", req)
        return [Certificate.from_wire(w) for w in ans.get("certificates") or []]

    def update(self, certificate, *, name=None, labels=None, tags=None):
        return Certificate.from_wire(self._t.unary("Certificate", "Update", {
            "certificate": ref(certificate), **describing(name, labels, tags)}))

    def ready(self, certificate):
        """Certificate.Ready waits server-side; a failed issue raises
        not-issued, mirroring the TS SDK."""
        cert = Certificate.from_wire(self._t.unary("Certificate", "Ready", {
            "certificate": ref(certificate)}))
        if cert.state == "failed":
            raise fail("unavailable", "not-issued",
                       cert.why or "the issuer would not give the certificate")
        return cert

    def renew(self, certificate):
        return Certificate.from_wire(self._t.unary("Certificate", "Renew", {
            "certificate": ref(certificate)}))

    def remove(self, certificate):
        self._t.unary("Certificate", "Remove", {"certificate": ref(certificate)})


class Secrets:
    def __init__(self, t):
        self._t = t

    def create_store(self, *, secrets=None, name=None, labels=None, tags=None):
        req = describing(name, labels, tags)
        if secrets is not None:
            req["secrets"] = secrets_in(secrets)
        return SecretStore.from_wire(self._t.unary("Secret", "CreateStore", req))

    def get_store(self, store):
        return SecretStore.from_wire(self._t.unary(
            "Secret", "GetStore", {"store": checked("store", ref(store))}))

    def list_stores(self, *, name=None, labels=None, tags=None):
        ans = self._t.unary("Secret", "ListStores", matching(name, labels, tags))
        return [SecretStore.from_wire(w) for w in ans.get("stores") or []]

    def update_store(self, store, *, name=None, labels=None, tags=None):
        return SecretStore.from_wire(self._t.unary("Secret", "UpdateStore", {
            "store": ref(store), **describing(name, labels, tags)}))

    def remove_store(self, store):
        self._t.unary("Secret", "RemoveStore", {"store": ref(store)})

    def set(self, store, name, value):
        return SecretStore.from_wire(self._t.unary("Secret", "Set", {
            "secret": secret_ref_in((ref(store), name)),
            "value": secret_value_in(value)}))

    def set_all(self, store, secrets):
        return SecretStore.from_wire(self._t.unary("Secret", "SetAll", {
            "store": ref(store), "secrets": secrets_in(secrets)}))

    def remove(self, secret):
        self._t.unary("Secret", "Remove", {"secret": secret_ref_in(secret)})

    def get(self, secret):
        return Secret.from_wire(self._t.unary(
            "Secret", "Get", {"secret": secret_ref_in(secret)}))

    def list(self, store):
        ans = self._t.unary("Secret", "List", {"store": ref(store)})
        return [Secret.from_wire(w) for w in ans.get("secrets") or []]

    @staticmethod
    def ref(store, name):
        return SecretRef(store=ref(store),
                         name=bounded_str(name, "secret name", max_len=512))


class RegistryCredentials:
    def __init__(self, t):
        self._t = t

    def create(self, *, registry, username, password, name=None, labels=None,
               tags=None):
        req = {"registry": bounded_str(registry, "registry", max_len=1024),
               "username": bounded_str(username, "username"),
               **password_in(password), **describing(name, labels, tags)}
        return RegistryCredential.from_wire(
            self._t.unary("RegistryCredential", "Create", req))

    def get(self, credential):
        return RegistryCredential.from_wire(self._t.unary(
            "RegistryCredential", "Get",
            {"credential": checked("credential", ref(credential))}))

    def list(self, *, registry=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if registry is not None:
            req["registry"] = bounded_str(registry, "registry",
                                          max_len=1024)
        ans = self._t.unary("RegistryCredential", "List", req)
        return [RegistryCredential.from_wire(w)
                for w in ans.get("credentials") or []]

    def update(self, credential, *, username=None, password=None, name=None,
               labels=None, tags=None):
        req = {"credential": ref(credential), **describing(name, labels, tags)}
        if username is not None:
            req["username"] = bounded_str(username, "username")
        if password is not None:
            req.update(password_in(password))
        return RegistryCredential.from_wire(
            self._t.unary("RegistryCredential", "Update", req))

    def remove(self, credential):
        self._t.unary("RegistryCredential", "Remove",
                      {"credential": ref(credential)})


class GuestServices:
    def __init__(self, t):
        self._t = t

    def get(self, name):
        return GuestService.from_wire(
            self._t.unary("GuestService", "Get",
                          {"service": bounded_str(name, "service name")}))

    def list(self):
        ans = self._t.unary("GuestService", "List", {})
        return [GuestService.from_wire(w) for w in ans.get("guest_services") or []]


class HostServices:
    def __init__(self, t):
        self._t = t

    def get(self, name):
        return HostService.from_wire(
            self._t.unary("HostService", "Get",
                          {"service": bounded_str(name, "service name")}))

    def list(self):
        ans = self._t.unary("HostService", "List", {})
        return [HostService.from_wire(w) for w in ans.get("host_services") or []]


class Access:
    def __init__(self, t):
        self._t = t

    def provider(self):
        return self._t.unary("Access", "Provider", {}).get("issuer", "")

    def begin(self):
        ans = self._t.unary("Access", "Begin", {})
        return {"attempt": ans.get("attempt", ""), "at": ans.get("at", "")}

    def finish(self, attempt, answer):
        return Session.from_wire(self._t.unary(
            "Access", "Finish",
            {"attempt": bounded_str(attempt, "attempt", max_len=4096),
             "answer": bounded_str(answer, "answer", max_len=16384)}))

    def pairing(self, code):
        ans = self._t.unary("Access", "Pairing",
                            {"code": bounded_str(code, "code")})
        out = {"since": _time(ans.get("since"))}
        if ans.get("what"):
            out["what"] = ans["what"]
        return out

    def pair(self, what=None):
        """Access.Pair (the TS signIn helper's first call): a pairing code
        for a person signed in elsewhere to approve."""
        req = {} if what is None else {"what": bounded_str(what, "what")}
        ans = self._t.unary("Access", "Pair", req)
        return {"pairing": ans.get("pairing", ""), "code": ans.get("code", ""),
                "at": ans.get("at", "")}

    def paired(self, pairing):
        """Access.Paired: waits server-side for approval, answers a session."""
        return Session.from_wire(self._t.unary(
            "Access", "Paired",
            {"pairing": bounded_str(pairing, "pairing", max_len=4096)}))

    def me(self):
        ans = self._t.unary("Access", "Me", {})
        with_ = ans.get("key") if ans.get("with") == "key" else "session"
        return {"person": Person.from_wire(ans.get("person")), "with": with_}

    def sign_out(self):
        self._t.unary("Access", "SignOut", {})

    def create_key(self, *, expires=None, name=None, labels=None, tags=None):
        req = describing(name, labels, tags)
        if expires is not None:
            req["expires"] = timestamp_in(expires)
        ans = self._t.unary("Access", "CreateKey", req)
        return {"key": ApiKey.from_wire(ans.get("key") or {}),
                "secret": ans.get("secret", "")}

    def get_key(self, key):
        return ApiKey.from_wire(self._t.unary(
            "Access", "GetKey", {"key": checked("key", ref(key))}))

    def list_keys(self, *, name=None, labels=None, tags=None):
        ans = self._t.unary("Access", "ListKeys", matching(name, labels, tags))
        return [ApiKey.from_wire(w) for w in ans.get("keys") or []]

    def update_key(self, key, *, name=None, labels=None, tags=None):
        return ApiKey.from_wire(self._t.unary("Access", "UpdateKey", {
            "key": ref(key), **describing(name, labels, tags)}))

    def revoke_key(self, key):
        self._t.unary("Access", "RevokeKey", {"key": ref(key)})

    def approve(self, code):
        self._t.unary("Access", "Approve",
                      {"code": bounded_str(code, "code")})


class Nodes:
    def __init__(self, t, machines=None):
        self._t = t
        self._machines = machines

    def _all(self):
        ans = self._t.unary("Cluster", "Nodes", {})
        leader = ans.get("leader") or None
        return ([Node.control_from_wire(w, leader)
                 for w in ans.get("controls") or []]
                + [Node.member_from_wire(w) for w in ans.get("members") or []])

    def list(self, *, kind=None, membership=None):
        return [n for n in self._all()
                if (kind is None or n.kind == kind)
                and (membership is None or n.membership == membership)]

    def get(self, node):
        ans = self._t.unary("Cluster", "Node", {"node": bounded_str(node, "node")})
        if ans.get("node") == "member" or "member" in ans:
            return Node.member_from_wire(ans.get("member") or {})
        leader = self._t.unary("Cluster", "Nodes", {}).get("leader")
        return Node.control_from_wire(ans.get("control") or {}, leader)

    def machines(self, node):
        if self._machines is None:
            raise fail("invalid", "not-in-api", "node.machines needs a client")
        return self._machines.list(on=node)

    def join(self, *, kind, name, at):
        if kind not in ("worker", "ingress"):
            raise fail("invalid", "not-a-node-kind",
                       f"a node joins as worker or ingress, not {kind!r}")
        return Node.member_from_wire(self._t.unary("Cluster", "Join", {
            "node": {kind: {"name": bounded_str(name, "node name"),
                            "at": bounded_str(at, "at", max_len=1024)}}}))

    def drain(self, node, *, wait=True, timeout=None, poll_interval=0.25):
        """Drain, then (unless wait=False) poll node.get until drained.
        TS follows cluster events; polling is the documented fallback."""
        strict_bool(wait, "wait")
        timeout, poll_interval = wait_params(timeout, poll_interval)
        draining = Node.member_from_wire(
            self._t.unary("Cluster", "Drain",
                          {"node": bounded_str(node, "node")}))
        if not wait or draining.membership == "drained":
            return draining
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = self.get(node)
            if current.membership == "drained":
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"node {node} did not drain "
                           f"(membership={current.membership})")
            time.sleep(poll_interval)

    def undrain(self, node):
        return Node.member_from_wire(
            self._t.unary("Cluster", "Undrain", {"node": bounded_str(node, "node")}))

    def exclude(self, node):
        return Node.member_from_wire(
            self._t.unary("Cluster", "Exclude", {"node": bounded_str(node, "node")}))

    def include(self, node):
        return Node.member_from_wire(
            self._t.unary("Cluster", "Include", {"node": bounded_str(node, "node")}))

    def leave(self, node):
        self._t.unary("Cluster", "Leave", {"node": bounded_str(node, "node")})


class Cluster:
    def __init__(self, t):
        self._t = t

    def leadership(self):
        for ans in self._t.server_stream("Cluster", "Leadership", {}):
            leader = ans.get("leader") or {}
            yield Node.control_from_wire(leader, leader.get("name"))

    def leader(self):
        ans = self._t.unary("Cluster", "Nodes", {})
        for control in ans.get("controls") or []:
            if control.get("name") == ans.get("leader"):
                return Node.control_from_wire(control, ans.get("leader"))
        raise fail("unavailable", "no-leader",
                   "no control node is leading right now")

    def version(self):
        return ClusterVersion.from_wire(self._t.unary("Cluster", "Version", {}))

    def pool(self):
        return Pool.from_wire(self._t.unary("Cluster", "Pool", {}))

    def totals(self):
        return Totals.from_wire(self._t.unary("Cluster", "Totals", {}))


class Events:
    def __init__(self, t):
        self._t = t

    def watch(self, *, after=None, machine=None, node=None, follow=True):
        """Cluster.Events stream; kinds the TS surface hides are skipped."""
        req = {"follow": strict_bool(follow, "follow")}
        if after is not None:
            if isinstance(after, bool) or not isinstance(after, int) \
                    or after < 0:
                raise ValueError("after must be an int >= 0")
            req["after"] = after
        if machine is not None:
            req["machine"] = ref(machine)
        if node is not None:
            req["node"] = bounded_str(node, "node")
        for wire in self._t.server_stream("Cluster", "Events", req):
            event = ClusterEvent.from_wire(wire)
            if event is not None:
                yield event


class UsageReports:
    def __init__(self, t):
        self._t = t

    def get(self):
        return Reporting.from_wire(self._t.unary("UsageReports", "Get", {}))


class Licenses:
    """TS Licenses: install/get/remove. The text is the license itself;
    it is never logged, kept, or put in an error by this SDK."""

    def __init__(self, t):
        self._t = t

    def install(self, text):
        if not isinstance(text, str) or not text or len(text) > 1 << 20:
            # Never echo the text: it is the license itself.
            raise ValueError("license text must be a string of 1..1MiB")
        return LicenseSeen.from_wire(
            self._t.unary("License", "Install", {"text": text}))

    def get(self):
        return LicenseSeen.from_wire(self._t.unary("License", "Get", {}))

    def remove(self):
        return LicenseSeen.from_wire(self._t.unary("License", "Remove", {}))
