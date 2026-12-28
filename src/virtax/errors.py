"""Error model mirroring the TypeScript SDK: six failure classes, a stable
kebab-case ``code``, a human message, and the API's own fields when present.

Failure decoding mirrors TS internal/failures.ts + wire.ts failureOf():
the gRPC status picks the class, the first ``google.rpc.Status`` detail in
``grpc-status-details-bin`` names the failure (its message type, kebab-cased
or renamed), else the API's reason sentence maps through BY_REASON, else a
slug of the message. Codes outside KNOWN_CODES are marked ``proposed``.
The code tables are interoperability data from the Apache-2.0 TS SDK
(boxd-sh/virtax sdk/typescript), kept in parity so Python callers match on
exactly the codes TypeScript callers do.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

FailureClass = Literal[
    "invalid", "missing", "conflict", "exhausted", "forbidden", "unavailable"
]

FAILURE_CLASSES: tuple[str, ...] = (
    "invalid", "missing", "conflict", "exhausted", "forbidden", "unavailable",
)

# gRPC status -> failure class, same mapping the TS wire uses.
GRPC_STATUS_TO_CLASS = {
    3: "invalid",        # INVALID_ARGUMENT
    5: "missing",        # NOT_FOUND
    9: "conflict",       # FAILED_PRECONDITION
    8: "exhausted",      # RESOURCE_EXHAUSTED
    7: "forbidden",      # PERMISSION_DENIED
    14: "unavailable",   # UNAVAILABLE
}

GRPC_STATUS_NAMES = {
    0: "OK", 1: "CANCELLED", 2: "UNKNOWN", 3: "INVALID_ARGUMENT",
    4: "DEADLINE_EXCEEDED", 5: "NOT_FOUND", 6: "ALREADY_EXISTS",
    7: "PERMISSION_DENIED", 8: "RESOURCE_EXHAUSTED",
    9: "FAILED_PRECONDITION", 10: "ABORTED", 11: "OUT_OF_RANGE",
    12: "UNIMPLEMENTED", 13: "INTERNAL", 14: "UNAVAILABLE",
    15: "DATA_LOSS", 16: "UNAUTHENTICATED",
}

RENAMED: dict[str, str] = {'DiskHeld': 'disk-held-by-point',
 'Mismatch': 'devices-do-not-line-up',
 'NoInit': 'no-init-inside',
 'NotDrained': 'node-not-drained',
 'NotWorker': 'not-a-worker',
 'Unneeded': 'unneeded-certificate'}

BY_REASON: dict[str, str] = {'a command of that name runs in the machine already': 'exec-name-taken',
 'a connected network imports at least one route target and exports at least one': 'no-targets',
 'a connected network needs a range of its own': 'no-range-given',
 'a disk can be made larger, never smaller': 'not-smaller',
 'a frozen disk can be copied, and no machine can have it as a block': 'disk-frozen',
 'a host that passes TLS through has no certificate': 'unneeded-certificate',
 'a layer of memory has this name already': 'layer-exists',
 'a machine cannot lose the block it starts from': 'boot-block-stays',
 'a machine has the disk as a block': 'disk-in-use',
 'a machine made from a point takes its kind, its size and what it runs from the point': 'not-from-point',
 'a machine with a gic-v2 has at most 8 processors': 'gic-v2-processors',
 'a name on the path is too long': 'too-long',
 'a name, a label or a tag is longer than it may be, or there are too many of something': 'over-limit',
 'a net of the machine was given no tap': 'no-tap',
 'a part of a rule cannot be read': 'rule-not-read',
 'a part of the path is not a directory': 'not-directory',
 'a point still has the disk': 'disk-held-by-point',
 "a running machine's memory changes in steps of 128 MiB from what it started with": 'not-a-step',
 'a vmm still has the memory the region is part of': 'region-in-use',
 "a worker's own disk has no room to keep all of it": 'no-room-to-pin',
 'an ACME issuer proving over HTTP cannot get a certificate for a wildcard': 'cannot-prove-wildcard',
 "an efi machine runs nothing of virtax's, so it takes no command, variables, secrets or guest services": 'nothing-inside',
 "an issuer that proves over DNS can only get names in the cluster's zones": 'outside-zones',
 'another host has this name in DNS': 'host-name-taken',
 'another net in the cluster has the address': 'address-taken',
 'another worker has not let the disk go yet': 'disk-not-let-go',
 'another zone already covers this name, or a name under it': 'zone-taken',
 'efi machines of arm64 are not there yet: the firmware for them is not part of virtax': 'no-firmware-there',
 'fewer or more bytes arrived than the write said it would send': 'size-mismatch',
 'hosts or certificates still use names in the zone': 'zone-in-use',
 'hosts still show the certificate': 'certificate-in-use',
 'it is still being made': 'not-ready',
 'machines still have nets on the network': 'network-in-use',
 'more than the machine can be grown to': 'over-most',
 "no address of the machines' block is free": 'no-address-free',
 'no certificate and no issuer were given, and the configuration names no default issuer': 'no-issuer',
 'no command of that name is kept in the machine': 'no-such-exec',
 'no command was given, and the boot disk was not made from an image that says what to run': 'nothing-to-run',
 'no control node is leading right now': 'no-leader',
 'no machine on this worker has this address': 'no-such-caller',
 'no port is free': 'no-free-port',
 'no program is waiting with this code; it may have taken too long': 'no-such-pairing',
 'no such API key': 'no-such-key',
 'no such certificate': 'no-such-certificate',
 'no such connection waits to be taken': 'no-such-connection',
 'no such disk': 'no-such-disk',
 'no such gateway': 'no-such-gateway',
 'no such host': 'no-such-host',
 'no such image': 'no-such-image',
 'no such layer of memory': 'no-such-layer',
 'no such machine': 'no-such-machine',
 'no such network': 'no-such-network',
 'no such node': 'no-such-node',
 'no such point': 'no-such-point',
 'no such public port': 'no-such-port',
 'no such range': 'no-such-range',
 'no such region': 'no-such-region',
 'no such registry credential': 'no-such-credential',
 'no such secret': 'no-such-secret',
 'no such secret store': 'no-such-store',
 'no such sign-in is under way; it may have taken too long': 'no-such-attempt',
 'no such volume': 'no-such-volume',
 'no such zone': 'no-such-zone',
 'no worker has room for the machine': 'no-room',
 'nothing is at this path': 'not-found',
 'nothing listens there inside the machine': 'nothing-listens',
 'nothing of virtax runs inside an efi machine': 'no-init-inside',
 'only a certificate from an issuer can be got anew': 'not-issued',
 'only a person who is signed in can do this, not an API key': 'needs-person',
 'only a regular file can be read or written this way': 'not-regular',
 'only a shared layer can be written out': 'not-shared',
 'only an arm64 machine has an interrupt controller to choose': 'no-interrupt-controller-there',
 'regions still have the layer under them': 'layer-in-use',
 'something inside the machine listens there already': 'in-use',
 'something is at this path already': 'exists',
 'something still refers to a secret in the store': 'store-in-use',
 'something still refers to the secret': 'secret-in-use',
 'symlinks on the path lead in a circle': 'loop',
 "the address is not one of the network's range": 'not-of-the-network',
 "the address is not one of the range's": 'not-in-range',
 "the boot block is not one of the machine's blocks": 'no-boot-block',
 'the boot disk is of another architecture than the machine': 'other-architecture',
 'the call does not prove who is calling': 'unproven',
 'the caller cannot be told apart from other programs on the worker': 'unknown-caller',
 "the certificate does not cover the host's name in DNS": 'not-covered',
 'the cluster has no license': 'no-license',
 'the cluster made this record, and only the cluster changes it': 'made-by-cluster',
 'the configuration has no such guest service': 'no-such-guest-service',
 'the configuration has no such host service': 'no-such-host-service',
 'the configuration has no such issuer': 'no-such-issuer',
 'the configuration names no provider to sign in with': 'no-provider',
 "the credential is for another registry than the image's": 'other-registry',
 'the devices do not line up with the point the machine is to start from': 'devices-do-not-line-up',
 'the directory is not empty': 'not-empty',
 'the disk could not be made, and never becomes ready': 'never-ready',
 'the disk under the file system failed': 'io-error',
 'the disk was let go by a move that did not finish, and its newest writes were never made whole in the pool': 'disk-not-whole',
 'the file of this name is not a library this root can load': 'not-a-library',
 'the file system cannot be written': 'read-only',
 'the file system is full': 'no-space',
 'the gateway has no such key': 'no-such-ssh-key',
 'the gateway has this key already': 'key-twice',
 "the layer's pages are not all there yet": 'layer-incomplete',
 'the longest a machine may be held still is more than nothing': 'not-a-span',
 'the machine cannot be built on this worker': 'cannot-start',
 'the machine cannot do this in the phase it is in': 'wrong-phase',
 'the machine has a block or a net of this name already': 'name-in-use',
 'the machine has no block or net of this name': 'no-such-device',
 'the machine has no such guest service': 'no-such-service',
 'the machine has no such user': 'no-such-user',
 "the machine's assets have no library of this name": 'no-such-library',
 "the machine's state cannot be taken now": 'cannot-save',
 "the machine's user may not do this here": 'denied',
 "the machine's worker, or init in the machine, does not answer": 'unreachable',
 'the name is not in the zone': 'not-in-zone',
 'the net is on a connected network, which the outside reaches through the fabric it is connected to': 'net-connected',
 'the network is not connected to anything outside the cluster': 'not-connected',
 'the node is not a worker': 'not-a-worker',
 'the path is in use, as a mount point is': 'busy',
 'the point could not be kept, and never becomes ready': 'point-failed',
 'the pool has no free segment': 'pool-full',
 'the port is taken': 'port-taken',
 'the provider vouches for this person, and the configuration does not let them in': 'not-admitted',
 "the provider's answer does not vouch for anyone": 'refused',
 "the range is not within the addresses the cluster gives machines, or holds the gateway's address": 'not-in-addresses',
 'the range of a connected network shares addresses with the addresses the cluster gives its own machines': 'in-own-addresses',
 "the range shares addresses with another network's range, or holds an address a net already has": 'range-taken',
 "the range's addresses are for hosts, and none of their ports is given out": 'not-for-ports',
 "the routed network or one of the route targets is reserved in the cluster's configuration, and no network may name it": 'reserved-in-the-fabric',
 'the secrets do not hold a certificate and the key that goes with it': 'not-a-certificate',
 'the text is not a license this cluster takes': 'not-taken',
 'the two paths are on different file systems': 'cross-device',
 'the volume cannot be served now': 'cannot-serve',
 'the worker is of another architecture than what is pinned': 'worker-other-architecture',
 'the worker still has machines on it': 'node-not-drained',
 'the worker the machine is on has no endpoint in the fabric with a session up': 'no-endpoint-there',
 'the zone has no such record': 'no-such-record',
 'this is a directory': 'is-directory',
 'this is not a block of addresses': 'not-a-block',
 'this is not a number a fabric knows a routed network by': 'not-a-vni',
 'this is not a path: it is empty or has a zero byte in it': 'bad-path',
 "this is not a public key in OpenSSH's form": 'not-a-key',
 'this is not a route target': 'not-a-target',
 'this is not the name of a signal': 'not-a-signal',
 'this vmm already has a machine': 'occupied',
 'this vmm has no machine': 'unoccupied',
 'two devices of a machine have the same name': 'name-twice',
 'what the disk holds cannot be vouched for: a layer it shares names a place in the pool that another layer holds': 'disk-in-doubt',
 'what the machine was handed to start from does not match the way it boots': 'wrong-fittings'}

KNOWN_CODES: frozenset[str] = frozenset(['address-taken',
 'api-unreachable',
 'bad-path',
 'boot-block-stays',
 'busy',
 'cancelled',
 'cannot-prove-wildcard',
 'certificate-in-use',
 'certificate-refused',
 'closed',
 'connection-lost',
 'cross-device',
 'denied',
 'devices-do-not-line-up',
 'disk-frozen',
 'disk-held-by-point',
 'disk-in-doubt',
 'disk-in-use',
 'disk-not-let-go',
 'disk-not-whole',
 'exec-name-taken',
 'exists',
 'gic-v2-processors',
 'host-name-taken',
 'in-own-addresses',
 'io-error',
 'is-directory',
 'key-twice',
 'loop',
 'made-by-cluster',
 'name-in-use',
 'name-twice',
 'needs-person',
 'net-connected',
 'network-in-use',
 'never-ready',
 'no-address-free',
 'no-endpoint-there',
 'no-firmware-there',
 'no-free-port',
 'no-init-inside',
 'no-interrupt-controller-there',
 'no-issuer',
 'no-leader',
 'no-license',
 'no-provider',
 'no-range-given',
 'no-room',
 'no-room-to-pin',
 'no-space',
 'no-such-attempt',
 'no-such-certificate',
 'no-such-credential',
 'no-such-device',
 'no-such-disk',
 'no-such-exec',
 'no-such-gateway',
 'no-such-guest-service',
 'no-such-host',
 'no-such-host-service',
 'no-such-issuer',
 'no-such-key',
 'no-such-machine',
 'no-such-network',
 'no-such-node',
 'no-such-pairing',
 'no-such-point',
 'no-such-port',
 'no-such-range',
 'no-such-record',
 'no-such-secret',
 'no-such-service',
 'no-such-ssh-key',
 'no-such-store',
 'no-such-user',
 'no-such-zone',
 'no-targets',
 'node-not-drained',
 'not-a-block',
 'not-a-certificate',
 'not-a-key',
 'not-a-port',
 'not-a-signal',
 'not-a-span',
 'not-a-step',
 'not-a-target',
 'not-a-vni',
 'not-a-worker',
 'not-admitted',
 'not-arriving',
 'not-connected',
 'not-covered',
 'not-directory',
 'not-empty',
 'not-for-ports',
 'not-found',
 'not-given',
 'not-heard',
 'not-in-addresses',
 'not-in-range',
 'not-in-zone',
 'not-issued',
 'not-moving',
 'not-of-the-network',
 'not-ready',
 'not-regular',
 'not-settled',
 'not-smaller',
 'not-taken',
 'nothing-listens',
 'nothing-to-run',
 'other-architecture',
 'other-registry',
 'outcome-unknown',
 'outside-zones',
 'over-limit',
 'over-most',
 'point-failed',
 'port-not-given',
 'port-taken',
 'range-taken',
 'read-only',
 'refused',
 'reserved-in-the-fabric',
 'rule-not-read',
 'rules-not-agreed',
 'runs-there',
 'secret-in-use',
 'size-mismatch',
 'store-in-use',
 'timed-out',
 'too-long',
 'unneeded-certificate',
 'unproven',
 'unreachable',
 'worker-other-architecture',
 'wrong-phase',
 'zone-in-use',
 'zone-taken'])



@dataclass(frozen=True)
class Failure:
    cls: FailureClass
    code: str
    message: str
    fields: dict[str, Any] = field(default_factory=dict)
    proposed: bool = False  # True when this SDK, not the API, named the code

    def __post_init__(self):
        # Server-supplied message/code are untrusted text headed for
        # logs and terminals: bound them, strip control characters
        # (escape-sequence injection), never let a megabyte message
        # ride an exception through the caller's stack.
        message = self.message if isinstance(self.message, str) \
            else str(self.message)
        message = "".join(c if ord(c) >= 32 and ord(c) != 127 else " "
                          for c in message[:4096])
        object.__setattr__(self, "message", message)
        code = self.code if isinstance(self.code, str) else "unknown"
        code = "".join(c if ord(c) >= 32 and ord(c) != 127 else "-"
                       for c in code[:128]) or "unknown"
        object.__setattr__(self, "code", code)
        if self.cls not in FAILURE_CLASSES:
            object.__setattr__(self, "cls", "unavailable")
        if not isinstance(self.fields, dict):
            object.__setattr__(self, "fields", {})
        elif len(self.fields) > 256:
            object.__setattr__(self, "fields",
                               dict(list(self.fields.items())[:256]))


class VirtaxError(Exception):
    """Every failure a caller can act on. Match on ``failure.cls``/``code``;
    the API's own fields ride in ``failure.fields`` (camelCase keys, as TS)."""

    def __init__(self, failure: Failure):
        super().__init__(failure.message)
        self.failure = failure

    @property
    def cls(self) -> str:
        return self.failure.cls

    @property
    def code(self) -> str:
        return self.failure.code

    @property
    def fields(self) -> dict[str, Any]:
        return self.failure.fields


def fail(cls: FailureClass, code: str, message: str, **fields: Any) -> VirtaxError:
    return VirtaxError(Failure(cls, code, message, fields, proposed=True))


def failed(error: object, cls: str | None = None) -> bool:
    return isinstance(error, VirtaxError) and (cls is None or error.cls == cls)


def kebab(name: str) -> str:
    """Proto message name -> failure code, as TS kebab()."""
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", name)
    name = re.sub(r"([A-Z])([A-Z][a-z])", r"\1-\2", name)
    return name.lower()


def _slug(reason) -> str:
    if not isinstance(reason, str):
        return ""
    return re.sub(r"[^a-z0-9]+", "-", reason[:512].lower()).strip("-")


def _camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda m: m.group(1).upper(), name)


def fields_of(raw: dict) -> dict[str, Any]:
    """Detail message fields as TS fieldsOf(): camelCase keys, secret refs
    flattened to store+name, lacks reshaped, path bytes decoded, empties out."""
    fields: dict[str, Any] = {}
    if not isinstance(raw, dict):
        return fields
    for name, value in list(raw.items())[:256]:
        if name == "secret" and isinstance(value, dict):
            if value.get("store"):
                fields["store"] = value["store"]
            if value.get("name") is not None:
                fields["name"] = value["name"]
        elif name == "lacks" and isinstance(value, list):
            lacks = []
            for one in value:
                if isinstance(one, dict):
                    for key, inner in one.items():
                        if isinstance(inner, dict):
                            lacks.append({"key": _camel(key), **inner})
            if lacks:
                fields["lacks"] = lacks
        elif name == "path" and isinstance(value, (bytes, bytearray)):
            fields[name] = bytes(value).decode(errors="surrogateescape")
        elif value not in ("", None):
            fields[_camel(name) if isinstance(name, str) else name] = value
    return fields


def failure_from(cls: str, message: str, detail_type: str | None = None,
                 detail_fields: dict | None = None) -> Failure:
    """TS failure(): detail type name wins, then the reason sentence."""
    name = detail_type.rsplit(".", 1)[-1] \
        if isinstance(detail_type, str) and detail_type else None
    if name is not None:
        code = RENAMED.get(name) or (
            "no-such-ssh-key" if name == "NoSuchSshKey" else kebab(name))
    elif isinstance(message, str) and message in BY_REASON:
        code = BY_REASON[message]
    elif message == "":
        code = "unreachable" if cls == "unavailable" else cls
    else:
        code = _slug(message)
    if not code:
        code = "unknown"
    typed = code in KNOWN_CODES and (
        name is not None
        or (isinstance(message, str) and message in BY_REASON))
    return Failure(cls, code,
                   message if isinstance(message, str) else "",
                   fields_of(detail_fields or {}),
                   proposed=not typed)


# -- google.rpc.Status wire decoding (pure Python; no protobuf needed) ----

def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


def _parse_fields(data: bytes) -> list[tuple[int, int, Any]]:
    """[(field_number, wire_type, value)] for wire types 0/1/2/5.
    Bounded: status details are server bytes, not a memory budget."""
    if len(data) > 1 << 20:
        raise ValueError("status details too large")
    out, pos = [], 0
    while pos < len(data):
        if len(out) >= 4096:
            raise ValueError("too many status detail fields")
        tag, pos = _read_varint(data, pos)
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError("field number 0")
        if wire == 0:
            value, pos = _read_varint(data, pos)
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            value, pos = data[pos:pos + length], pos + length
            if len(value) != length:
                raise ValueError("truncated length-delimited field")
        elif wire == 1:
            value, pos = data[pos:pos + 8], pos + 8
            if len(value) != 8:
                raise ValueError("truncated 64-bit field")
        elif wire == 5:
            value, pos = data[pos:pos + 4], pos + 4
            if len(value) != 4:
                raise ValueError("truncated 32-bit field")
        else:
            raise ValueError(f"wire type {wire}")
        out.append((number, wire, value))
    return out


def decode_status_details(data: bytes | None) -> dict | None:
    """grpc-status-details-bin -> {code, message, details:[(type, value)]},
    or None when absent/unreadable (TS detailOf swallows decode errors)."""
    if not data:
        return None
    try:
        status = {"code": 0, "message": "", "details": []}
        for number, wire, value in _parse_fields(bytes(data)):
            if number == 1 and wire == 0:
                status["code"] = value
            elif number == 2 and wire == 2:
                status["message"] = value.decode(errors="replace")
            elif number == 3 and wire == 2:
                type_url, inner = "", b""
                for n2, w2, v2 in _parse_fields(value):
                    if n2 == 1 and w2 == 2:
                        type_url = v2.decode(errors="replace")
                    elif n2 == 2 and w2 == 2:
                        inner = v2
                status["details"].append(
                    (type_url.rsplit("/", 1)[-1], inner))
        return status
    except Exception:
        return None


def detail_type_names(data: bytes | None) -> list[str]:
    status = decode_status_details(data)
    return [name for name, _ in status["details"]] if status else []


def _generic_value(value: bytes) -> Any:
    """Length-delimited detail field without a descriptor: plain text
    first (ids/names are printable; nested tags rarely are), then a
    nested message if it parses as one, else raw bytes."""
    try:
        text = value.decode()
        if text and all(ch.isprintable() or ch in "\n\t" for ch in text) \
                and not any(ord(ch) < 0x20 for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    try:
        nested = _parse_fields(value)
        if nested and all(n < 1000 for n, _, _ in nested):
            return _generic_fields(value)
    except Exception:
        pass
    return value


def _generic_fields(data: bytes) -> dict:
    out: dict[Any, Any] = {}
    for number, wire, value in _parse_fields(data):
        item = _generic_value(value) if wire == 2 else value
        if number in out:
            out[number] = (out[number] if isinstance(out[number], list)
                           else [out[number]]) + [item]
        else:
            out[number] = item
    return out


def _enum_word(value: str) -> str:
    """PHASE_RUNNING -> running; INTERRUPT_CONTROLLER_GIC_V2 -> gic-v2 is
    the descriptor-aware path's job, this is the shared-prefix fallback."""
    parts = value.split("_")
    return "-".join(parts[1:]).lower() if len(parts) > 1 else value.lower()


def _pool_fields(pool, type_name: str, value: bytes) -> dict | None:
    """Decode a detail message by name from a descriptor pool, TS words()
    style: enum values become their hyphenated word, field names stay
    proto_case for fields_of() to camelCase."""
    try:
        from google.protobuf import json_format, message_factory
        name = type_name
        try:
            desc = pool.FindMessageTypeByName(name)
        except KeyError:
            if not name.startswith("virtax.init."):
                return None
            # init failures ride under init's name; control declares the same
            desc = pool.FindMessageTypeByName(
                "virtax.control.inside." + name[len("virtax.init."):])
        factory = message_factory.MessageFactory(pool)
        get = getattr(factory, "GetPrototype", None) \
            or message_factory.GetMessageClass
        msg = get(desc)()
        msg.ParseFromString(value)
        raw = json_format.MessageToDict(
            msg, preserving_proto_field_name=True,
            use_integers_for_enums=False)

        def words(desc_, data):
            if not isinstance(data, dict):
                return data
            out = {}
            for fname, fval in data.items():
                fdesc = desc_.fields_by_name.get(fname)
                if fdesc is not None and fdesc.enum_type is not None:
                    names = [v.name for v in fdesc.enum_type.values]
                    own = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2",
                                 fdesc.enum_type.name).upper() + "_"
                    if all(n.startswith(own) for n in names):
                        prefix = own
                    else:
                        prefix = names[0] if names else ""
                        while prefix and not all(
                                n.startswith(prefix) for n in names):
                            prefix = prefix[:prefix.rfind(
                                "_", 0, len(prefix) - 1) + 1]
                    def said(one):
                        return (one[len(prefix):].lower().replace("_", "-")
                                if isinstance(one, str) else one)
                    out[fname] = ([said(v) for v in fval]
                                  if isinstance(fval, list) else said(fval))
                elif fdesc is not None and fdesc.message_type is not None \
                        and isinstance(fval, list):
                    out[fname] = [words(fdesc.message_type, v) for v in fval]
                elif fdesc is not None and fdesc.message_type is not None \
                        and isinstance(fval, dict):
                    out[fname] = words(fdesc.message_type, fval)
                else:
                    out[fname] = fval
            return out

        return words(desc, raw)
    except Exception:
        return None


def detail_fields(type_name: str, value: bytes, pool=None) -> dict:
    """Named fields when a descriptor pool knows the type; otherwise a
    generic wire decode keyed by field number (code still names itself)."""
    if pool is not None:
        named = _pool_fields(pool, type_name, value)
        if named is not None:
            return named
    try:
        return _generic_fields(value)
    except Exception:
        return {}


def failure_of(status: int, message: str, details_bin: bytes | None = None,
               pool=None) -> VirtaxError:
    """TS failureOf(): one gRPC error -> VirtaxError, details included."""
    status_decoded = decode_status_details(details_bin)
    details = status_decoded["details"] if status_decoded else []
    if details and details[0][0] == "virtax.cluster.OutcomeUnknown":
        return VirtaxError(Failure(
            "unavailable", "outcome-unknown",
            message or "the call may or may not have been carried out"))
    if status == 4:  # DEADLINE_EXCEEDED
        return VirtaxError(Failure(
            "unavailable", "timed-out",
            message or "the call took longer than it was given"))
    if status == 12 and message in ("", "Not yet implemented"):
        return VirtaxError(Failure(
            "unavailable", "not-in-api", "the API does not do this yet",
            proposed=True))
    if status == 1:  # CANCELLED
        return VirtaxError(Failure(
            "unavailable", "cancelled", message or "the call was cancelled"))
    cls = GRPC_STATUS_TO_CLASS.get(status)
    if cls is None:
        code = GRPC_STATUS_NAMES.get(status, "unknown").lower().replace("_", "-")
        return VirtaxError(Failure("unavailable", code, message or code,
                                   proposed=True))
    if details:
        type_name, value = details[0]
        return VirtaxError(failure_from(
            cls, message, type_name, detail_fields(type_name, value, pool)))
    return VirtaxError(failure_from(cls, message))
