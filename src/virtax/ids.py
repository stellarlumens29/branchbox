"""Typed IDs, same prefixes the TypeScript SDK checks client-side."""
from __future__ import annotations

from typing import NewType

from .errors import fail

NetworkId = NewType("NetworkId", str)
DiskId = NewType("DiskId", str)
MachineId = NewType("MachineId", str)
PointId = NewType("PointId", str)
PortId = NewType("PortId", str)
HostId = NewType("HostId", str)
GatewayId = NewType("GatewayId", str)
SshKeyId = NewType("SshKeyId", str)
CertificateId = NewType("CertificateId", str)
ZoneId = NewType("ZoneId", str)
StoreId = NewType("StoreId", str)
CredentialId = NewType("CredentialId", str)
KeyId = NewType("KeyId", str)

PREFIXES = {
    "network": "net_", "disk": "dsk_", "machine": "mch_", "point": "pnt_",
    "port": "prt_", "host": "hst_", "gateway": "gtw_", "ssh_key": "shk_",
    "certificate": "crt_", "zone": "zon_", "store": "sto_",
    "credential": "rgc_", "key": "key_",
}


def _short(value) -> str:
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def checked(kind: str, value: str) -> str:
    if not isinstance(kind, str) or kind not in PREFIXES:
        raise fail("invalid", "not-an-id-kind",
                   f"{_short(kind)} is not a virtax id kind")
    prefix = PREFIXES[kind]
    if not isinstance(value, str) or not value.startswith(prefix) \
            or len(value) == len(prefix) or len(value) > 256 \
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                   for c in value):
        raise fail("invalid", "not-an-id",
                   f"{_short(value)} is not the id of a {kind}: "
                   f"it starts with {prefix}")
    return value


def kind_of(value: str) -> str | None:
    # Same shape checked() enforces: an over-long/control-char
    # string is not an id of any kind.
    if not isinstance(value, str) or len(value) > 256 \
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                   for c in value):
        return None
    for kind, prefix in PREFIXES.items():
        if value.startswith(prefix) and len(value) > len(prefix):
            return kind
    return None


def ref(thing) -> str:
    """A resource object or its id -> the id (TS ``Ref<T>``).

    Strict: an empty/non-string/control-char id is refused here
    instead of reaching the wire as a request against nothing (or,
    worse, against whatever the server makes of it)."""
    value = thing if isinstance(thing, str) else getattr(thing, "id", None)
    if not isinstance(value, str) or not value or len(value) > 256 \
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                   for c in value):
        raise fail("invalid", "not-a-ref",
                   f"{_short(thing)} is not a resource or resource id")
    return value
