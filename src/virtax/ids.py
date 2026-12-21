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


def checked(kind: str, value: str) -> str:
    prefix = PREFIXES[kind]
    if not isinstance(value, str) or not value.startswith(prefix) or len(value) == len(prefix):
        raise fail("invalid", "not-an-id",
                   f"{value!r} is not the id of a {kind}: it starts with {prefix}")
    return value


def kind_of(value: str) -> str | None:
    for kind, prefix in PREFIXES.items():
        if isinstance(value, str) and value.startswith(prefix) and len(value) > len(prefix):
            return kind
    return None


def ref(thing) -> str:
    """A resource object or its id -> the id (TS ``Ref<T>``)."""
    return thing if isinstance(thing, str) else thing.id
