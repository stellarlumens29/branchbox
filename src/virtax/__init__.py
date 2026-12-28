"""Python SDK for virtax: fast microVMs, disks, networks and points
(snapshots with memory) under one API. Mirrors the TypeScript SDK surface
for the core namespaces; see ARCHITECTURE.md for coverage vs TS.
"""
from .aclient import AsyncClient, AsyncSignIn, aconnect, asign_in
from .client import Client, SignIn, connect, sign_in
from .convert import block_device, net_device
from .errors import Failure, VirtaxError, failed
from .ids import checked as _checked
from .ids import kind_of
from .models import (ApiKey, Arrival, Certificate, ClusterEvent,
                     ClusterVersion, Disk, DnsRecord, ExecResult, FsEntry,
                     GiB, GuestService, Host, HostService, Image, Issuer,
                     License, LicenseSeen, Machine, MiB, MoveProgress,
                     Network, Node, Person, Point, Pool, PublicPort,
                     PublicRange, RegistryCredential, Reporting, Secret,
                     SecretRef, SecretStore, Session, SshGateway, SshKey,
                     Totals, UsageReport, Zone)
from .runtime import (HostServiceRuntime, ServedGuestService,
                      host_service_runtime, serve_guest_service)
from .streams import (AsyncDuplex, AsyncGuestChannel, AsyncProcess, Duplex,
                      GuestChannel, Process)

__version__ = "0.2.0"


class _Ids:
    """id.machine("mch_...") validators, like TS ``id``."""
    def __getattr__(self, kind):
        if kind.startswith("_"):
            raise AttributeError(kind)
        return lambda value: _checked(kind, value)
    kind = staticmethod(kind_of)


id = _Ids()

__all__ = [
    "connect", "aconnect", "Client", "AsyncClient", "VirtaxError", "Failure",
    "sign_in", "asign_in", "SignIn", "AsyncSignIn",
    "serve_guest_service", "host_service_runtime", "ServedGuestService",
    "HostServiceRuntime",
    "failed", "id", "GiB", "MiB", "Network", "Disk", "Point", "Machine",
    "Image", "ExecResult", "FsEntry", "block_device", "net_device",
    "PublicRange", "PublicPort", "SshKey", "SshGateway", "Host", "Zone",
    "DnsRecord", "SecretRef", "SecretStore", "Secret", "RegistryCredential",
    "Issuer", "Certificate", "Node", "ClusterVersion", "Pool", "Totals",
    "ClusterEvent", "Person", "Session", "ApiKey", "GuestService",
    "HostService", "UsageReport", "Reporting", "License", "LicenseSeen",
    "MoveProgress", "Arrival", "Duplex", "Process", "GuestChannel",
    "AsyncDuplex", "AsyncProcess", "AsyncGuestChannel",
    "__version__",
]
