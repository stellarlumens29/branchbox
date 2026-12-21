"""Fork a running machine from a point (memory + disks), TS fork.ts parity.
Needs VIRTAX_API (+ VIRTAX_API_KEY) pointing at a real cluster."""
from virtax import connect


def fork(client, source, network):
    point = client.machine.capture(source, name=f"fork of {source.name}",
                                   wait=True)
    return client.machine.create(
        name=f"fork of {source.name}",
        from_=client.image.point(point),
        devices=[client.machine.net(network)],
        wait=True, timeout=120)


if __name__ == "__main__":
    client = connect()
    source = client.machine.list()[0]
    network = client.network.list()[0]
    clone = fork(client, source, network)
    print(clone.id, clone.phase)
    client.close()
