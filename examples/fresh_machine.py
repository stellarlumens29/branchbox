"""Fresh machine, mirroring the TS README quick start.
Needs VIRTAX_API (+ VIRTAX_API_KEY) pointing at a real cluster."""
from virtax import GiB, connect

client = connect()
image = client.image.oci("docker.io/library/nginx:1.29")
machine = client.machine.create(name="quick-start", from_=image,
                                cpus=2, memory=GiB(2), wait=True, timeout=120)
ran = client.machine.exec(machine, ["uname", "-a"])
print(ran.text)
client.machine.stop(machine, force=True, wait=True)
client.machine.remove(machine, disks="boot")
client.close()
