"""sign_in/asign_in wrappers + guest/host service runtimes.

Runtime tests do a real unix-socket gRPC round trip against the bundled
descriptor set (no cluster): a fake worker socket answers Hosted.WhoIs /
Hosted.Call, and serve_guest_service answers virtax.init.Guest
Configure/Hook plus a raw method. They skip cleanly when grpcio is not
installed, like the rest of the suite runs without it.
"""
import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from virtax import asign_in, sign_in
from virtax.errors import VirtaxError
from virtax.testing import AsyncFakeTransport, InMemoryControl

try:
    import grpc  # noqa: F401
    HAVE_GRPC = True
except ImportError:
    HAVE_GRPC = False


class SignInTests(unittest.TestCase):
    def test_sign_in_pair_then_session(self):
        started = sign_in(transport=InMemoryControl())
        self.assertEqual(started.code, "123456")
        self.assertEqual(started.at, "https://console.example.com/pair")
        session = started.session()
        self.assertTrue(session.token)
        self.assertTrue(session.person.email)

    def test_sign_in_needs_endpoint(self):
        old = os.environ.pop("VIRTAX_API", None)
        try:
            with self.assertRaises(VirtaxError) as ctx:
                sign_in()
            self.assertEqual(ctx.exception.failure.code, "no-endpoint")
        finally:
            if old is not None:
                os.environ["VIRTAX_API"] = old

    def test_asign_in_pair_then_session(self):
        async def go():
            started = await asign_in(
                transport=AsyncFakeTransport(InMemoryControl()))
            self.assertEqual(started.code, "123456")
            session = await started.session()
            self.assertTrue(session.token)
        asyncio.run(go())


@unittest.skipUnless(HAVE_GRPC, "grpcio not installed")
class GuestRuntimeTests(unittest.TestCase):
    def test_configure_hook_and_raw_method_round_trip(self):
        import grpc
        from virtax.runtime import serve_guest_service
        from virtax.transport import (_descriptor_pool, _from_wire,
                                      _message_classes, _to_wire)

        seen = {}

        class Contract:
            def init(self, *, config, machine, why):
                seen["init"] = (config, machine, why)

            def hook(self, *, moment):
                seen["hook"] = moment

        with tempfile.TemporaryDirectory() as tmp:
            socket = str(Path(tmp) / "guest.sock")
            served = serve_guest_service(
                Contract(), args=[socket],
                methods={"/example.Echo/Upper":
                         lambda b: b.upper()})
            try:
                pool = _descriptor_pool(None)
                cfg_in, cfg_out = _message_classes(pool, "Guest",
                                                   "Configure")
                hook_in, hook_out = _message_classes(pool, "Guest",
                                                     "Hook")
                channel = grpc.insecure_channel(f"unix://{socket}")
                configure = channel.unary_unary(
                    "/virtax.init.Guest/Configure",
                    request_serializer=lambda m: m.SerializeToString(),
                    response_deserializer=cfg_out.FromString)
                answer = configure(_from_wire(cfg_in, {
                    "config": json.dumps({"k": 1}),
                    "machine": "mch_test",
                    "why": "WHY_CONFIG_CHANGED"}))
                self.assertTrue(_to_wire(answer)["configured"])
                self.assertEqual(seen["init"],
                                 ({"k": 1}, "mch_test", "config-changed"))
                hook = channel.unary_unary(
                    "/virtax.init.Guest/Hook",
                    request_serializer=lambda m: m.SerializeToString(),
                    response_deserializer=hook_out.FromString)
                answer = hook(_from_wire(
                    hook_in, {"moment": "HOOK_BEFORE_CAPTURE"}))
                self.assertTrue(_to_wire(answer)["done"])
                self.assertEqual(seen["hook"], "before-capture")
                upper = channel.unary_unary(
                    "/example.Echo/Upper",
                    request_serializer=bytes,
                    response_deserializer=bytes)
                self.assertEqual(upper(b"abc"), b"ABC")
                channel.close()
            finally:
                served.close()

    def test_not_a_guest_service_without_socket_arg(self):
        from virtax.runtime import serve_guest_service
        with self.assertRaises(VirtaxError) as ctx:
            serve_guest_service(object(), args=["--flag"])
        self.assertEqual(ctx.exception.failure.code,
                         "not-a-guest-service")


@unittest.skipUnless(HAVE_GRPC, "grpcio not installed")
class HostRuntimeTests(unittest.TestCase):
    def test_who_is_and_service_call_over_worker_socket(self):
        import grpc
        from concurrent import futures
        from virtax.runtime import host_service_runtime
        from virtax.transport import (_descriptor_pool, _from_wire,
                                      _message_classes, _to_wire)

        pool = _descriptor_pool(None)
        who_in, who_out = _message_classes(pool, "Hosted", "WhoIs")
        call_in, call_out = _message_classes(pool, "Hosted", "Call")

        def who_is(request, context):
            wire = _to_wire(request)
            if wire.get("address") != "10.0.0.7":
                context.abort(grpc.StatusCode.NOT_FOUND, "no such caller")
            return _from_wire(who_out, {
                "id": "mch_placed",
                "shape": {"cpus": 2, "memory": 1073741824}})

        def call(requests, context):
            start = None
            for request in requests:
                wire = _to_wire(request)
                if "start" in wire:
                    start = wire["start"]
                elif "chunk" in wire:
                    payload = wire["chunk"].get("bytes", b"")
                    yield _from_wire(call_out, {
                        "bytes": payload.upper()})
            assert start == {"machine": "mch_placed",
                             "service": "echo", "method": "Upper"}

        with tempfile.TemporaryDirectory() as tmp:
            worker = str(Path(tmp) / "worker.sock")
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"mode": "test"}))
            server = grpc.server(futures.ThreadPoolExecutor(4))
            server.add_generic_rpc_handlers(
                (grpc.method_handlers_generic_handler(
                    "virtax.cluster.Hosted", {
                        "WhoIs": grpc.unary_unary_rpc_method_handler(
                            who_is,
                            request_deserializer=who_in.FromString,
                            response_serializer=(
                                lambda m: m.SerializeToString())),
                        "Call": grpc.stream_stream_rpc_method_handler(
                            call,
                            request_deserializer=call_in.FromString,
                            response_serializer=(
                                lambda m: m.SerializeToString())),
                    }),))
            server.add_insecure_port(f"unix://{worker}")
            server.start()
            try:
                runtime = host_service_runtime(args=[
                    "--listen=127.0.0.1:9000",
                    f"--config={config}", f"--worker={worker}"])
                self.assertEqual(runtime.listen, "127.0.0.1:9000")
                self.assertEqual(runtime.config, {"mode": "test"})
                placed = runtime.who_is("10.0.0.7")
                self.assertEqual(placed.id, "mch_placed")
                self.assertIsNone(runtime.who_is("10.0.0.99"))
                channel = runtime.service("mch_placed", "echo")
                self.assertEqual(channel.unary("Upper", b"abc"), b"ABC")
                runtime.close()
            finally:
                server.stop(0)

    def test_not_a_host_service_without_worker_args(self):
        from virtax.runtime import host_service_runtime
        with self.assertRaises(VirtaxError) as ctx:
            host_service_runtime(args=[])
        self.assertEqual(ctx.exception.failure.code, "not-a-host-service")


if __name__ == "__main__":
    unittest.main()
