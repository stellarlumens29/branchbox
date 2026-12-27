"""Duplex / Process / GuestChannel, mirroring TS common.Duplex,
machine.Process and services.GuestChannel over the bidi transport.

Sync versions pump the call on a daemon thread with queues, so write()
never blocks on the reader and output can be iterated as it arrives.
Async versions pump with an asyncio task. ``close()`` gives the call up
(request side ended, further answers dropped); ``end()`` half-closes
politely and lets answers drain.
"""
from __future__ import annotations

import asyncio
import queue
import threading

from .convert import bytes_in, enum_value
from .errors import fail
from .ids import ref

_END = object()
# Bounded queues everywhere: a fast guest/process (or a writer
# outrunning the transport) must apply backpressure, not grow
# memory without bound while the consumer is slow or absent.
MAX_QUEUE_ITEMS = 256
MAX_COLLECT_ITEMS = 100_000


def _bytes(data) -> bytes:
    return bytes_in(data, "stream data")


def _chunk_bytes(item: dict) -> bytes:
    value = item.get("bytes", b"")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    import base64
    return base64.b64decode(value) if isinstance(value, str) else b""


class _QueueIterable:
    def __init__(self, maxsize=MAX_QUEUE_ITEMS):
        self._q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._error = None
        self._closed = threading.Event()
        self._terminal = False

    def push(self, item):
        """Blocking backpressure; False when closed (consumer gone),
        so the pump thread stops instead of piling up answers."""
        while not self._closed.is_set():
            try:
                self._q.put(item, timeout=0.05)
                return True
            except queue.Full:
                continue
        return False

    def _put_sentinel(self):
        # Never block the finishing thread on a full queue: the
        # sentinel lands once the consumer drains, and wait()/
        # collect() timeouts stay meaningful meanwhile.
        try:
            self._q.put_nowait(_END)
        except queue.Full:
            threading.Thread(target=self._q.put, args=(_END,),
                             daemon=True,
                             name="virtax-queue-sentinel").start()

    def end(self):
        if not self._terminal:
            self._terminal = True
            self._put_sentinel()

    def fail(self, error):
        if not self._terminal:
            self._terminal = True
            self._error = error
            self._put_sentinel()

    def close(self):
        self._closed.set()

    def __iter__(self):
        while True:
            item = self._q.get()
            if item is _END:
                if self._error is not None:
                    raise self._error
                return
            yield item

    def collect(self, timeout=None):
        """All items until _END, bounded by timeout seconds total
        and MAX_COLLECT_ITEMS. Raises fail(unavailable, timed-out)
        instead of hanging forever when the far side never answers
        -- a guest service still starting must be retryable, not a
        180s stall."""
        import time as _time
        deadline = None if timeout is None else _time.monotonic() + timeout
        out = []
        while True:
            wait = None
            if deadline is not None:
                wait = deadline - _time.monotonic()
                if wait <= 0:
                    raise fail("unavailable", "timed-out",
                               "no answer within the call timeout")
            try:
                item = self._q.get(timeout=wait)
            except queue.Empty:
                raise fail("unavailable", "timed-out",
                           "no answer within the call timeout") from None
            if item is _END:
                if self._error is not None:
                    raise self._error
                return out
            out.append(item)
            if len(out) > MAX_COLLECT_ITEMS:
                raise fail("unavailable", "too-large",
                           "stream produced too many items to collect")


class _SyncCall:
    """One bidi call on a thread: bounded request queue in,
    bounded answer queue out (backpressure both ways)."""

    def __init__(self, transport, service, method, start_requests):
        self._requests: queue.Queue = queue.Queue(
            maxsize=MAX_QUEUE_ITEMS)
        self._closed = False
        for request in start_requests:
            self._requests.put(request)
        self.answers = _QueueIterable()
        self._thread = threading.Thread(
            target=self._pump, args=(transport, service, method),
            daemon=True, name=f"virtax-{service}-{method}")
        self._thread.start()

    def _request_iter(self):
        while True:
            item = self._requests.get()
            if item is _END:
                return
            yield item

    def _pump(self, transport, service, method):
        try:
            for answer in transport.bidi(service, method,
                                         self._request_iter()):
                if self._closed:
                    break
                if not self.answers.push(answer):
                    break
            self.answers.end()
        except BaseException as error:  # surfaced to the reader
            if self._closed:
                self.answers.end()
            else:
                self.answers.fail(error)

    def send(self, request: dict):
        while not self._closed:
            try:
                self._requests.put(request, timeout=0.05)
                return
            except queue.Full:
                continue
        raise fail("unavailable", "closed", "the call is closed")

    def _put_sentinel(self):
        try:
            self._requests.put_nowait(_END)
        except queue.Full:
            threading.Thread(target=self._requests.put,
                             args=(_END,), daemon=True,
                             name="virtax-request-sentinel").start()

    def end(self):
        self._put_sentinel()

    def close(self):
        self._closed = True
        self.answers.close()
        self._put_sentinel()


class Duplex:
    """TS Duplex: output bytes in, write/end/close out. ``field`` is the
    request oneof member carrying chunks (typed for console, chunk for
    tunnel/call)."""

    def __init__(self, transport, service, method, start_requests,
                 field="chunk"):
        self._call = _SyncCall(transport, service, method, start_requests)
        self._field = field
        self.output = self._output()

    def _output(self):
        for answer in self._call.answers:
            yield _chunk_bytes(answer)

    def write(self, data):
        self._call.send({self._field: {"bytes": _bytes(data)}})

    def end(self):
        self._call.end()

    def close(self):
        self._call.close()


class Process:
    """TS Process: output + errors byte streams, stdin via write/end,
    resize/signal, and how it ended via wait()/exit_result:
    {"code": n} | {"signal": name} | {"taken": True}."""

    def __init__(self, transport, method, start_request):
        self._call = _SyncCall(transport, "Inside", method, [start_request])
        self._out, self._err = _QueueIterable(), _QueueIterable()
        self.output, self.errors = iter(self._out), iter(self._err)
        self._exit_event = threading.Event()
        self._exit_result: dict | None = None
        self._exit_error: BaseException | None = None
        threading.Thread(target=self._drain, daemon=True,
                         name="virtax-process").start()

    def _finish(self, result):
        if self._exit_result is None and self._exit_error is None:
            self._exit_result = result
        self._out.end()
        self._err.end()
        self._exit_event.set()

    def _drain(self):
        try:
            for item in self._call.answers:
                if "output" in item:
                    self._out.push(
                        _chunk_bytes({"bytes": item["output"]}))
                elif "errors" in item:
                    self._err.push(
                        _chunk_bytes({"bytes": item["errors"]}))
                elif "exited" in item:
                    exited = item["exited"] or {}
                    self._finish({"signal": exited["signal"]}
                                 if "signal" in exited
                                 else {"code": int(exited.get("code", 0))})
                    return
                elif "taken" in item:
                    self._finish({"taken": True})
                    return
            self._finish({"signal": "lost"})
        except BaseException as error:
            self._exit_error = error
            self._out.fail(error)
            self._err.fail(error)
            self._exit_event.set()

    def write(self, data):
        self._call.send({"typed": {"bytes": _bytes(data)}})

    def end(self):
        self._call.send({"typed": {"end": True}})
        self._call.end()

    def close(self):
        self._out.close()
        self._err.close()
        self._call.close()

    def resize(self, columns, rows):
        self._call.send({"typed": {"resize": {"columns": columns,
                                              "rows": rows}}})

    def signal(self, signal):
        self._call.send({"typed": {"signal": enum_value(signal, "signal")}})

    def wait(self, timeout=None) -> dict:
        if not self._exit_event.wait(timeout):
            raise fail("unavailable", "timed-out",
                       "the command has not ended yet")
        if self._exit_error is not None:
            raise self._exit_error
        return dict(self._exit_result or {"signal": "lost"})

    @property
    def exit_result(self) -> dict | None:
        return dict(self._exit_result) if self._exit_result else None


class GuestStream:
    def __init__(self, call: _SyncCall):
        self._call = call
        self.answers = (_chunk_bytes(a) for a in call.answers)

    def send(self, request: bytes):
        self._call.send({"chunk": {"bytes": _bytes(request)}})

    def end(self):
        self._call.end()


class GuestChannel:
    """TS GuestChannel over Inside.Call: unary + stream of raw bytes,
    for a guest service's own protocol (bring your own codec via as_())."""

    def __init__(self, transport, machine, service):
        self._t = transport
        self.machine = ref(machine)
        self.service = service

    def _start(self, method):
        return {"start": {"machine": self.machine, "service": self.service,
                          "method": method}}

    def unary(self, method, request: bytes, timeout=None) -> bytes:
        if timeout is not None and (isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or timeout != timeout or timeout in (float("inf"),)
                or timeout <= 0):
            raise fail("invalid", "bad-timeout",
                       "timeout must be a finite number > 0 or None")
        call = _SyncCall(self._t, "Inside", "Call", [self._start(method)])
        call.send({"chunk": {"bytes": _bytes(request)}})
        call.end()
        try:
            answers = call.answers.collect(timeout)
        except BaseException:
            call.close()
            raise
        return b"".join(_chunk_bytes(a) for a in answers)

    def stream(self, method) -> GuestStream:
        return GuestStream(_SyncCall(self._t, "Inside", "Call",
                                     [self._start(method)]))

    def as_(self, make):
        return make(self)


# -- async ----------------------------------------------------------------

class _AsyncQueueIterable:
    def __init__(self, maxsize=MAX_QUEUE_ITEMS):
        self._q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self._error = None
        self._terminal = False

    async def push(self, item):
        await self._q.put(item)  # backpressure, bounded memory

    def _put_sentinel(self):
        try:
            self._q.put_nowait(_END)
        except asyncio.QueueFull:
            asyncio.ensure_future(self._q.put(_END))

    def end(self):
        if not self._terminal:
            self._terminal = True
            self._put_sentinel()

    def fail(self, error):
        if not self._terminal:
            self._terminal = True
            self._error = error
            self._put_sentinel()

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self._q.get()
        if item is _END:
            if self._error is not None:
                raise self._error
            raise StopAsyncIteration
        return item


class _AsyncCall:
    def __init__(self, transport, service, method, start_requests):
        self._requests: asyncio.Queue = asyncio.Queue(
            maxsize=MAX_QUEUE_ITEMS)
        self._closed = False
        for request in start_requests:
            self._requests.put_nowait(request)
        self.answers = _AsyncQueueIterable()
        self._task = asyncio.ensure_future(
            self._pump(transport, service, method))

    async def _request_iter(self):
        while True:
            item = await self._requests.get()
            if item is _END:
                return
            yield item

    async def _pump(self, transport, service, method):
        try:
            async for answer in transport.bidi(
                    service, method, self._request_iter()):
                if self._closed:
                    break
                await self.answers.push(answer)
            self.answers.end()
        except BaseException as error:
            if self._closed:
                self.answers.end()
            else:
                self.answers.fail(error)

    async def send(self, request: dict):
        if self._closed:
            raise fail("unavailable", "closed", "the call is closed")
        await self._requests.put(request)

    def _put_sentinel(self):
        try:
            self._requests.put_nowait(_END)
        except asyncio.QueueFull:
            asyncio.ensure_future(self._requests.put(_END))

    async def end(self):
        self._put_sentinel()

    async def close(self):
        self._closed = True
        self._put_sentinel()


class AsyncDuplex:
    def __init__(self, transport, service, method, start_requests,
                 field="chunk"):
        self._call = _AsyncCall(transport, service, method, start_requests)
        self._field = field
        self.output = self._output()

    async def _output(self):
        async for answer in self._call.answers:
            yield _chunk_bytes(answer)

    async def write(self, data):
        await self._call.send({self._field: {"bytes": _bytes(data)}})

    async def end(self):
        await self._call.end()

    async def close(self):
        await self._call.close()


class AsyncProcess:
    def __init__(self, transport, method, start_request):
        self._call = _AsyncCall(transport, "Inside", method, [start_request])
        self._out, self._err = _AsyncQueueIterable(), _AsyncQueueIterable()
        self.output, self.errors = self._out, self._err
        self._exit: asyncio.Future = asyncio.get_running_loop().create_future()
        self._task = asyncio.ensure_future(self._drain())

    def _finish(self, result):
        if not self._exit.done():
            self._exit.set_result(result)
        self._out.end()
        self._err.end()

    async def _drain(self):
        try:
            async for item in self._call.answers:
                if "output" in item:
                    await self._out.push(
                        _chunk_bytes({"bytes": item["output"]}))
                elif "errors" in item:
                    await self._err.push(
                        _chunk_bytes({"bytes": item["errors"]}))
                elif "exited" in item:
                    exited = item["exited"] or {}
                    self._finish({"signal": exited["signal"]}
                                 if "signal" in exited
                                 else {"code": int(exited.get("code", 0))})
                    return
                elif "taken" in item:
                    self._finish({"taken": True})
                    return
            self._finish({"signal": "lost"})
        except BaseException as error:
            if not self._exit.done():
                self._exit.set_exception(error)
            self._out.fail(error)
            self._err.fail(error)

    async def write(self, data):
        await self._call.send({"typed": {"bytes": _bytes(data)}})

    async def end(self):
        await self._call.send({"typed": {"end": True}})
        await self._call.end()

    async def close(self):
        await self._call.close()

    async def resize(self, columns, rows):
        await self._call.send({"typed": {"resize": {"columns": columns,
                                                    "rows": rows}}})

    async def signal(self, signal):
        await self._call.send(
            {"typed": {"signal": enum_value(signal, "signal")}})

    async def wait(self, timeout=None) -> dict:
        if timeout is None:
            return await self._exit
        try:
            return await asyncio.wait_for(asyncio.shield(self._exit), timeout)
        except asyncio.TimeoutError:
            raise fail("unavailable", "timed-out",
                       "the command has not ended yet") from None

    @property
    def exit_result(self) -> dict | None:
        if self._exit.done() and not self._exit.cancelled() \
                and self._exit.exception() is None:
            return dict(self._exit.result())
        return None


class AsyncGuestStream:
    def __init__(self, call: _AsyncCall):
        self._call = call
        self.answers = self._answers()

    async def _answers(self):
        async for answer in self._call.answers:
            yield _chunk_bytes(answer)

    async def send(self, request: bytes):
        await self._call.send({"chunk": {"bytes": _bytes(request)}})

    async def end(self):
        await self._call.end()


class AsyncGuestChannel:
    def __init__(self, transport, machine, service):
        self._t = transport
        self.machine = ref(machine)
        self.service = service

    def _start(self, method):
        return {"start": {"machine": self.machine, "service": self.service,
                          "method": method}}

    async def unary(self, method, request: bytes) -> bytes:
        call = _AsyncCall(self._t, "Inside", "Call", [self._start(method)])
        await call.send({"chunk": {"bytes": _bytes(request)}})
        await call.end()
        parts = []
        total = 0
        async for answer in call.answers:
            chunk = _chunk_bytes(answer)
            total += len(chunk)
            if total > 64 * 1024 * 1024:
                await call.close()
                raise fail("unavailable", "too-large",
                           "guest service answer over 64MiB")
            parts.append(chunk)
        return b"".join(parts)

    async def stream(self, method) -> AsyncGuestStream:
        return AsyncGuestStream(_AsyncCall(
            self._t, "Inside", "Call", [self._start(method)]))

    def as_(self, make):
        return make(self)
