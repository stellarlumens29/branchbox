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
    if not isinstance(item, dict):
        raise fail("unavailable", "bad-response",
                   "stream item is not an object")
    value = item.get("bytes", b"")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        import base64
        import binascii
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise fail("unavailable", "bad-response",
                       "stream chunk is not valid base64") from exc
    raise fail("unavailable", "bad-response",
               f"stream chunk has non-bytes value {type(value).__name__}")


def _check_wait_timeout(timeout):
    if timeout is not None and (isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout != timeout
            or timeout in (float("inf"), float("-inf"))
            or not 0 < timeout <= 86400):
        raise fail("invalid", "bad-timeout",
                   "timeout must be a finite number in (0, 86400] or None")
    return timeout


def _check_resize(columns, rows):
    for value, what in ((columns, "columns"), (rows, "rows")):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 1 <= value <= 10000:
            raise ValueError(f"{what} must be an int in 1..10000")


def _exit_result(item):
    """One exited/taken item -> result dict, strict types: a
    crafted code="0"/True must not read as a clean exit."""
    if "taken" in item:
        return {"taken": True}
    exited = item.get("exited")
    if not isinstance(exited, dict):
        raise fail("unavailable", "bad-response",
                   "exited item is not an object")
    if "signal" in exited:
        signal = exited["signal"]
        if not isinstance(signal, str) or not signal or len(signal) > 64:
            raise fail("unavailable", "bad-response",
                       "exit signal is not a plain name")
        return {"signal": signal}
    code = exited.get("code", 0)
    if isinstance(code, bool) or not isinstance(code, int) \
            or not 0 <= code <= 255:
        raise fail("unavailable", "bad-response",
                   f"exit code is not an int in 0..255: {code!r}")
    return {"code": code}


class _QueueIterable:
    def __init__(self, maxsize=MAX_QUEUE_ITEMS):
        self._q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._error = None
        self._closed = threading.Event()
        self._terminal = False
        self._terminal_lock = threading.Lock()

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
        with self._terminal_lock:
            if self._terminal:
                return
            self._terminal = True
        self._put_sentinel()

    def fail(self, error):
        with self._terminal_lock:
            if self._terminal:
                return
            self._terminal = True
            self._error = error
        self._put_sentinel()

    def close(self):
        self._closed.set()

    def __iter__(self):
        while True:
            try:
                item = self._q.get(timeout=0.05)
            except queue.Empty:
                # close() from another thread must wake a blocked
                # iterator instead of leaving it parked forever.
                if self._closed.is_set():
                    return
                continue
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
        _check_wait_timeout(timeout)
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
        start_requests = list(start_requests)
        if len(start_requests) > MAX_QUEUE_ITEMS:
            # put() on a full queue before the pump thread starts
            # deadlocked the constructor forever.
            raise ValueError(
                f"start_requests over {MAX_QUEUE_ITEMS}")
        self._requests: queue.Queue = queue.Queue(
            maxsize=MAX_QUEUE_ITEMS)
        self._closed = False
        self._ended = False
        self._inflight = 0
        self._state_lock = threading.Lock()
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
        with self._state_lock:
            if self._closed or self._ended:
                raise fail("unavailable", "closed",
                           "the call is closed/ended; send after "
                           "end() would be silently dropped")
            self._inflight += 1
        try:
            while not self._closed:
                try:
                    self._requests.put(request, timeout=0.05)
                    return
                except queue.Full:
                    continue
            raise fail("unavailable", "closed", "the call is closed")
        finally:
            with self._state_lock:
                self._inflight -= 1

    def _put_sentinel(self):
        # The sentinel must land after every send that passed the
        # state check before end()/close(): enqueueing it first
        # would silently drop that in-flight request while send()
        # reported success.
        def deliver():
            while True:
                with self._state_lock:
                    idle = self._inflight == 0
                if idle:
                    break
                threading.Event().wait(0.01)
            self._requests.put(_END)
        threading.Thread(target=deliver, daemon=True,
                         name="virtax-request-sentinel").start()

    def end(self):
        with self._state_lock:
            if self._ended or self._closed:
                return
            self._ended = True
        self._put_sentinel()

    def close(self):
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            ended = self._ended
            self._ended = True
        self.answers.close()
        if not ended:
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
                if not isinstance(item, dict):
                    raise fail("unavailable", "bad-response",
                               "process stream item is not an object")
                if "output" in item:
                    self._out.push(
                        _chunk_bytes({"bytes": item["output"]}))
                if "errors" in item:
                    self._err.push(
                        _chunk_bytes({"bytes": item["errors"]}))
                if "exited" in item or "taken" in item:
                    self._finish(_exit_result(item))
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
        _check_resize(columns, rows)
        self._call.send({"typed": {"resize": {"columns": columns,
                                              "rows": rows}}})

    def signal(self, signal):
        self._call.send({"typed": {"signal": enum_value(signal, "signal")}})

    def wait(self, timeout=None) -> dict:
        _check_wait_timeout(timeout)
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
        if not isinstance(service, str) or not service \
                or len(service) > 256:
            raise ValueError("service must be a non-empty string")
        self.service = service

    def _start(self, method):
        if not isinstance(method, str) or not method \
                or len(method) > 256:
            raise ValueError("method must be a non-empty string")
        return {"start": {"machine": self.machine, "service": self.service,
                          "method": method}}

    def unary(self, method, request: bytes, timeout=None) -> bytes:
        _check_wait_timeout(timeout)
        call = _SyncCall(self._t, "Inside", "Call", [self._start(method)])
        call.send({"chunk": {"bytes": _bytes(request)}})
        call.end()
        try:
            answers = call.answers.collect(timeout)
            parts, total = [], 0
            for answer in answers:
                chunk = _chunk_bytes(answer)
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    raise fail("unavailable", "too-large",
                               "guest service answer over 64MiB")
                parts.append(chunk)
        except BaseException:
            call.close()
            raise
        return b"".join(parts)

    def stream(self, method) -> GuestStream:
        return GuestStream(_SyncCall(self._t, "Inside", "Call",
                                     [self._start(method)]))

    def as_(self, make):
        if not callable(make):
            raise ValueError("as_() takes a callable")
        return make(self)


# -- async ----------------------------------------------------------------

class _AsyncQueueIterable:
    def __init__(self, maxsize=MAX_QUEUE_ITEMS):
        self._q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self._error = None
        self._terminal = False
        self._terminal_lock = threading.Lock()

    async def push(self, item):
        await self._q.put(item)  # backpressure, bounded memory

    def _put_sentinel(self):
        try:
            self._q.put_nowait(_END)
        except asyncio.QueueFull:
            asyncio.ensure_future(self._q.put(_END))

    def end(self):
        with self._terminal_lock:
            if self._terminal:
                return
            self._terminal = True
        self._put_sentinel()

    def fail(self, error):
        with self._terminal_lock:
            if self._terminal:
                return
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
        start_requests = list(start_requests)
        if len(start_requests) > MAX_QUEUE_ITEMS:
            raise ValueError(
                f"start_requests over {MAX_QUEUE_ITEMS}")
        try:
            asyncio.get_running_loop()
        except RuntimeError as exc:
            raise RuntimeError(
                "async streams must be created inside a running "
                "event loop") from exc
        self._requests: asyncio.Queue = asyncio.Queue(
            maxsize=MAX_QUEUE_ITEMS)
        self._closed = False
        self._ended = False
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
        if self._closed or self._ended:
            raise fail("unavailable", "closed",
                       "the call is closed/ended; send after "
                       "end() would be silently dropped")
        await self._requests.put(request)

    def _put_sentinel(self):
        try:
            self._requests.put_nowait(_END)
        except asyncio.QueueFull:
            asyncio.ensure_future(self._requests.put(_END))

    async def end(self):
        if self._ended or self._closed:
            return
        self._ended = True
        self._put_sentinel()

    async def close(self):
        if self._closed:
            return
        self._closed = True
        ended = self._ended
        self._ended = True
        if not ended:
            self._put_sentinel()
        # Consumers must not hang on a closed call, and a pump
        # blocked pushing answers must not deadlock close().
        self.answers.end()
        if not self._task.done():
            self._task.cancel()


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
        # Retrieve the exception in a done-callback so a process
        # nobody wait()s on does not log "exception never
        # retrieved"; wait() still raises it for real awaiters.
        self._exit.add_done_callback(
            lambda f: None if f.cancelled() else f.exception())
        self._task = asyncio.ensure_future(self._drain())

    def _finish(self, result):
        if not self._exit.done():
            self._exit.set_result(result)
        self._out.end()
        self._err.end()

    async def _drain(self):
        try:
            async for item in self._call.answers:
                if not isinstance(item, dict):
                    raise fail("unavailable", "bad-response",
                               "process stream item is not an object")
                if "output" in item:
                    await self._out.push(
                        _chunk_bytes({"bytes": item["output"]}))
                if "errors" in item:
                    await self._err.push(
                        _chunk_bytes({"bytes": item["errors"]}))
                if "exited" in item or "taken" in item:
                    self._finish(_exit_result(item))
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
        self._finish({"signal": "lost"})
        if not self._task.done():
            self._task.cancel()

    async def resize(self, columns, rows):
        _check_resize(columns, rows)
        await self._call.send({"typed": {"resize": {"columns": columns,
                                                    "rows": rows}}})

    async def signal(self, signal):
        await self._call.send(
            {"typed": {"signal": enum_value(signal, "signal")}})

    async def wait(self, timeout=None) -> dict:
        _check_wait_timeout(timeout)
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
        if not isinstance(service, str) or not service \
                or len(service) > 256:
            raise ValueError("service must be a non-empty string")
        self.service = service

    def _start(self, method):
        if not isinstance(method, str) or not method \
                or len(method) > 256:
            raise ValueError("method must be a non-empty string")
        return {"start": {"machine": self.machine, "service": self.service,
                          "method": method}}

    async def unary(self, method, request: bytes,
                    timeout=None) -> bytes:
        _check_wait_timeout(timeout)
        call = _AsyncCall(self._t, "Inside", "Call", [self._start(method)])
        await call.send({"chunk": {"bytes": _bytes(request)}})
        await call.end()
        parts = []
        total = 0

        async def collect():
            nonlocal total
            async for answer in call.answers:
                chunk = _chunk_bytes(answer)
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    raise fail("unavailable", "too-large",
                               "guest service answer over 64MiB")
                parts.append(chunk)

        try:
            if timeout is None:
                await collect()
            else:
                await asyncio.wait_for(collect(), timeout)
        except asyncio.TimeoutError:
            await call.close()
            raise fail("unavailable", "timed-out",
                       "no answer within the call timeout") from None
        except BaseException:
            await call.close()
            raise
        return b"".join(parts)

    async def stream(self, method) -> AsyncGuestStream:
        return AsyncGuestStream(_AsyncCall(
            self._t, "Inside", "Call", [self._start(method)]))

    def as_(self, make):
        if not callable(make):
            raise ValueError("as_() takes a callable")
        return make(self)
