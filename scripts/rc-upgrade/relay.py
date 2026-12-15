import asyncio
import json
import logging
import socket
from contextlib import suppress
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Literal

try:
    from websockets.asyncio.client import connect
    from websockets.asyncio.server import serve
    from websockets.datastructures import Headers
    from websockets.exceptions import ConnectionClosed, WebSocketException
    from websockets.http11 import Response
except ModuleNotFoundError:  # pragma: no cover - stdlib-only unit test environments
    connect = serve = Headers = Response = None
    ConnectionClosed = WebSocketException = OSError


_LOOPBACK = "127.0.0.1"
_NIP11 = "application/nostr+json"
_IO_TIMEOUT = 5
_CLOSE_TIMEOUT = 1
DEFAULT_MAX_MESSAGE_LENGTH = 2 * 1024 * 1024
# Debug logs from websockets include complete frames.
_WS_LOGGER = logging.Logger("rc-upgrade.relay", level=logging.CRITICAL + 1)

Frame = str | bytes
Rule = Literal["group", "welcome", "commit"]


def _message(frame: Frame) -> list:
    try:
        message = json.loads(frame)
    except (ValueError, RecursionError):
        return []
    return message if isinstance(message, list) else []


@dataclass(frozen=True)
class Attempt:
    event_id: str = field(repr=False)
    frame: Frame = field(repr=False)
    forwarded: bool


class Fault:
    def __init__(self, rule: Rule, tag: str, value: str, author: str | None):
        self._rule = rule
        self._kind = 1059 if rule == "welcome" else 445
        self._tag = tag
        self._value = value
        self._author = author
        self._active = True
        self._attempts: list[Attempt] = []
        self._held_deliveries = {}
        self._ready = asyncio.Event()
        self._accepted = False
        self.suppressed_ok = 0
        self.suppressed_events = 0

    @property
    def attempts(self) -> tuple[Attempt, ...]:
        return tuple(self._attempts)

    async def wait(self, timeout: float = 30) -> Attempt:
        try:
            await asyncio.wait_for(self._ready.wait(), timeout)
        except TimeoutError:
            raise TimeoutError("relay did not observe the armed fault") from None
        if self._rule == "commit" and not self._accepted:
            raise RuntimeError("backend rejected the selected commit")
        return self._attempts[0]

    def _publication(self, frame: Frame) -> bool:
        message = _message(frame)
        if len(message) != 2 or message[0] != "EVENT" or not isinstance(message[1], dict):
            return True
        event = message[1]
        event_id = event.get("id")
        if not isinstance(event_id, str) or event.get("kind") != self._kind:
            return True

        if self._rule != "commit" and not self._active:
            if not self._attempts or event_id != self._attempts[0].event_id:
                return True
        else:
            tags = event.get("tags")
            if not isinstance(tags, list) or not any(
                isinstance(tag, list) and len(tag) >= 2 and tag[0] == self._tag
                and tag[1] == self._value
                for tag in tags
            ):
                return True
            if self._author is not None and event.get("pubkey") != self._author:
                return True
        forwarded = not self._active or self._rule == "commit"
        self._attempts.append(Attempt(event_id, frame, forwarded))
        if not forwarded:
            self._ready.set()
        return forwarded

    def _delivery(self, frame: Frame, frontend) -> bool:
        if not self._active or self._rule != "commit" or not self._attempts:
            return True
        # Front connections share the group relay URL. The backend query bypasses this filter.
        event_id = self._attempts[0].event_id
        message = _message(frame)
        if len(message) >= 3 and message[0] == "OK" and message[1] == event_id:
            self.suppressed_ok += 1
            if not self._ready.is_set():
                self._accepted = message[2] is True
                self._ready.set()
            return False
        if (
            len(message) == 3 and message[0] == "EVENT" and isinstance(message[2], dict)
            and message[2].get("id") == event_id
        ):
            self.suppressed_events += 1
            self._held_deliveries[frontend, message[1]] = frame
            return False
        return True


class Relay:
    def __init__(
        self, relay_executable: str | Path, *, max_message_length: int = DEFAULT_MAX_MESSAGE_LENGTH
    ):
        if max_message_length <= 0:
            raise ValueError("max_message_length must be positive")
        self._executable = Path(relay_executable).resolve()
        self._max_message_length = max_message_length
        self._fault: Fault | None = None
        self._process = None
        self._stderr = None
        self._front = None
        self._information = b""

    async def __aenter__(self):
        if serve is None or connect is None:
            raise ModuleNotFoundError("websockets is required to run the loopback relay")
        try:
            # The backend CLI doesn't report the bound port when given port 0.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_socket:
                port_socket.bind((_LOOPBACK, 0))
                port = port_socket.getsockname()[1]
            self._backend_url = f"ws://{_LOOPBACK}:{port}"
            self._process = await asyncio.create_subprocess_exec(
                str(self._executable), "--bind", f"{_LOOPBACK}:{port}",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            ready = asyncio.get_running_loop().create_future()
            self._stderr = asyncio.create_task(self._drain_stderr(ready))
            async with asyncio.timeout(_IO_TIMEOUT):
                if not await ready:
                    raise RuntimeError("conformance relay exited before startup")
                self._information = _augment_relay_information(
                    await _relay_information(port), self._max_message_length
                )
            self._front = await serve(
                self._bridge, _LOOPBACK, 0, process_request=self._nip11,
                open_timeout=_IO_TIMEOUT, close_timeout=_CLOSE_TIMEOUT,
                max_size=self._max_message_length,
                logger=_WS_LOGGER,
            )
            self.url = f"ws://{_LOOPBACK}:{self._front.sockets[0].getsockname()[1]}"
            return self
        except BaseException as exc:
            await self.__aexit__(None, None, None)
            if isinstance(exc, (OSError, ValueError, EOFError)):
                raise RuntimeError("could not start the loopback relay") from None
            raise

    async def __aexit__(self, *_exc):
        try:
            if self._front is not None:
                self._front.close()
                await asyncio.wait_for(self._front.wait_closed(), _IO_TIMEOUT + 2 * _CLOSE_TIMEOUT)
        finally:
            if self._process is not None:
                if self._process.returncode is None:
                    with suppress(ProcessLookupError):
                        self._process.terminate()
                try:
                    await asyncio.wait_for(self._process.wait(), _CLOSE_TIMEOUT)
                except TimeoutError:
                    with suppress(ProcessLookupError):
                        self._process.kill()
                    await asyncio.wait_for(self._process.wait(), _IO_TIMEOUT)
                await self._stderr

    async def _drain_stderr(self, ready):
        tail = b""
        while chunk := await self._process.stderr.read(4096):
            if not ready.done():
                lines = (tail + chunk).split(b"\n")
                tail = lines.pop()[-256:]
                if any(b"run_relay" in line and b"ready" in line for line in lines):
                    ready.set_result(True)
        if not ready.done():
            ready.set_result(False)

    def arm(
        self, rule: Rule, *, route: str | None = None, recipient: str | None = None,
        author: str | None = None,
    ) -> Fault:
        if self._fault is not None and self._fault._active:
            raise RuntimeError("release the previous relay fault before arming another")
        if rule == "welcome" and recipient and route is None:
            tag, value = "p", recipient
        elif rule in ("group", "commit") and route and recipient is None:
            tag, value = "h", route
        else:
            raise ValueError("relay fault requires a group route or Welcome recipient")
        self._fault = Fault(rule, tag, value, author)
        return self._fault

    async def release(self) -> None:
        if self._fault is not None:
            self._fault._active = False
            pending = self._fault._held_deliveries
            for (frontend, _), frame in pending.items():
                with suppress(ConnectionClosed):
                    await frontend.send(frame)
            pending.clear()

    def information(self) -> dict:
        return json.loads(self._information.decode("utf-8"))

    async def query(self, filters: dict) -> list[dict]:
        try:
            async with asyncio.timeout(_IO_TIMEOUT), self._backend() as backend:
                sub = "query"
                await backend.send(json.dumps(["REQ", sub, filters]))
                events: list[dict] = []
                while True:
                    message = _message(await backend.recv())
                    if len(message) < 2 or message[1] != sub:
                        continue
                    if message[0] == "EOSE":
                        return events
                    if message[0] == "CLOSED":
                        raise RuntimeError("backend rejected the query")
                    if len(message) == 3 and message[0] == "EVENT" and isinstance(message[2], dict):
                        events.append(message[2])
        except (OSError, WebSocketException):
            raise RuntimeError("backend query failed") from None

    async def retained(self, event_id: str) -> bool:
        try:
            events = await self.query({"ids": [event_id], "limit": 1})
        except RuntimeError as error:
            if "rejected" in str(error):
                raise RuntimeError("backend rejected the retention query") from None
            raise RuntimeError("backend retention query failed") from None
        return any(event.get("id") == event_id for event in events)

    def _nip11(self, _connection, request):
        if any("websocket" in value.lower() for value in request.headers.get_all("Upgrade")):
            return None
        if not any(_NIP11 in value.lower() for value in request.headers.get_all("Accept")):
            return None
        headers = Headers([
            ("Content-Type", _NIP11),
            ("Access-Control-Allow-Origin", "*"),
            ("Content-Length", str(len(self._information))),
            ("Connection", "close"),
        ])
        return Response(HTTPStatus.OK, HTTPStatus.OK.phrase, headers, self._information)

    def _backend(self):
        return connect(
            self._backend_url, proxy=None, logger=_WS_LOGGER,
            open_timeout=_IO_TIMEOUT, close_timeout=_CLOSE_TIMEOUT,
            max_size=self._max_message_length,
        )

    async def _bridge(self, frontend):
        try:
            async with self._backend() as backend:
                tasks = (
                    asyncio.create_task(self._pump(frontend, backend, True)),
                    asyncio.create_task(self._pump(backend, frontend, False)),
                )
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except ConnectionClosed:
            pass
        except (OSError, WebSocketException):
            await frontend.close(code=1011, reason="conformance relay connection failed")

    async def _pump(self, source, destination, outbound: bool):
        async for frame in source:
            fault = self._fault
            if fault is None or (fault._publication(frame) if outbound else fault._delivery(frame, destination)):
                await destination.send(frame)


def _augment_relay_information(raw: bytes, max_message_length: int = DEFAULT_MAX_MESSAGE_LENGTH) -> bytes:
    """Ensure the NIP-11 document advertises `max_message_length` so PQ events are not clamped."""
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RuntimeError("invalid NIP-11 response from the conformance relay") from None
    if not isinstance(document, dict):
        raise RuntimeError("invalid NIP-11 response from the conformance relay")
    limitation = document.get("limitation")
    if limitation is None:
        limitation = {}
    elif not isinstance(limitation, dict):
        raise RuntimeError("invalid NIP-11 response from the conformance relay")
    current = limitation.get("max_message_length")
    if isinstance(current, bool) or not isinstance(current, int) or current < max_message_length:
        limitation["max_message_length"] = max_message_length
    document["limitation"] = limitation
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


async def _relay_information(port: int) -> bytes:
    reader, writer = await asyncio.open_connection(_LOOPBACK, port, limit=16 * 1024)
    try:
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {_LOOPBACK}:{port}\r\nAccept: {_NIP11}\r\n\r\n".encode("ascii")
        )
        await writer.drain()
        status, *headers, _, _ = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
        headers = dict(line.lower().split(b":", 1) for line in headers)
        length = int(headers.get(b"content-length", b"0"))
        if (
            not status.startswith(b"HTTP/1.1 200 ")
            or headers.get(b"content-type", b"").strip() != _NIP11.encode("ascii")
            or not 0 < length <= 16 * 1024
        ):
            raise RuntimeError("invalid NIP-11 response from the conformance relay")
        return await reader.readexactly(length)
    finally:
        writer.close()
        await writer.wait_closed()
